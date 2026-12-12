package validate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const ProofReceiptSchemaVersion = "proof-receipt.v1"

var (
	proofHexSHARe    = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
	proofSHA256HexRe = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// ProofProducer identifies the sovereign lab runner that produced a receipt.
type ProofProducer struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Mode    string `json:"mode"`
}

// ProofTarget binds the receipt to an immutable repository revision and patch-id.
type ProofTarget struct {
	Name            string `json:"name"`
	RepoFingerprint string `json:"repo_fingerprint"`
	HeadSHA         string `json:"head_sha"`
	PatchID         string `json:"patch_id"`
}

// ProofTriage records the Step-1 rigor and additive capability traits.
type ProofTriage struct {
	Rigor  string   `json:"rigor"`
	Traits []string `json:"traits"`
}

// ProofCodeCheck captures sandbox test/lint counts.
type ProofCodeCheck struct {
	Verdict domain.LayerVerdict `json:"verdict"`
	Passed  int                 `json:"passed"`
	Failed  int                 `json:"failed"`
	Skipped int                 `json:"skipped,omitempty"`
}

// ProofUICheck captures Playwright Feature Map and visual diff metrics.
type ProofUICheck struct {
	Verdict          domain.LayerVerdict `json:"verdict"`
	RoutesCovered    int                 `json:"routes_covered"`
	VisualDiffPixels int                 `json:"visual_diff_pixels"`
	RBACEnforced     bool                `json:"rbac_enforced,omitempty"`
}

// ProofArchCheck captures polyglot architecture cycles and Axiomatic FR-DP health.
type ProofArchCheck struct {
	Verdict      domain.LayerVerdict `json:"verdict"`
	Cycles       int                 `json:"cycles"`
	FROk         bool                `json:"fr_ok"`
	EntropyDelta float64             `json:"entropy_delta"`
}

// ProofBenchCheck captures statistical benchmark comparison gate verdicts.
type ProofBenchCheck struct {
	Verdict     domain.LayerVerdict `json:"verdict"`
	GateMode    string              `json:"gate_mode"`
	OverallGate string              `json:"overall_gate"`
	HurtRate    float64             `json:"hurt_rate"`
	NetDelta    float64             `json:"net_delta"`
}

// ProofChecks groups optional per-domain lab check summaries.
type ProofChecks struct {
	Code  *ProofCodeCheck  `json:"code,omitempty"`
	UI    *ProofUICheck    `json:"ui,omitempty"`
	Arch  *ProofArchCheck  `json:"arch,omitempty"`
	Bench *ProofBenchCheck `json:"bench,omitempty"`
}

// ProofTelemetry captures zero-content ledger counters rolled up from the lab.
type ProofTelemetry struct {
	DeadEndCount         int    `json:"dead_end_count,omitempty"`
	BrokenInvariants     int    `json:"broken_invariants,omitempty"`
	CrossModelDriftCount int    `json:"cross_model_drift_count,omitempty"`
	StandingRulesActive  int    `json:"standing_rules_active,omitempty"`
	TopFailureTaxonomy   string `json:"top_failure_taxonomy,omitempty"`
}

// ProofReceipt represents a signed zero-content contracts/proof-receipt.v1 artifact.
type ProofReceipt struct {
	SchemaVersion  string                   `json:"schema_version"`
	ReceiptID      string                   `json:"receipt_id"`
	Producer       ProofProducer            `json:"producer"`
	Target         ProofTarget              `json:"target"`
	Triage         ProofTriage              `json:"triage"`
	OverallLevel   domain.VerificationLevel `json:"overall_level"`
	OverallVerdict domain.LayerVerdict      `json:"overall_verdict"`
	Summary        string                   `json:"summary"`
	Checks         ProofChecks              `json:"checks"`
	EvidencePaths  []string                 `json:"evidence_paths"`
	ArtifactHashes map[string]string        `json:"artifact_hashes"`
	Telemetry      *ProofTelemetry          `json:"telemetry,omitempty"`
	GeneratedAt    string                   `json:"generated_at"`
	ReceiptSHA256  string                   `json:"receipt_sha256"`
}

// ComputeProofReceiptSHA256 computes canonical SHA-256 over raw receipt JSON excluding `receipt_sha256`.
func ComputeProofReceiptSHA256(raw []byte) (string, error) {
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return "", fmt.Errorf("parse proof receipt JSON: %w", err)
	}
	if body == nil {
		return "", errors.New("proof receipt JSON must be an object")
	}
	delete(body, "receipt_sha256")
	canonical, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("canonicalize proof receipt JSON: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// ParseAndVerifyProofReceipt validates a proof-receipt.v1 JSON payload fail-closed.
func ParseAndVerifyProofReceipt(raw []byte) (ProofReceipt, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ProofReceipt{}, errors.New("proof receipt payload is empty")
	}

	var probe struct {
		SchemaVersion string `json:"schema_version"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return ProofReceipt{}, fmt.Errorf("parse proof receipt header: %w", err)
	}
	if probe.SchemaVersion != ProofReceiptSchemaVersion {
		return ProofReceipt{}, fmt.Errorf("unsupported proof receipt schema_version %q (want %q)", probe.SchemaVersion, ProofReceiptSchemaVersion)
	}

	var receipt ProofReceipt
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&receipt); err != nil {
		return ProofReceipt{}, fmt.Errorf("decode proof receipt: %w", err)
	}

	if err := validateProofReceiptFields(receipt); err != nil {
		return ProofReceipt{}, err
	}

	expectedSHA, err := ComputeProofReceiptSHA256(trimmed)
	if err != nil {
		return ProofReceipt{}, err
	}
	actualBytes, _ := hex.DecodeString(strings.ToLower(receipt.ReceiptSHA256))
	expectedBytes, _ := hex.DecodeString(expectedSHA)
	if len(actualBytes) != sha256.Size || subtle.ConstantTimeCompare(actualBytes, expectedBytes) != 1 {
		return ProofReceipt{}, fmt.Errorf("proof receipt sha256 mismatch: got %s, expected %s", receipt.ReceiptSHA256, expectedSHA)
	}

	return receipt, nil
}

func validateProofReceiptFields(r ProofReceipt) error {
	if strings.TrimSpace(r.ReceiptID) == "" {
		return errors.New("receipt_id is required")
	}
	if r.Producer.Name != "testagent" || strings.TrimSpace(r.Producer.Version) == "" || strings.TrimSpace(r.Producer.Mode) == "" {
		return errors.New("producer must identify testagent with version and mode")
	}
	if strings.TrimSpace(r.Target.Name) == "" || strings.TrimSpace(r.Target.RepoFingerprint) == "" {
		return errors.New("target name and repo_fingerprint are required")
	}
	if !proofHexSHARe.MatchString(r.Target.HeadSHA) {
		return fmt.Errorf("invalid target.head_sha %q", r.Target.HeadSHA)
	}
	if strings.TrimSpace(r.Target.PatchID) == "" {
		return errors.New("target.patch_id is required")
	}
	switch r.Triage.Rigor {
	case "prototype", "production", "high_risk":
	default:
		return fmt.Errorf("invalid triage.rigor %q", r.Triage.Rigor)
	}
	if !r.OverallLevel.Valid() {
		return fmt.Errorf("invalid overall_level %q", r.OverallLevel)
	}
	switch r.OverallVerdict {
	case domain.LayerPass, domain.LayerPassNotes, domain.LayerFail, domain.LayerSkipped:
	default:
		return fmt.Errorf("invalid overall_verdict %q", r.OverallVerdict)
	}
	if strings.TrimSpace(r.Summary) == "" {
		return errors.New("summary is required")
	}
	if !proofSHA256HexRe.MatchString(r.ReceiptSHA256) {
		return fmt.Errorf("invalid receipt_sha256 %q", r.ReceiptSHA256)
	}
	for label, digest := range r.ArtifactHashes {
		if !proofSHA256HexRe.MatchString(digest) {
			return fmt.Errorf("invalid artifact_hashes[%q] sha256 %q", label, digest)
		}
	}
	if strings.TrimSpace(r.GeneratedAt) == "" {
		return errors.New("generated_at is required")
	}
	return nil
}

// ProofReceiptToValidationReport translates verified Lab checks into domain.ValidationReport probes.
func ProofReceiptToValidationReport(r ProofReceipt) domain.ValidationReport {
	genAt := time.Now().UTC()
	if parsed, err := time.Parse(time.RFC3339, r.GeneratedAt); err == nil {
		genAt = parsed.UTC()
	}

	var probes []domain.ValidationProbeResult
	if c := r.Checks.Code; c != nil {
		probes = append(probes, domain.ValidationProbeResult{
			Name:          "lab:code",
			Kind:          "lab-proof",
			Verdict:       c.Verdict,
			Summary:       fmt.Sprintf("passed=%d failed=%d skipped=%d", c.Passed, c.Failed, c.Skipped),
			EvidencePaths: append([]string(nil), r.EvidencePaths...),
			Metrics: map[string]any{
				"passed":  c.Passed,
				"failed":  c.Failed,
				"skipped": c.Skipped,
			},
		})
	}
	if u := r.Checks.UI; u != nil {
		probes = append(probes, domain.ValidationProbeResult{
			Name:          "lab:ui",
			Kind:          "lab-proof",
			Verdict:       u.Verdict,
			Summary:       fmt.Sprintf("routes=%d visual_diff_pixels=%d rbac_enforced=%t", u.RoutesCovered, u.VisualDiffPixels, u.RBACEnforced),
			EvidencePaths: append([]string(nil), r.EvidencePaths...),
			Metrics: map[string]any{
				"routes_covered":     u.RoutesCovered,
				"visual_diff_pixels": u.VisualDiffPixels,
				"rbac_enforced":      u.RBACEnforced,
			},
		})
	}
	if a := r.Checks.Arch; a != nil {
		probes = append(probes, domain.ValidationProbeResult{
			Name:          "lab:arch",
			Kind:          "lab-proof",
			Verdict:       a.Verdict,
			Summary:       fmt.Sprintf("cycles=%d fr_ok=%t entropy_delta=%.3f", a.Cycles, a.FROk, a.EntropyDelta),
			EvidencePaths: append([]string(nil), r.EvidencePaths...),
			Metrics: map[string]any{
				"cycles":        a.Cycles,
				"fr_ok":         a.FROk,
				"entropy_delta": a.EntropyDelta,
			},
		})
	}
	if b := r.Checks.Bench; b != nil {
		probes = append(probes, domain.ValidationProbeResult{
			Name:          "lab:bench",
			Kind:          "lab-proof",
			Verdict:       b.Verdict,
			Summary:       fmt.Sprintf("gate=%s (%s) hurt_rate=%.3f net_delta=%.3f", b.OverallGate, b.GateMode, b.HurtRate, b.NetDelta),
			EvidencePaths: append([]string(nil), r.EvidencePaths...),
			Metrics: map[string]any{
				"gate_mode":    b.GateMode,
				"overall_gate": b.OverallGate,
				"hurt_rate":    b.HurtRate,
				"net_delta":    b.NetDelta,
			},
		})
	}
	if len(probes) == 0 {
		probes = append(probes, domain.ValidationProbeResult{
			Name:          "lab:summary",
			Kind:          "lab-proof",
			Verdict:       r.OverallVerdict,
			Summary:       r.Summary,
			EvidencePaths: append([]string(nil), r.EvidencePaths...),
		})
	}

	return domain.ValidationReport{
		ID:             r.ReceiptID,
		OverallLevel:   r.OverallLevel,
		OverallVerdict: r.OverallVerdict,
		Probes:         probes,
		GeneratedAt:    genAt,
	}
}

// ProofReceiptToVerdict converts a verified proof-receipt.v1 into a SoD-validated VerificationVerdict.
func ProofReceiptToVerdict(
	r ProofReceipt,
	repo domain.RepoRef,
	crNumber int,
	verifierActor string,
	authorActor string,
) (domain.VerificationVerdict, error) {
	createdAt := time.Now().UTC()
	if parsed, err := time.Parse(time.RFC3339, r.GeneratedAt); err == nil {
		createdAt = parsed.UTC()
	}

	v := domain.VerificationVerdict{
		ID:            fmt.Sprintf("verdict-%d-%s", crNumber, r.ReceiptID),
		Repo:          repo,
		CRNumber:      crNumber,
		HeadSHA:       r.Target.HeadSHA,
		PatchID:       r.Target.PatchID,
		Level:         r.OverallLevel,
		VerifierActor: strings.TrimSpace(verifierActor),
		VerifierModel: fmt.Sprintf("%s:%s", r.Producer.Name, r.Producer.Version),
		AuthorActor:   strings.TrimSpace(authorActor),
		Summary:       r.Summary,
		EvidencePaths: append([]string(nil), r.EvidencePaths...),
		CreatedAt:     createdAt,
	}
	if err := v.Validate(); err != nil {
		return domain.VerificationVerdict{}, err
	}
	return v, nil
}

// RunTestAgentReceipt invokes an external lab binary non-shell to emit and verify proof-receipt.v1.
func RunTestAgentReceipt(
	ctx context.Context,
	binPath string,
	extraArgs []string,
	repoDir string,
	mode string,
) (ProofReceipt, error) {
	if strings.TrimSpace(binPath) == "" {
		return ProofReceipt{}, errors.New("lab binary path is required")
	}
	if strings.TrimSpace(mode) == "" {
		mode = "standard"
	}

	tmpDir, err := os.MkdirTemp("", "relman-proof-*")
	if err != nil {
		return ProofReceipt{}, fmt.Errorf("create temp proof dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	receiptPath := filepath.Join(tmpDir, "proof_receipt.json")
	args := make([]string, 0, len(extraArgs)+7)
	args = append(args, extraArgs...)
	args = append(args, "check", repoDir, "--mode", mode, "--receipt-out", receiptPath)

	cmd := exec.CommandContext(ctx, binPath, args...)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	runErr := cmd.Run()

	raw, readErr := os.ReadFile(receiptPath)
	if readErr != nil {
		if runErr != nil {
			return ProofReceipt{}, fmt.Errorf("run lab check: %w (%s)", runErr, strings.TrimSpace(outBuf.String()))
		}
		return ProofReceipt{}, fmt.Errorf("read emitted proof receipt: %w", readErr)
	}
	receipt, parseErr := ParseAndVerifyProofReceipt(raw)
	if parseErr != nil {
		return ProofReceipt{}, parseErr
	}
	if runErr != nil && receipt.OverallVerdict != domain.LayerFail {
		return ProofReceipt{}, fmt.Errorf("lab check exited with error: %w", runErr)
	}
	return receipt, nil
}
