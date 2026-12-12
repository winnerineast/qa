package sgts

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// Canonical CAB / IM8 audit bundle filenames.
const (
	FileDecisionsTSV     = "decisions.tsv"
	FileReviewMatrix     = "review-matrix.json"
	FileValidationProof  = "validation-proof.json"
	FileKetchupBriefing  = "ketchup-briefing.md"
	FileSBOMSLSAReceipt  = "sbom-slsa-receipt.json"
	FileManifestSHA256   = "manifest.sha256"
	defaultSBOMSLSASchem = "sgts.im8.sbom-slsa/v1"
)

var requiredBundleFiles = []string{
	FileDecisionsTSV,
	FileKetchupBriefing,
	FileReviewMatrix,
	FileSBOMSLSAReceipt,
	FileValidationProof,
}

var (
	// ErrMissingBundleFile indicates a required or manifest-listed file is missing from the audit bundle.
	ErrMissingBundleFile = errors.New("missing audit bundle file")
	// ErrUntrustedBundleFile indicates an unlisted or unexpected entry was found inside the audit bundle.
	ErrUntrustedBundleFile = errors.New("untrusted extra file in audit bundle")
	// ErrBundleTampered indicates a file digest failed SHA-256 verification against manifest.sha256.
	ErrBundleTampered = errors.New("audit bundle SHA-256 verification failed")
	// ErrInvalidManifest indicates manifest.sha256 is missing, malformed, or incomplete.
	ErrInvalidManifest = errors.New("invalid audit bundle manifest")
	// ErrBundleSecretLeak indicates an audit bundle payload contains unredacted token or key material.
	ErrBundleSecretLeak = errors.New("audit bundle contains unredacted secret material")
)

type bundleSecretPattern struct {
	kind string
	re   *regexp.Regexp
}

var (
	bundleSecretRegexes = []bundleSecretPattern{
		{kind: "private-key-block", re: regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)},
		{kind: "github-token", re: regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
		{kind: "gitlab-token", re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{12,}\b`)},
		{kind: "aws-access-key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{kind: "api-key", re: regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b`)},
	}
	bundleAuthBearerRe = regexp.MustCompile(`(?i)Authorization\s*:\s*Bearer\s+([^\s"'\r\n,;}]+)`)
	bundleSetCookieRe  = regexp.MustCompile(`(?i)Set-Cookie\s*:\s*[^=\r\n;]+=\s*([^\s;"'\r\n]+)`)
)

// ScanBundleArtifactsForSecrets scans bundle payloads read-only for unredacted secrets or private keys
// without echoing secret values or mutating evidence bytes.
func ScanBundleArtifactsForSecrets(artifacts map[string][]byte) error {
	names := make([]string, 0, len(artifacts))
	for name := range artifacts {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		txt := string(artifacts[name])
		for _, p := range bundleSecretRegexes {
			if p.re.MatchString(txt) {
				return fmt.Errorf("%w: detected %s in %s", ErrBundleSecretLeak, p.kind, name)
			}
		}
		for _, m := range bundleAuthBearerRe.FindAllStringSubmatch(txt, -1) {
			if !isRedactedSecretPlaceholder(m[1]) {
				return fmt.Errorf("%w: detected unredacted bearer-token in %s", ErrBundleSecretLeak, name)
			}
		}
		for _, m := range bundleSetCookieRe.FindAllStringSubmatch(txt, -1) {
			if !isRedactedSecretPlaceholder(m[1]) {
				return fmt.Errorf("%w: detected unredacted set-cookie in %s", ErrBundleSecretLeak, name)
			}
		}
	}
	return nil
}

func isRedactedSecretPlaceholder(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	upper := strings.ToUpper(trimmed)
	if upper == "[REDACTED]" || upper == "REDACTED" || upper == "<REDACTED>" || strings.Contains(upper, "REDACTED") {
		return true
	}
	if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") {
		return true
	}
	if strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}") {
		return true
	}
	return strings.Trim(trimmed, "*") == ""
}

// ReceiptArtifact identifies an attested build artifact in sbom-slsa-receipt.json.
type ReceiptArtifact struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	URI    string `json:"uri,omitempty"`
}

// SBOMSLSAReceipt captures IM8 / CF_LEVEL 4 SBOM and SLSA provenance metadata.
type SBOMSLSAReceipt struct {
	SchemaVersion  string            `json:"schemaVersion"`
	Repo           domain.RepoRef    `json:"repo"`
	CommitSHA      string            `json:"commitSha,omitempty"`
	SLSALevel      string            `json:"slsaLevel,omitempty"`
	SBOMFormat     string            `json:"sbomFormat,omitempty"`
	SBOMDigest     string            `json:"sbomDigest,omitempty"`
	BuilderID      string            `json:"builderId,omitempty"`
	SignatureRef   string            `json:"signatureRef,omitempty"`
	SignerIdentity string            `json:"signerIdentity,omitempty"`
	Artifacts      []ReceiptArtifact `json:"artifacts,omitempty"`
	AttestedAt     time.Time         `json:"attestedAt"`
}

// ValidationProofDocument combines application validation, GitOps promotion, and StackOps proofs.
type ValidationProofDocument struct {
	Repo             domain.RepoRef           `json:"repo"`
	GeneratedAt      time.Time                `json:"generatedAt"`
	ValidationReport *domain.ValidationReport `json:"validationReport,omitempty"`
	GitOpsGate       *GitOpsGateReport        `json:"gitopsGate,omitempty"`
	StackOpsReport   *StackOpsReport          `json:"stackopsReport,omitempty"`
}

// BundleInput supplies the evidence artifacts exported into a CAB / IM8 audit bundle.
type BundleInput struct {
	Repo             domain.RepoRef
	Decisions        []domain.DecisionRow
	Store            domain.Store
	ReviewMatrix     *domain.ReviewMatrix
	ValidationReport *domain.ValidationReport
	GitOpsGate       *GitOpsGateReport
	StackOpsReport   *StackOpsReport
	KetchupBriefing  *domain.KetchupBriefing
	SBOMSLSA         *SBOMSLSAReceipt
	CreatedAt        time.Time
}

// ExportAuditBundle writes a deterministic, tamper-evident CAB / IM8 audit bundle
// to outDir and generates manifest.sha256 covering every exported file.
func ExportAuditBundle(ctx context.Context, outDir string, input BundleInput) (domain.BundleManifest, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return domain.BundleManifest{}, err
	}
	cleanDir := strings.TrimSpace(outDir)
	if cleanDir == "" {
		return domain.BundleManifest{}, errors.New("outDir is required")
	}
	if err := input.Repo.Validate(); err != nil {
		return domain.BundleManifest{}, fmt.Errorf("invalid repo: %w", err)
	}

	createdAt := input.CreatedAt.UTC()
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	decisions, err := resolveBundleDecisions(ctx, input)
	if err != nil {
		return domain.BundleManifest{}, fmt.Errorf("load audit decisions: %w", err)
	}

	decisionsBytes := formatDecisionsTSV(decisions)

	reviewBytes, err := marshalJSONArtifact(resolveReviewMatrix(input, createdAt))
	if err != nil {
		return domain.BundleManifest{}, fmt.Errorf("marshal %s: %w", FileReviewMatrix, err)
	}

	validationBytes, err := marshalJSONArtifact(resolveValidationProof(input, createdAt))
	if err != nil {
		return domain.BundleManifest{}, fmt.Errorf("marshal %s: %w", FileValidationProof, err)
	}

	ketchupBytes := []byte(resolveKetchupMarkdown(input, createdAt))

	receiptBytes, err := marshalJSONArtifact(resolveSBOMSLSA(input, createdAt))
	if err != nil {
		return domain.BundleManifest{}, fmt.Errorf("marshal %s: %w", FileSBOMSLSAReceipt, err)
	}

	payloads := map[string][]byte{
		FileDecisionsTSV:    decisionsBytes,
		FileReviewMatrix:    reviewBytes,
		FileValidationProof: validationBytes,
		FileKetchupBriefing: ketchupBytes,
		FileSBOMSLSAReceipt: receiptBytes,
	}

	if err := ScanBundleArtifactsForSecrets(payloads); err != nil {
		return domain.BundleManifest{}, err
	}

	if err := ensureDirectory(cleanDir); err != nil {
		return domain.BundleManifest{}, err
	}

	names := make([]string, 0, len(payloads))
	for name := range payloads {
		names = append(names, name)
	}
	sort.Strings(names)

	fileDigests := make(map[string]string, len(names))
	var manifestBuf strings.Builder
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return domain.BundleManifest{}, err
		}
		data := payloads[name]
		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])
		fileDigests[name] = digest

		if err := writeFileStrict(filepath.Join(cleanDir, name), data); err != nil {
			return domain.BundleManifest{}, fmt.Errorf("write %s: %w", name, err)
		}
		manifestBuf.WriteString(digest)
		manifestBuf.WriteString("  ")
		manifestBuf.WriteString(name)
		manifestBuf.WriteByte('\n')
	}

	if err := writeFileStrict(filepath.Join(cleanDir, FileManifestSHA256), []byte(manifestBuf.String())); err != nil {
		return domain.BundleManifest{}, fmt.Errorf("write %s: %w", FileManifestSHA256, err)
	}

	return domain.BundleManifest{
		CreatedAt:   createdAt,
		Repo:        input.Repo,
		FileDigests: fileDigests,
	}, nil
}

// VerifyAuditBundle verifies manifest.sha256 against the files present in bundleDir,
// failing on missing required files, unexpected extra files, or any byte-level modification.
func VerifyAuditBundle(bundleDir string) error {
	cleanDir := strings.TrimSpace(bundleDir)
	if cleanDir == "" {
		return errors.New("bundleDir is required")
	}
	info, err := os.Stat(cleanDir)
	if err != nil {
		return fmt.Errorf("stat bundle directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("bundle path %q is not a directory", cleanDir)
	}

	manifestPath := filepath.Join(cleanDir, FileManifestSHA256)
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrInvalidManifest, FileManifestSHA256)
		}
		return fmt.Errorf("read %s: %w", FileManifestSHA256, err)
	}

	expected, err := parseManifestSHA256(string(rawManifest))
	if err != nil {
		return err
	}

	for _, req := range requiredBundleFiles {
		if _, ok := expected[req]; !ok {
			return fmt.Errorf("%w: required entry %q missing from %s", ErrInvalidManifest, req, FileManifestSHA256)
		}
	}

	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return fmt.Errorf("read bundle directory: %w", err)
	}

	onDisk := make(map[string]bool, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !entry.Type().IsRegular() {
			return fmt.Errorf("%w: unexpected non-regular entry %q", ErrUntrustedBundleFile, name)
		}
		if name == FileManifestSHA256 {
			continue
		}
		if _, ok := expected[name]; !ok {
			return fmt.Errorf("%w: %s", ErrUntrustedBundleFile, name)
		}
		onDisk[name] = true
	}

	names := make([]string, 0, len(expected))
	for name := range expected {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		if !onDisk[name] {
			return fmt.Errorf("%w: %s", ErrMissingBundleFile, name)
		}
		data, err := os.ReadFile(filepath.Join(cleanDir, name))
		if err != nil {
			return fmt.Errorf("read bundle file %s: %w", name, err)
		}
		actual := sha256.Sum256(data)
		want := expected[name]
		if subtle.ConstantTimeCompare(actual[:], want) != 1 {
			return fmt.Errorf("%w: %s digest mismatch", ErrBundleTampered, name)
		}
	}

	return nil
}

func parseManifestSHA256(content string) (map[string][]byte, error) {
	trimmed := strings.TrimRight(content, "\r\n")
	if strings.TrimSpace(trimmed) == "" {
		return nil, fmt.Errorf("%w: empty manifest", ErrInvalidManifest)
	}

	lines := strings.Split(trimmed, "\n")
	expected := make(map[string][]byte, len(lines))
	for idx, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		if len(line) < 66 {
			return nil, fmt.Errorf("%w: malformed line %d", ErrInvalidManifest, idx+1)
		}
		hexPart := line[:64]
		rest := line[64:]
		if rest[0] != ' ' && rest[0] != '\t' {
			return nil, fmt.Errorf("%w: missing separator on line %d", ErrInvalidManifest, idx+1)
		}
		name := strings.TrimLeft(rest, " \t")
		if err := validateBundleFilename(name); err != nil {
			return nil, fmt.Errorf("%w: line %d: %v", ErrInvalidManifest, idx+1, err)
		}
		if _, dup := expected[name]; dup {
			return nil, fmt.Errorf("%w: duplicate entry %q", ErrInvalidManifest, name)
		}
		digest, err := hex.DecodeString(strings.ToLower(hexPart))
		if err != nil || len(digest) != sha256.Size {
			return nil, fmt.Errorf("%w: invalid sha256 hex digest on line %d", ErrInvalidManifest, idx+1)
		}
		expected[name] = digest
	}
	return expected, nil
}

func validateBundleFilename(name string) error {
	if name == "" || name == "." || name == ".." {
		return errors.New("empty or dot filename")
	}
	if name == FileManifestSHA256 {
		return errors.New("manifest cannot reference itself")
	}
	if strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return fmt.Errorf("unsafe relative path %q", name)
	}
	if filepath.Base(name) != name {
		return fmt.Errorf("filename %q must not contain directories", name)
	}
	return nil
}

func resolveBundleDecisions(ctx context.Context, input BundleInput) ([]domain.DecisionRow, error) {
	if len(input.Decisions) > 0 {
		return input.Decisions, nil
	}
	if input.Store == nil {
		return nil, nil
	}
	rows, err := input.Store.ListDecisions(ctx, 0)
	if err != nil {
		return nil, err
	}
	// ListDecisions returns newest-first; restore chronological order for decisions.tsv.
	out := slices.Clone(rows)
	slices.Reverse(out)
	return out, nil
}

func formatDecisionsTSV(rows []domain.DecisionRow) []byte {
	var b strings.Builder
	b.WriteString(domain.TSVHeader)
	b.WriteByte('\n')
	for _, row := range rows {
		b.WriteString(row.FormatTSV())
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func resolveReviewMatrix(input BundleInput, createdAt time.Time) domain.ReviewMatrix {
	if input.ReviewMatrix != nil {
		return *input.ReviewMatrix
	}
	return domain.ReviewMatrix{
		ID:             "review-matrix",
		Target:         input.Repo.FullName(),
		OverallVerdict: domain.LayerSkipped,
		Layers:         []domain.ReviewLayerResult{},
		GeneratedAt:    createdAt,
	}
}

func resolveValidationProof(input BundleInput, createdAt time.Time) ValidationProofDocument {
	valReport := input.ValidationReport
	if valReport == nil && input.StackOpsReport != nil {
		adapted := input.StackOpsReport.ToValidationReport("stackops-post-deploy")
		valReport = &adapted
	}
	return ValidationProofDocument{
		Repo:             input.Repo,
		GeneratedAt:      createdAt,
		ValidationReport: valReport,
		GitOpsGate:       input.GitOpsGate,
		StackOpsReport:   input.StackOpsReport,
	}
}

func resolveKetchupMarkdown(input BundleInput, createdAt time.Time) string {
	if input.KetchupBriefing != nil && strings.TrimSpace(input.KetchupBriefing.Markdown) != "" {
		md := input.KetchupBriefing.Markdown
		if !strings.HasSuffix(md, "\n") {
			md += "\n"
		}
		return md
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# /ketchup Audit Briefing: %s\n\n", input.Repo.FullName()))
	b.WriteString(fmt.Sprintf("- **Generated At:** %s\n", createdAt.Format(time.RFC3339)))
	if input.KetchupBriefing != nil {
		b.WriteString(fmt.Sprintf("- **Stack Status:** `%s`\n", input.KetchupBriefing.StackStatus))
		b.WriteString(fmt.Sprintf("- **Effective Trust:** `%s`\n\n", input.KetchupBriefing.EffectiveTrust))
		if strings.TrimSpace(input.KetchupBriefing.ExecutiveSummary) != "" {
			b.WriteString(input.KetchupBriefing.ExecutiveSummary)
			b.WriteByte('\n')
		}
	} else {
		b.WriteString("\nNo interactive /ketchup briefing payload was supplied for this bundle.\n")
	}
	return b.String()
}

func resolveSBOMSLSA(input BundleInput, createdAt time.Time) SBOMSLSAReceipt {
	if input.SBOMSLSA != nil {
		rec := *input.SBOMSLSA
		if strings.TrimSpace(rec.SchemaVersion) == "" {
			rec.SchemaVersion = defaultSBOMSLSASchem
		}
		if rec.AttestedAt.IsZero() {
			rec.AttestedAt = createdAt
		}
		if rec.Repo.Validate() != nil {
			rec.Repo = input.Repo
		}
		return rec
	}
	return SBOMSLSAReceipt{
		SchemaVersion: defaultSBOMSLSASchem,
		Repo:          input.Repo,
		SLSALevel:     "SLSA-Build-Level-3",
		SBOMFormat:    "CycloneDX-1.5",
		AttestedAt:    createdAt,
	}
}

func marshalJSONArtifact(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func ensureDirectory(dir string) error {
	info, err := os.Stat(dir)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("output path %q exists and is not a directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat output directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	return nil
}

func writeFileStrict(path string, data []byte) (retErr error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}
