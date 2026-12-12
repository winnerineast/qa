package review

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const GatewayAskSchemaVersion = "gateway-ask.v1"

// GatewayInvoker executes a gateway-ask.v1 JSON request and returns the raw JSON response.
type GatewayInvoker func(ctx context.Context, reqJSON []byte) ([]byte, error)

// GatewayAskConfig configures optional delegation of T2/T3 interrogation via a privacy gateway.
type GatewayAskConfig struct {
	BinPath   string
	ExtraArgs []string
	MinTier   string
	MaxTier   string
	MaxTokens int
	Timeout   time.Duration
	Invoker   GatewayInvoker
}

type gatewayContextFile struct {
	Path    string `json:"path"`
	Snippet string `json:"snippet,omitempty"`
}

type gatewayBudget struct {
	MaxTokens  int `json:"max_tokens"`
	TimeoutSec int `json:"timeout_sec"`
}

type gatewayAskRequest struct {
	SchemaVersion    string               `json:"schema_version"`
	RequestID        string               `json:"request_id"`
	Role             string               `json:"role"`
	MinTier          string               `json:"min_tier"`
	MaxTier          string               `json:"max_tier"`
	TaskKind         string               `json:"task_kind"`
	ContextFiles     []gatewayContextFile `json:"context_files"`
	PromptTemplateID string               `json:"prompt_template_id"`
	Budget           gatewayBudget        `json:"budget"`
}

type gatewayEgressAudit struct {
	FilesSent      int            `json:"files_sent"`
	FilesDenied    int            `json:"files_denied"`
	RedactedCounts map[string]int `json:"redacted_counts"`
	AuditResult    string         `json:"audit_result"`
}

type gatewayAskResponse struct {
	SchemaVersion    string             `json:"schema_version"`
	RequestID        string             `json:"request_id"`
	Status           string             `json:"status"`
	ServedTier       string             `json:"served_tier"`
	ServedModel      string             `json:"served_model"`
	EgressAudit      gatewayEgressAudit `json:"egress_audit"`
	RehydratedOutput string             `json:"rehydrated_output,omitempty"`
	LatencyMs        int                `json:"latency_ms"`
	TokensIn         int                `json:"tokens_in"`
	TokensOut        int                `json:"tokens_out"`
}

// GatewayAskConfigFromEnv reads optional RELMAN_PRIVACY_GATEWAY_BIN configuration.
func GatewayAskConfigFromEnv() *GatewayAskConfig {
	bin := strings.TrimSpace(os.Getenv("RELMAN_PRIVACY_GATEWAY_BIN"))
	if bin == "" {
		return nil
	}
	minTier := strings.TrimSpace(os.Getenv("RELMAN_PRIVACY_GATEWAY_MIN_TIER"))
	if minTier == "" {
		minTier = "T0_LOCAL"
	}
	maxTier := strings.TrimSpace(os.Getenv("RELMAN_PRIVACY_GATEWAY_MAX_TIER"))
	if maxTier == "" {
		maxTier = "T2_ENTERPRISE"
	}
	return &GatewayAskConfig{
		BinPath:   bin,
		MinTier:   minTier,
		MaxTier:   maxTier,
		MaxTokens: 2048,
		Timeout:   30 * time.Second,
	}
}

// GatewayAskRunner implements AdversaryRunner by routing context through a local privacy gateway.
type GatewayAskRunner struct {
	cfg            GatewayAskConfig
	mu             sync.RWMutex
	servedModelTag string
}

// NewGatewayAskRunner constructs a validated GatewayAskRunner.
func NewGatewayAskRunner(cfg GatewayAskConfig) (*GatewayAskRunner, error) {
	if cfg.Invoker == nil && strings.TrimSpace(cfg.BinPath) == "" {
		return nil, errors.New("gateway ask runner requires BinPath or Invoker")
	}
	if strings.TrimSpace(cfg.MinTier) == "" {
		cfg.MinTier = "T0_LOCAL"
	}
	if strings.TrimSpace(cfg.MaxTier) == "" {
		cfg.MaxTier = "T2_ENTERPRISE"
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 2048
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	return &GatewayAskRunner{cfg: cfg}, nil
}

// Name identifies the gateway adversary runner.
func (r *GatewayAskRunner) Name() string {
	return fmt.Sprintf("gateway-ask(%s..%s)", r.cfg.MinTier, r.cfg.MaxTier)
}

// ServedModelTag returns the tier and served model reported by the gateway response.
func (r *GatewayAskRunner) ServedModelTag() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.servedModelTag
}

func (r *GatewayAskRunner) invoke(ctx context.Context, reqJSON []byte) ([]byte, error) {
	if r.cfg.Invoker != nil {
		return r.cfg.Invoker(ctx, reqJSON)
	}
	args := make([]string, 0, len(r.cfg.ExtraArgs)+3)
	args = append(args, r.cfg.ExtraArgs...)
	args = append(args, "gateway", "ask", "--stdin-json")
	cmd := exec.CommandContext(ctx, r.cfg.BinPath, args...)
	cmd.Stdin = bytes.NewReader(reqJSON)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("gateway ask subprocess failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Interrogate sends diff context through the gateway-ask.v1 protocol and parses candidate findings.
func (r *GatewayAskRunner) Interrogate(ctx context.Context, req InterrogateRequest) ([]CandidateFinding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeoutSec := int(r.cfg.Timeout.Seconds())
	if timeoutSec < 1 {
		timeoutSec = 30
	}

	ctxFiles := buildGatewayContextFiles(req)
	gwReq := gatewayAskRequest{
		SchemaVersion:    GatewayAskSchemaVersion,
		RequestID:        fmt.Sprintf("relman-gw-%d", time.Now().UTC().UnixNano()),
		Role:             "review",
		MinTier:          r.cfg.MinTier,
		MaxTier:          r.cfg.MaxTier,
		TaskKind:         "interrogate_diff_claim",
		ContextFiles:     ctxFiles,
		PromptTemplateID: "relman.interrogate.v1",
		Budget: gatewayBudget{
			MaxTokens:  r.cfg.MaxTokens,
			TimeoutSec: timeoutSec,
		},
	}
	reqBytes, err := json.Marshal(gwReq)
	if err != nil {
		return nil, fmt.Errorf("marshal gateway-ask request: %w", err)
	}

	callCtx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()
	respBytes, err := r.invoke(callCtx, reqBytes)
	if err != nil {
		return nil, err
	}

	var resp gatewayAskResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return nil, fmt.Errorf("decode gateway-ask response: %w", err)
	}
	if resp.SchemaVersion != GatewayAskSchemaVersion {
		return nil, fmt.Errorf("unsupported gateway-ask schema_version %q", resp.SchemaVersion)
	}
	if resp.Status != "ok" {
		return nil, fmt.Errorf("gateway ask rejected fail-closed with status %q (audit=%s)", resp.Status, resp.EgressAudit.AuditResult)
	}

	r.mu.Lock()
	r.servedModelTag = fmt.Sprintf("gateway:%s/%s", resp.ServedTier, resp.ServedModel)
	r.mu.Unlock()

	candidates, err := parseCandidateJSON(resp.RehydratedOutput)
	if err != nil {
		return nil, fmt.Errorf("parse gateway rehydrated output: %w", err)
	}
	for i := range candidates {
		if strings.TrimSpace(candidates[i].Model) == "" {
			candidates[i].Model = r.ServedModelTag()
		}
	}
	return candidates, nil
}

func buildGatewayContextFiles(req InterrogateRequest) []gatewayContextFile {
	var files []gatewayContextFile
	for _, fd := range req.Diffs {
		var b strings.Builder
		for _, dl := range fd.AddedLines {
			fmt.Fprintf(&b, "+%d: %s\n", dl.LineNum, dl.Content)
		}
		snippet := b.String()
		if snippet == "" {
			snippet = fd.RawContent
		}
		files = append(files, gatewayContextFile{
			Path:    fd.Path,
			Snippet: snippet,
		})
	}
	if len(files) == 0 && strings.TrimSpace(req.RawDiff) != "" {
		files = append(files, gatewayContextFile{
			Path:    "diff.patch",
			Snippet: req.RawDiff,
		})
	}
	return files
}
