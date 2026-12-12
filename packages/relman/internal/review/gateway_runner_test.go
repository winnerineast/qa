package review

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

func TestGatewayAskRunner_SuccessAndServedModelTag(t *testing.T) {
	var capturedReq gatewayAskRequest
	runner, err := NewGatewayAskRunner(GatewayAskConfig{
		MinTier: "T0_LOCAL",
		MaxTier: "T2_ENTERPRISE",
		Invoker: func(_ context.Context, reqJSON []byte) ([]byte, error) {
			if uErr := json.Unmarshal(reqJSON, &capturedReq); uErr != nil {
				t.Fatalf("unmarshal req: %v", uErr)
			}
			resp := gatewayAskResponse{
				SchemaVersion: GatewayAskSchemaVersion,
				RequestID:     capturedReq.RequestID,
				Status:        "ok",
				ServedTier:    "T2_ENTERPRISE",
				ServedModel:   "claude-sonnet-enterprise",
				EgressAudit: gatewayEgressAudit{
					FilesSent:      1,
					FilesDenied:    0,
					RedactedCounts: map[string]int{"secret": 1},
					AuditResult:    "ok",
				},
				RehydratedOutput: `{"candidates":[{"severity":"high","file":"a.go","line":10,"summary":"nil deref","reproCommand":"go test ./..."}]}`,
				LatencyMs:        42,
				TokensIn:         100,
				TokensOut:        30,
			}
			return json.Marshal(resp)
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayAskRunner failed: %v", err)
	}

	cands, err := runner.Interrogate(context.Background(), InterrogateRequest{
		Target: "a.go",
		Diffs: []FileDiff{{
			Path:       "a.go",
			AddedLines: []DiffLine{{Kind: DiffAdded, LineNum: 10, Content: "x := *ptr"}},
		}},
	})
	if err != nil {
		t.Fatalf("Interrogate failed: %v", err)
	}
	if capturedReq.SchemaVersion != GatewayAskSchemaVersion || len(capturedReq.ContextFiles) != 1 {
		t.Fatalf("unexpected captured request: %+v", capturedReq)
	}
	if len(cands) != 1 || cands[0].Summary != "nil deref" {
		t.Fatalf("unexpected candidates: %+v", cands)
	}
	if got := runner.ServedModelTag(); got != "gateway:T2_ENTERPRISE/claude-sonnet-enterprise" {
		t.Fatalf("ServedModelTag = %q", got)
	}
	if cands[0].Model != "gateway:T2_ENTERPRISE/claude-sonnet-enterprise" {
		t.Fatalf("candidate model = %q", cands[0].Model)
	}
}

func TestGatewayAskRunner_FailClosedVersionAndStatus(t *testing.T) {
	badVerRunner, err := NewGatewayAskRunner(GatewayAskConfig{
		Invoker: func(_ context.Context, _ []byte) ([]byte, error) {
			return []byte(`{"schema_version":"gateway-ask.v99","status":"ok"}`), nil
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayAskRunner failed: %v", err)
	}
	if _, err := badVerRunner.Interrogate(context.Background(), InterrogateRequest{RawDiff: "+x"}); err == nil || !strings.Contains(err.Error(), "unsupported gateway-ask schema_version") {
		t.Fatalf("expected unsupported schema_version error, got %v", err)
	}

	deniedRunner, err := NewGatewayAskRunner(GatewayAskConfig{
		Invoker: func(_ context.Context, _ []byte) ([]byte, error) {
			return json.Marshal(gatewayAskResponse{
				SchemaVersion: GatewayAskSchemaVersion,
				RequestID:     "gw-1",
				Status:        "denied_by_sovereignty_tier",
				ServedTier:    "T2_ENTERPRISE",
				ServedModel:   "none",
				EgressAudit:   gatewayEgressAudit{AuditResult: "denied"},
			})
		},
	})
	if err != nil {
		t.Fatalf("NewGatewayAskRunner failed: %v", err)
	}
	if _, err := deniedRunner.Interrogate(context.Background(), InterrogateRequest{RawDiff: "+x"}); err == nil || !strings.Contains(err.Error(), "denied_by_sovereignty_tier") {
		t.Fatalf("expected denied_by_sovereignty_tier error, got %v", err)
	}
}

func TestRunInterrogate_IntegratesGatewayAskConfig(t *testing.T) {
	gwCfg := &GatewayAskConfig{
		MinTier: "T0_LOCAL",
		MaxTier: "T2_ENTERPRISE",
		Invoker: func(_ context.Context, reqJSON []byte) ([]byte, error) {
			var req gatewayAskRequest
			_ = json.Unmarshal(reqJSON, &req)
			return json.Marshal(gatewayAskResponse{
				SchemaVersion: GatewayAskSchemaVersion,
				RequestID:     req.RequestID,
				Status:        "ok",
				ServedTier:    "T2_ENTERPRISE",
				ServedModel:   "mock-sonnet",
				EgressAudit:   gatewayEgressAudit{FilesSent: 1, AuditResult: "ok"},
				RehydratedOutput: `{"candidates":[{"severity":"medium","file":"main.go","line":3,"summary":"broken behavior","reproCommand":"echo fail && exit 1"}]}`,
			})
		},
	}

	res, err := RunInterrogate(context.Background(), InterrogateConfig{
		Target:           "main.go",
		RawDiff:          "+bad()",
		GatewayAskConfig: gwCfg,
		Executor: CommandExecutorFunc(func(_ context.Context, _ string, _ string) ProofExecution {
			return ProofExecution{Proven: true, Output: "reproduced failure", ExitCode: 1}
		}),
	})
	if err != nil {
		t.Fatalf("RunInterrogate failed: %v", err)
	}
	if res.Verdict != domain.LayerFail || len(res.Findings) != 1 {
		t.Fatalf("expected LayerFail with 1 proven finding, got verdict=%s findings=%d (%s)", res.Verdict, len(res.Findings), res.Summary)
	}
	if len(res.ModelsUsed) == 0 || !strings.Contains(res.ModelsUsed[0], "gateway:T2_ENTERPRISE/mock-sonnet") {
		t.Fatalf("expected gateway served model in ModelsUsed, got %+v", res.ModelsUsed)
	}
}

type CommandExecutorFunc func(ctx context.Context, workDir, cmd string) ProofExecution

func (f CommandExecutorFunc) Execute(ctx context.Context, workDir, cmd string) ProofExecution {
	return f(ctx, workDir, cmd)
}
