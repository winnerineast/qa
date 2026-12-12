package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formalreview"
)

type PolicyEvaluator interface {
	EvaluateStack(entries []domain.StackEntry, cfg domain.PolicyConfig, andon domain.AndonState) domain.StackDecision
}

type ForgeResolver func(repo domain.RepoRef) (domain.ForgeAdapter, error)

type Dependencies struct {
	Store            domain.Store
	SIMStore         domain.SIMStore
	ResolveForge     ForgeResolver
	Policy           PolicyEvaluator
	DefaultPolicy    domain.PolicyConfig
	DashboardBaseURL string
	ServerVersion    string
	Profile          string
	// FormalDataDir holds formal review run files. When empty, the default
	// data directory for the working directory is used.
	FormalDataDir string
}

type toolHandler func(ctx context.Context, args json.RawMessage) (any, error)

type toolEntry struct {
	def     ToolDefinition
	handler toolHandler
}

type Server struct {
	deps      Dependencies
	tools     []toolEntry
	toolIndex map[string]toolEntry

	formalOnce sync.Once
	formal     *formalreview.Store
	formalErr  error
}

func NewServer(deps Dependencies) *Server {
	deps.DashboardBaseURL = strings.TrimRight(strings.TrimSpace(deps.DashboardBaseURL), "/")
	if strings.TrimSpace(deps.ServerVersion) == "" {
		deps.ServerVersion = "2.0.0"
	}

	s := &Server{
		deps: deps,
	}
	s.registerTools()
	return s
}

func (s *Server) simStore() domain.SIMStore {
	if s.deps.SIMStore != nil {
		return s.deps.SIMStore
	}
	if st, ok := s.deps.Store.(domain.SIMStore); ok {
		return st
	}
	return nil
}

func (s *Server) HandleRequest(ctx context.Context, req Request) *Response {
	if req.JSONRPC != JSONRPCVersion || strings.TrimSpace(req.Method) == "" {
		if req.IsNotification() {
			return nil
		}
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      req.ID,
			Error: &RPCError{
				Code:    ErrCodeInvalidRequest,
				Message: "invalid JSON-RPC 2.0 request",
			},
		}
	}

	switch req.Method {
	case "initialize":
		if hasJSONBody(req.Params) {
			var params InitializeParams
			if err := json.Unmarshal(req.Params, &params); err != nil {
				if req.IsNotification() {
					return nil
				}
				return &Response{
					JSONRPC: JSONRPCVersion,
					ID:      req.ID,
					Error: &RPCError{
						Code:    ErrCodeInvalidParams,
						Message: "invalid initialize params",
					},
				}
			}
		}
		if req.IsNotification() {
			return nil
		}
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      req.ID,
			Result: InitializeResult{
				ProtocolVersion: MCPProtocolVersion,
				Capabilities: ServerCapabilities{
					Tools: &ToolsCapability{
						ListChanged: false,
					},
				},
				ServerInfo: ServerInfo{
					Name:    "relman",
					Version: s.deps.ServerVersion,
				},
			},
		}

	case "notifications/initialized":
		if req.IsNotification() {
			return nil
		}
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      req.ID,
			Result:  map[string]any{},
		}

	case "ping":
		if req.IsNotification() {
			return nil
		}
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      req.ID,
			Result:  map[string]any{},
		}

	case "tools/list":
		if req.IsNotification() {
			return nil
		}
		if hasJSONBody(req.Params) {
			var params map[string]any
			if err := json.Unmarshal(req.Params, &params); err != nil {
				return &Response{
					JSONRPC: JSONRPCVersion,
					ID:      req.ID,
					Error: &RPCError{
						Code:    ErrCodeInvalidParams,
						Message: "invalid tools/list params",
					},
				}
			}
		}
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      req.ID,
			Result: ToolsListResult{
				Tools: s.toolDefinitions(),
			},
		}

	case "tools/call":
		if req.IsNotification() {
			return nil
		}
		var params ToolCallParams
		if !hasJSONBody(req.Params) {
			return &Response{
				JSONRPC: JSONRPCVersion,
				ID:      req.ID,
				Error: &RPCError{
					Code:    ErrCodeInvalidParams,
					Message: "tools/call requires params",
				},
			}
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return &Response{
				JSONRPC: JSONRPCVersion,
				ID:      req.ID,
				Error: &RPCError{
					Code:    ErrCodeInvalidParams,
					Message: "invalid tools/call params",
				},
			}
		}
		result := s.callTool(ctx, params.Name, params.Arguments)
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      req.ID,
			Result:  result,
		}

	default:
		if req.IsNotification() {
			return nil
		}
		return &Response{
			JSONRPC: JSONRPCVersion,
			ID:      req.ID,
			Error: &RPCError{
				Code:    ErrCodeMethodNotFound,
				Message: fmt.Sprintf("method not found: %s", req.Method),
			},
		}
	}
}

var suiteMCPToolAllowlist = map[string]bool{
	"relman_status":           true,
	"relman_run_review":       true,
	"relman_validate_app":     true,
	"relman_formal_check":     true,
	"relman_evaluate_stack":   true,
	"relman_record_verdict":   true,
	"relman_ketchup_briefing": true,
	"relman_ship_stack":       true,
	"relman_andon_raise":      true,
	"relman_andon_clear":      true,
	"relman_export_bundle":    true,
	"relman_correct_mine":     true,
}

func (s *Server) isSuiteProfile() bool {
	return strings.EqualFold(strings.TrimSpace(s.deps.Profile), "suite")
}

func (s *Server) toolDefinitions() []ToolDefinition {
	defs := make([]ToolDefinition, 0, len(s.tools))
	suiteOnly := s.isSuiteProfile()
	for _, entry := range s.tools {
		if suiteOnly && !suiteMCPToolAllowlist[entry.def.Name] {
			continue
		}
		defs = append(defs, entry.def)
	}
	return defs
}

func (s *Server) callTool(ctx context.Context, name string, args json.RawMessage) ToolCallResult {
	if s.isSuiteProfile() && !suiteMCPToolAllowlist[name] {
		return errorToolResult(fmt.Sprintf("tool %q is disabled in profile \"suite\"; use \"standalone\" profile or CLI", name))
	}
	entry, ok := s.toolIndex[name]
	if !ok {
		return errorToolResult(fmt.Sprintf("unknown tool %q", name))
	}
	payload, err := entry.handler(ctx, args)
	if err != nil {
		return errorToolResult(err.Error())
	}
	if text, ok := payload.(plainText); ok {
		return ToolCallResult{
			Content: []ContentBlock{{Type: "text", Text: string(text)}},
		}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return errorToolResult(fmt.Sprintf("encode tool output: %v", err))
	}
	return ToolCallResult{
		Content: []ContentBlock{
			{
				Type: "text",
				Text: string(encoded),
			},
		},
	}
}

func errorToolResult(msg string) ToolCallResult {
	return ToolCallResult{
		Content: []ContentBlock{
			{
				Type: "text",
				Text: msg,
			},
		},
		IsError: true,
	}
}

func hasJSONBody(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}
