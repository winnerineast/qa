package web

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/evolve"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/formal"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/gitctx"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/mcp"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/policy"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/review"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/ship"
	"github.ibm.com/ling-li2/QA/packages/relman/internal/validate"
)

//go:embed static/*
var staticFS embed.FS

const (
	maxRequestBodyBytes  = 1 << 20
	defaultDecisionLimit = 50
	maxDecisionLimit     = 500
	defaultKeepalive     = 15 * time.Second
	cspPolicy            = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
)

// Config configures the ReleaseManager web dashboard HTTP and SSE server.
type Config struct {
	Version            string
	Store              domain.Store
	Forge              domain.ForgeAdapter
	Repo               *domain.RepoRef
	Policy             mcp.PolicyEvaluator
	PolicyConfig       domain.PolicyConfig
	MCPHandler         http.Handler
	KeepaliveInterval  time.Duration
	DefaultRepoRoot    string
	DefaultExcludeDirs []string
}

// EvolveSnapshot captures the latest /correct mistake-class mining and rule enforcement state.
type EvolveSnapshot struct {
	MistakeClasses  []domain.RuleEnforcementRow `json:"mistakeClasses"`
	EnforcementRows []domain.RuleEnforcementRow `json:"enforcementRows"`
	DeletableRules  []domain.RuleEnforcementRow `json:"deletableRules"`
	DecisionsCount  int                         `json:"decisionsCount"`
	FindingsCount   int                         `json:"findingsCount"`
	GeneratedAt     time.Time                   `json:"generatedAt"`
}

// StateSnapshot represents the live dashboard state returned by /api/state and SSE updates.
type StateSnapshot struct {
	Version          string                    `json:"version"`
	Andon            domain.AndonState         `json:"andon"`
	TrustMode        domain.TrustMode          `json:"trustMode"`
	EffectiveTrust   domain.TrustMode          `json:"effectiveTrust"`
	ProdPolicyLock   bool                      `json:"prodPolicyLock"`
	Env                domain.EnvTier            `json:"env"`
	RequiredCFLevel    domain.CFLevel            `json:"requiredCfLevel"`
	Repo               *domain.RepoRef           `json:"repo,omitempty"`
	RepoRoot           string                    `json:"repoRoot,omitempty"`
	DefaultExcludeDirs []string                  `json:"defaultExcludeDirs,omitempty"`
	StackDecision      *domain.StackDecision     `json:"stackDecision,omitempty"`
	Entries          []domain.StackEntry       `json:"entries"`
	Decisions        []domain.DecisionRow      `json:"decisions"`
	Countersigns     []domain.CountersignRecord  `json:"countersigns"`
	LastError        string                    `json:"lastError,omitempty"`
	LatestReview     *domain.ReviewMatrix      `json:"latestReview,omitempty"`
	LatestValidation *domain.ValidationReport  `json:"latestValidation,omitempty"`
	LatestFormal     *domain.FormalCheckReport `json:"latestFormal,omitempty"`
	LatestEvolve     *EvolveSnapshot           `json:"latestEvolve,omitempty"`
}

// Server serves the embedded Web Dashboard, JSON API, SSE event stream, and optional MCP endpoint.
type Server struct {
	cfg       Config
	repo      *domain.RepoRef
	broker    *Broker
	keepalive time.Duration
	handler   http.Handler

	mu               sync.RWMutex
	entries          []domain.StackEntry
	hasRefreshed     bool
	lastError        string
	latestReview     *domain.ReviewMatrix
	latestValidation *domain.ValidationReport
	latestFormal     *domain.FormalCheckReport
	latestEvolve     *EvolveSnapshot
}

// NewServer validates cfg and constructs a Server ready to serve HTTP requests.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("web server requires a non-nil Store")
	}
	if cfg.Policy == nil {
		cfg.Policy = policy.NewEngine()
	}
	if strings.TrimSpace(cfg.Version) == "" {
		cfg.Version = "2.0.0-dev"
	}

	var repoCopy *domain.RepoRef
	if cfg.Repo != nil {
		if err := cfg.Repo.Validate(); err != nil {
			return nil, fmt.Errorf("invalid repo config: %w", err)
		}
		cp := *cfg.Repo
		repoCopy = &cp
	}

	keepalive := cfg.KeepaliveInterval
	if keepalive <= 0 {
		keepalive = defaultKeepalive
	}

	s := &Server{
		cfg:       cfg,
		repo:      repoCopy,
		broker:    NewBroker(),
		keepalive: keepalive,
		entries:   []domain.StackEntry{},
	}
	s.handler = s.buildHandler()
	return s, nil
}

// Handler returns the root http.Handler with security headers and all routes mounted.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Broker returns the server's SSE pub/sub event broker.
func (s *Server) Broker() *Broker {
	return s.broker
}

// Refresh fetches open change requests from the configured ForgeAdapter (if present),
// resolves verdicts, evaluates the stack decision, broadcasts an SSE state update,
// and returns the resulting StateSnapshot.
func (s *Server) Refresh(ctx context.Context) (StateSnapshot, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if s.cfg.Forge != nil && s.repo != nil {
		crs, err := s.cfg.Forge.ListOpenChangeRequests(ctx, *s.repo)
		if err != nil {
			sanitized := domain.SanitizeSecretError(err)
			s.mu.Lock()
			s.lastError = sanitized
			s.mu.Unlock()
		} else {
			entries, attachErr := s.attachVerdicts(ctx, crs)
			if attachErr != nil {
				sanitized := domain.SanitizeSecretError(attachErr)
				s.mu.Lock()
				s.lastError = sanitized
				s.mu.Unlock()
			} else {
				ordered, orderErr := policy.OrderStack(entries)
				if orderErr == nil {
					entries = ordered
				}
				s.mu.Lock()
				s.entries = entries
				s.hasRefreshed = true
				s.lastError = ""
				s.mu.Unlock()
			}
		}
	} else {
		s.mu.Lock()
		s.hasRefreshed = true
		s.lastError = ""
		s.mu.Unlock()
	}

	snap, err := s.buildSnapshot(ctx)
	if err != nil {
		return StateSnapshot{}, err
	}
	s.publishState("refresh complete", snap)
	return snap, nil
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleStaticIndex)
	mux.HandleFunc("/styles.css", s.handleStaticAsset("static/styles.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/app.js", s.handleStaticAsset("static/app.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/refresh", s.handleRefresh)
	mux.HandleFunc("/api/andon/raise", s.handleAndonRaise)
	mux.HandleFunc("/api/andon/clear", s.handleAndonClear)
	mux.HandleFunc("/api/trust", s.handleTrust)
	mux.HandleFunc("/api/verdicts", s.handleVerdicts)
	mux.HandleFunc("/api/decisions", s.handleDecisions)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/review", s.handleReview)
	mux.HandleFunc("/api/validate", s.handleValidate)
	mux.HandleFunc("/api/formal", s.handleFormal)
	mux.HandleFunc("/api/ketchup", s.handleKetchup)
	mux.HandleFunc("/api/evolve", s.handleEvolve)
	mux.HandleFunc("/mcp", s.handleMCP)

	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", cspPolicy)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleStaticIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	s.serveStaticFile(w, r, "static/index.html", "text/html; charset=utf-8")
}

func (s *Server) handleStaticAsset(assetPath, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.serveStaticFile(w, r, assetPath, contentType)
	}
}

func (s *Server) serveStaticFile(w http.ResponseWriter, r *http.Request, assetPath, contentType string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := staticFS.ReadFile(assetPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": s.cfg.Version,
	})
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if s.cfg.MCPHandler == nil {
		http.NotFound(w, r)
		return
	}
	s.cfg.MCPHandler.ServeHTTP(w, r)
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	snap, err := s.buildSnapshot(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if !s.prepareMutatingPost(w, r) {
		return
	}
	defer r.Body.Close()
	if _, err := io.ReadAll(r.Body); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB limit")
			return
		}
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	snap, err := s.Refresh(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

type andonRaiseRequest struct {
	Reason   string `json:"reason"`
	RaisedBy string `json:"raisedBy"`
	AgentID  string `json:"agentId"`
}

func (s *Server) handleAndonRaise(w http.ResponseWriter, r *http.Request) {
	if !s.prepareMutatingPost(w, r) {
		return
	}
	var req andonRaiseRequest
	if !decodeJSONBody(w, r, &req, false) {
		return
	}
	reason := strings.TrimSpace(req.Reason)
	raisedBy := strings.TrimSpace(req.RaisedBy)
	agentID := strings.TrimSpace(req.AgentID)
	if reason == "" {
		writeJSONError(w, http.StatusBadRequest, "reason is required")
		return
	}
	if raisedBy == "" {
		writeJSONError(w, http.StatusBadRequest, "raisedBy is required")
		return
	}

	now := time.Now().UTC()
	state := domain.AndonState{
		Active:   true,
		Reason:   reason,
		RaisedBy: raisedBy,
		AgentID:  agentID,
		RaisedAt: &now,
	}
	if err := s.cfg.Store.RaiseAndon(r.Context(), state); err != nil {
		writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
		return
	}
	if err := s.cfg.Store.AppendDecision(r.Context(), domain.DecisionRow{
		Timestamp: now,
		Phase:     "andon",
		Decision:  "andon_raise",
		Why:       reason,
		Evidence:  fmt.Sprintf("raisedBy=%s agentId=%s", raisedBy, agentID),
		Result:    "active",
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}

	snap, err := s.buildSnapshot(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}
	s.publishState("andon raised", snap)
	writeJSON(w, http.StatusOK, snap)
}

type andonClearRequest struct {
	Actor  string `json:"actor"`
	Reason string `json:"reason"`
}

func (s *Server) handleAndonClear(w http.ResponseWriter, r *http.Request) {
	if !s.prepareMutatingPost(w, r) {
		return
	}
	var req andonClearRequest
	if !decodeJSONBody(w, r, &req, false) {
		return
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		writeJSONError(w, http.StatusBadRequest, "actor is required")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "andon cleared"
	}

	now := time.Now().UTC()
	if err := s.cfg.Store.ClearAndon(r.Context(), actor, now); err != nil {
		writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
		return
	}
	if err := s.cfg.Store.AppendDecision(r.Context(), domain.DecisionRow{
		Timestamp: now,
		Phase:     "andon",
		Decision:  "andon_clear",
		Why:       reason,
		Evidence:  fmt.Sprintf("clearedBy=%s", actor),
		Result:    "cleared",
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}

	snap, err := s.buildSnapshot(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}
	s.publishState("andon cleared", snap)
	writeJSON(w, http.StatusOK, snap)
}

type trustRequest struct {
	Mode         domain.TrustMode `json:"mode"`
	Actor        string           `json:"actor"`
	Reason       string           `json:"reason"`
	TargetBranch string           `json:"targetBranch"`
}

type trustResponse struct {
	Mode           domain.TrustMode `json:"mode"`
	EffectiveTrust domain.TrustMode `json:"effectiveTrust"`
	ProdPolicyLock bool             `json:"prodPolicyLock"`
}

func (s *Server) handleTrust(w http.ResponseWriter, r *http.Request) {
	if !s.prepareMutatingPost(w, r) {
		return
	}
	var req trustRequest
	if !decodeJSONBody(w, r, &req, false) {
		return
	}
	if !req.Mode.Valid() {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid trust mode %q", req.Mode))
		return
	}
	actor := strings.TrimSpace(req.Actor)
	if actor == "" {
		writeJSONError(w, http.StatusBadRequest, "actor is required")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "trust mode updated"
	}
	branch := strings.TrimSpace(req.TargetBranch)

	if err := s.cfg.Store.SetTrustMode(r.Context(), req.Mode, actor, reason); err != nil {
		writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
		return
	}

	s.mu.RLock()
	entries := cloneEntries(s.entries)
	s.mu.RUnlock()

	cfg := s.cfg.PolicyConfig
	cfg.Mode = req.Mode
	effective := computeEffectiveTrust(cfg, entries, branch)

	if err := s.cfg.Store.AppendDecision(r.Context(), domain.DecisionRow{
		Timestamp: time.Now().UTC(),
		Phase:     "governance",
		Decision:  fmt.Sprintf("set_trust_mode:%s", req.Mode),
		Why:       reason,
		Evidence:  fmt.Sprintf("actor=%s targetBranch=%s effective=%s", actor, branch, effective),
		Result:    string(effective),
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}

	snap, err := s.buildSnapshot(r.Context())
	if err == nil {
		s.publishState("trust mode updated", snap)
	}

	writeJSON(w, http.StatusOK, trustResponse{
		Mode:           req.Mode,
		EffectiveTrust: effective,
		ProdPolicyLock: cfg.ProdPolicyLock,
	})
}

func (s *Server) handleVerdicts(w http.ResponseWriter, r *http.Request) {
	if !s.prepareMutatingPost(w, r) {
		return
	}
	var v domain.VerificationVerdict
	if !decodeJSONBody(w, r, &v, false) {
		return
	}

	now := time.Now().UTC()
	if strings.TrimSpace(v.ID) == "" {
		v.ID = fmt.Sprintf("verdict-%d-%d", v.CRNumber, now.UnixNano())
	}
	if v.CreatedAt.IsZero() {
		v.CreatedAt = now
	}
	if v.Repo == (domain.RepoRef{}) && s.repo != nil {
		v.Repo = *s.repo
	}
	v.HeadSHA = strings.TrimSpace(v.HeadSHA)
	v.PatchID = strings.TrimSpace(v.PatchID)
	v.VerifierActor = strings.TrimSpace(v.VerifierActor)
	v.VerifierModel = strings.TrimSpace(v.VerifierModel)
	v.AuthorActor = strings.TrimSpace(v.AuthorActor)
	v.Summary = strings.TrimSpace(v.Summary)

	if err := v.Validate(); err != nil {
		writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
		return
	}
	if err := s.cfg.Store.SaveVerdict(r.Context(), v); err != nil {
		writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
		return
	}

	why := v.Summary
	if why == "" {
		why = "verification verdict recorded"
	}
	evidence := fmt.Sprintf("cr=%d sha=%s patch=%s verifier=%s", v.CRNumber, v.HeadSHA, v.PatchID, v.VerifierActor)
	if len(v.EvidencePaths) > 0 {
		evidence = strings.Join(v.EvidencePaths, ",")
	}
	if err := s.cfg.Store.AppendDecision(r.Context(), domain.DecisionRow{
		Timestamp: now,
		Phase:     "verify",
		Decision:  fmt.Sprintf("record_verdict:%s", v.Level),
		Why:       why,
		Evidence:  evidence,
		Result:    string(v.Level),
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}

	if err := s.refreshAttachedVerdicts(r.Context()); err == nil {
		if snap, snapErr := s.buildSnapshot(r.Context()); snapErr == nil {
			s.publishState("verdict recorded", snap)
		}
	}

	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) handleDecisions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	limit := defaultDecisionLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			writeJSONError(w, http.StatusBadRequest, "limit must be a non-negative integer")
			return
		}
		if parsed > 0 {
			limit = parsed
		}
	}
	if limit > maxDecisionLimit {
		limit = maxDecisionLimit
	}

	rows, err := s.cfg.Store.ListDecisions(r.Context(), limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}
	if rows == nil {
		rows = []domain.DecisionRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"count":     len(rows),
		"limit":     limit,
		"decisions": rows,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	ch := s.broker.Subscribe(r.Context())

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	snap, err := s.buildSnapshot(r.Context())
	if err != nil {
		snap = StateSnapshot{
			Version:         s.cfg.Version,
			Entries:         []domain.StackEntry{},
			Decisions:       []domain.DecisionRow{},
			Countersigns:    []domain.CountersignRecord{},
			LastError:       domain.SanitizeSecretError(err),
			ProdPolicyLock:  s.cfg.PolicyConfig.ProdPolicyLock,
			Env:             s.cfg.PolicyConfig.Env,
			RequiredCFLevel: s.cfg.PolicyConfig.RequiredCFLevel,
		}
	}
	initialEv := domain.Event{
		Sequence:  s.broker.CurrentSeq(),
		Type:      "state",
		Timestamp: time.Now().UTC(),
		Repo:      s.repoFullName(),
		Message:   "initial state",
		Payload:   snap,
	}
	if writeSSEEvent(w, initialEv) != nil {
		return
	}
	flusher.Flush()

	ticker := time.NewTicker(s.keepalive)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-ch:
			if !open {
				return
			}
			if writeSSEEvent(w, ev) != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeSSEEvent(w io.Writer, ev domain.Event) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Sequence, ev.Type, payload)
	return err
}

func (s *Server) buildSnapshot(ctx context.Context) (StateSnapshot, error) {
	andon, err := s.cfg.Store.GetAndon(ctx)
	if err != nil {
		return StateSnapshot{}, err
	}
	mode, err := s.effectiveStoredTrustMode(ctx)
	if err != nil {
		return StateSnapshot{}, err
	}
	decisions, err := s.cfg.Store.ListDecisions(ctx, defaultDecisionLimit)
	if err != nil {
		return StateSnapshot{}, err
	}
	if decisions == nil {
		decisions = []domain.DecisionRow{}
	}

	s.mu.RLock()
	entries := cloneEntries(s.entries)
	hasRefreshed := s.hasRefreshed
	lastErr := s.lastError
	latestReview := s.latestReview
	latestValidation := s.latestValidation
	latestFormal := s.latestFormal
	latestEvolve := s.latestEvolve
	s.mu.RUnlock()

	cfg := s.cfg.PolicyConfig
	cfg.Mode = mode
	effectiveTrust := computeEffectiveTrust(cfg, entries, "")

	var stackDecision *domain.StackDecision
	if hasRefreshed || len(entries) > 0 || andon.Active {
		dec := s.cfg.Policy.EvaluateStack(entries, cfg, andon)
		dec.EffectiveTrust = effectiveTrust
		stackDecision = &dec
	}

	countersigns := []domain.CountersignRecord{}
	if s.repo != nil {
		for _, entry := range entries {
			list, csErr := s.cfg.Store.ListCountersigns(ctx, *s.repo, entry.CR.Number)
			if csErr != nil {
				return StateSnapshot{}, csErr
			}
			countersigns = append(countersigns, list...)
		}
	}

	return StateSnapshot{
		Version:            s.cfg.Version,
		Andon:              andon,
		TrustMode:          mode,
		EffectiveTrust:     effectiveTrust,
		ProdPolicyLock:     cfg.ProdPolicyLock,
		Env:                cfg.Env,
		RequiredCFLevel:    cfg.RequiredCFLevel,
		Repo:               s.repo,
		RepoRoot:           s.cfg.DefaultRepoRoot,
		DefaultExcludeDirs: append([]string(nil), s.cfg.DefaultExcludeDirs...),
		StackDecision:      stackDecision,
		Entries:            entries,
		Decisions:          decisions,
		Countersigns:       countersigns,
		LastError:          lastErr,
		LatestReview:       latestReview,
		LatestValidation:   latestValidation,
		LatestFormal:       latestFormal,
		LatestEvolve:       latestEvolve,
	}, nil
}

func (s *Server) effectiveStoredTrustMode(ctx context.Context) (domain.TrustMode, error) {
	mode, err := s.cfg.Store.GetTrustMode(ctx)
	if err != nil {
		return "", err
	}
	if mode.Valid() {
		return mode, nil
	}
	if s.cfg.PolicyConfig.Mode.Valid() {
		return s.cfg.PolicyConfig.Mode, nil
	}
	return domain.TrustSupervised, nil
}

func (s *Server) attachVerdicts(ctx context.Context, crs []domain.ChangeRequest) ([]domain.StackEntry, error) {
	entries := make([]domain.StackEntry, len(crs))
	for i, cr := range crs {
		var verdict *domain.VerificationVerdict
		if s.repo != nil {
			v, err := s.resolveVerdictForCR(ctx, *s.repo, cr)
			if err != nil {
				return nil, err
			}
			verdict = v
		}
		entries[i] = domain.StackEntry{
			CR:      cr,
			Verdict: verdict,
		}
	}
	return entries, nil
}

func (s *Server) refreshAttachedVerdicts(ctx context.Context) error {
	if s.repo == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		v, err := s.resolveVerdictForCR(ctx, *s.repo, s.entries[i].CR)
		if err != nil {
			return err
		}
		s.entries[i].Verdict = v
	}
	return nil
}

func (s *Server) resolveVerdictForCR(ctx context.Context, repo domain.RepoRef, cr domain.ChangeRequest) (*domain.VerificationVerdict, error) {
	latest, err := s.cfg.Store.LatestVerdict(ctx, repo, cr.Number)
	if err != nil {
		return nil, err
	}
	if verdictMatchesCurrentCR(latest, cr) {
		return latest, nil
	}
	if strings.TrimSpace(cr.PatchID) != "" {
		byPatch, err := s.cfg.Store.VerdictByPatchID(ctx, repo, cr.PatchID)
		if err != nil {
			return nil, err
		}
		if byPatch != nil && (byPatch.CRNumber == 0 || byPatch.CRNumber == cr.Number) && verdictMatchesCurrentCR(byPatch, cr) {
			return byPatch, nil
		}
	}
	return nil, nil
}

func verdictMatchesCurrentCR(v *domain.VerificationVerdict, cr domain.ChangeRequest) bool {
	if v == nil {
		return false
	}
	if crAuthor := strings.TrimSpace(cr.Author); crAuthor != "" && strings.EqualFold(strings.TrimSpace(v.VerifierActor), crAuthor) {
		return false
	}
	if strings.TrimSpace(cr.PatchID) != "" && strings.TrimSpace(v.PatchID) != "" && strings.EqualFold(strings.TrimSpace(v.PatchID), strings.TrimSpace(cr.PatchID)) {
		return true
	}
	if strings.TrimSpace(cr.HeadSHA) != "" && strings.TrimSpace(v.HeadSHA) != "" && strings.EqualFold(strings.TrimSpace(v.HeadSHA), strings.TrimSpace(cr.HeadSHA)) {
		return true
	}
	return false
}

func (s *Server) publishState(message string, snap StateSnapshot) {
	s.broker.Publish("state", s.repoFullName(), 0, message, snap)
}

func (s *Server) repoFullName() string {
	if s.repo == nil {
		return ""
	}
	return s.repo.FullName()
}

func (s *Server) enforcePostSecurity(w http.ResponseWriter, r *http.Request) bool {
	if !originAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "origin not allowed")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	return true
}

func (s *Server) prepareMutatingPost(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	return s.enforcePostSecurity(w, r)
}

func originAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return false
	}

	reqHost := strings.TrimSpace(r.Host)
	if reqHost == "" {
		return false
	}
	if strings.EqualFold(u.Host, reqHost) {
		return true
	}

	origName, origPort := mcp.SplitHostPortWithDefault(u.Host, u.Scheme)
	reqName, reqPort := mcp.SplitHostPortWithDefault(reqHost, u.Scheme)
	if isLoopbackName(origName) && isLoopbackName(reqName) && origPort == reqPort {
		return true
	}
	return false
}

func isLoopbackName(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, allowEmpty bool) bool {
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds 1 MiB limit")
			return false
		}
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return false
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		if allowEmpty {
			return true
		}
		writeJSONError(w, http.StatusBadRequest, "request body is required")
		return false
	}
	if err := json.Unmarshal([]byte(trimmed), dst); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON request body")
		return false
	}
	return true
}

func computeEffectiveTrust(cfg domain.PolicyConfig, entries []domain.StackEntry, targetBranch string) domain.TrustMode {
	if strings.TrimSpace(targetBranch) != "" {
		return cfg.EffectiveTrustMode(targetBranch)
	}
	if len(entries) > 0 {
		effective := cfg.EffectiveTrustMode("")
		for _, entry := range entries {
			candidate := cfg.EffectiveTrustMode(entry.CR.BaseBranch)
			if policy.TrustRank(candidate) < policy.TrustRank(effective) {
				effective = candidate
			}
		}
		return effective
	}
	return cfg.EffectiveTrustMode("main")
}

func cloneEntries(entries []domain.StackEntry) []domain.StackEntry {
	if len(entries) == 0 {
		return []domain.StackEntry{}
	}
	out := make([]domain.StackEntry, len(entries))
	copy(out, entries)
	return out
}

func writeJSON(w http.ResponseWriter, statusCode int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "failed to encode response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(data)
}

func writeJSONError(w http.ResponseWriter, statusCode int, message string) {
	writeJSON(w, statusCode, map[string]string{"error": message})
}

const defaultReviewSampleDiff = `diff --git a/service/readiness.go b/service/readiness.go
index 1111111..2222222 100644
--- a/service/readiness.go
+++ b/service/readiness.go
@@ -1,4 +1,9 @@
 package service
+
+// ReadinessState reports service readiness for SGTS probes.
+func ReadinessState() string {
+	return "ready"
+}
`

type reviewRunRequest struct {
	Target           string                       `json:"target"`
	HeadSHA          string                       `json:"headSha"`
	RawDiff          string                       `json:"rawDiff"`
	Diffs            []review.FileDiff            `json:"diffs"`
	RepoRoot         string                       `json:"repoRoot"`
	RepoPaths        []string                     `json:"repoPaths"`
	ExcludeDirs      []string                     `json:"excludeDirs"`
	RepoFiles        []review.RepoFile            `json:"repoFiles"`
	ScanLocalChanges bool                         `json:"scanLocalChanges,omitempty"`
	DiffMode         string                       `json:"diffMode,omitempty"`
	BaseBranch       string                       `json:"baseBranch,omitempty"`
	Layers           []domain.ReviewLayer         `json:"layers"`
	IncludeSkipped   bool                         `json:"includeSkipped"`
	Candidates       []review.CandidateFinding    `json:"candidates"`
	Threads          []domain.ReviewThread        `json:"threads"`
	Decisions        []domain.DecisionRow         `json:"decisions"`
	Verdicts         []domain.VerificationVerdict `json:"verdicts"`
	Countersigns     []domain.CountersignRecord   `json:"countersigns"`
	AllowedPaths     []string                     `json:"allowedPaths"`
	Requirements     []review.SpecRequirement     `json:"requirements"`
	RequireTests     bool                         `json:"requireTests"`
}

func (s *Server) handleReview(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		cached := s.latestReview
		s.mu.RUnlock()
		if cached != nil {
			writeJSON(w, http.StatusOK, cached)
			return
		}
		matrix, err := s.executeReview(r.Context(), reviewRunRequest{})
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
			return
		}
		s.mu.Lock()
		s.latestReview = &matrix
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, matrix)

	case http.MethodPost:
		if !s.enforcePostSecurity(w, r) {
			return
		}
		var req reviewRunRequest
		if !decodeJSONBody(w, r, &req, true) {
			return
		}
		matrix, err := s.executeReview(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
			return
		}
		s.mu.Lock()
		s.latestReview = &matrix
		s.mu.Unlock()

		if err := s.cfg.Store.AppendDecision(r.Context(), domain.DecisionRow{
			Timestamp: time.Now().UTC(),
			Phase:     "review",
			Decision:  "run_7_layer_review",
			Why:       fmt.Sprintf("7-layer source review on %s", matrix.Target),
			Evidence:  fmt.Sprintf("id=%s verdict=%s surviving=%d dropped=%d", matrix.ID, matrix.OverallVerdict, matrix.SurvivingTotal, matrix.DroppedTotal),
			Result:    string(matrix.OverallVerdict),
		}); err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}

		snap, err := s.buildSnapshot(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}
		s.publishState("review completed", snap)
		writeJSON(w, http.StatusOK, matrix)

	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) executeReview(ctx context.Context, req reviewRunRequest) (domain.ReviewMatrix, error) {
	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = s.effectiveRepoRef().FullName()
	}

	excludeDirs := mergeUniqueStrings(s.cfg.DefaultExcludeDirs, req.ExcludeDirs)
	rawDiff := req.RawDiff
	repoRoot := strings.TrimSpace(req.RepoRoot)
	headSHA := strings.TrimSpace(req.HeadSHA)
	workDir := repoRoot
	if req.ScanLocalChanges {
		if workDir == "" {
			workDir = strings.TrimSpace(s.cfg.DefaultRepoRoot)
		}
		if workDir == "" {
			workDir = "."
		}
		diffRes, err := gitctx.CollectLocalDiff(ctx, workDir, gitctx.LocalDiffMode(strings.TrimSpace(req.DiffMode)), strings.TrimSpace(req.BaseBranch), excludeDirs)
		if err != nil {
			return domain.ReviewMatrix{}, err
		}
		if headSHA == "" {
			headSHA = diffRes.HeadSHA
		}
		if strings.TrimSpace(diffRes.RawDiff) == "" {
			return buildCleanLocalReviewMatrix(target, headSHA, diffRes.EmptyReason, req.Layers, req.IncludeSkipped)
		}
		rawDiff = diffRes.RawDiff
		repoRoot = ""
	} else if len(req.Diffs) == 0 && strings.TrimSpace(rawDiff) == "" && repoRoot == "" {
		if len(req.RepoPaths) > 0 {
			repoRoot = "."
			workDir = "."
		} else {
			rawDiff = defaultReviewSampleDiff
		}
	}

	s.mu.RLock()
	entries := cloneEntries(s.entries)
	s.mu.RUnlock()

	threads := req.Threads
	if len(threads) == 0 {
		for _, entry := range entries {
			threads = append(threads, entry.CR.Threads...)
		}
	}

	verdicts := req.Verdicts
	if len(verdicts) == 0 {
		for _, entry := range entries {
			if entry.Verdict != nil {
				verdicts = append(verdicts, *entry.Verdict)
			}
		}
	}

	countersigns := req.Countersigns
	if len(countersigns) == 0 && s.repo != nil {
		for _, entry := range entries {
			list, err := s.cfg.Store.ListCountersigns(ctx, *s.repo, entry.CR.Number)
			if err != nil {
				return domain.ReviewMatrix{}, err
			}
			countersigns = append(countersigns, list...)
		}
	}

	decisions := req.Decisions
	if len(decisions) == 0 {
		loaded, err := s.cfg.Store.ListDecisions(ctx, defaultDecisionLimit)
		if err != nil {
			return domain.ReviewMatrix{}, err
		}
		decisions = loaded
	}

	return review.RunReview(ctx, review.ReviewRequest{
		Target:         target,
		HeadSHA:        headSHA,
		Layers:         req.Layers,
		IncludeSkipped: req.IncludeSkipped,
		RawDiff:        rawDiff,
		Diffs:          req.Diffs,
		RepoRoot:       repoRoot,
		RepoPaths:      req.RepoPaths,
		ExcludeDirs:    excludeDirs,
		RepoFiles:      req.RepoFiles,
		Interrogate: review.InterrogateConfig{
			Target:     target,
			RawDiff:    rawDiff,
			Diffs:      req.Diffs,
			WorkDir:    workDir,
			Candidates: req.Candidates,
		},
		BlastRadius: review.BlastRadiusConfig{
			RepoRoot:    workDir,
			ExcludeDirs: excludeDirs,
			WorkDir:     workDir,
		},
		Structured: review.StructuredReviewConfig{
			AllowedPaths: req.AllowedPaths,
			Requirements: req.Requirements,
			RequireTests: req.RequireTests,
		},
		BotTriage: review.BotTriageInput{
			Threads: threads,
		},
		AuditTrail: review.AuditTrailInput{
			Decisions:    decisions,
			Verdicts:     verdicts,
			Countersigns: countersigns,
		},
	})
}

func mergeUniqueStrings(groups ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, g := range groups {
		for _, raw := range g {
			item := strings.TrimSpace(raw)
			if item == "" || seen[item] {
				continue
			}
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func buildCleanLocalReviewMatrix(target, headSHA, emptyReason string, requested []domain.ReviewLayer, includeSkipped bool) (domain.ReviewMatrix, error) {
	all := review.AllLayers()
	valid := make(map[domain.ReviewLayer]bool, len(all))
	for _, l := range all {
		valid[l] = true
	}

	selected := make(map[domain.ReviewLayer]bool, len(all))
	var order []domain.ReviewLayer
	if len(requested) == 0 {
		order = all
		for _, l := range all {
			selected[l] = true
		}
	} else {
		seen := make(map[domain.ReviewLayer]bool, len(requested))
		for _, l := range requested {
			if !valid[l] {
				return domain.ReviewMatrix{}, fmt.Errorf("unsupported review layer %q", l)
			}
			selected[l] = true
			if !seen[l] {
				seen[l] = true
				order = append(order, l)
			}
		}
		if includeSkipped {
			order = all
		}
	}

	summary := "clean: no local changes"
	if strings.TrimSpace(emptyReason) != "" {
		summary = "clean: " + strings.TrimSpace(emptyReason)
	}

	layers := make([]domain.ReviewLayerResult, 0, len(order))
	for _, l := range order {
		if !selected[l] {
			layers = append(layers, domain.ReviewLayerResult{
				Layer:   l,
				Verdict: domain.LayerSkipped,
				Summary: "skipped (not requested)",
			})
			continue
		}
		layers = append(layers, domain.ReviewLayerResult{
			Layer:   l,
			Verdict: domain.LayerPass,
			Summary: summary,
		})
	}

	now := time.Now().UTC()
	return domain.ReviewMatrix{
		ID:             fmt.Sprintf("rev-%d", now.UnixNano()),
		Target:         target,
		HeadSHA:        headSHA,
		OverallVerdict: domain.LayerPass,
		Layers:         layers,
		SurvivingTotal: 0,
		DroppedTotal:   0,
		GeneratedAt:    now,
	}, nil
}

type oobeeValidateInput struct {
	Name        string          `json:"name,omitempty"`
	RawJSON     json.RawMessage `json:"rawJson"`
	MaxModerate int             `json:"maxModerate"`
}

type validateRunRequest struct {
	Report         *domain.ValidationReport       `json:"report,omitempty"`
	ID             string                         `json:"id,omitempty"`
	TargetURL      string                         `json:"targetUrl,omitempty"`
	HTTPProbes     []validate.HTTPProbeSpec       `json:"httpProbes,omitempty"`
	VisualChecks   []validate.VisualCheckSpec     `json:"visualChecks,omitempty"`
	OobeeCheck     *oobeeValidateInput            `json:"oobeeCheck,omitempty"`
	Benchmarks     []validate.BenchmarkSubmission `json:"benchmarks,omitempty"`
	Recipes        []validate.FeatureRecipe       `json:"recipes,omitempty"`
	ProofReceipt   json.RawMessage                `json:"proofReceipt,omitempty"`
	OverallLevel   domain.VerificationLevel       `json:"overallLevel,omitempty"`
	OverallVerdict domain.LayerVerdict            `json:"overallVerdict,omitempty"`
	Probes         []domain.ValidationProbeResult `json:"probes,omitempty"`
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		cached := s.latestValidation
		s.mu.RUnlock()
		if cached != nil {
			writeJSON(w, http.StatusOK, cached)
			return
		}
		report, err := s.executeValidation(r.Context(), validateRunRequest{})
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
			return
		}
		s.mu.Lock()
		s.latestValidation = &report
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, report)

	case http.MethodPost:
		if !s.enforcePostSecurity(w, r) {
			return
		}
		var req validateRunRequest
		if !decodeJSONBody(w, r, &req, true) {
			return
		}
		report, err := s.executeValidation(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
			return
		}
		s.mu.Lock()
		s.latestValidation = &report
		s.mu.Unlock()

		if err := s.cfg.Store.AppendDecision(r.Context(), domain.DecisionRow{
			Timestamp: time.Now().UTC(),
			Phase:     "validate",
			Decision:  "run_validation",
			Why:       fmt.Sprintf("multi-way validation across %d probe(s)", len(report.Probes)),
			Evidence:  fmt.Sprintf("id=%s level=%s verdict=%s probes=%d", report.ID, report.OverallLevel, report.OverallVerdict, len(report.Probes)),
			Result:    string(report.OverallVerdict),
		}); err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}

		snap, err := s.buildSnapshot(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}
		s.publishState("validation completed", snap)
		writeJSON(w, http.StatusOK, report)

	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) executeValidation(ctx context.Context, req validateRunRequest) (domain.ValidationReport, error) {
	now := time.Now().UTC()
	if len(req.ProofReceipt) > 0 {
		rawProof, err := unwrapRawJSONBytes(req.ProofReceipt)
		if err != nil {
			return domain.ValidationReport{}, fmt.Errorf("invalid proofReceipt: %w", err)
		}
		receipt, err := validate.ParseAndVerifyProofReceipt(rawProof)
		if err != nil {
			return domain.ValidationReport{}, fmt.Errorf("invalid proofReceipt: %w", err)
		}
		return normalizeValidationReport(validate.ProofReceiptToValidationReport(receipt), now), nil
	}
	if req.Report != nil {
		rep := *req.Report
		return normalizeValidationReport(rep, now), nil
	}
	if len(req.Probes) > 0 && req.OverallVerdict != "" {
		rep := domain.ValidationReport{
			ID:             req.ID,
			TargetURL:      req.TargetURL,
			OverallLevel:   req.OverallLevel,
			OverallVerdict: req.OverallVerdict,
			Probes:         req.Probes,
		}
		return normalizeValidationReport(rep, now), nil
	}

	targetURL := strings.TrimSpace(req.TargetURL)
	var httpClient *http.Client
	httpProbes := req.HTTPProbes

	hasCustomChecks := len(req.VisualChecks) > 0 || req.OobeeCheck != nil || len(req.Benchmarks) > 0 || len(req.Recipes) > 0
	if targetURL == "" && !hasCustomChecks {
		targetURL = "http://127.0.0.1"
		httpClient = &http.Client{
			Timeout:   10 * time.Second,
			Transport: handlerRoundTripper{handler: s.handler},
		}
		if len(httpProbes) == 0 {
			httpProbes = defaultSelfComplianceProbes()
		}
	} else if targetURL == "" && len(httpProbes) > 0 {
		targetURL = "http://127.0.0.1"
		httpClient = &http.Client{
			Timeout:   10 * time.Second,
			Transport: handlerRoundTripper{handler: s.handler},
		}
	} else if targetURL != "" && len(httpProbes) == 0 && !hasCustomChecks {
		httpProbes = []validate.HTTPProbeSpec{
			{
				Name:                   "target-security-headers",
				Kind:                   validate.HTTPProbeSecurityHeaders,
				Path:                   "/",
				RequireSecurityHeaders: true,
				CheckSecretLeak:        true,
			},
		}
	}

	var oobeeSpec *validate.OobeeCheckSpec
	if req.OobeeCheck != nil {
		rawBytes, err := unwrapRawJSONBytes(req.OobeeCheck.RawJSON)
		if err != nil {
			return domain.ValidationReport{}, fmt.Errorf("invalid oobeeCheck.rawJson: %w", err)
		}
		oobeeSpec = &validate.OobeeCheckSpec{
			Name:        req.OobeeCheck.Name,
			RawJSON:     rawBytes,
			MaxModerate: req.OobeeCheck.MaxModerate,
		}
	}

	spec := validate.ValidationSpec{
		ID:         strings.TrimSpace(req.ID),
		HTTPClient: httpClient,
		Target: validate.AppTarget{
			Name:    "ReleaseManager",
			BaseURL: targetURL,
		},
		Recipes:      req.Recipes,
		HTTPProbes:   httpProbes,
		VisualChecks: req.VisualChecks,
		OobeeCheck:   oobeeSpec,
		Benchmarks:   req.Benchmarks,
	}
	return validate.NewOrchestrator().Run(ctx, spec)
}

func normalizeValidationReport(rep domain.ValidationReport, now time.Time) domain.ValidationReport {
	if strings.TrimSpace(rep.ID) == "" {
		rep.ID = fmt.Sprintf("val-%d", now.UnixNano())
	}
	if rep.GeneratedAt.IsZero() {
		rep.GeneratedAt = now
	}
	if rep.OverallLevel == "" {
		rep.OverallLevel = domain.VerifyLiveUI
	}
	if rep.Probes == nil {
		rep.Probes = []domain.ValidationProbeResult{}
	}
	return rep
}

func defaultSelfComplianceProbes() []validate.HTTPProbeSpec {
	return []validate.HTTPProbeSpec{
		{
			Name:                   "dashboard-security-headers",
			Kind:                   validate.HTTPProbeSecurityHeaders,
			Path:                   "/",
			RequireSecurityHeaders: true,
			CheckSecretLeak:        true,
		},
		{
			Name:            "healthz-readiness",
			Kind:            validate.HTTPProbeHealth,
			Path:            "/healthz",
			ExpectedStatus:  http.StatusOK,
			CheckSecretLeak: true,
		},
		{
			Name:            "api-state-hygiene",
			Kind:            validate.HTTPProbeSecretHygiene,
			Path:            "/api/state",
			ExpectedStatus:  http.StatusOK,
			CheckSecretLeak: true,
		},
	}
}

func unwrapRawJSONBytes(raw json.RawMessage) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("rawJson is empty")
	}
	if trimmed[0] == '"' {
		var unquoted string
		if err := json.Unmarshal(trimmed, &unquoted); err != nil {
			return nil, err
		}
		return []byte(unquoted), nil
	}
	return trimmed, nil
}

type formalRunRequest struct {
	Machine       string `json:"machine"`
	SyncCommitSHA string `json:"syncCommitSha"`
}

type formalAPIResponse struct {
	domain.FormalCheckReport
	Mermaid           string   `json:"mermaid"`
	TLA               string   `json:"tla"`
	SupportedMachines []string `json:"supportedMachines"`
}

func toFormalAPIResponse(rep domain.FormalCheckReport) formalAPIResponse {
	return formalAPIResponse{
		FormalCheckReport: rep,
		Mermaid:           rep.MermaidDiagram,
		TLA:               rep.TLASpec,
		SupportedMachines: formal.SupportedMachines(),
	}
}

func (s *Server) handleFormal(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		machine := strings.TrimSpace(r.URL.Query().Get("machine"))
		syncSHA := strings.TrimSpace(r.URL.Query().Get("syncSha"))
		if machine == "" && syncSHA == "" {
			s.mu.RLock()
			cached := s.latestFormal
			s.mu.RUnlock()
			if cached != nil {
				writeJSON(w, http.StatusOK, toFormalAPIResponse(*cached))
				return
			}
		}
		if machine == "" {
			machine = formal.MachineReleaseStack
		}
		rep, err := formal.CheckWithFalsifiability(machine, syncSHA)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
			return
		}
		s.mu.Lock()
		s.latestFormal = &rep
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, toFormalAPIResponse(rep))

	case http.MethodPost:
		if !s.enforcePostSecurity(w, r) {
			return
		}
		var req formalRunRequest
		if !decodeJSONBody(w, r, &req, true) {
			return
		}
		machine := strings.TrimSpace(req.Machine)
		if machine == "" {
			machine = formal.MachineReleaseStack
		}
		rep, err := formal.CheckWithFalsifiability(machine, strings.TrimSpace(req.SyncCommitSHA))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, domain.SanitizeSecretError(err))
			return
		}
		s.mu.Lock()
		s.latestFormal = &rep
		s.mu.Unlock()

		if err := s.cfg.Store.AppendDecision(r.Context(), domain.DecisionRow{
			Timestamp: time.Now().UTC(),
			Phase:     "formal",
			Decision:  fmt.Sprintf("formal_check:%s", rep.MachineName),
			Why:       "explicit-state BFS model check with falsifiability verification",
			Evidence:  fmt.Sprintf("states=%d transitions=%d falsifiable=%t invariant=%s", rep.StatesExplored, rep.TransitionsChecked, rep.FalsifiabilityOK, rep.ViolatedInvariant),
			Result:    string(rep.Verdict),
		}); err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}

		snap, err := s.buildSnapshot(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}
		s.publishState("formal check completed", snap)
		writeJSON(w, http.StatusOK, toFormalAPIResponse(rep))

	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleKetchup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	ctx := r.Context()
	andon, err := s.cfg.Store.GetAndon(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}
	mode, err := s.effectiveStoredTrustMode(ctx)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
		return
	}

	s.mu.RLock()
	entries := cloneEntries(s.entries)
	valReport := s.latestValidation
	s.mu.RUnlock()

	cfg := s.cfg.PolicyConfig
	cfg.Mode = mode
	effectiveTrust := computeEffectiveTrust(cfg, entries, "")
	dec := s.cfg.Policy.EvaluateStack(entries, cfg, andon)
	dec.EffectiveTrust = effectiveTrust

	var proofLinks []string
	if valReport != nil {
		for _, p := range valReport.Probes {
			proofLinks = append(proofLinks, p.EvidencePaths...)
		}
	}

	briefing := ship.BuildKetchupBriefing(s.effectiveRepoRef(), entries, dec, ship.KetchupOptions{
		PolicyConfig:         cfg,
		AdditionalProofLinks: proofLinks,
	})
	writeJSON(w, http.StatusOK, briefing)
}

type evolveRunRequest struct {
	Decisions     []domain.DecisionRow        `json:"decisions"`
	Findings      []domain.ReviewFinding      `json:"findings"`
	ExistingRules []domain.RuleEnforcementRow `json:"existingRules"`
}

func (s *Server) handleEvolve(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		cached := s.latestEvolve
		s.mu.RUnlock()
		if cached != nil {
			writeJSON(w, http.StatusOK, cached)
			return
		}
		evo, err := s.executeEvolve(r.Context(), evolveRunRequest{})
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}
		s.mu.Lock()
		s.latestEvolve = &evo
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, evo)

	case http.MethodPost:
		if !s.enforcePostSecurity(w, r) {
			return
		}
		var req evolveRunRequest
		if !decodeJSONBody(w, r, &req, true) {
			return
		}
		evo, err := s.executeEvolve(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}
		s.mu.Lock()
		s.latestEvolve = &evo
		s.mu.Unlock()

		if err := s.cfg.Store.AppendDecision(r.Context(), domain.DecisionRow{
			Timestamp: time.Now().UTC(),
			Phase:     "evolve",
			Decision:  "run_correct_miner",
			Why:       "mine recurring mistake classes into Poteto Pyramid enforcement rows",
			Evidence:  fmt.Sprintf("decisions=%d findings=%d classes=%d deletable=%d", evo.DecisionsCount, evo.FindingsCount, len(evo.MistakeClasses), len(evo.DeletableRules)),
			Result:    fmt.Sprintf("enforced=%d", len(evo.EnforcementRows)),
		}); err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}

		snap, err := s.buildSnapshot(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, domain.SanitizeSecretError(err))
			return
		}
		s.publishState("evolve miner completed", snap)
		writeJSON(w, http.StatusOK, evo)

	default:
		w.Header().Set("Allow", "GET, POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) executeEvolve(ctx context.Context, req evolveRunRequest) (EvolveSnapshot, error) {
	storedDecisions, err := s.cfg.Store.ListDecisions(ctx, maxDecisionLimit)
	if err != nil {
		return EvolveSnapshot{}, err
	}
	decisions := make([]domain.DecisionRow, 0, len(storedDecisions)+len(req.Decisions))
	decisions = append(decisions, storedDecisions...)
	decisions = append(decisions, req.Decisions...)

	s.mu.RLock()
	rev := s.latestReview
	s.mu.RUnlock()

	var findings []domain.ReviewFinding
	if rev != nil {
		for _, lr := range rev.Layers {
			findings = append(findings, lr.Findings...)
		}
	}
	findings = append(findings, req.Findings...)

	mined := evolve.MineMistakeClasses(decisions, findings)
	enforced := evolve.ReconcileEnforcementTable(req.ExistingRules, mined)
	deletable := evolve.DeletableProseRules(enforced)

	if mined == nil {
		mined = []domain.RuleEnforcementRow{}
	}
	if enforced == nil {
		enforced = []domain.RuleEnforcementRow{}
	}
	if deletable == nil {
		deletable = []domain.RuleEnforcementRow{}
	}

	return EvolveSnapshot{
		MistakeClasses:  mined,
		EnforcementRows: enforced,
		DeletableRules:  deletable,
		DecisionsCount:  len(decisions),
		FindingsCount:   len(findings),
		GeneratedAt:     time.Now().UTC(),
	}, nil
}

func (s *Server) effectiveRepoRef() domain.RepoRef {
	if s.repo != nil {
		return *s.repo
	}
	return domain.RepoRef{
		Forge:     domain.ForgeGitHub,
		Host:      "github.ibm.com",
		Namespace: "local",
		Name:      "ReleaseManager",
	}
}

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := &bufferedResponseWriter{
		header: make(http.Header),
		status: http.StatusOK,
	}
	rt.handler.ServeHTTP(rec, req)
	bodyBytes := rec.body.Bytes()
	return &http.Response{
		StatusCode:    rec.status,
		Status:        fmt.Sprintf("%d %s", rec.status, http.StatusText(rec.status)),
		Header:        rec.header.Clone(),
		Body:          io.NopCloser(bytes.NewReader(bodyBytes)),
		ContentLength: int64(len(bodyBytes)),
		Request:       req,
	}, nil
}

type bufferedResponseWriter struct {
	header      http.Header
	body        bytes.Buffer
	status      int
	wroteHeader bool
}

func (w *bufferedResponseWriter) Header() http.Header {
	return w.header
}

func (w *bufferedResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.status = code
	w.wroteHeader = true
}

func (w *bufferedResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.body.Write(p)
}
