package formalreview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// dirName is the subdirectory of the data directory that holds run files.
const dirName = "formal-review"

// Store persists formal review runs as one JSON file per run. Every decision
// is appended to the trail before the run state is saved, so a failed trail
// write leaves the run unchanged.
type Store struct {
	mu    sync.Mutex
	dir   string
	trail Trail
	now   func() time.Time
}

// CreateInput holds the fields needed to start a run. Translator and
// PropertyAuthor may be empty and set later.
type CreateInput struct {
	ID             string
	Target         string
	Candidates     []Candidate
	Translator     string
	PropertyAuthor string
}

// Open returns a Store rooted at dataDir/formal-review. now is the clock used
// for timestamps; nil means the real UTC clock.
func Open(dataDir string, trail Trail, now func() time.Time) (*Store, error) {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return nil, errors.New("data directory is required")
	}
	if trail == nil {
		return nil, errors.New("decision trail is required")
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	dir := filepath.Join(dataDir, dirName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create formal-review directory: %w", err)
	}
	return &Store{dir: dir, trail: trail, now: now}, nil
}

// CreateRun starts a new run with five undecided steps.
func (s *Store) CreateRun(in CreateInput) (Run, error) {
	id := strings.TrimSpace(in.ID)
	if !runIDPattern.MatchString(id) {
		return Run{}, fmt.Errorf("run id %q must be 1 to 64 letters, digits, '_' or '-', starting with a letter or digit", in.ID)
	}
	target := strings.TrimSpace(in.Target)
	if target == "" {
		return Run{}, errors.New("target is required")
	}
	if len(in.Candidates) == 0 {
		return Run{}, errors.New("at least one candidate is required")
	}

	seen := make(map[int]bool, len(in.Candidates))
	candidates := make([]Candidate, 0, len(in.Candidates))
	for _, c := range in.Candidates {
		if c.Number <= 0 {
			return Run{}, fmt.Errorf("candidate number %d must be positive", c.Number)
		}
		if seen[c.Number] {
			return Run{}, fmt.Errorf("candidate number %d is listed more than once", c.Number)
		}
		seen[c.Number] = true
		name := strings.TrimSpace(c.Name)
		if name == "" {
			return Run{}, fmt.Errorf("candidate %d has no name", c.Number)
		}
		candidates = append(candidates, Candidate{
			Number: c.Number,
			Name:   name,
			Score:  c.Score,
			Reason: strings.TrimSpace(c.Reason),
		})
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := os.Stat(s.path(id)); err == nil {
		return Run{}, fmt.Errorf("run %q already exists", id)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Run{}, fmt.Errorf("check run %q: %w", id, err)
	}

	run := newRun(id, target, candidates,
		strings.TrimSpace(in.Translator), strings.TrimSpace(in.PropertyAuthor), s.now())
	if err := s.save(run); err != nil {
		return Run{}, err
	}
	return run, nil
}

// SetTranslator records the translator identity. It is refused once the
// model step is decided.
func (s *Store) SetTranslator(runID, name string) error {
	return s.setIdentity(runID, name, "translator", StepModel,
		func(r *Run) *string { return &r.Translator })
}

// SetPropertyAuthor records the property author identity. It is refused once
// the properties step is decided.
func (s *Store) SetPropertyAuthor(runID, name string) error {
	return s.setIdentity(runID, name, "property author", StepProperties,
		func(r *Run) *string { return &r.PropertyAuthor })
}

func (s *Store) setIdentity(runID, name, label, lockedStep string, field func(*Run) *string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("%s is required", label)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	run, err := s.load(runID)
	if err != nil {
		return err
	}
	if run.Steps[stepIndex(lockedStep)].Done {
		return fmt.Errorf("%s cannot change after the %s step is decided", label, lockedStep)
	}
	*field(&run) = name
	return s.save(run)
}

// GetRun returns the stored state of a run.
func (s *Store) GetRun(runID string) (Run, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load(runID)
}

// Packet renders the current packet for step of a stored run.
func (s *Store) Packet(runID, step string) (Packet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	run, err := s.load(runID)
	if err != nil {
		return Packet{}, err
	}
	return RenderPacket(run, step)
}

// Decide validates a decision, checks the packet hash against the current
// packet for the step, appends the decision to the trail, and then saves the
// run. Validation never changes the run.
func (s *Store) Decide(ctx context.Context, in DecisionInput) (DecisionResult, error) {
	in = normalizeInput(in)
	if err := checkRequired(in); err != nil {
		return DecisionResult{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	run, err := s.load(in.Run)
	if err != nil {
		return DecisionResult{}, err
	}
	if err := validateDecision(run, in); err != nil {
		return DecisionResult{}, err
	}

	packet, err := RenderPacket(run, in.Step)
	if err != nil {
		return DecisionResult{}, err
	}
	if in.PacketHash == "" {
		return DecisionResult{}, errors.New("packet_hash is required")
	}
	if in.PacketHash != packet.Digest {
		return DecisionResult{}, fmt.Errorf("packet hash mismatch for step %q: request the current packet and decide on that one", in.Step)
	}

	rec := DecisionRecord{
		RunID:            run.ID,
		Step:             in.Step,
		Decision:         in.Decision,
		Reviewer:         in.Reviewer,
		Reason:           in.Reason,
		Selected:         append([]int(nil), in.Selected...),
		OverrideMismatch: in.OverrideMismatch,
		PacketSHA256:     packet.Digest,
		Session:          in.Session,
		At:               s.now().UTC(),
		Completed:        !(in.Step == StepModel && in.Decision == DecisionChanges),
	}

	if err := s.trail.AppendDecision(ctx, trailRow(rec)); err != nil {
		return DecisionResult{}, fmt.Errorf("append decision trail: %w", err)
	}

	run.Decisions = append(run.Decisions, rec)
	if rec.Completed {
		run.Steps[stepIndex(in.Step)] = StepRecord{
			Name:         in.Step,
			Done:         true,
			Decision:     rec.Decision,
			Reviewer:     rec.Reviewer,
			Reason:       rec.Reason,
			Selected:     rec.Selected,
			PacketSHA256: rec.PacketSHA256,
			DecidedAt:    rec.At,
		}
	}
	if err := s.save(run); err != nil {
		return DecisionResult{}, err
	}

	result := DecisionResult{Record: rec, Completed: rec.Completed}
	if next := run.firstOpenIndex(); next < len(StepNames) {
		result.NextStep = StepNames[next]
	}
	return result, nil
}

// path returns the file that holds run id. Callers must validate id first.
func (s *Store) path(id string) string {
	return filepath.Join(s.dir, id+".json")
}

// load reads a run from disk. It rejects identifiers that are not valid run
// identifiers, so an identifier can never point outside the run directory.
func (s *Store) load(id string) (Run, error) {
	if !runIDPattern.MatchString(id) {
		return Run{}, fmt.Errorf("run %q not found", id)
	}
	raw, err := os.ReadFile(s.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return Run{}, fmt.Errorf("run %q not found", id)
	}
	if err != nil {
		return Run{}, fmt.Errorf("read run %q: %w", id, err)
	}
	var run Run
	if err := json.Unmarshal(raw, &run); err != nil {
		return Run{}, fmt.Errorf("decode run %q: %w", id, err)
	}
	return run, nil
}

// save writes a run atomically: it writes a temporary file, syncs it, and
// renames it over the run file.
func (s *Store) save(run Run) error {
	raw, err := json.MarshalIndent(run, "", "  ")
	if err != nil {
		return fmt.Errorf("encode run %q: %w", run.ID, err)
	}
	raw = append(raw, '\n')

	path := s.path(run.ID)
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return fmt.Errorf("create run file: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return fmt.Errorf("write run %q: %w", run.ID, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync run %q: %w", run.ID, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close run %q: %w", run.ID, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace run %q: %w", run.ID, err)
	}
	return nil
}
