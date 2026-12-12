package domain

import (
	"errors"
	"os"
	"strings"
	"time"
)

const TSVHeader = "ts\tphase\tdecision\twhy\tevidence\tresult"

type AndonState struct {
	Active    bool       `json:"active"`
	Reason    string     `json:"reason,omitempty"`
	RaisedBy  string     `json:"raisedBy,omitempty"`
	AgentID   string     `json:"agentId,omitempty"`
	RaisedAt  *time.Time `json:"raisedAt,omitempty"`
	ClearedBy string     `json:"clearedBy,omitempty"`
	ClearedAt *time.Time `json:"clearedAt,omitempty"`
}

type CountersignRecord struct {
	ID              string    `json:"id"`
	Repo            RepoRef   `json:"repo"`
	CRNumber        int       `json:"crNumber"`
	GateName        string    `json:"gateName"`
	Justification   string    `json:"justification"`
	VerifierProof   string    `json:"verifierProof"`
	RequestedBy     string    `json:"requestedBy"`
	CountersignedBy string    `json:"countersignedBy"`
	CreatedAt       time.Time `json:"createdAt"`
}

func (c CountersignRecord) Validate() error {
	if err := c.Repo.Validate(); err != nil {
		return err
	}
	if c.CRNumber <= 0 {
		return errors.New("crNumber must be positive")
	}
	if strings.TrimSpace(c.GateName) == "" {
		return errors.New("gateName is required")
	}
	if strings.TrimSpace(c.Justification) == "" {
		return errors.New("justification is required")
	}
	if strings.TrimSpace(c.VerifierProof) == "" {
		return errors.New("verifierProof is required")
	}
	req := strings.TrimSpace(c.RequestedBy)
	cs := strings.TrimSpace(c.CountersignedBy)
	if req == "" || cs == "" {
		return errors.New("requestedBy and countersignedBy are required")
	}
	if strings.EqualFold(req, cs) {
		return errors.New("segregation of duties violation: requester cannot countersign their own gate relaxation")
	}
	return nil
}

type DecisionRow struct {
	Timestamp time.Time `json:"timestamp"`
	Phase     string    `json:"phase"`
	Decision  string    `json:"decision"`
	Why       string    `json:"why"`
	Evidence  string    `json:"evidence"`
	Result    string    `json:"result"`
}

func (r DecisionRow) FormatTSV() string {
	ts := r.Timestamp.UTC()
	if r.Timestamp.IsZero() {
		ts = time.Now().UTC()
	}
	cells := []string{
		ts.Format(time.RFC3339),
		sanitizeTSVCell(r.Phase),
		sanitizeTSVCell(r.Decision),
		sanitizeTSVCell(r.Why),
		sanitizeTSVCell(r.Evidence),
		sanitizeTSVCell(r.Result),
	}
	return strings.Join(cells, "\t")
}

func sanitizeTSVCell(s string) string {
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	switch s[0] {
	case '=', '+', '-', '@':
		return "'" + s
	default:
		return s
	}
}

type Event struct {
	Sequence  int64     `json:"sequence"`
	Type      string    `json:"type"`
	Timestamp time.Time `json:"timestamp"`
	Repo      string    `json:"repo,omitempty"`
	CRNumber  int       `json:"crNumber,omitempty"`
	Message   string    `json:"message"`
	Payload   any       `json:"payload,omitempty"`
}

// SanitizeSecretError redacts known forge credential tokens from error messages.
func SanitizeSecretError(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, envKey := range []string{
		"GITHUB_TOKEN",
		"RELMAN_GITHUB_TOKEN",
		"GH_ENTERPRISE_TOKEN",
		"GITLAB_TOKEN",
		"RELMAN_GITLAB_TOKEN",
	} {
		if val := strings.TrimSpace(os.Getenv(envKey)); val != "" {
			msg = strings.ReplaceAll(msg, val, "[REDACTED]")
		}
	}
	return msg
}
