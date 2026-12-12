package policy

import (
	"fmt"
	"time"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

const (
	minBackoffInterval = 60 * time.Second
	maxBackoffInterval = 300 * time.Second
	defaultMaxFailures = 3
)

// BackoffDuration computes min(max(baseInterval, 60s) * 2^(consecutiveFailures-1), 300s)
// for positive failure counts, and returns 0 when consecutiveFailures <= 0.
func BackoffDuration(baseInterval time.Duration, consecutiveFailures int) time.Duration {
	if consecutiveFailures <= 0 {
		return 0
	}
	base := baseInterval
	if base < minBackoffInterval {
		base = minBackoffInterval
	}
	if base >= maxBackoffInterval {
		return maxBackoffInterval
	}

	d := base
	for i := 1; i < consecutiveFailures; i++ {
		if d >= maxBackoffInterval/2 {
			return maxBackoffInterval
		}
		d *= 2
	}
	if d > maxBackoffInterval {
		return maxBackoffInterval
	}
	return d
}

// QueryFailureDecision classifies consecutive forge query errors into either a waiting
// retry state or a status_query blocker once maxFailures is reached.
func QueryFailureDecision(consecutiveFailures, maxFailures int, err error, cfg domain.PolicyConfig) domain.StackDecision {
	if maxFailures <= 0 {
		maxFailures = defaultMaxFailures
	}
	effectiveTrust := cfg.EffectiveTrustMode("")

	if consecutiveFailures >= maxFailures {
		detail := "forge status query failed"
		if err != nil {
			detail = err.Error()
		}
		return domain.StackDecision{
			Status:         domain.StatusBlocker,
			ExitCode:       domain.BlockerStatusQuery.ExitCode(),
			EffectiveTrust: effectiveTrust,
			Blocker: &domain.MergeBlocker{
				Kind:    domain.BlockerStatusQuery,
				Summary: fmt.Sprintf("forge status query failed %d consecutive times (limit %d)", consecutiveFailures, maxFailures),
				Detail:  detail,
			},
		}
	}

	return domain.StackDecision{
		Status:         domain.StatusWaiting,
		ExitCode:       0,
		EffectiveTrust: effectiveTrust,
	}
}
