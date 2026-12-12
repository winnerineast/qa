package domain

import (
	"context"
	"time"
)

type Store interface {
	SaveVerdict(ctx context.Context, v VerificationVerdict) error
	LatestVerdict(ctx context.Context, repo RepoRef, crNumber int) (*VerificationVerdict, error)
	VerdictByPatchID(ctx context.Context, repo RepoRef, patchID string) (*VerificationVerdict, error)

	GetAndon(ctx context.Context) (AndonState, error)
	RaiseAndon(ctx context.Context, state AndonState) error
	ClearAndon(ctx context.Context, actor string, at time.Time) error

	GetTrustMode(ctx context.Context) (TrustMode, error)
	SetTrustMode(ctx context.Context, mode TrustMode, actor string, reason string) error

	RecordCountersign(ctx context.Context, rec CountersignRecord) error
	ListCountersigns(ctx context.Context, repo RepoRef, crNumber int) ([]CountersignRecord, error)

	AppendDecision(ctx context.Context, row DecisionRow) error
	ListDecisions(ctx context.Context, limit int) ([]DecisionRow, error)

	Close() error
}
