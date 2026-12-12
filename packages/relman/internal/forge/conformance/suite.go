package conformance

import (
	"context"
	"testing"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

type Fixture struct {
	Adapter        domain.ForgeAdapter
	Repo           domain.RepoRef
	OpenCRNumber   int
	MergedCRNumber int
	ThreadID       string
}

func Run(t *testing.T, setup func(t *testing.T) Fixture) {
	t.Helper()

	t.Run("KindAndHost", func(t *testing.T) {
		fx := setup(t)
		if !fx.Adapter.Kind().Valid() {
			t.Fatalf("adapter Kind() = %q is invalid", fx.Adapter.Kind())
		}
		if fx.Adapter.Host() == "" {
			t.Fatal("adapter Host() must be non-empty")
		}
	})

	t.Run("GetOpenAndMergedChangeRequest", func(t *testing.T) {
		fx := setup(t)
		ctx := context.Background()

		openCR, err := fx.Adapter.GetChangeRequest(ctx, fx.Repo, fx.OpenCRNumber)
		if err != nil {
			t.Fatalf("GetChangeRequest(open=%d): %v", fx.OpenCRNumber, err)
		}
		if openCR.Number != fx.OpenCRNumber {
			t.Errorf("Number = %d, want %d", openCR.Number, fx.OpenCRNumber)
		}
		if openCR.State != domain.CROpen {
			t.Errorf("State = %q, want %q", openCR.State, domain.CROpen)
		}
		if openCR.HeadSHA == "" || openCR.BaseBranch == "" || openCR.HeadBranch == "" {
			t.Errorf("expected non-empty branches and headSha, got %+v", openCR)
		}

		mergedCR, err := fx.Adapter.GetChangeRequest(ctx, fx.Repo, fx.MergedCRNumber)
		if err != nil {
			t.Fatalf("GetChangeRequest(merged=%d): %v", fx.MergedCRNumber, err)
		}
		if mergedCR.State != domain.CRMerged {
			t.Errorf("State = %q, want %q", mergedCR.State, domain.CRMerged)
		}
	})

	t.Run("ListOpenChangeRequests", func(t *testing.T) {
		fx := setup(t)
		crs, err := fx.Adapter.ListOpenChangeRequests(context.Background(), fx.Repo)
		if err != nil {
			t.Fatalf("ListOpenChangeRequests: %v", err)
		}
		var found bool
		for _, cr := range crs {
			if cr.Number == fx.OpenCRNumber {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("open CR #%d missing from ListOpenChangeRequests result (%d items)", fx.OpenCRNumber, len(crs))
		}
	})

	t.Run("CommentReplyAndResolveThread", func(t *testing.T) {
		fx := setup(t)
		ctx := context.Background()

		if err := fx.Adapter.PostComment(ctx, fx.Repo, fx.OpenCRNumber, "Verification check posted."); err != nil {
			t.Fatalf("PostComment: %v", err)
		}
		if fx.ThreadID != "" {
			if err := fx.Adapter.ReplyToThread(ctx, fx.Repo, fx.OpenCRNumber, fx.ThreadID, "Addressed in head commit."); err != nil {
				t.Fatalf("ReplyToThread: %v", err)
			}
			if err := fx.Adapter.ResolveThread(ctx, fx.Repo, fx.OpenCRNumber, fx.ThreadID); err != nil {
				t.Fatalf("ResolveThread: %v", err)
			}
			cr, err := fx.Adapter.GetChangeRequest(ctx, fx.Repo, fx.OpenCRNumber)
			if err != nil {
				t.Fatalf("GetChangeRequest after resolve: %v", err)
			}
			for _, th := range cr.Threads {
				if th.ID == fx.ThreadID && !th.Resolved {
					t.Errorf("thread %q still unresolved after ResolveThread", fx.ThreadID)
				}
			}
		}
	})

	t.Run("MergeChangeRequestAndReadback", func(t *testing.T) {
		fx := setup(t)
		ctx := context.Background()

		before, err := fx.Adapter.GetChangeRequest(ctx, fx.Repo, fx.OpenCRNumber)
		if err != nil {
			t.Fatalf("GetChangeRequest before merge: %v", err)
		}
		res, err := fx.Adapter.MergeChangeRequest(ctx, fx.Repo, fx.OpenCRNumber, domain.MergeOptions{
			Method:      domain.MergeMethodSquash,
			ExpectedSHA: before.HeadSHA,
			CommitTitle: "chore: conformance merge",
		})
		if err != nil {
			t.Fatalf("MergeChangeRequest: %v", err)
		}
		if !res.Merged && !res.Queued {
			t.Fatalf("expected Merged or Queued true, got %+v", res)
		}
		if res.Merged {
			after, err := fx.Adapter.GetChangeRequest(ctx, fx.Repo, fx.OpenCRNumber)
			if err != nil {
				t.Fatalf("GetChangeRequest readback after merge: %v", err)
			}
			if after.State != domain.CRMerged {
				t.Errorf("readback State = %q, want %q", after.State, domain.CRMerged)
			}
		}
	})
}
