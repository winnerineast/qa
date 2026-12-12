package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.ibm.com/ling-li2/QA/packages/relman/internal/domain"
)

// GitPatchID runs `git patch-id --stable` over diff on stdin and returns the computed patch ID.
func GitPatchID(ctx context.Context, diff string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(diff) == "" {
		return "", errors.New("diff is empty")
	}

	cmd := exec.CommandContext(ctx, "git", "patch-id", "--stable")
	cmd.Stdin = strings.NewReader(diff)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return "", fmt.Errorf("git patch-id failed: %w: %s", err, msg)
		}
		return "", fmt.Errorf("git patch-id failed: %w", err)
	}

	fields := strings.Fields(stdout.String())
	if len(fields) == 0 || fields[0] == "" {
		return "", errors.New("git patch-id produced empty output")
	}
	return fields[0], nil
}

// CanonicalPatchHash computes a deterministic SHA-256 hex digest of a unified diff
// after normalizing line endings, git index blob hashes, and hunk line offsets so
// clean rebases yield identical hashes.
func CanonicalPatchHash(diff string) string {
	normalized := strings.ReplaceAll(diff, "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(normalized, "\n"), "\n")

	var b strings.Builder
	b.Grow(len(normalized))
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		switch {
		case strings.HasPrefix(line, "index "):
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				b.WriteString("index ")
				b.WriteString(fields[2])
			} else {
				b.WriteString("index")
			}
		case strings.HasPrefix(line, "@@ "):
			b.WriteString(normalizeHunkHeader(line))
		default:
			b.WriteString(line)
		}
	}

	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func normalizeHunkHeader(line string) string {
	rest := line[2:]
	end := strings.Index(rest, "@@")
	if end < 0 {
		return "@@"
	}
	suffix := strings.TrimSpace(rest[end+2:])
	if suffix == "" {
		return "@@"
	}
	return "@@ " + suffix
}

// VerdictMatchesCR checks whether an independent verification verdict is valid,
// non-blocking, and applies to the given change request via patch-id or head SHA.
func VerdictMatchesCR(v *domain.VerificationVerdict, cr domain.ChangeRequest) bool {
	if v == nil {
		return false
	}
	if err := v.Validate(); err != nil {
		return false
	}
	if v.Level.BlocksMerge() {
		return false
	}
	if v.CRNumber != cr.Number {
		return false
	}
	if crAuthor := strings.TrimSpace(cr.Author); crAuthor != "" && strings.EqualFold(strings.TrimSpace(v.VerifierActor), crAuthor) {
		return false
	}

	vPatch := strings.TrimSpace(v.PatchID)
	crPatch := strings.TrimSpace(cr.PatchID)
	if vPatch != "" && crPatch != "" {
		return strings.EqualFold(vPatch, crPatch)
	}

	vSHA := strings.TrimSpace(v.HeadSHA)
	crSHA := strings.TrimSpace(cr.HeadSHA)
	return vSHA != "" && crSHA != "" && strings.EqualFold(vSHA, crSHA)
}
