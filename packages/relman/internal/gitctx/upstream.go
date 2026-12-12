package gitctx

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

func collectUpstreamAheadDiff(ctx context.Context, root string) (rawDiff, upstreamRef string, aheadCount int, err error) {
	upstreamOut, upErr := runGit(ctx, root, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}")
	if upErr != nil {
		return "", "", 0, nil
	}
	upstreamRef = strings.TrimSpace(upstreamOut)
	if upstreamRef == "" {
		return "", "", 0, nil
	}
	countOut, countErr := runGit(ctx, root, "rev-list", "--count", "@{upstream}..HEAD")
	if countErr != nil {
		return "", "", 0, nil
	}
	parsedCount, convErr := strconv.Atoi(strings.TrimSpace(countOut))
	if convErr != nil || parsedCount <= 0 {
		return "", "", 0, nil
	}
	diffOut, diffErr := runGitDiff(ctx, root, "@{upstream}..HEAD")
	if diffErr != nil {
		return "", "", 0, fmt.Errorf("git diff @{upstream}..HEAD: %w", diffErr)
	}
	return diffOut, upstreamRef, parsedCount, nil
}
