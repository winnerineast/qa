package loader

import (
	"context"
	"errors"
	"fmt"
)

// ErrEmptyKey indicates a caller omitted the lookup key.
var ErrEmptyKey = errors.New("key must not be empty")

// LoadRecord validates inputs, honors cancellation, and wraps any lookup error.
func LoadRecord(ctx context.Context, lookup func(context.Context, string) (string, error), key string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("load record %q: %w", key, err)
	}
	if key == "" {
		return "", ErrEmptyKey
	}
	val, err := lookup(ctx, key)
	if err != nil {
		return "", fmt.Errorf("lookup %q: %w", key, err)
	}
	return val, nil
}
