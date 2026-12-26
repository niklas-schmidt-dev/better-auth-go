// Package flight shares the work of concurrent callers.
package flight

import (
	"context"

	"golang.org/x/sync/singleflight"
)

// Do runs f once for all callers with the same key at the same time. It goes on
// with the values of the first context when that caller gives up, and every caller
// waits only as long as its own context lasts. All functions for a key return the
// same type.
func Do[T any](ctx context.Context, g *singleflight.Group, key string, f func(ctx context.Context) (T, error)) (T, error) {
	detached := context.WithoutCancel(ctx)
	done := g.DoChan(key, func() (any, error) { return f(detached) })
	var none T
	select {
	case <-ctx.Done():
		return none, context.Cause(ctx)
	case res := <-done:
		if res.Err != nil {
			return none, res.Err
		}
		return res.Val.(T), nil
	}
}
