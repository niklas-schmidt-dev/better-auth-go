// Package flight shares the work of concurrent callers.
package flight

import (
	"context"

	"golang.org/x/sync/singleflight"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
)

// Do runs f once for all callers with the same key at the same time. It goes on
// with the values of the first context when that caller gives up, and every caller
// waits only as long as its own context lasts. All functions for a key return the
// same type. A panic of f reaches the callers that wait; singleflight alone would
// end the process.
func Do[T any](ctx context.Context, g *singleflight.Group, key string, f func(ctx context.Context) (T, error)) (T, error) {
	detached := context.WithoutCancel(ctx)
	done := g.DoChan(key, func() (v any, err error) {
		if p := group.Catch(func() { v, err = f(detached) }); p != nil {
			return nil, p
		}
		return v, err
	})
	var none T
	select {
	case <-ctx.Done():
		return none, context.Cause(ctx)
	case res := <-done:
		if p, ok := res.Err.(*group.Panic); ok { //nolint:errorlint // only as returned above
			p.Raise()
		}
		if res.Err != nil {
			return none, res.Err
		}
		return res.Val.(T), nil
	}
}
