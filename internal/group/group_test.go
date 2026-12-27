package group_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
)

func explode() { panic("boom") }

func TestPanic(t *testing.T) {
	t.Parallel()
	g, ctx := group.WithContext(t.Context())
	g.Go(func() error { explode(); return nil })
	g.Go(func() error { <-ctx.Done(); return ctx.Err() }) // the others are told
	p := group.Catch(func() { _ = g.Wait() })
	if p == nil || p.Value != "boom" || !strings.Contains(p.Error(), "group_test.explode") {
		t.Errorf("Wait: %v", p)
	}
	// Through several groups the first stack stays.
	var outer group.Group
	outer.Go(func() error { p.Raise(); return nil })
	if again := group.Catch(func() { _ = outer.Wait() }); again != p {
		t.Errorf("outer Wait: %v", again)
	}
}

func TestPanicValues(t *testing.T) {
	t.Parallel()
	failed := errors.New("failed")
	for value, want := range map[error]any{failed: nil, http.ErrAbortHandler: http.ErrAbortHandler} {
		var g group.Group
		g.Go(func() error { panic(value) })
		func() {
			defer func() {
				got := recover()
				if want != nil && got != want {
					t.Errorf("panic with %v, want the value itself", got)
				}
				if err, ok := got.(error); !ok || !errors.Is(err, value) {
					t.Errorf("panic with %v does not wrap %v", got, value)
				}
			}()
			_ = g.Wait()
		}()
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()
	failed := errors.New("failed")
	g, ctx := group.WithContext(t.Context())
	g.Go(func() error { return failed })
	g.Go(func() error { <-ctx.Done(); return ctx.Err() })
	if err := g.Wait(); !errors.Is(err, failed) || !errors.Is(context.Cause(ctx), failed) {
		t.Error(err, context.Cause(ctx))
	}
	g, ctx = group.WithContext(t.Context())
	g.SetLimit(1)
	var running atomic.Int32
	for range 10 {
		g.Go(func() error {
			if running.Add(1) != 1 {
				t.Error("two at once")
			}
			running.Add(-1)
			return nil
		})
	}
	if err := g.Wait(); err != nil || ctx.Err() == nil {
		t.Error(err, ctx.Err())
	}
}
