package flight_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/flight"
)

func TestDo(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var g singleflight.Group
		var calls atomic.Int32
		work := func(ctx context.Context) (int, error) {
			time.Sleep(time.Second)
			return int(calls.Add(1)), ctx.Err()
		}
		first, giveUp := context.WithCancelCause(t.Context())
		gone := errors.New("gone")
		var wg sync.WaitGroup
		wg.Go(func() {
			if n, err := flight.Do(first, &g, "a", work); n != 0 || !errors.Is(err, gone) {
				t.Errorf("a caller that gave up got %d, %v", n, err)
			}
		})
		synctest.Wait()
		for range 3 {
			wg.Go(func() {
				if n, err := flight.Do(t.Context(), &g, "a", work); n != 1 || err != nil {
					t.Errorf("a caller that waited got %d, %v", n, err)
				}
			})
		}
		giveUp(gone)
		wg.Wait()
		if n, err := flight.Do(t.Context(), &g, "a", work); n != 2 || err != nil {
			t.Errorf("a later call got %d, %v", n, err)
		}
		if n, err := flight.Do(t.Context(), &g, "a", func(context.Context) (int, error) { return 5, gone }); n != 0 || !errors.Is(err, gone) {
			t.Errorf("a failure is %d, %v", n, err)
		}
	})
}

// singleflight ends the process for a panic, whatever the callers do.
func TestDoPanics(t *testing.T) {
	t.Parallel()
	var g singleflight.Group
	defer func() {
		if err, _ := recover().(error); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Errorf("got %v", err)
		}
	}()
	_, _ = flight.Do(t.Context(), &g, "a", func(context.Context) (int, error) { panic("boom") })
}
