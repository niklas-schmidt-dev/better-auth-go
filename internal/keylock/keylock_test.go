package keylock

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
)

func TestLock(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var l Lock
		acquire := func(key string) func() {
			release, err := l.Acquire(t.Context(), key)
			if err != nil {
				t.Error(err)
			}
			return release
		}
		var order []int
		first := acquire("a")
		for i := range 3 {
			go func() {
				release := acquire("a")
				defer release()
				order = append(order, i)
			}()
			synctest.Wait()
		}
		if len(order) != 0 {
			t.Fatal("a waiter did not wait")
		}
		acquire("b")() // independent of a

		// A waiter that gives up does not keep the others from the lock.
		ctx, cancel := context.WithCancelCause(t.Context())
		gaveUp := errors.New("gave up")
		cancel(gaveUp)
		if _, err := l.Acquire(ctx, "a"); !errors.Is(err, gaveUp) {
			t.Error(err)
		}
		first()
		synctest.Wait()
		if !slices.Equal(order, []int{0, 1, 2}) {
			t.Errorf("order %v", order)
		}
		if len(l.keys) != 0 {
			t.Errorf("%d keys are left", len(l.keys))
		}
	})
}
