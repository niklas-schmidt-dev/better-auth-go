package betterauth

import (
	"context"
	"sync"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// now returns the current time in the precision of stored times.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// logged makes a write that follows a committed one report to the log, since
// the operation itself has succeeded.
func (a *Auth) logged(what string, f func(ctx context.Context) error) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		if err := f(ctx); err != nil {
			a.log.ErrorContext(ctx, "failed to "+what, "error", err)
		}
		return nil
	}
}

// keyedLock serializes work per key within this process. Secondary storage has
// no transactions, so a read followed by a write needs it.
type keyedLock struct {
	mu      sync.Mutex
	holders map[string]*lockHolder
}

type lockHolder struct {
	token chan struct{} // holds an element while locked
	users int
}

// lock waits for the key and returns the function that releases it.
func (l *keyedLock) lock(ctx context.Context, key string) (unlock func(), err error) {
	l.mu.Lock()
	h := l.holders[key]
	if h == nil {
		if l.holders == nil {
			l.holders = map[string]*lockHolder{}
		}
		h = &lockHolder{token: make(chan struct{}, 1)}
		l.holders[key] = h
	}
	h.users++
	l.mu.Unlock()

	leave := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if h.users--; h.users == 0 {
			delete(l.holders, key)
		}
	}
	select {
	case h.token <- struct{}{}:
		return func() { <-h.token; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, context.Cause(ctx)
	}
}

// secondsUntil returns the time to t in whole seconds, the unit in which
// secondary storage expires entries.
func secondsUntil(t, now time.Time) time.Duration {
	return max(t.Sub(now), 0).Truncate(time.Second)
}

// extraColumns returns the columns of t that have no field in T.
func extraColumns[T db.Model](t *db.Table) []*db.Column {
	if t == nil {
		return nil
	}
	fields := db.TableOf[T]()
	var out []*db.Column
	for _, c := range t.Columns {
		if fields.Column(c.Name) == nil {
			out = append(out, c)
		}
	}
	return out
}
