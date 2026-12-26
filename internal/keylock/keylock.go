// Package keylock serializes work per key within one process.
package keylock

import (
	"context"
	"sync"
)

// Lock is a mutex per key. The zero value is ready to use. Keys take no memory
// while nobody holds or waits for them.
type Lock struct {
	mu   sync.Mutex
	keys map[string]*entry
}

type entry struct {
	token chan struct{} // holds an element while locked
	users int           // holder and waiters
}

// Acquire waits for the key and returns the function that releases it.
func (l *Lock) Acquire(ctx context.Context, key string) (release func(), err error) {
	l.mu.Lock()
	e := l.keys[key]
	if e == nil {
		if l.keys == nil {
			l.keys = map[string]*entry{}
		}
		e = &entry{token: make(chan struct{}, 1)}
		l.keys[key] = e
	}
	e.users++
	l.mu.Unlock()

	leave := func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if e.users--; e.users == 0 {
			delete(l.keys, key)
		}
	}
	select {
	case e.token <- struct{}{}:
		return func() { <-e.token; leave() }, nil
	case <-ctx.Done():
		leave()
		return nil, context.Cause(ctx)
	}
}
