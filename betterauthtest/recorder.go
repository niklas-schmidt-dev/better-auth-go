package betterauthtest

import (
	"context"
	"slices"
	"sync"
	"testing"
)

// Recorder keeps what a callback receives, such as mails. The zero value is
// ready to use and safe for concurrent use.
//
//	var mails betterauthtest.Recorder[betterauth.VerificationMail]
//	srv := betterauthtest.New(t, func(c *betterauth.Config) {
//		c.EmailVerification.Send = mails.Record
//	})
//	...
//	browser.Open(t, mails.Last(t).URL)
type Recorder[T any] struct {
	mu    sync.Mutex
	items []T
	err   error
}

// Record stores v. Its method value fits callbacks with one argument.
func (r *Recorder[T]) Record(_ context.Context, v T) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items = append(r.items, v)
	return r.err
}

// Fail makes later calls of Record return err after storing the value.
func (r *Recorder[T]) Fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

// All returns the values so far, oldest first.
func (r *Recorder[T]) All() []T {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.items)
}

// Len returns the number of values.
func (r *Recorder[T]) Len() int { return len(r.All()) }

// Last returns the newest value and fails the test if there is none.
func (r *Recorder[T]) Last(tb testing.TB) T {
	tb.Helper()
	all := r.All()
	if len(all) == 0 {
		tb.Fatalf("no %T was recorded", *new(T))
	}
	return all[len(all)-1]
}

// Reset forgets all values and the error of Fail.
func (r *Recorder[T]) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.items, r.err = nil, nil
}
