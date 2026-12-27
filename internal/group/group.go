// Package group runs parts of a request at the same time without letting a panic
// of one of them end the process. net/http recovers only the goroutine of a
// request, and callbacks of an application may run in any part.
package group

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"sync/atomic"

	"golang.org/x/sync/errgroup"
)

// Panic is a panic of another goroutine with the stack it had there.
type Panic struct {
	Value any
	Stack []byte
}

func (p *Panic) Error() string { return fmt.Sprintf("panic: %v\n\n%s", p.Value, p.Stack) }

// Unwrap returns the value if it is an error.
func (p *Panic) Unwrap() error {
	err, _ := p.Value.(error)
	return err
}

// Raise panics with p in this goroutine. It does nothing if p is nil.
func (p *Panic) Raise() {
	switch {
	case p == nil:
	case p.Value == http.ErrAbortHandler: //nolint:errorlint // net/http compares it like this
		panic(p.Value)
	default:
		panic(p)
	}
}

// Catch runs f and returns its panic, or nil.
func Catch(f func()) (p *Panic) {
	defer func() {
		if v := recover(); v != nil {
			var ok bool
			if p, ok = v.(*Panic); !ok { // keep the innermost stack
				p = &Panic{Value: v, Stack: debug.Stack()}
			}
		}
	}()
	f()
	return nil
}

var errPanic = errors.New("group: a function has panicked")

// Group is an [errgroup.Group] whose Wait panics if one of the functions did. The
// zero value has no limit and cancels nothing.
type Group struct {
	group  errgroup.Group
	cancel context.CancelCauseFunc
	first  atomic.Pointer[Panic]
}

// WithContext returns a Group and a context that ends when a function fails or
// Wait returns.
func WithContext(ctx context.Context) (*Group, context.Context) {
	ctx, cancel := context.WithCancelCause(ctx)
	return &Group{cancel: cancel}, ctx
}

// SetLimit bounds how many functions run at once. It has to be called first.
func (g *Group) SetLimit(n int) { g.group.SetLimit(n) }

// Go runs f in a goroutine, as soon as the limit admits it.
func (g *Group) Go(f func() error) {
	g.group.Go(func() (err error) {
		if p := Catch(func() { err = f() }); p != nil {
			g.first.CompareAndSwap(nil, p)
			err = errPanic
		}
		if err != nil && g.cancel != nil {
			g.cancel(err)
		}
		return err
	})
}

// Wait waits for all functions and returns the first error.
func (g *Group) Wait() error {
	err := g.group.Wait()
	if g.cancel != nil {
		g.cancel(err)
	}
	g.first.Load().Raise()
	return err
}
