package db

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"
)

// maxTxAttempts bounds how often InTx runs work that a driver aborts with
// ErrTxConflict.
const maxTxAttempts = 20

type txKey struct{}

// txState is a running transaction. tx is nil when the driver has none and the
// work runs directly.
type txState struct {
	conn  *Conn
	tx    Tx
	outer *txState

	stmt sync.Mutex // held during a statement
	done bool       // guarded by stmt

	mu     sync.Mutex
	hooks  []hook
	closed bool // hooks have been collected
}

type hook struct {
	run         func(context.Context) error
	independent bool
}

func currentTx(ctx context.Context) *txState {
	s, _ := ctx.Value(txKey{}).(*txState)
	return s
}

// txFrom returns the transaction on c that ctx carries.
func (c *Conn) txFrom(ctx context.Context) *txState {
	s := currentTx(ctx)
	for s != nil && s.conn != c {
		s = s.outer
	}
	return s
}

// WithoutTx returns a context that does not join the transaction of ctx. Work
// that outlives a transaction, such as a background job, needs it.
func WithoutTx(ctx context.Context) context.Context {
	if currentTx(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, txKey{}, (*txState)(nil))
}

// InTransaction reports whether ctx carries a transaction, so whether
// [AfterCommit] defers.
func InTransaction(ctx context.Context) bool { return currentTx(ctx) != nil }

// CanRollBack reports whether an error undoes the work done with ctx. It is false
// outside a transaction, and inside [Conn.InTx] on a driver without them.
func CanRollBack(ctx context.Context) bool { s := currentTx(ctx); return s != nil && s.tx != nil }

// TxOption configures [Conn.InTx].
type TxOption func(*txOptions)

type txOptions struct {
	hookError func(error)
}

// OnAfterCommitError hands failures of [AfterCommit] functions to report
// instead of returning them from InTx. Every function runs then.
func OnAfterCommitError(report func(error)) TxOption {
	return func(o *txOptions) { o.hookError = report }
}

// AfterCommitError is returned by InTx when the work is committed and a
// function queued with [AfterCommit] failed.
type AfterCommitError struct{ Err error }

func (e *AfterCommitError) Error() string { return "db: after commit: " + e.Err.Error() }

func (e *AfterCommitError) Unwrap() error { return e.Err }

// InTx runs fn in a transaction and commits when it returns nil. The context
// handed to fn carries the transaction; shadow the outer one so that it cannot
// be used by accident:
//
//	err := conn.InTx(ctx, func(ctx context.Context) error {
//		return conn.Insert(ctx, &user)
//	})
//
// A call inside a transaction joins it: fn runs directly, opts are ignored, and
// only the outer call commits or rolls back.
//
// fn may run more than once, because a driver can report [ErrTxConflict].
// Effects outside the database belong in [AfterCommit].
//
// On a driver without transactions every statement takes effect immediately,
// and an error of fn undoes nothing. Functions queued with AfterCommit then run
// also after an error, whose own failures are logged.
func (c *Conn) InTx(ctx context.Context, fn func(ctx context.Context) error, opts ...TxOption) error {
	if s := c.txFrom(ctx); s != nil {
		s.stmt.Lock()
		done := s.done
		s.stmt.Unlock()
		if done {
			return ErrTxDone
		}
		return fn(ctx)
	}
	var o txOptions
	for _, opt := range opts {
		opt(&o)
	}
	for attempt := 1; ; attempt++ {
		s, err := c.runTx(ctx, fn)
		if err == nil {
			return c.runHooks(ctx, s.hooks, o, false)
		}
		if s != nil && s.tx == nil {
			c.runHooks(ctx, s.hooks, o, true)
			return err
		}
		if !errors.Is(err, ErrTxConflict) || attempt == maxTxAttempts {
			return err
		}
		if !sleep(ctx, attempt) {
			return errors.Join(ctx.Err(), err)
		}
	}
}

// runTx is one attempt. The state is nil if no transaction was started.
func (c *Conn) runTx(ctx context.Context, fn func(ctx context.Context) error) (*txState, error) {
	tx, err := c.driver.Begin(ctx)
	if errors.Is(err, ErrNoTransactions) {
		tx, err = nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := &txState{conn: c, tx: tx, outer: currentTx(ctx)}
	finished := false
	// A panic in fn must not leave the transaction open.
	defer func() {
		if !finished {
			s.end(ctx, false)
		}
	}()
	err = fn(context.WithValue(ctx, txKey{}, s))
	finished = true
	if err != nil {
		if rerr := s.end(ctx, false); rerr != nil {
			c.log.ErrorContext(ctx, "failed to roll back a transaction", "error", rerr)
		}
		return s, err
	}
	return s, s.end(ctx, true)
}

// end waits for a running statement and closes the transaction.
func (s *txState) end(ctx context.Context, commit bool) error {
	s.stmt.Lock()
	defer s.stmt.Unlock()
	s.done = true
	s.takeHooks()
	if s.tx == nil {
		return nil
	}
	if commit {
		err := s.tx.Commit(ctx)
		if err == nil {
			return nil
		}
		s.rollback(ctx)
		return err
	}
	return s.rollback(ctx)
}

// rollback also works when ctx is canceled, which is a common reason for it.
func (s *txState) rollback(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return s.tx.Rollback(ctx)
}

func sleep(ctx context.Context, attempt int) bool {
	limit := min(time.Millisecond<<attempt, 100*time.Millisecond)
	timer := time.NewTimer(rand.N(limit))
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// AfterCommit runs fn once the transaction of ctx has committed, and drops it
// when the transaction rolls back. Functions run in order, with a context that
// is outside the transaction and not canceled with the request.
//
// When one fails, the later ones are skipped and [Conn.InTx] returns an
// [AfterCommitError]; see [AfterCommitAlways] and [OnAfterCommitError].
//
// Outside a transaction fn runs right away and its error is returned.
// Otherwise the result is nil, or [ErrTxDone] if the transaction has ended.
func AfterCommit(ctx context.Context, fn func(ctx context.Context) error) error {
	return enqueue(ctx, hook{run: fn})
}

// AfterCommitAlways is AfterCommit for a function that also runs when an
// earlier one failed. It fits work that handles its own errors.
func AfterCommitAlways(ctx context.Context, fn func(ctx context.Context) error) error {
	return enqueue(ctx, hook{run: fn, independent: true})
}

func enqueue(ctx context.Context, h hook) error {
	s := currentTx(ctx)
	if s == nil {
		return h.run(ctx)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrTxDone
	}
	s.hooks = append(s.hooks, h)
	return nil
}

func (s *txState) takeHooks() []hook {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return s.hooks
}

// runHooks runs the functions queued during a transaction. failed means that
// the work returned an error it could not undo, which is what InTx reports.
func (c *Conn) runHooks(ctx context.Context, hooks []hook, o txOptions, failed bool) error {
	if len(hooks) == 0 {
		return nil
	}
	hookCtx := context.WithoutCancel(ctx)
	var first error
	skip := false
	for _, h := range hooks {
		if skip && !h.independent {
			continue
		}
		err := h.run(hookCtx)
		switch {
		case err == nil:
		case o.hookError != nil:
			o.hookError(err)
		case failed:
			c.log.ErrorContext(ctx, "failed to run an after-commit function for work that could not roll back", "error", err)
		default:
			skip = skip || !h.independent
			if first == nil {
				first = err
			} else {
				c.log.ErrorContext(ctx, "failed to run an after-commit function", "error", err)
			}
		}
	}
	if first != nil {
		return &AfterCommitError{first}
	}
	return nil
}
