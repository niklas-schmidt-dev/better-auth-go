package db_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// lookup is one scripted answer of a scriptedChecker.
type lookup struct {
	findings []db.SchemaFinding
	err      error
	gate     chan struct{} // the lookup waits for it
}

type scriptedChecker struct {
	db.Driver
	script []lookup
	calls  int
}

func (c *scriptedChecker) CheckSchema(ctx context.Context) ([]db.SchemaFinding, error) {
	l := c.script[c.calls]
	c.calls++
	if l.gate != nil {
		<-l.gate
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return l.findings, l.err
}

func TestSchemaCheck(t *testing.T) {
	t.Parallel()
	drift := []db.SchemaFinding{{Problem: db.UnexpectedRequiredColumn, Table: "account", Column: "issuer"}}
	unreachable := errors.New("ECONNREFUSED")
	run := func(name string, script []lookup, wantCalls int, test func(t *testing.T, c *db.SchemaCheck, s *scriptedChecker)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := &scriptedChecker{script: script}
				test(t, db.NewSchemaCheck(s), s)
				synctest.Wait()
				if s.calls != wantCalls {
					t.Errorf("%d lookups, want %d", s.calls, wantCalls)
				}
			})
		})
	}
	mismatch := func(t *testing.T, err error) *db.SchemaMismatchError {
		t.Helper()
		m, ok := errors.AsType[*db.SchemaMismatchError](err)
		if !ok || len(m.Findings) != 1 || m.Findings[0] != drift[0] {
			t.Errorf("err = %v, want a mismatch", err)
		}
		return m
	}

	run("a clean result is kept", []lookup{{}}, 1, func(t *testing.T, c *db.SchemaCheck, _ *scriptedChecker) {
		for range 3 {
			if err := c.Check(t.Context()); err != nil {
				t.Error(err)
			}
		}
	})
	run("a mismatch is kept", []lookup{{findings: drift}}, 1, func(t *testing.T, c *db.SchemaCheck, _ *scriptedChecker) {
		if first, second := mismatch(t, c.Check(t.Context())), mismatch(t, c.Check(t.Context())); first != second {
			t.Error("the second call returned another error")
		}
	})
	run("a failed lookup is not kept", []lookup{{err: unreachable}, {}}, 2, func(t *testing.T, c *db.SchemaCheck, _ *scriptedChecker) {
		if err := c.Check(t.Context()); err != unreachable {
			t.Errorf("err = %v", err)
		}
		if err := c.Check(t.Context()); err != nil {
			t.Error(err)
		}
	})
	run("concurrent callers share a lookup", []lookup{{findings: drift}}, 1, func(t *testing.T, c *db.SchemaCheck, s *scriptedChecker) {
		gate := make(chan struct{})
		s.script[0].gate = gate
		errs := make(chan error, 5)
		for range 5 {
			go func() { errs <- c.Check(t.Context()) }()
		}
		synctest.Wait()
		close(gate)
		for range 5 {
			mismatch(t, <-errs)
		}
	})
	run("a caller that gives up does not end the lookup", []lookup{{}}, 1, func(t *testing.T, c *db.SchemaCheck, s *scriptedChecker) {
		gate := make(chan struct{})
		s.script[0].gate = gate
		ctx, cancel := context.WithCancel(t.Context())
		first, second := make(chan error, 1), make(chan error, 1)
		go func() { first <- c.Check(ctx) }()
		synctest.Wait()
		go func() { second <- c.Check(t.Context()) }()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled caller got %v", err)
		}
		close(gate)
		if err := <-second; err != nil {
			t.Errorf("other caller got %v", err)
		}
	})
	run("Invalidate asks again", []lookup{{findings: drift}, {}}, 2, func(t *testing.T, c *db.SchemaCheck, _ *scriptedChecker) {
		mismatch(t, c.Check(t.Context()))
		c.Invalidate()
		if err := c.Check(t.Context()); err != nil {
			t.Error(err)
		}
	})
	// A lookup that started before a migration says nothing about the result.
	for name, tt := range map[string]struct {
		old, new []db.SchemaFinding
	}{"old clean": {nil, drift}, "old mismatch": {drift, nil}, "both clean": {nil, nil}} {
		run("Invalidate during a lookup, "+name, []lookup{{findings: tt.old}, {findings: tt.new}}, 2, func(t *testing.T, c *db.SchemaCheck, s *scriptedChecker) {
			gate := make(chan struct{})
			s.script[0].gate = gate
			older := make(chan error, 1)
			go func() { older <- c.Check(t.Context()) }()
			synctest.Wait()
			c.Invalidate()
			verdict := func(err error) {
				t.Helper()
				if tt.new != nil {
					mismatch(t, err)
				} else if err != nil {
					t.Error(err)
				}
			}
			verdict(c.Check(t.Context()))
			close(gate)
			verdict(<-older)
			verdict(c.Check(t.Context()))
		})
	}
}
