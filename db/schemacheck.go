package db

import (
	"context"
	"sync"
)

// SchemaCheck remembers whether the database can hold the configured models,
// so that the comparison runs once and not per request. It is safe for
// concurrent use.
type SchemaCheck struct {
	checker SchemaChecker

	mu      sync.Mutex
	verdict error
	known   bool
	pending *schemaLookup
}

type schemaLookup struct {
	done chan struct{}
	err  error // a failure to compare; the verdict is in SchemaCheck
	// stale is set when Invalidate ran during the lookup.
	stale bool
}

// NewSchemaCheck returns a check that has not run yet.
func NewSchemaCheck(checker SchemaChecker) *SchemaCheck { return &SchemaCheck{checker: checker} }

// Check returns nil if the database fits and a [*SchemaMismatchError] if it
// does not. Both verdicts are kept until [SchemaCheck.Invalidate]. A failure to
// reach the database is returned but not kept.
//
// Concurrent callers share one comparison, which goes on when the caller that
// started it gives up.
func (c *SchemaCheck) Check(ctx context.Context) error {
	for {
		c.mu.Lock()
		if c.known {
			defer c.mu.Unlock()
			return c.verdict
		}
		l := c.pending
		if l == nil {
			l = &schemaLookup{done: make(chan struct{})}
			c.pending = l
			go c.run(context.WithoutCancel(ctx), l)
		}
		c.mu.Unlock()

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-l.done:
		}
		if !l.stale && l.err != nil {
			return l.err
		}
	}
}

// Known returns the verdict if a comparison has finished, without waiting for
// one.
func (c *SchemaCheck) Known() (verdict error, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.verdict, c.known
}

func (c *SchemaCheck) run(ctx context.Context, l *schemaLookup) {
	findings, err := c.checker.CheckSchema(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == l {
		c.pending = nil
	}
	l.err = err
	if err == nil && !l.stale {
		c.known, c.verdict = true, nil
		if len(findings) > 0 {
			c.verdict = &SchemaMismatchError{Findings: findings}
		}
	}
	close(l.done)
}

// Invalidate forgets the verdict, after a migration for example. Callers that
// wait for a running comparison get the result of a new one.
func (c *SchemaCheck) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.known, c.verdict = false, nil
	if c.pending != nil {
		c.pending.stale = true
		c.pending = nil
	}
}
