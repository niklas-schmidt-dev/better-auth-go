package sqldbtest

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"runtime"
	"runtime/pprof"
	"sync"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

// Pool is a connection pool for [TestPool].
type Pool struct {
	Opener db.Opener
	// InUse returns the number of connections, or whatever else an operation
	// takes, that were not given back.
	InUse func() int
	// Close closes the pool. The database stays.
	Close func()
}

// SQLPool returns the Pool of an adapter on database/sql.
func SQLPool(pool *sql.DB, o db.Opener) Pool {
	return Pool{Opener: o, InUse: func() int { return pool.Stats().InUse }, Close: func() { _ = pool.Close() }}
}

// TestPool checks that work of every outcome gives back its connections and ends
// its goroutines, and that few connections serve many nested transactions. open
// returns a pool with at most conns connections.
//
// It counts the goroutines of the process, so the caller must not be parallel to
// other tests.
func TestPool(t *testing.T, open func(t *testing.T, conns int) Pool) {
	schema := dbtest.ConnSchema(db.RandomIDs)
	boom := errors.New("boom")
	add := func(ctx context.Context, c *db.Conn, name string) error {
		return c.Insert(ctx, &dbtest.Person{Name: name, Email: Name()})
	}
	// ended waits until fn no longer reports work in progress. Some of it ends a
	// moment after a call returns.
	ended := func(t *testing.T, what string, fn func() int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); fn() > 0; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				var stacks bytes.Buffer
				_ = pprof.Lookup("goroutine").WriteTo(&stacks, 1)
				t.Fatalf("%d %s were left\n%s", fn(), what, &stacks)
			}
		}
	}

	for _, tt := range []struct {
		name  string
		conns int
		run   func(t *testing.T, c *db.Conn)
	}{
		{"nested transactions", 2, func(t *testing.T, c *db.Conn) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			var wg sync.WaitGroup
			for range 16 {
				wg.Go(func() {
					err := c.InTx(ctx, func(ctx context.Context) error {
						if err := add(ctx, c, "nested"); err != nil {
							return err
						}
						if err := db.AfterCommit(ctx, func(ctx context.Context) error {
							_, err := c.Count[dbtest.Person](ctx, db.Eq("name", "nested"))
							return err
						}); err != nil {
							return err
						}
						return c.InTx(ctx, func(ctx context.Context) error {
							if _, err := c.Count[dbtest.Login](ctx); err != nil {
								return err
							}
							return c.InTx(ctx, func(ctx context.Context) error { return add(ctx, c, "nested") })
						})
					})
					if err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			if n, err := c.Count[dbtest.Person](t.Context(), db.Eq("name", "nested")); n != 32 || err != nil {
				t.Errorf("%d rows, %v", n, err)
			}
		}},
		{"failures", 2, func(t *testing.T, c *db.Conn) {
			p := &dbtest.Person{Name: "a", Email: Name()}
			if err := c.Insert(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			// More often than there are connections.
			for range 5 {
				if err := c.InTx(t.Context(), func(ctx context.Context) error { return errors.Join(add(ctx, c, "gone"), boom) }); !errors.Is(err, boom) {
					t.Errorf("error of the function: %v", err)
				}
				if err := c.InTx(t.Context(), func(ctx context.Context) error {
					return c.Insert(ctx, &dbtest.Person{Name: "gone", Email: p.Email})
				}); !errors.Is(err, db.ErrUnique) {
					t.Errorf("violation: %v", err)
				}
				if err := c.Insert(t.Context(), &dbtest.Person{Name: "gone", Email: p.Email}); !errors.Is(err, db.ErrUnique) {
					t.Errorf("violation without a transaction: %v", err)
				}
				func() {
					defer func() {
						if recover() != boom {
							t.Error("the panic was lost")
						}
					}()
					_ = c.InTx(t.Context(), func(ctx context.Context) error {
						if err := add(ctx, c, "gone"); err != nil {
							t.Error(err)
						}
						panic(boom)
					})
				}()
			}
			if n, err := c.Count[dbtest.Person](t.Context(), db.Eq("name", "gone")); n != 0 || err != nil {
				t.Errorf("%d rows were left, %v", n, err)
			}
		}},
		{"cancellation", 2, func(t *testing.T, c *db.Conn) {
			for range 5 {
				ctx, cancel := context.WithCancel(t.Context())
				if err := c.InTx(ctx, func(ctx context.Context) error {
					if err := add(ctx, c, "gone"); err != nil {
						return err
					}
					cancel()
					return add(ctx, c, "gone")
				}); !errors.Is(err, context.Canceled) {
					t.Errorf("before a statement: %v", err)
				}
				ctx, cancel = context.WithCancel(t.Context())
				if err := c.InTx(ctx, func(ctx context.Context) error {
					defer cancel()
					return add(ctx, c, "gone")
				}); !errors.Is(err, context.Canceled) {
					t.Errorf("before the commit: %v", err)
				}
				ctx, cancel = context.WithTimeout(t.Context(), 5*time.Millisecond)
				for ctx.Err() == nil { // interrupts any statement
					_ = c.InTx(ctx, func(ctx context.Context) error {
						for range 50 {
							if _, err := c.Count[dbtest.Person](ctx, db.Contains("name", "x")); err != nil {
								return err
							}
						}
						return errors.Join(add(ctx, c, "gone"), boom)
					})
				}
				cancel()
			}
			if n, err := c.Count[dbtest.Person](t.Context(), db.Eq("name", "gone")); n != 0 || err != nil {
				t.Errorf("%d rows were left, %v", n, err)
			}
		}},
		{"iteration", 2, func(t *testing.T, c *db.Conn) {
			for range 20 {
				if err := add(t.Context(), c, "row"); err != nil {
					t.Fatal(err)
				}
			}
			for range 5 {
				for _, err := range c.All[dbtest.Person](t.Context()) {
					if err != nil {
						t.Error(err)
					}
					break
				}
				ctx, cancel := context.WithCancel(t.Context())
				rows := 0
				for _, err := range c.All[dbtest.Person](ctx) {
					if rows++; err != nil && !errors.Is(err, context.Canceled) {
						t.Error(err)
					}
					cancel()
				}
				if rows == 0 {
					t.Error("no rows")
				}
				cancel()
			}
		}},
		{"no free connection", 1, func(t *testing.T, c *db.Conn) {
			// The inner statement asks for a second connection on purpose.
			err := c.InTx(t.Context(), func(ctx context.Context) error {
				outside, cancel := context.WithTimeout(db.WithoutTx(ctx), 50*time.Millisecond)
				defer cancel()
				if _, err := c.Count[dbtest.Person](outside); err != nil && !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("statement: %v", err)
				}
				if err := c.InTx(outside, func(context.Context) error { return nil }); err != nil && !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("transaction: %v", err)
				}
				return add(ctx, c, "row")
			})
			if n, cerr := c.Count[dbtest.Person](t.Context()); err != nil || cerr != nil || n != 1 {
				t.Errorf("%d rows, %v, %v", n, err, cerr)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := runtime.NumGoroutine()
			pool := open(t, tt.conns)
			d := Open(t, pool.Opener, schema, db.RandomIDs)
			var log bytes.Buffer
			c, err := db.NewConn(d, schema, db.ConnOptions{Logger: slog.New(slog.NewTextHandler(&log, nil))})
			if err != nil {
				t.Fatal(err)
			}
			tt.run(t, c)
			if log.Len() > 0 { // such as a rollback that failed because of a canceled request
				t.Errorf("logged %s", &log)
			}
			ended(t, "connections", pool.InUse)
			if closer, ok := d.(io.Closer); ok {
				if err := closer.Close(); err != nil {
					t.Error(err)
				}
			}
			pool.Close()
			ended(t, "goroutines", func() int { return runtime.NumGoroutine() - before })
		})
	}
}
