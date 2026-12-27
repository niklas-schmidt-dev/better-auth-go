package db_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func TestInTx(t *testing.T) {
	t.Parallel()

	t.Run("nested calls join", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		boom := errors.New("boom")
		err := e.InTx(t.Context(), func(ctx context.Context) error {
			if !db.InTransaction(ctx) {
				t.Error("ctx carries no transaction")
			}
			if err := e.InTx(ctx, func(ctx context.Context) error {
				return e.Insert(ctx, &user{Name: "inner", Email: "inner"})
			}); err != nil {
				return err
			}
			if n, err := e.Count[user](ctx); n != 1 || err != nil {
				t.Errorf("count = %d, %v", n, err)
			}
			return boom // also undoes the inner call
		})
		if !errors.Is(err, boom) {
			t.Errorf("err = %v", err)
		}
		if n := e.driver.begins.Load(); n != 1 {
			t.Errorf("%d transactions, want 1", n)
		}
		if n, _ := e.Count[user](t.Context()); n != 0 {
			t.Errorf("%d rows survived the rollback", n)
		}
	})

	t.Run("a call without the context stays outside", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		outer := t.Context()
		err := e.InTx(outer, func(ctx context.Context) error {
			if err := e.Insert(ctx, &user{Name: "a", Email: "a"}); err != nil {
				return err
			}
			for name, ctx := range map[string]context.Context{"outer": outer, "WithoutTx": db.WithoutTx(ctx)} {
				if n, err := e.Count[user](ctx); n != 0 || err != nil {
					t.Errorf("%s: count = %d, %v", name, n, err)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("concurrent transactions are separate", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		var wg sync.WaitGroup
		for i := range 32 {
			wg.Go(func() {
				name := string(rune('A' + i))
				err := e.InTx(t.Context(), func(ctx context.Context) error {
					if err := e.Insert(ctx, &user{Name: name, Email: name}); err != nil {
						return err
					}
					n, err := e.Count[user](ctx, db.In("name", []string{name}))
					if n != 1 {
						t.Errorf("transaction %s sees %d own rows", name, n)
					}
					return err
				})
				if err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n, _ := e.Count[user](t.Context()); n != 32 {
			t.Errorf("%d rows, want 32", n)
		}
	})

	t.Run("two connections nest", func(t *testing.T) {
		t.Parallel()
		a, b := connect(t, db.SchemaOptions{}, db.ConnOptions{}), connect(t, db.SchemaOptions{}, db.ConnOptions{})
		boom := errors.New("boom")
		err := a.InTx(t.Context(), func(ctx context.Context) error {
			a.Insert(ctx, &user{Name: "a", Email: "a"})
			if err := b.InTx(ctx, func(ctx context.Context) error {
				a.Insert(ctx, &user{Name: "b", Email: "b"}) // still in a's transaction
				return b.Insert(ctx, &user{Name: "a", Email: "a"})
			}); err != nil {
				t.Error(err)
			}
			return boom
		})
		if !errors.Is(err, boom) {
			t.Error(err)
		}
		na, _ := a.Count[user](t.Context())
		nb, _ := b.Count[user](t.Context())
		if na != 0 || nb != 1 {
			t.Errorf("rows = %d and %d, want 0 and 1", na, nb)
		}
	})

	t.Run("panic rolls back", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		func() {
			defer func() {
				if recover() != "boom" {
					t.Error("panic was swallowed")
				}
			}()
			e.InTx(t.Context(), func(ctx context.Context) error {
				e.Insert(ctx, &user{Name: "a", Email: "a"})
				panic("boom")
			})
		}()
		if n, _ := e.Count[user](t.Context()); n != 0 {
			t.Errorf("%d rows survived", n)
		}
	})

	t.Run("canceled before the commit", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		ctx, cancel := context.WithCancel(t.Context())
		err := e.InTx(ctx, func(ctx context.Context) error {
			defer cancel()
			return e.Insert(ctx, &user{Name: "a", Email: "a"})
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v", err)
		}
		if n, _ := e.Count[user](t.Context()); n != 0 {
			t.Errorf("%d rows survived", n)
		}
	})

	t.Run("a finished transaction is not usable", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		var old context.Context
		if err := e.InTx(t.Context(), func(ctx context.Context) error { old = ctx; return nil }); err != nil {
			t.Fatal(err)
		}
		_, err := e.Count[user](old)
		for name, err := range map[string]error{
			"Count":       err,
			"Insert":      e.Insert(old, &user{Name: "a", Email: "a"}),
			"InTx":        e.InTx(old, func(context.Context) error { t.Error("ran"); return nil }),
			"AfterCommit": db.AfterCommit(old, func(context.Context) error { t.Error("ran"); return nil }),
		} {
			if !errors.Is(err, db.ErrTxDone) {
				t.Errorf("%s: %v, want ErrTxDone", name, err)
			}
		}
		if err := e.Insert(db.WithoutTx(old), &user{Name: "a", Email: "a"}); err != nil {
			t.Errorf("WithoutTx: %v", err)
		}
	})

	t.Run("gives up after a bounded number of conflicts", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
			attempts := 0
			err := e.InTx(t.Context(), func(context.Context) error { attempts++; return db.ErrTxConflict })
			if !errors.Is(err, db.ErrTxConflict) || attempts < 5 || attempts > 50 {
				t.Errorf("%d attempts, %v", attempts, err)
			}
		})
	})

	t.Run("a cancel ends the retries", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		ctx, cancel := context.WithCancel(t.Context())
		attempts := 0
		err := e.InTx(ctx, func(context.Context) error { attempts++; cancel(); return db.ErrTxConflict })
		if !errors.Is(err, context.Canceled) || attempts != 1 {
			t.Errorf("%d attempts, %v", attempts, err)
		}
	})
}

func TestAfterCommit(t *testing.T) {
	t.Parallel()
	type ctxKey struct{}
	record := func(events *[]string, name string, err error) func(context.Context) error {
		return func(context.Context) error { *events = append(*events, name); return err }
	}
	first, second := errors.New("first"), errors.New("second")

	t.Run("runs immediately outside a transaction", func(t *testing.T) {
		t.Parallel()
		var events []string
		err := db.AfterCommit(t.Context(), record(&events, "hook", first))
		if !errors.Is(err, first) || !slices.Equal(events, []string{"hook"}) {
			t.Errorf("%v, %v", events, err)
		}
	})

	t.Run("waits for the outer commit", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		var events []string
		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "request"))
		defer cancel()
		err := e.InTx(ctx, func(ctx context.Context) error {
			if err := e.InTx(ctx, func(ctx context.Context) error {
				return db.AfterCommit(ctx, func(ctx context.Context) error {
					cancel()
					if ctx.Value(ctxKey{}) != "request" || ctx.Err() != nil || db.InTransaction(ctx) {
						t.Errorf("hook context: value %v, err %v, in transaction %t", ctx.Value(ctxKey{}), ctx.Err(), db.InTransaction(ctx))
					}
					n, err := e.Count[user](ctx)
					if n != 1 {
						t.Errorf("hook sees %d rows", n)
					}
					events = append(events, "hook")
					return err
				})
			}); err != nil {
				return err
			}
			events = append(events, "work")
			return e.Insert(ctx, &user{Name: "a", Email: "a"})
		})
		if err != nil || !slices.Equal(events, []string{"work", "hook"}) {
			t.Errorf("%v, %v", events, err)
		}
	})

	t.Run("is dropped by a rollback", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		var events []string
		err := e.InTx(t.Context(), func(ctx context.Context) error {
			db.AfterCommit(ctx, record(&events, "hook", nil))
			db.AfterCommitAlways(ctx, record(&events, "always", nil))
			return first
		})
		if !errors.Is(err, first) || events != nil {
			t.Errorf("%v, %v", events, err)
		}
	})

	t.Run("runs for the attempt that commits", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		attempt := 0
		var ran []int
		err := e.InTx(t.Context(), func(ctx context.Context) error {
			attempt++
			n := attempt
			db.AfterCommit(ctx, func(context.Context) error { ran = append(ran, n); return nil })
			if n == 1 {
				return db.ErrTxConflict
			}
			return nil
		})
		if err != nil || !slices.Equal(ran, []int{2}) {
			t.Errorf("hooks of attempts %v ran, %v", ran, err)
		}
	})

	t.Run("a failure skips later hooks except independent ones", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		var events []string
		err := e.InTx(t.Context(), func(ctx context.Context) error {
			db.AfterCommit(ctx, record(&events, "first", first))
			db.AfterCommit(ctx, record(&events, "skipped", nil))
			db.AfterCommitAlways(ctx, record(&events, "always", second))
			return e.Insert(ctx, &user{Name: "a", Email: "a"})
		})
		if after, ok := errors.AsType[*db.AfterCommitError](err); !ok || after.Err != first {
			t.Errorf("err = %v", err)
		}
		if !slices.Equal(events, []string{"first", "always"}) {
			t.Errorf("events = %v", events)
		}
		if log := e.log.String(); !strings.Contains(log, "second") || strings.Contains(log, "error=first") {
			t.Errorf("log = %s", log)
		}
		if n, _ := e.Count[user](t.Context()); n != 1 {
			t.Error("the work was not committed")
		}
	})

	t.Run("a failing independent hook does not skip later ones", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		var events []string
		err := e.InTx(t.Context(), func(ctx context.Context) error {
			db.AfterCommitAlways(ctx, record(&events, "always", first))
			return db.AfterCommit(ctx, record(&events, "later", nil))
		})
		if !errors.Is(err, first) || !slices.Equal(events, []string{"always", "later"}) {
			t.Errorf("%v, %v", events, err)
		}
	})

	t.Run("OnAfterCommitError gets every failure", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		var events []string
		var reported []error
		err := e.InTx(t.Context(), func(ctx context.Context) error {
			db.AfterCommit(ctx, record(&events, "1", first))
			return db.AfterCommit(ctx, record(&events, "2", second))
		}, db.OnAfterCommitError(func(err error) { reported = append(reported, err) }))
		if err != nil || !slices.Equal(events, []string{"1", "2"}) || !slices.Equal(reported, []error{first, second}) {
			t.Errorf("%v, %v, %v", events, reported, err)
		}
	})

	t.Run("without transactions", func(t *testing.T) {
		t.Parallel()
		later := errors.New("later step failed")
		for _, report := range []bool{false, true} {
			e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
			e.driver.begin = noTransactions
			var events []string
			var opts []db.TxOption
			var reported error
			if report {
				opts = append(opts, db.OnAfterCommitError(func(err error) { reported = err }))
			}
			err := e.InTx(t.Context(), func(ctx context.Context) error {
				if err := e.Insert(ctx, &user{Name: "kept", Email: "kept"}); err != nil {
					return err
				}
				db.AfterCommit(ctx, record(&events, "failing", first))
				db.AfterCommit(ctx, record(&events, "later", nil))
				if events != nil {
					t.Error("hooks ran before the work ended")
				}
				return later
			}, opts...)
			// The row stays, so the hooks for it have to run.
			if err != later || !slices.Equal(events, []string{"failing", "later"}) {
				t.Errorf("%v, %v", events, err)
			}
			if n, _ := e.Count[user](t.Context()); n != 1 {
				t.Errorf("%d rows", n)
			}
			if logged := strings.Contains(e.log.String(), "could not roll back"); logged == report || (reported == first) != report {
				t.Errorf("report %t: logged %t, reported %v", report, logged, reported)
			}
		}
	})
}

// TestTxStatementsDoNotOverlap shares a transaction between goroutines.
func TestTxStatementsDoNotOverlap(t *testing.T) {
	t.Parallel()
	e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
	busy := make(chan struct{}, 1)
	e.driver.begin = func(ctx context.Context) (db.Tx, error) {
		tx, err := e.driver.Driver.Begin(ctx)
		return exclusiveTx{tx, busy, t}, err
	}
	err := e.InTx(t.Context(), func(ctx context.Context) error {
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				if _, err := e.Find[user](ctx); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

type exclusiveTx struct {
	db.Tx
	busy chan struct{}
	t    *testing.T
}

func (x exclusiveTx) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	select {
	case x.busy <- struct{}{}:
	default:
		x.t.Error("two statements at the same time")
	}
	time.Sleep(time.Millisecond)
	rows, err := x.Tx.Select(ctx, q)
	return exclusiveRows{rows, x.busy}, err
}

type exclusiveRows struct {
	db.Rows
	busy chan struct{}
}

func (r exclusiveRows) Close() error {
	<-r.busy
	return r.Rows.Close()
}

// TestPanicInStatement has functions that panic while a statement of a transaction
// runs. The transaction has to end, or the store stays locked.
func TestPanicInStatement(t *testing.T) {
	t.Parallel()
	byName, on := db.Eq("name", "a"), db.On{Left: "userId", Right: "id"}
	statements := map[string]func(ctx context.Context, e *env) error{
		"First":     func(ctx context.Context, e *env) error { _, err := e.First[user](ctx, byName); return err },
		"FirstJoin": func(ctx context.Context, e *env) error { _, _, err := e.FirstJoin[session, user](ctx, on); return err },
		"FindJoin":  func(ctx context.Context, e *env) error { _, _, err := e.FindJoin[session, user](ctx, on); return err },
		"Find":      func(ctx context.Context, e *env) error { _, err := e.Find[user](ctx); return err },
		"All": func(ctx context.Context, e *env) error {
			for _, err := range e.All[user](ctx) {
				return err
			}
			return nil
		},
		"Count":  func(ctx context.Context, e *env) error { _, err := e.Count[user](ctx); return err },
		"Insert": func(ctx context.Context, e *env) error { return e.Insert(ctx, &user{Name: "b", Email: "b"}) },
		"Update": func(ctx context.Context, e *env) error {
			_, err := e.Update[user](ctx, db.Patch{"name": "c"}, byName)
			return err
		},
		"UpdateAll": func(ctx context.Context, e *env) error {
			_, err := e.UpdateAll[user](ctx, db.Patch{"name": "c"}, byName)
			return err
		},
		"Delete": func(ctx context.Context, e *env) error {
			_, err := e.Delete[session](ctx, db.Eq("token", "t"))
			return err
		},
		"Take": func(ctx context.Context, e *env) error { _, err := e.Take[user](ctx, byName); return err },
	}
	for _, place := range []string{"decode", "trace", "driver"} {
		for name, run := range statements {
			if place == "decode" && slices.Contains([]string{"Count", "UpdateAll", "Delete"}, name) {
				continue // they read no rows
			}
			t.Run(place+"/"+name, func(t *testing.T) {
				t.Parallel()
				var armed atomic.Bool
				boom := func(at string) {
					if at == place && armed.Load() {
						panic("boom")
					}
				}
				var open atomic.Int32
				e := connect(t, db.SchemaOptions{
					Tables: map[string]db.TableOptions{"user": {Extra: []*db.Column{{
						Name: "plan", Kind: db.KindString, Nullable: true, Decode: func(v any) (any, error) { boom("decode"); return v, nil },
					}}}},
				}, db.ConnOptions{Trace: func(ctx context.Context, op db.Operation) (context.Context, func(error)) {
					boom("trace")
					open.Add(1)
					return ctx, func(error) { open.Add(-1) }
				}})
				u := e.addUser(t, "a")
				if err := e.Insert(t.Context(), &session{Token: "t", UserID: u.ID, ExpiresAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
				e.driver.begin = func(ctx context.Context) (db.Tx, error) {
					tx, err := e.driver.Driver.Begin(ctx)
					return panickingTx{tx, func() { boom("driver") }}, err
				}
				done := make(chan any)
				go func() {
					defer func() { done <- recover() }()
					_ = e.InTx(t.Context(), func(ctx context.Context) error {
						if err := e.Insert(ctx, &user{Name: "lost", Email: "lost"}); err != nil {
							t.Error(err)
						}
						armed.Store(true)
						err := run(ctx, e)
						t.Errorf("no panic, but %v", err)
						return nil
					})
				}()
				select {
				case v := <-done:
					if v != "boom" {
						t.Errorf("recovered %v", v)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("the transaction does not end")
				}
				armed.Store(false)
				if n, err := e.Count[user](t.Context()); n != 1 || err != nil {
					t.Errorf("%d rows, %v", n, err)
				}
				if n := open.Load(); n != 0 {
					t.Errorf("%d statements were not finished", n)
				}
			})
		}
	}
}

// panickingTx calls a function before every statement.
type panickingTx struct {
	db.Tx
	before func()
}

func (x panickingTx) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	x.before()
	return x.Tx.Select(ctx, q)
}

func (x panickingTx) Count(ctx context.Context, table *db.Table, where []db.Cond) (int64, error) {
	x.before()
	return x.Tx.Count(ctx, table, where)
}

func (x panickingTx) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	x.before()
	return x.Tx.Insert(ctx, q)
}

func (x panickingTx) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	x.before()
	return x.Tx.Update(ctx, q)
}

func (x panickingTx) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	x.before()
	return x.Tx.Delete(ctx, q)
}

func TestCanRollBack(t *testing.T) {
	t.Parallel()
	if db.CanRollBack(t.Context()) {
		t.Error("outside a transaction")
	}
	for _, transactions := range []bool{true, false} {
		e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
		if !transactions {
			e.driver.begin = noTransactions
		}
		err := e.InTx(t.Context(), func(ctx context.Context) error {
			if db.CanRollBack(ctx) != transactions || !db.InTransaction(ctx) || db.CanRollBack(db.WithoutTx(ctx)) {
				t.Errorf("transactions %v: can roll back %v", transactions, db.CanRollBack(ctx))
			}
			return nil
		})
		if err != nil {
			t.Error(err)
		}
	}
}
