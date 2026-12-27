package sqldb

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

var (
	errUnique   = errors.New("duplicate key: secret@example.com")
	errConflict = errors.New("deadlock")
	errBusy     = errors.New("locked")
	errOther    = errors.New("syntax error")
)

func classify(err error) Class {
	switch {
	case errors.Is(err, errUnique):
		return Unique
	case errors.Is(err, errConflict):
		return Conflict
	case errors.Is(err, errBusy):
		return Busy
	}
	return Permanent
}

// scripted fails with one error after another and then succeeds.
type scripted struct {
	errs  []error
	calls int
}

func (s *scripted) next() error {
	s.calls++
	if len(s.errs) == 0 {
		return nil
	}
	err := s.errs[0]
	if len(s.errs) > 1 {
		s.errs = s.errs[1:]
	}
	return err
}

func (s *scripted) Query(context.Context, string, []any, []*db.Column) (db.Rows, error) {
	return nil, s.next()
}

func (s *scripted) Exec(context.Context, string, []any) (Result, error) {
	return Result{Affected: 3}, s.next()
}

func (s *scripted) Begin(context.Context, bool) (TxConn, error) { return scriptedTx{s}, nil }
func (s *scripted) Buffer() bool                                { return false }

type scriptedTx struct{ *scripted }

func (scriptedTx) Commit(context.Context) error   { return nil }
func (scriptedTx) Rollback(context.Context) error { return nil }

func scriptedDriver(errs ...error) (*Driver, *scripted) {
	s := &scripted{errs: errs}
	d := postgresLike
	d.classify = classify
	return New(d, s, db.OpenOptions{}, Options{}), s
}

// lockedCatalog cannot be read while another instance migrates.
type lockedCatalog struct {
	fakeDialect
	failures int
}

func (*lockedCatalog) DefaultSchema(context.Context, Conn) (string, error) { return "", nil }
func (*lockedCatalog) SearchPath(context.Context, Conn) ([]string, error)  { return []string{""}, nil }

func (d *lockedCatalog) Tables(context.Context, Conn, []string) ([]TableInfo, error) {
	if d.failures--; d.failures >= 0 {
		return nil, errConflict
	}
	return nil, nil
}

func (*lockedCatalog) Indexes(context.Context, Conn, []string) ([]IndexInfo, error) { return nil, nil }

func TestPlanRetries(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for failures, want := range map[int]error{2: nil, maxAttempts: db.ErrTxConflict} {
			d := &lockedCatalog{postgresLike, failures}
			d.classify = classify
			m, err := New(d, &scripted{}, db.OpenOptions{}, Options{}).PlanMigration(t.Context())
			if !errors.Is(err, want) || (m == nil) != (want != nil) {
				t.Errorf("%d failures: %v, %v", failures, m, err)
			}
		}
	})
}

// busyCatalog answers outside a transaction only when a connection is free.
type busyCatalog struct {
	lockedCatalog
	waiting, free chan struct{}
}

func (d *busyCatalog) Tables(_ context.Context, c Conn, _ []string) ([]TableInfo, error) {
	if _, ok := c.(TxConn); !ok {
		d.waiting <- struct{}{}
		<-d.free
	}
	return []TableInfo{{Name: "item", Columns: []ColumnInfo{{Name: "id", Type: "uuid"}}}}, nil
}

// TestUUIDLookupInTransaction has a transaction with the last connection, while a
// statement outside waits for one to look at the columns.
func TestUUIDLookupInTransaction(t *testing.T) {
	t.Parallel()
	d := &busyCatalog{lockedCatalog{postgresLike, 0}, make(chan struct{}), make(chan struct{})}
	driver := New(d, &scripted{}, db.OpenOptions{Schema: db.Schema{items}, IDs: db.UUIDs}, Options{NativeUUID: true})
	deleteLegacy := func(d db.Driver) error {
		_, _, err := d.Delete(t.Context(), &db.Delete{Table: items, Where: []db.Cond{eq(colID, "legacy")}})
		return err
	}
	tx, err := driver.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	outside, inside := make(chan error, 1), make(chan error, 1)
	go func() { outside <- deleteLegacy(driver) }()
	<-d.waiting
	go func() { inside <- deleteLegacy(tx) }()
	select {
	case err := <-inside:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the transaction waits for the statement outside")
	}
	close(d.free)
	if err := <-outside; err != nil {
		t.Error(err)
	}
	if live := driver.uuids.Load(); live == nil || !live.complete || !live.columns[columnKey{"item", "id"}] {
		t.Errorf("found %+v", live)
	}
}

func TestRetry(t *testing.T) {
	t.Parallel()
	deleteAll := &db.Delete{Table: items}
	for _, tt := range []struct {
		name  string
		errs  []error
		calls func(int) bool
		is    error
		not   error
	}{
		{"success", nil, func(n int) bool { return n == 1 }, nil, nil},
		{"conflict, then success", []error{errConflict, errConflict, nil}, func(n int) bool { return n == 3 }, nil, nil},
		{"busy, then success", []error{errBusy, nil}, func(n int) bool { return n == 2 }, nil, nil},
		{"permanent conflict", []error{errConflict}, func(n int) bool { return n == maxAttempts }, db.ErrTxConflict, nil},
		{"permanently busy", []error{errBusy}, func(n int) bool { return n > 20 }, db.ErrTxConflict, nil},
		{"unique", []error{errUnique}, func(n int) bool { return n == 1 }, db.ErrUnique, db.ErrTxConflict},
		{"other", []error{errOther}, func(n int) bool { return n == 1 }, errOther, db.ErrTxConflict},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, s := scriptedDriver(tt.errs...)
				start := time.Now()
				_, n, err := d.Delete(t.Context(), deleteAll)
				if !errors.Is(err, tt.is) || tt.not != nil && errors.Is(err, tt.not) {
					t.Errorf("error = %v, want %v", err, tt.is)
				}
				if err == nil && n != 3 {
					t.Errorf("affected = %d", n)
				}
				if !tt.calls(s.calls) {
					t.Errorf("%d calls", s.calls)
				}
				if took := time.Since(start); took > maxBusyWait+time.Second {
					t.Errorf("gave up after %v", took)
				}
			})
		})
	}

	t.Run("not inside a transaction", func(t *testing.T) {
		d, s := scriptedDriver(errConflict, nil)
		tx, err := d.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := tx.Delete(t.Context(), deleteAll); !errors.Is(err, db.ErrTxConflict) || !errors.Is(err, errConflict) {
			t.Errorf("got %v", err)
		}
		// The server has ended the transaction. A later statement would take
		// effect on its own.
		if _, _, err := tx.Delete(t.Context(), deleteAll); !errors.Is(err, db.ErrTxConflict) {
			t.Errorf("statement after a conflict: %v", err)
		}
		if err := tx.Commit(t.Context()); !errors.Is(err, db.ErrTxConflict) {
			t.Errorf("commit after a conflict: %v", err)
		}
		if s.calls != 1 {
			t.Errorf("%d calls", s.calls)
		}
	})

	t.Run("transaction goes on after a unique violation", func(t *testing.T) {
		d, s := scriptedDriver(errUnique, nil)
		tx, err := d.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := tx.Delete(t.Context(), deleteAll); !errors.Is(err, db.ErrUnique) {
			t.Errorf("got %v", err)
		}
		if _, _, err := tx.Delete(t.Context(), deleteAll); err != nil || s.calls != 2 {
			t.Errorf("%d calls, %v", s.calls, err)
		}
	})

	t.Run("canceled while waiting", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d, _ := scriptedDriver(errBusy)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
			defer cancel()
			if _, _, err := d.Delete(ctx, deleteAll); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("got %v", err)
			}
		})
	})
}

// interrupted is a pool whose results break off with an error after a number of
// rows. Every query uses the next entry of plan.
type interrupted struct {
	scripted
	plan []interruptedRows
}

type interruptedRows struct {
	rows int
	err  error
	at   int
	open *int
}

func (p *interrupted) Query(context.Context, string, []any, []*db.Column) (db.Rows, error) {
	r := p.plan[p.calls]
	p.calls++
	return &r, nil
}

func (r *interruptedRows) Next() bool   { r.at++; return r.at <= r.rows }
func (r *interruptedRows) Close() error { *r.open = 0; return nil }

func (r *interruptedRows) Err() error {
	if r.at > r.rows {
		return r.err
	}
	return nil
}

func (r *interruptedRows) Scan(dest ...any) error {
	n := int64(r.at)
	return store(colCount, dest[0], &n)
}

// TestDeadlockWhileReading covers reads that take locks: they can fail after
// some rows, and the caller must see neither the error nor a row twice.
func TestDeadlockWhileReading(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		locking bool
		plan    []interruptedRows
		rows    int
		err     error
	}{
		{"after the first row", true, []interruptedRows{{rows: 1, err: errConflict}, {rows: 3}}, 3, nil},
		{"at the end", true, []interruptedRows{{rows: 3, err: errConflict}, {rows: 3}}, 3, nil},
		{"empty", true, []interruptedRows{{rows: 0}}, 0, nil},
		{"exactly the prefetched rows", true, []interruptedRows{{rows: prefetchRows}}, prefetchRows, nil},
		{"streams a large result", true, []interruptedRows{{rows: prefetchRows + 5}}, prefetchRows + 5, nil},
		{"too late for a retry", true, []interruptedRows{{rows: prefetchRows + 5, err: errConflict}}, prefetchRows + 5, db.ErrTxConflict},
		{"other errors are final", true, []interruptedRows{{rows: 1, err: errOther}}, 0, errOther},
		{"reads without locks stream", false, []interruptedRows{{rows: 1, err: errOther}}, 1, errOther},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				open := 1
				p := &interrupted{plan: tt.plan}
				for i := range p.plan {
					p.plan[i].open = &open
				}
				dialect := postgresLike
				dialect.classify = classify
				dialect.syntax.LockingReads = tt.locking
				d := New(dialect, p, db.OpenOptions{}, Options{})
				rows, err := d.Select(t.Context(), &db.Select{Table: items, Columns: []*db.Column{colCount}})
				seen := 0
				if err == nil {
					for rows.Next() {
						var n int64
						if err := rows.Scan(&n); err != nil {
							t.Fatal(err)
						}
						if seen++; n != int64(seen) {
							t.Fatalf("row %d follows row %d", n, seen-1)
						}
					}
					err = errors.Join(rows.Err(), rows.Close())
				}
				if seen != tt.rows || !errors.Is(err, tt.err) {
					t.Errorf("%d rows and %v, want %d and %v", seen, err, tt.rows, tt.err)
				}
				if p.calls != len(tt.plan) || open != 0 {
					t.Errorf("%d queries of %d, open %d", p.calls, len(tt.plan), open)
				}
			})
		})
	}
}

// TestUniqueErrorHidesValue checks that the duplicate value, which can be a
// session token, does not reach a log.
func TestUniqueErrorHidesValue(t *testing.T) {
	t.Parallel()
	d, _ := scriptedDriver(errUnique)
	_, _, err := d.Delete(t.Context(), &db.Delete{Table: items})
	if err.Error() != db.ErrUnique.Error() {
		t.Errorf("message %q", err)
	}
	if !errors.Is(err, errUnique) {
		t.Error("the driver error is not wrapped")
	}
}

func TestWithoutTransactions(t *testing.T) {
	t.Parallel()
	d := New(postgresLike, new(scripted), db.OpenOptions{}, Options{NoTransactions: true})
	if _, err := d.Begin(t.Context()); !errors.Is(err, db.ErrNoTransactions) {
		t.Errorf("got %v", err)
	}
}

func TestParseTime(t *testing.T) {
	t.Parallel()
	want := time.Date(2024, 2, 29, 23, 59, 58, 123_000_000, time.UTC)
	for _, src := range []any{
		"2024-02-29T23:59:58.123Z",
		"2024-03-01T00:59:58.1239+01:00",
		"2024-02-29 23:59:58.123",
		"2024-02-29 23:59:58.123+00:00",
		"2024-02-29T23:59:58.123",
		[]byte("2024-02-29 23:59:58.123456"),
		int64(1709251198123),
		want.In(time.FixedZone("", -7200)).Add(400 * time.Microsecond),
	} {
		var got time.Time
		if err := (&cell{colSeen, &got}).Scan(src); err != nil || !got.Equal(want) || got.Location() != time.UTC {
			t.Errorf("%v: got %v, %v", src, got, err)
		}
	}
	var got time.Time
	if err := (&cell{colSeen, &got}).Scan("2020-01-01"); err != nil || got != time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC) {
		t.Errorf("date: got %v, %v", got, err)
	}
	for _, src := range []any{"yesterday", 1.5, nil} {
		if err := (&cell{colSeen, &got}).Scan(src); err == nil {
			t.Errorf("%v was accepted", src)
		}
	}
	p := &got
	if err := (&cell{colSeen, &p}).Scan(nil); err != nil || p != nil {
		t.Errorf("NULL into a pointer: %v, %v", p, err)
	}
}

func TestBuffered(t *testing.T) {
	t.Parallel()
	name, count := "n", int64(2)
	pn, pc := &name, &count
	doc := jsontext.Value(`{"a":[1]}`)
	var none *string
	b := &buffered{cols: []*db.Column{colName, colCount, colMeta, colNote}, cells: []any{&pn, &pc, &doc, &none}}
	var (
		s    string
		n    *int64
		meta struct {
			A []int64 `json:"a"`
		}
		note *string
	)
	if err := b.Scan(&s, &n, &meta, &note); err == nil {
		t.Error("Scan before Next was accepted")
	}
	if !b.Next() {
		t.Fatal("no row")
	}
	if err := b.Scan(&s, &n, &meta, &note); err != nil || s != "n" || *n != 2 || len(meta.A) != 1 || note != nil {
		t.Errorf("got %q %v %v %v, %v", s, n, meta, note, err)
	}
	if err := b.Scan(&s, &n, &meta, &s); err == nil {
		t.Error("NULL was scanned into a string")
	}
	if err := b.Scan(&n, &n, &meta, &note); err == nil {
		t.Error("a string was scanned into an int64")
	}
	if err := b.Scan(&s); err == nil {
		t.Error("too few destinations were accepted")
	}
	first, second := b.Next(), b.Next()
	if first || second || b.Scan(&s, &n, &meta, &note) == nil {
		t.Error("read past the end")
	}
}
