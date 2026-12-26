package memory_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

func open(t *testing.T, schema db.Schema, ids db.IDs) db.Driver {
	t.Helper()
	d, err := memory.New().Open(t.Context(), db.OpenOptions{Schema: schema, IDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDriver(t *testing.T) { dbtest.TestDriver(t, open) }

func TestConn(t *testing.T) { dbtest.TestConn(t, open) }

type widget struct {
	ID    string  `db:"id"`
	Name  string  `db:"name,index"`
	Slug  *string `db:"slug,unique"`
	Count int     `db:"count"`
	Tag   *string `db:"tag"`
}

func (widget) TableKey() string { return "widget" }

func connect(t testing.TB, store *memory.DB, ids db.IDs) *db.Conn {
	t.Helper()
	schema, err := db.ResolveSchema(db.SchemaOptions{IDs: ids}, db.TableOf[widget]())
	if err != nil {
		t.Fatal(err)
	}
	d, err := store.Open(t.Context(), db.OpenOptions{Schema: schema, IDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.NewConn(d, schema, db.ConnOptions{IDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func seed(t *testing.T, conn *db.Conn, names ...string) {
	t.Helper()
	for _, n := range names {
		if err := conn.InsertWithID(t.Context(), &widget{ID: n, Name: n}); err != nil {
			t.Fatal(err)
		}
	}
}

// state returns the committed rows as "id=name" in the order of the ids.
func state(t *testing.T, conn *db.Conn) string {
	t.Helper()
	rows, err := conn.Find[widget](t.Context(), db.OrderBy("id"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, w := range rows {
		out = append(out, w.ID+"="+w.Name)
	}
	return strings.Join(out, " ")
}

// TestTransactionNextToWrites runs writes outside a transaction while it is
// open.
func TestTransactionNextToWrites(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	rename := func(conn *db.Conn, ctx context.Context, id, name string) error {
		_, err := conn.Update[widget](ctx, db.Patch{"name": name}, db.Eq("id", id))
		return err
	}
	for _, tt := range []struct {
		name    string
		inside  func(conn *db.Conn, ctx context.Context) error
		outside func(conn *db.Conn, ctx context.Context) error
		result  error
		want    string
	}{
		{
			"rollback keeps an insert from outside",
			func(conn *db.Conn, ctx context.Context) error { return conn.InsertWithID(ctx, &widget{ID: "tx"}) },
			func(conn *db.Conn, ctx context.Context) error { return conn.InsertWithID(ctx, &widget{ID: "out"}) },
			boom, "a=a b=b out=",
		},
		{
			"commit keeps an insert from outside",
			func(conn *db.Conn, ctx context.Context) error { return conn.InsertWithID(ctx, &widget{ID: "tx"}) },
			func(conn *db.Conn, ctx context.Context) error { return conn.InsertWithID(ctx, &widget{ID: "out"}) },
			nil, "a=a b=b out= tx=",
		},
		{
			"commit keeps an update of another row",
			func(conn *db.Conn, ctx context.Context) error { return rename(conn, ctx, "a", "tx") },
			func(conn *db.Conn, ctx context.Context) error { return rename(conn, ctx, "b", "out") },
			nil, "a=tx b=out",
		},
		{
			"commit of a delete keeps an insert from outside",
			func(conn *db.Conn, ctx context.Context) error {
				_, err := conn.Delete[widget](ctx, db.Eq("id", "a"))
				return err
			},
			func(conn *db.Conn, ctx context.Context) error { return conn.InsertWithID(ctx, &widget{ID: "out"}) },
			nil, "b=b out=",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conn := connect(t, memory.New(), db.RandomIDs)
			seed(t, conn, "a", "b")
			before := state(t, conn)
			err := conn.InTx(t.Context(), func(ctx context.Context) error {
				if err := tt.inside(conn, ctx); err != nil {
					return err
				}
				if got := state(t, conn); got != before {
					t.Errorf("uncommitted writes are visible outside: %s", got)
				}
				if err := tt.outside(conn, t.Context()); err != nil {
					return err
				}
				return tt.result
			})
			if !errors.Is(err, tt.result) {
				t.Fatal(err)
			}
			if got := state(t, conn); got != tt.want {
				t.Errorf("rows = %s, want %s", got, tt.want)
			}
		})
	}
}

// TestTransactionConflicts checks that no write gets lost when two writers
// meet on a row or a unique value.
func TestTransactionConflicts(t *testing.T) {
	t.Parallel()
	slug := "slug"
	for name, tt := range map[string]struct {
		inside, outside func(conn *db.Conn, ctx context.Context) error
		want            string
		err             error
	}{
		"same row": {
			func(conn *db.Conn, ctx context.Context) error {
				w, err := conn.First[widget](ctx, db.Eq("id", "a"))
				if err != nil {
					return err
				}
				_, err = conn.Update[widget](ctx, db.Patch{"name": w.Name + "+tx"}, db.Eq("id", "a"))
				return err
			},
			func(conn *db.Conn, ctx context.Context) error {
				_, err := conn.Update[widget](ctx, db.Patch{"name": "out"}, db.Eq("id", "a"))
				return err
			},
			"a=out+tx", nil,
		},
		"row taken by another": {
			func(conn *db.Conn, ctx context.Context) error {
				_, err := conn.Take[widget](ctx, db.Eq("id", "a"))
				return err
			},
			func(conn *db.Conn, ctx context.Context) error {
				_, err := conn.Take[widget](ctx, db.Eq("id", "a"))
				return err
			},
			"", db.ErrNotFound,
		},
		"unique value": {
			func(conn *db.Conn, ctx context.Context) error {
				return conn.InsertWithID(ctx, &widget{ID: "tx", Slug: &slug})
			},
			func(conn *db.Conn, ctx context.Context) error {
				return conn.InsertWithID(ctx, &widget{ID: "out", Slug: &slug})
			},
			"a=a out=", db.ErrUnique,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			conn := connect(t, memory.New(), db.RandomIDs)
			seed(t, conn, "a")
			attempts := 0
			err := conn.InTx(t.Context(), func(ctx context.Context) error {
				attempts++
				if err := tt.inside(conn, ctx); err != nil {
					return err
				}
				if attempts == 1 {
					return tt.outside(conn, t.Context())
				}
				return nil
			})
			if attempts != 2 || !errors.Is(err, tt.err) {
				t.Errorf("%d attempts, %v, want 2 and %v", attempts, err, tt.err)
			}
			if got := state(t, conn); got != tt.want {
				t.Errorf("rows = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestRowsShowsCommittedState(t *testing.T) {
	t.Parallel()
	store := memory.New()
	conn := connect(t, store, db.RandomIDs)
	err := conn.InTx(t.Context(), func(ctx context.Context) error {
		if err := conn.InsertWithID(ctx, &widget{ID: "kept", Name: "n"}); err != nil {
			return err
		}
		if rows := store.Rows("widget"); rows != nil {
			t.Errorf("uncommitted rows: %v", rows)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []map[string]any{{"id": "kept", "name": "n", "count": int64(0)}}
	if got := store.Rows("widget"); !reflect.DeepEqual(got, want) {
		t.Errorf("rows = %v, want %v", got, want)
	}
	if store.Rows("nope") != nil {
		t.Error("rows of an unknown table")
	}
}

func TestSerialIDs(t *testing.T) {
	t.Parallel()
	insert := func(t *testing.T, conn *db.Conn, ctx context.Context) string {
		t.Helper()
		w := &widget{}
		if err := conn.Insert(ctx, w); err != nil {
			t.Fatal(err)
		}
		return w.ID
	}
	t.Run("are not reused", func(t *testing.T) {
		t.Parallel()
		conn := connect(t, memory.New(), db.SerialIDs)
		a, b := insert(t, conn, t.Context()), insert(t, conn, t.Context())
		if _, err := conn.Delete[widget](t.Context(), db.In("id", []string{a, b})); err != nil {
			t.Fatal(err)
		}
		if c := insert(t, conn, t.Context()); a != "1" || b != "2" || c != "3" {
			t.Errorf("ids %s, %s, %s", a, b, c)
		}
	})
	t.Run("differ between overlapping transactions of two drivers", func(t *testing.T) {
		t.Parallel()
		store := memory.New()
		one, two := connect(t, store, db.SerialIDs), connect(t, store, db.SerialIDs)
		var a, b string
		err := one.InTx(t.Context(), func(ctx context.Context) error {
			a = insert(t, one, ctx)
			return two.InTx(t.Context(), func(ctx context.Context) error {
				b = insert(t, two, ctx)
				return nil
			})
		})
		if err != nil || a == b {
			t.Errorf("ids %s and %s, %v", a, b, err)
		}
		if n, _ := one.Count[widget](t.Context()); n != 2 {
			t.Errorf("%d rows", n)
		}
	})
}

// TestMultiRowUpdateIsAtomic checks a statement that fails half way.
func TestMultiRowUpdateIsAtomic(t *testing.T) {
	t.Parallel()
	conn := connect(t, memory.New(), db.RandomIDs)
	seed(t, conn, "a", "b")
	update := func(ctx context.Context) error {
		_, err := conn.UpdateAll[widget](ctx, db.Patch{"slug": "same"}, db.Everything())
		return err
	}
	inTx := conn.InTx(t.Context(), func(ctx context.Context) error {
		err := update(ctx)
		if n, _ := conn.Count[widget](ctx, db.Ne("slug", nil)); n != 0 {
			t.Errorf("%d rows changed in the transaction", n)
		}
		return err
	})
	for _, err := range []error{update(t.Context()), inTx} {
		if !errors.Is(err, db.ErrUnique) {
			t.Errorf("err = %v, want ErrUnique", err)
		}
	}
	if n, _ := conn.Count[widget](t.Context(), db.Ne("slug", nil)); n != 0 {
		t.Errorf("%d rows changed", n)
	}
}
