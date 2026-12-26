package sqldbtest

import (
	"context"
	"errors"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// TestSchemaChange changes a table after its statements were prepared, as another
// process does with a migration during a deployment. changes are the steps, each
// a list of SQL statements, on the table
//
//	thing (id, label, amount)
//
// with short text and integer columns. A step may empty the table.
func TestSchemaChange(t *testing.T, o Database, changes ...[]string) {
	label := str("label", sortable)
	amount := kind("amount", db.KindInt)
	thing := &db.Table{Key: "thing", Name: "thing", Columns: []*db.Column{id(), label, amount}}
	d := Open(t, o.Opener, db.Schema{thing}, db.RandomIDs)
	where := []db.Cond{{Column: label, Op: db.OpEq, Value: "a"}}

	// use runs every kind of statement and checks what it returns.
	use := func(ctx context.Context, d db.Driver) error {
		one := func(rows db.Rows, err error, want int64) error {
			if err != nil {
				return err
			}
			defer rows.Close()
			var (
				id, text string
				n        int64
			)
			if !rows.Next() {
				return errors.Join(errors.New("no row"), rows.Err())
			}
			if err := rows.Scan(&id, &text, &n); err != nil {
				return err
			}
			if id != "1" || text != "a" || n != want {
				t.Errorf("got %q %q %d, want 1 a %d", id, text, n, want)
			}
			return rows.Close()
		}
		if _, _, err := d.Delete(ctx, &db.Delete{Table: thing, Where: where}); err != nil {
			return err
		}
		if _, err := d.Insert(ctx, &db.Insert{Table: thing, Values: []db.Assign{{Column: thing.Column("id"), Value: "1"}, {Column: label, Value: "a"}, {Column: amount, Value: int64(1)}}}); err != nil {
			return err
		}
		rows, _, err := d.Update(ctx, &db.Update{Table: thing, One: true, Set: []db.Assign{{Column: amount, Value: int64(1), Add: true}}, Where: where, Returning: thing.Columns})
		if err := one(rows, err, 2); err != nil {
			return err
		}
		rows, err = d.Select(ctx, &db.Select{Table: thing, Columns: thing.Columns, Where: where, Limit: 1})
		if err := one(rows, err, 2); err != nil {
			return err
		}
		if n, err := d.Count(ctx, thing, where); err != nil || n != 1 {
			return errors.Join(errors.New("wrong count"), err)
		}
		return nil
	}
	conn, err := db.NewConn(d, db.Schema{thing}, db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	inTx := func(ctx context.Context) error {
		// The driver starts a transaction again that met a stale statement.
		var err error
		for range 20 {
			var tx db.Tx
			if tx, err = conn.Driver().Begin(ctx); err != nil {
				return err
			}
			if err = use(ctx, tx); err == nil {
				err = tx.Commit(ctx)
			}
			if rerr := tx.Rollback(ctx); rerr != nil {
				return rerr
			}
			if !errors.Is(err, db.ErrTxConflict) {
				break
			}
		}
		return err
	}
	check := func(step string) {
		t.Helper()
		for i := range 4 {
			if err := use(t.Context(), d); err != nil {
				t.Errorf("%s, round %d: %v", step, i, err)
			}
			if err := inTx(t.Context()); err != nil {
				t.Errorf("%s, round %d in a transaction: %v", step, i, err)
			}
		}
	}
	check("before")
	for _, change := range changes {
		for _, query := range change {
			if err := o.Exec(t.Context(), query); err != nil {
				t.Fatalf("%s: %v", query, err)
			}
		}
		check("after " + change[0])
	}
}
