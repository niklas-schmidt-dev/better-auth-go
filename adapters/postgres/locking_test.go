package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/internal/sqldbtest"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func userTable() *db.Table {
	return &db.Table{Key: "user", Name: "user", Columns: []*db.Column{
		{Name: "id", Kind: db.KindString},
		{Name: "authority", Kind: db.KindString, Nullable: true},
		{Name: "attempts", Kind: db.KindInt},
	}}
}

func eq(t *db.Table, column string, v any) db.Cond {
	return db.Cond{Column: t.Column(column), Op: db.OpEq, Value: v}
}

func insertUser(t *testing.T, d db.Driver, table *db.Table, id string) {
	t.Helper()
	if _, err := d.Insert(t.Context(), &db.Insert{Table: table, Values: []db.Assign{
		{Column: table.Column("id"), Value: id}, {Column: table.Column("authority"), Value: "old"}, {Column: table.Column("attempts"), Value: int64(1)},
	}}); err != nil {
		t.Fatal(err)
	}
}

// TestGuardChangesWhileWaiting runs guarded writes against a row that another
// transaction is changing. The guard holds in the snapshot of the statement,
// but not on the row it gets to see after waiting.
func TestGuardChangesWhileWaiting(t *testing.T) {
	t.Parallel()
	table := userTable()
	returning := []*db.Column{table.Column("id"), table.Column("attempts")}
	positive := db.Cond{Column: table.Column("attempts"), Op: db.OpGt, Value: int64(0)}
	for name, write := range map[string]func(ctx context.Context, d db.Driver) (db.Rows, error){
		"set by id": func(ctx context.Context, d db.Driver) (db.Rows, error) {
			rows, _, err := d.Update(ctx, &db.Update{Table: table, One: true, Returning: returning,
				Set:   []db.Assign{{Column: table.Column("authority"), Value: "stale"}},
				Where: []db.Cond{eq(table, "id", "user-1"), eq(table, "authority", "old")}})
			return rows, err
		},
		"decrement": func(ctx context.Context, d db.Driver) (db.Rows, error) {
			rows, _, err := d.Update(ctx, &db.Update{Table: table, One: true, Returning: returning,
				Set: []db.Assign{{Column: table.Column("attempts"), Value: int64(-1), Add: true}}, Where: []db.Cond{positive}})
			return rows, err
		},
		"delete by id": func(ctx context.Context, d db.Driver) (db.Rows, error) {
			rows, _, err := d.Delete(ctx, &db.Delete{Table: table, One: true, Returning: returning,
				Where: []db.Cond{eq(table, "id", "user-1"), eq(table, "authority", "old")}})
			return rows, err
		},
		"delete": func(ctx context.Context, d db.Driver) (db.Rows, error) {
			rows, _, err := d.Delete(ctx, &db.Delete{Table: table, One: true, Returning: returning, Where: []db.Cond{eq(table, "authority", "old")}})
			return rows, err
		},
	} {
		for _, commit := range []bool{true, false} {
			t.Run(name+map[bool]string{true: "/commit", false: "/rollback"}[commit], func(t *testing.T) {
				t.Parallel()
				schema := sqldbtest.Name()
				pool := newPool(t)
				t.Cleanup(func() { dropSchema(t, pool, schema) })
				// The schema is part of every statement, which makes them
				// recognizable in waitForLock.
				d := sqldbtest.Open(t, postgres.New(pool, postgres.Options{Schema: schema}), db.Schema{table}, db.RandomIDs)
				insertUser(t, d, table, "user-1")

				blocker, err := pool.Begin(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer blocker.Rollback(context.WithoutCancel(t.Context()))
				if _, err := blocker.Exec(t.Context(), "UPDATE "+schema+`."user" SET authority = 'new', attempts = 0`); err != nil {
					t.Fatal(err)
				}
				type result struct {
					won bool
					err error
				}
				done := make(chan result)
				go func() {
					rows, err := write(t.Context(), d)
					done <- result{err == nil && rows.Next(), err}
				}()
				waitForSchemaLock(t, pool, schema)
				if commit {
					err = blocker.Commit(t.Context())
				} else {
					err = blocker.Rollback(t.Context())
				}
				if err != nil {
					t.Fatal(err)
				}
				got := <-done
				if got.err != nil {
					t.Fatal(got.err)
				}
				// The write succeeds exactly if the other one was undone.
				if got.won == commit {
					t.Errorf("write matched a row: %t", got.won)
				}
				if !commit {
					return
				}
				var (
					authority string
					attempts  int
				)
				if err := pool.QueryRow(t.Context(), "SELECT authority, attempts FROM "+schema+`."user"`).Scan(&authority, &attempts); err != nil || authority != "new" || attempts != 0 {
					t.Errorf("row = %s %d, %v", authority, attempts, err)
				}
			})
		}
	}
}

// waitForSchemaLock waits until a statement that names the schema is blocked.
func waitForSchemaLock(t *testing.T, pool *pgxpool.Pool, schema string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var blocked bool
		if err := pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND pid <> pg_backend_pid() AND query LIKE '%' || $1 || '%')`, schema).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the statement never waited for the locked row")
}

// TestForeignKeyCheckDoesNotHideRow deletes a row while an uncommitted insert
// references it. Skipping locked rows would report that it does not exist.
func TestForeignKeyCheckDoesNotHideRow(t *testing.T) {
	t.Parallel()
	pool := newPool(t)
	table := userTable()
	d := sqldbtest.Open(t, postgres.New(pool, postgres.Options{}), db.Schema{table}, db.RandomIDs)
	insertUser(t, d, table, "user-1")
	if _, err := pool.Exec(t.Context(), `CREATE TABLE child (user_id text REFERENCES "user" (id) ON DELETE CASCADE)`); err != nil {
		t.Fatal(err)
	}
	child, err := pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := child.Exec(t.Context(), "INSERT INTO child VALUES ('user-1')"); err != nil {
		t.Fatal(err)
	}
	committed := make(chan error)
	go func() {
		time.Sleep(50 * time.Millisecond)
		committed <- child.Commit(t.Context())
	}()
	rows, _, err := d.Delete(t.Context(), &db.Delete{Table: table, One: true, Returning: table.Columns[:1], Where: []db.Cond{eq(table, "authority", "old")}})
	if err != nil || !rows.Next() {
		t.Errorf("the row was not deleted: %v", err)
	}
	if err := <-committed; err != nil {
		t.Error(err)
	}
}

// TestSerializable checks that conflicts of a strict isolation level are
// retried or reported as such.
func TestSerializable(t *testing.T) {
	t.Parallel()
	pool := newPool(t)
	table := userTable()
	d := sqldbtest.Open(t, postgres.New(pool, postgres.Options{Isolation: sql.LevelSerializable}), db.Schema{table}, db.RandomIDs)
	insertUser(t, d, table, "user-1")
	first, err := d.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback(t.Context())
	second, err := d.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Rollback(t.Context())
	add := &db.Update{Table: table, Set: []db.Assign{{Column: table.Column("attempts"), Value: int64(1), Add: true}}, Where: []db.Cond{eq(table, "id", "user-1")}}
	for _, tx := range []db.Tx{first, second} { // take the snapshots
		if _, err := tx.Count(t.Context(), table, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := first.Update(t.Context(), add); err != nil {
		t.Fatal(err)
	}
	if err := first.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := second.Update(t.Context(), add); !errors.Is(err, db.ErrTxConflict) {
		t.Errorf("got %v, want ErrTxConflict", err)
	}
	if err := second.Rollback(t.Context()); err != nil {
		t.Error(err)
	}
}
