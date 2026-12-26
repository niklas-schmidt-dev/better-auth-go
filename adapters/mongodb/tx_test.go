package mongodb_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

const (
	transient     = "TransientTransactionError"
	unknownCommit = "UnknownTransactionCommitResult"
	retryable     = "RetryableWriteError"
)

// ready creates the indexes first, whose creation conflicts with transactions.
func (w *watched) ready(t *testing.T) {
	t.Helper()
	migrate(t, w.Driver)
}

func isServerError(err error, code int) bool {
	server, ok := errors.AsType[mongo.ServerError](err)
	return ok && server.HasErrorCode(code)
}

// TestCommitFailures checks what is reported when a commit fails, whether the
// transaction took effect, and that it does not keep its locks.
func TestCommitFailures(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		faults    []*fault
		is        func(error) bool // nil for success
		committed bool
		commits   int
	}{
		"rejected": {
			faults: []*fault{{command: "commitTransaction", reply: serverError(8000)}},
			is:     func(err error) bool { return isServerError(err, 8000) }, commits: 1},
		"rejected and first abort fails": {
			faults: []*fault{{command: "commitTransaction", reply: serverError(8000)}, {command: "find", times: 1, reply: serverError(91, retryable)}},
			is:     func(err error) bool { return isServerError(err, 8000) }, commits: 1},
		"failed after it took effect": {
			faults: []*fault{{command: "commitTransaction", forward: true, reply: serverError(8000)}},
			is:     func(err error) bool { return isServerError(err, 8000) }, committed: true, commits: 1},
		"already gone": {
			faults: []*fault{{command: "commitTransaction", reply: serverError(251)}},
			is:     func(err error) bool { return isServerError(err, 251) && !errors.Is(err, db.ErrTxConflict) }, commits: 1},
		"conflict": {
			// Only the reply matters here. The transaction has to end somehow.
			faults: []*fault{{command: "commitTransaction", forward: true, reply: serverError(251, transient)}},
			is:     func(err error) bool { return errors.Is(err, db.ErrTxConflict) }, committed: true, commits: 1},
		"unknown result": {
			faults:    []*fault{{command: "commitTransaction", times: 2, reply: serverError(8000, unknownCommit)}},
			committed: true, commits: 3},
		"unknown result after it took effect": {
			faults:    []*fault{{command: "commitTransaction", times: 1, forward: true, reply: serverError(8000, unknownCommit)}},
			committed: true, commits: 2},
		"server gives up": {
			faults: []*fault{{command: "commitTransaction", reply: serverError(50, unknownCommit)}},
			is:     func(err error) bool { return isServerError(err, 50) }, commits: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := watch(t, true)
			w.ready(t)
			tx, err := w.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			user := w.table("user")
			rename := func(ctx context.Context, d db.Driver, to string) error {
				_, n, err := d.Update(ctx, &db.Update{Table: user, Set: []db.Assign{{Column: user.Column("name"), Value: to}},
					Where: []db.Cond{{Column: user.Column("email"), Op: db.OpEq, Value: "seed@example.com"}}})
				if err == nil && n != 1 {
					err = errors.New("no document was updated")
				}
				return err
			}
			if err := rename(t.Context(), tx, "in transaction"); err != nil {
				t.Fatal(err)
			}
			for _, f := range tt.faults {
				w.fail(f)
			}
			err = tx.Commit(t.Context())
			if tt.is == nil && err != nil || tt.is != nil && !tt.is(err) {
				t.Errorf("Commit = %v", err)
			}
			if n := w.count("commitTransaction", ""); n != tt.commits {
				t.Errorf("%d commits were sent, want %d", n, tt.commits)
			}
			w.heal()
			var doc struct{ Name string }
			if err := w.users.FindOne(t.Context(), bson.D{{Key: "email", Value: "seed@example.com"}}).Decode(&doc); err != nil || (doc.Name == "in transaction") != tt.committed {
				t.Errorf("name %q, %v, want it committed: %t", doc.Name, err, tt.committed)
			}
			// An open transaction would make another writer wait.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := rename(ctx, w, "after"); err != nil {
				t.Errorf("write after the transaction: %v", err)
			}
			if err := tx.Rollback(t.Context()); err != nil {
				t.Errorf("rollback after commit: %v", err)
			}
			if err := tx.Commit(t.Context()); err == nil {
				t.Error("a second commit succeeded")
			}
			if out := w.logs.String(); strings.Contains(out, "abort") {
				t.Errorf("logged %s", out)
			}
		})
	}
}

func TestRollbackAborts(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(ctx context.Context, tx db.Tx) error{
		"rollback": func(ctx context.Context, tx db.Tx) error { return tx.Rollback(ctx) },
		"commit of a canceled request": func(ctx context.Context, tx db.Tx) error {
			ctx, cancel := context.WithCancel(ctx)
			cancel()
			if err := tx.Commit(ctx); !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := watch(t, true)
			w.ready(t)
			tx, err := w.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := insert(t.Context(), tx, w.table("user"), "email", "gone"); err != nil {
				t.Fatal(err)
			}
			if err := end(t.Context(), tx); err != nil {
				t.Fatal(err)
			}
			if n, m := w.count("abortTransaction", ""), w.count("commitTransaction", ""); n != 1 || m != 0 {
				t.Errorf("%d aborts and %d commits were sent", n, m)
			}
			if n, err := w.users.CountDocuments(t.Context(), bson.D{}); n != 1 || err != nil {
				t.Errorf("%d documents, %v", n, err)
			}
		})
	}
}

// The server has dropped the transaction after a failed statement. What
// follows must not look like a success.
func TestSwallowedError(t *testing.T) {
	t.Parallel()
	w := watch(t, false)
	w.add(t, "a")
	tx, err := w.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	user := w.table("user")
	first := insert(t.Context(), tx, user, "email", "b")
	second := insert(t.Context(), tx, user, "email", "a")
	third := insert(t.Context(), tx, user, "email", "c")
	if first != nil || !errors.Is(second, db.ErrUnique) || !errors.Is(third, db.ErrUnique) {
		t.Errorf("inserts: %v, %v, %v", first, second, third)
	}
	if err := tx.Commit(t.Context()); !errors.Is(err, db.ErrUnique) {
		t.Errorf("Commit = %v", err)
	}
	if n, err := w.Count(t.Context(), user, nil); n != 1 || err != nil {
		t.Errorf("%d documents, %v", n, err)
	}
}

func TestTransientErrorRunsAgain(t *testing.T) {
	t.Parallel()
	w := watch(t, true)
	w.ready(t)
	conn, err := db.NewConn(w, w.schema, db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	w.fail(&fault{command: "insert", times: 1, reply: serverError(112, transient)})
	attempts := 0
	if err := conn.InTx(t.Context(), func(ctx context.Context) error {
		attempts++
		return conn.Insert(ctx, &person{Email: "a"})
	}); err != nil || attempts != 2 {
		t.Errorf("%d attempts, %v", attempts, err)
	}
}

// The server ends reads while a collection or an index is created.
func TestKilledRead(t *testing.T) {
	t.Parallel()
	w := watch(t, true)
	w.ready(t)
	conn, err := db.NewConn(w, w.schema, db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p := &person{Email: "a"}
	if err := conn.Insert(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	w.fail(&fault{command: "find", times: 2, reply: serverError(175)})
	w.fail(&fault{command: "aggregate", times: 2, reply: serverError(175)})
	if got, err := conn.First[person](t.Context(), db.Eq("id", p.ID)); err != nil || got.Email != "a" {
		t.Errorf("first %+v, %v", got, err)
	}
	if n, err := conn.Count[person](t.Context(), db.Eq("email", "a")); err != nil || n != 1 {
		t.Errorf("count %d, %v", n, err)
	}
	attempts := 0
	w.fail(&fault{command: "find", times: 1, reply: serverError(175)})
	if err := conn.InTx(t.Context(), func(ctx context.Context) error {
		attempts++
		_, err := conn.First[person](ctx, db.Eq("id", p.ID))
		return err
	}); err != nil || attempts != 2 {
		t.Errorf("%d attempts of the transaction, %v", attempts, err)
	}
	w.fail(&fault{command: "find", reply: serverError(175)})
	w.fail(&fault{command: "update", times: 1, reply: serverError(175)})
	if _, err := conn.First[person](t.Context()); !isServerError(err, 175) {
		t.Errorf("a read that never works: %v", err)
	}
	if _, err := conn.UpdateAll[person](t.Context(), db.Patch{"name": "x"}, db.Eq("id", p.ID)); !isServerError(err, 175) {
		t.Errorf("a write is repeated: %v", err)
	}
}

// TestLostConnections drops connections, after which the client closes all others
// as well. Statements without a transaction go on, and only a transaction may
// report that it has to start over.
func TestLostConnections(t *testing.T) {
	t.Parallel()
	w := watch(t, true)
	w.ready(t)
	conn, err := db.NewConn(w, w.schema, db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	kept := &person{Email: "kept"}
	if err := conn.Insert(t.Context(), kept); err != nil {
		t.Fatal(err)
	}
	// More failures in a row than the client covers by itself.
	w.fail(&fault{command: "find", times: 2})
	w.fail(&fault{command: "aggregate", times: 2, reply: serverError(11600)})
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			for range 5 {
				if _, err := conn.First[person](t.Context(), db.Eq("id", kept.ID)); err != nil {
					t.Errorf("first: %v", err)
				}
				if n, err := conn.Count[person](t.Context(), db.Eq("email", "kept")); err != nil || n != 1 {
					t.Errorf("count %d, %v", n, err)
				}
				if _, err := conn.Update[person](t.Context(), db.Patch{"name": "x"}, db.Eq("id", kept.ID)); err != nil {
					t.Errorf("update: %v", err)
				}
			}
			// The commit is not in question, since only reads fail.
			if err := conn.InTx(t.Context(), func(ctx context.Context) error {
				if _, err := conn.First[person](ctx, db.Eq("id", kept.ID)); err != nil {
					return err
				}
				return conn.Insert(ctx, &person{Email: fmt.Sprint("new", i)})
			}); err != nil {
				t.Errorf("transaction: %v", err)
			}
		})
	}
	wg.Wait()
	w.heal()
	if n, err := conn.Count[person](t.Context()); err != nil || n != 14 {
		t.Errorf("%d documents, %v", n, err)
	}

	// These may have taken effect, so nobody but the client repeats them, which
	// recognizes a repetition on the server.
	for command, run := range map[string]func(d db.Driver) error{
		"insert": func(d db.Driver) error { return insert(t.Context(), d, w.table("user"), "email", "again") },
		"findAndModify": func(d db.Driver) error {
			_, _, err := d.Delete(t.Context(), &db.Delete{Table: w.table("user"), One: true, Returning: w.table("user").Columns, Where: []db.Cond{{Column: w.table("user").Column("email"), Op: db.OpEq, Value: "kept"}}})
			return err
		},
		"delete": func(d db.Driver) error {
			_, _, err := d.Delete(t.Context(), &db.Delete{Table: w.table("user"), Where: []db.Cond{{Column: w.table("user").Column("email"), Op: db.OpEq, Value: "kept"}}})
			return err
		},
	} {
		before := w.count(command, "")
		w.fail(&fault{command: command, reply: serverError(11600, retryable)})
		if err := run(w); !isServerError(err, 11600) || errors.Is(err, db.ErrTxConflict) {
			t.Errorf("%s: %v", command, err)
		}
		if n := w.count(command, "") - before; n > 2 {
			t.Errorf("%s was sent %d times", command, n)
		}
		w.heal()
	}
	tx, err := w.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	w.fail(&fault{command: "find"})
	if err := insertThenRead(t, tx, w); !errors.Is(err, db.ErrTxConflict) {
		t.Errorf("lost connection in a transaction: %v", err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Error(err)
	}
}

// insertThenRead returns the error of the read.
func insertThenRead(t *testing.T, tx db.Tx, w *watched) error {
	t.Helper()
	user := w.table("user")
	if err := insert(t.Context(), tx, user, "email", "lost"); err != nil {
		t.Fatal(err)
	}
	_, err := tx.Select(t.Context(), &db.Select{Table: user, Columns: user.Columns})
	return err
}

type person struct {
	ID    string `db:"id"`
	Email string `db:"email"`
	Name  string `db:"name"`
}

func (person) TableKey() string { return "user" }

func TestStandaloneServer(t *testing.T) {
	t.Parallel()
	w := watch(t, true)
	w.fail(&fault{command: "hello", reply: bson.D{{Key: "ok", Value: 1}, {Key: "isWritablePrimary", Value: true}, {Key: "minWireVersion", Value: 0}, {Key: "maxWireVersion", Value: 25}}})
	for range 2 {
		if _, err := w.Begin(t.Context()); !errors.Is(err, db.ErrNoTransactions) {
			t.Errorf("Begin = %v", err)
		}
	}
}

// Transactions must read from the primary.
func TestSecondaryReadPreference(t *testing.T) {
	t.Parallel()
	database := newDatabase(t, options.Client().SetReadPreference(readpref.SecondaryPreferred()))
	schema := people(t, db.SchemaOptions{})
	d := open(t, mongodb.New(database, mongodb.Options{}), schema, db.RandomIDs, nil)
	tx, err := d.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(t.Context())
	if _, err := tx.Count(t.Context(), schema.Table("user"), nil); err != nil {
		t.Error(err)
	}
}
