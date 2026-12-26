package db_test

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type user struct {
	ID        string    `db:"id" json:"id"`
	Name      string    `db:"name,sortable" json:"name"`
	Email     string    `db:"email,unique,sortable" json:"email"`
	Verified  bool      `db:"emailVerified,default=false,readonly" json:"emailVerified"`
	Image     *string   `db:"image" json:"image"`
	CreatedAt time.Time `db:"createdAt,default=now" json:"createdAt"`
	UpdatedAt time.Time `db:"updatedAt,default=now,onupdate=now" json:"updatedAt"`
	Extra     db.Values `db:",extra" json:",embed"`
}

func (user) TableKey() string { return "user" }

type session struct {
	ID        string    `db:"id"`
	Token     string    `db:"token,unique"`
	UserID    string    `db:"userId,index,ref=user.id"`
	ExpiresAt time.Time `db:"expiresAt"`
	UpdatedAt time.Time `db:"updatedAt,default=now,onupdate=now"`
	Uses      *int      `db:"uses"`
}

func (session) TableKey() string { return "session" }

func resolve(t testing.TB, opts db.SchemaOptions, tables ...*db.Table) db.Schema {
	t.Helper()
	if len(tables) == 0 {
		tables = []*db.Table{db.TableOf[user](), db.TableOf[session]()}
	}
	s, err := db.ResolveSchema(opts, tables...)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// recorder counts and keeps the statements that reach the driver.
type recorder struct {
	db.Driver
	mu      sync.Mutex
	selects []*db.Select
	updates []*db.Update
	inserts []*db.Insert
	deletes []*db.Delete
	begins  atomic.Int32

	begin func(ctx context.Context) (db.Tx, error) // replaces Begin when set
}

func (r *recorder) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	r.mu.Lock()
	r.selects = append(r.selects, q)
	r.mu.Unlock()
	return r.Driver.Select(ctx, q)
}

func (r *recorder) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	r.mu.Lock()
	r.inserts = append(r.inserts, q)
	r.mu.Unlock()
	return r.Driver.Insert(ctx, q)
}

func (r *recorder) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	r.mu.Lock()
	r.updates = append(r.updates, q)
	r.mu.Unlock()
	return r.Driver.Update(ctx, q)
}

func (r *recorder) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	r.mu.Lock()
	r.deletes = append(r.deletes, q)
	r.mu.Unlock()
	return r.Driver.Delete(ctx, q)
}

func (r *recorder) Begin(ctx context.Context) (db.Tx, error) {
	r.begins.Add(1)
	if r.begin != nil {
		return r.begin(ctx)
	}
	return r.Driver.Begin(ctx)
}

func noTransactions(context.Context) (db.Tx, error) { return nil, db.ErrNoTransactions }

type env struct {
	*db.Conn
	driver *recorder
	store  *memory.DB
	log    *logBuffer
}

type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// connect returns a Conn on a fresh in-memory database.
func connect(t testing.TB, schema db.SchemaOptions, opts db.ConnOptions, tables ...*db.Table) *env {
	t.Helper()
	s := resolve(t, schema, tables...)
	store := memory.New()
	d, err := store.Open(t.Context(), db.OpenOptions{Schema: s, IDs: schema.IDs})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{driver: &recorder{Driver: d}, store: store, log: &logBuffer{}}
	opts.IDs = schema.IDs
	opts.Logger = slog.New(slog.NewTextHandler(e.log, nil))
	if e.Conn, err = db.NewConn(e.driver, s, opts); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) addUser(t testing.TB, name string) *user {
	t.Helper()
	u := &user{Name: name, Email: name + "@example.com"}
	if err := e.Insert(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	return u
}
