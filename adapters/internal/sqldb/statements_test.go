package sqldb

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// server is a database whose queries return their own text. It counts what it
// has to do.
type server struct {
	mu       sync.Mutex
	prepared map[string]int // by query
	text     map[string]int // runs without a prepared statement
	open     int            // statements
	refuse   error          // of prepare
	fail     error          // of prepared statements
	down     bool           // breaks the connections
	begin    func(context.Context)
	ended    int // transactions
}

func (s *server) do(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

func (s *server) counts(query string) (prepared, text, open int) {
	s.do(func() { prepared, text, open = s.prepared[query], s.text[query], s.open })
	return prepared, text, open
}

func (s *server) Connect(context.Context) (driver.Conn, error) { return &serverConn{server: s}, nil }
func (s *server) Driver() driver.Driver                        { return nil }

func newServer(t *testing.T, conns int) (*server, *sql.DB) {
	s := &server{prepared: map[string]int{}, text: map[string]int{}}
	pool := sql.OpenDB(s)
	pool.SetMaxOpenConns(conns)
	pool.SetMaxIdleConns(conns)
	t.Cleanup(func() { pool.Close() })
	return s, pool
}

type serverConn struct {
	server *server
	broken bool
}

func (c *serverConn) check() (err error) {
	c.server.do(func() {
		if c.server.down {
			c.broken = true
		}
	})
	if c.broken {
		return driver.ErrBadConn
	}
	return nil
}

func (c *serverConn) IsValid() bool                     { return !c.broken }
func (c *serverConn) Close() error                      { return nil }
func (*serverConn) Begin() (driver.Tx, error)           { panic("no context") }
func (*serverConn) Prepare(string) (driver.Stmt, error) { panic("no context") }

func (c *serverConn) PrepareContext(_ context.Context, query string) (driver.Stmt, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	var err error
	c.server.do(func() {
		if err = c.server.refuse; err == nil {
			c.server.prepared[query]++
			c.server.open++
		}
	})
	if err != nil {
		return nil, err
	}
	return &serverStmt{conn: c, query: query}, nil
}

func (c *serverConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	c.server.do(func() { c.server.text[query]++ })
	return &serverRows{query: query}, nil
}

func (c *serverConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	if c.server.begin != nil {
		c.server.begin(ctx)
	}
	return serverTx{c.server}, c.check()
}

type serverTx struct{ server *server }

func (t serverTx) Commit() error { t.server.do(func() { t.server.ended++ }); return nil }

func (t serverTx) Rollback() error { return t.Commit() }

type serverStmt struct {
	conn   *serverConn
	query  string
	closed bool
}

func (s *serverStmt) Close() error {
	if s.closed {
		panic("closed twice")
	}
	s.closed = true
	s.conn.server.do(func() { s.conn.server.open-- })
	return nil
}

func (*serverStmt) NumInput() int                              { return -1 }
func (*serverStmt) Exec([]driver.Value) (driver.Result, error) { return driver.RowsAffected(1), nil }

func (s *serverStmt) Query([]driver.Value) (driver.Rows, error) {
	if s.closed {
		panic("used after close")
	}
	if err := s.conn.check(); err != nil {
		return nil, err
	}
	var err error
	s.conn.server.do(func() { err = s.conn.server.fail })
	if err != nil {
		return nil, err
	}
	return &serverRows{query: s.query}, nil
}

type serverRows struct {
	query string
	done  bool
}

func (*serverRows) Columns() []string { return []string{"query"} }
func (*serverRows) Close() error      { return nil }

func (r *serverRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	dest[0], r.done = r.query, true
	return nil
}

var queryColumn = []*db.Column{{Name: "query", Kind: db.KindString}}

// run expects the answer to a query.
func run(t *testing.T, c Conn, query string) {
	t.Helper()
	if err := ask(t.Context(), c, query); err != nil {
		t.Error(err)
	}
}

func ask(ctx context.Context, c Conn, query string) error {
	rows, err := c.Query(ctx, query, nil, queryColumn)
	if err != nil {
		return fmt.Errorf("%s: %w", query, err)
	}
	defer rows.Close()
	var got string
	if !rows.Next() {
		return fmt.Errorf("%s: no row, %w", query, rows.Err())
	}
	if err := rows.Scan(&got); err != nil || got != query {
		return fmt.Errorf("%s: got %s, %w", query, got, err)
	}
	return nil
}

func TestPreparedStatements(t *testing.T) {
	t.Parallel()
	errRefused := errors.New("too many statements")
	setup := func(t *testing.T, conns, size int) (*server, *SQLPool) {
		s, pool := newServer(t, conns)
		return s, &SQLPool{DB: pool, Statements: NewStatements(pool, size), Refused: func(err error) bool { return errors.Is(err, errRefused) }}
	}
	want := func(t *testing.T, s *server, query string, prepared, text, open int) {
		t.Helper()
		if p, n, o := s.counts(query); p != prepared || n != text || o != open {
			t.Errorf("%s: prepared %d times, ran %d times as text, %d statements are open, want %d, %d, %d", query, p, n, o, prepared, text, open)
		}
	}

	t.Run("prepared on the second use", func(t *testing.T) {
		s, p := setup(t, 1, 0)
		run(t, p, "a")
		want(t, s, "a", 0, 1, 0)
		for range 10 {
			run(t, p, "a")
		}
		want(t, s, "a", 1, 1, 1)
	})

	t.Run("off", func(t *testing.T) {
		s, p := setup(t, 1, -1)
		for range 3 {
			run(t, p, "a")
		}
		want(t, s, "a", 0, 3, 0)
		if err := p.Close(); err != nil {
			t.Error(err)
		}
	})

	// With a single connection, a transaction that waits for another one would
	// never end.
	t.Run("transaction", func(t *testing.T) {
		s, p := setup(t, 1, 0)
		inTx := func(times int) {
			t.Helper()
			tx, err := p.Begin(t.Context(), false)
			if err != nil {
				t.Fatal(err)
			}
			for range times {
				run(t, tx, "a")
			}
			if err := tx.Commit(t.Context()); err != nil {
				t.Error(err)
			}
		}
		inTx(3)
		want(t, s, "a", 0, 3, 0)
		inTx(3)
		inTx(1)
		want(t, s, "a", 1, 3, 1)

		// What a transaction asked for can be prepared by a query before the
		// next one starts.
		tx, err := p.Begin(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		run(t, tx, "b")
		run(t, tx, "b")
		if err := tx.Rollback(t.Context()); err != nil {
			t.Error(err)
		}
		run(t, p, "b")
		inTx(0)
		want(t, s, "b", 1, 2, 2)
	})

	t.Run("bounded", func(t *testing.T) {
		s, p := setup(t, 1, 4)
		run(t, p, "hot")
		for i := range 100 {
			run(t, p, "hot")
			run(t, p, fmt.Sprint("rare", i))
		}
		want(t, s, "hot", 1, 1, 1)
		for i := range 100 {
			run(t, p, fmt.Sprint("twice", i))
			run(t, p, fmt.Sprint("twice", i))
			if _, _, open := s.counts(""); open > 4 {
				t.Fatalf("%d open statements", open)
			}
		}
	})

	t.Run("refused by prepare", func(t *testing.T) {
		s, p := setup(t, 1, 0)
		s.do(func() { s.refuse = errRefused })
		for range 3 {
			run(t, p, "a")
		}
		want(t, s, "a", 0, 3, 0)
		s.do(func() { s.refuse = nil })
		for range textRunsAfterFailure {
			run(t, p, "a")
		}
		want(t, s, "a", 1, 3+textRunsAfterFailure-1, 1)
	})

	t.Run("refused later", func(t *testing.T) {
		s, p := setup(t, 1, 0)
		run(t, p, "a")
		run(t, p, "a")
		s.do(func() { s.fail = errRefused })
		run(t, p, "a")
		want(t, s, "a", 1, 2, 0)
		s.do(func() { s.fail = nil })

		run(t, p, "b")
		run(t, p, "b")
		tx, err := p.Begin(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		s.do(func() { s.fail = errRefused })
		run(t, tx, "b")
		if err := tx.Commit(t.Context()); err != nil {
			t.Error(err)
		}
		want(t, s, "b", 1, 2, 0)
	})

	t.Run("another error is returned", func(t *testing.T) {
		s, p := setup(t, 1, 0)
		run(t, p, "a")
		run(t, p, "a")
		s.do(func() { s.fail = errOther })
		if err := ask(t.Context(), p, "a"); !errors.Is(err, errOther) {
			t.Errorf("got %v", err)
		}
		want(t, s, "a", 1, 1, 1)
	})

	t.Run("canceled while it is prepared", func(t *testing.T) {
		s, p := setup(t, 1, 0)
		run(t, p, "a")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := ask(ctx, p, "a"); !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
		run(t, p, "a")
		want(t, s, "a", 1, 1, 1)
	})

	t.Run("lost connection", func(t *testing.T) {
		s, p := setup(t, 1, 0)
		run(t, p, "a")
		run(t, p, "a")
		s.do(func() { s.down = true })
		if err := ask(t.Context(), p, "a"); !errors.Is(err, driver.ErrBadConn) {
			t.Errorf("got %v", err)
		}
		s.do(func() { s.down = false })
		run(t, p, "a")
		if prepared, text, _ := s.counts("a"); prepared != 2 || text != 1 {
			t.Errorf("prepared %d times, ran %d times as text", prepared, text)
		}
	})

	t.Run("close", func(t *testing.T) {
		s, p := setup(t, 2, 0)
		for _, q := range []string{"a", "b"} {
			run(t, p, q)
			run(t, p, q)
		}
		// An open result keeps its statement.
		rows, err := p.Query(t.Context(), "a", nil, queryColumn)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.Close(); err != nil {
			t.Error(err)
		}
		var got string
		if !rows.Next() || rows.Scan(&got) != nil || got != "a" {
			t.Errorf("open result: %q, %v", got, rows.Err())
		}
		if err := rows.Close(); err != nil {
			t.Error(err)
		}
		want(t, s, "a", 1, 1, 0)
		run(t, p, "a")
		run(t, p, "a")
		want(t, s, "a", 1, 3, 0)
		if n := p.DB.Stats().InUse; n != 0 {
			t.Errorf("%d connections in use", n)
		}
	})

	t.Run("close after the pool", func(t *testing.T) {
		s, p := setup(t, 1, 0)
		run(t, p, "a")
		run(t, p, "a")
		if err := errors.Join(p.DB.Close(), p.Close()); err != nil {
			t.Error(err)
		}
		want(t, s, "a", 1, 1, 0)
	})
}

// TestPreparedStatementsConcurrently uses more queries than fit, so that statements are
// closed while others run them, and closes the cache in the middle.
func TestPreparedStatementsConcurrently(t *testing.T) {
	t.Parallel()
	s, pool := newServer(t, 8)
	p := &SQLPool{DB: pool, Statements: NewStatements(pool, 4)}
	var wg sync.WaitGroup
	for g := range 32 {
		wg.Go(func() {
			for i := range 500 {
				query := fmt.Sprint("q", rand.N(8))
				var err error
				if i%5 != 0 {
					err = ask(t.Context(), p, query)
				} else {
					var tx TxConn
					if tx, err = p.Begin(t.Context(), false); err == nil {
						err = errors.Join(ask(t.Context(), tx, query), ask(t.Context(), tx, query), tx.Commit(t.Context()))
					}
				}
				if err != nil {
					t.Error(err)
					return
				}
				if g == 0 && i == 400 {
					p.Close()
				}
			}
		})
	}
	wg.Wait()
	if _, _, open := s.counts(""); open != 0 {
		t.Errorf("%d statements were left open", open)
	}
}

// TestTransactionOutlivesContext leaves the end of a transaction to its owner. In
// the background it could overlap with the next user of the connection.
func TestTransactionOutlivesContext(t *testing.T) {
	t.Parallel()
	s, pool := newServer(t, 1)
	p := &SQLPool{DB: pool}
	ended := func(want int) {
		t.Helper()
		time.Sleep(10 * time.Millisecond) // enough for database/sql to end it
		s.do(func() {
			if s.ended != want {
				t.Errorf("%d transactions have ended, want %d", s.ended, want)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	tx, err := p.Begin(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	ended(0)
	if err := tx.Commit(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Commit = %v", err)
	}
	ended(1)
	if err := tx.Rollback(ctx); err != nil {
		t.Errorf("Rollback = %v", err)
	}

	// Canceled while it starts, it is given up together with its connection.
	ctx, cancel = context.WithCancel(t.Context())
	s.begin = func(ctx context.Context) { cancel(); <-ctx.Done() }
	if _, err := p.Begin(ctx, false); !errors.Is(err, context.Canceled) {
		t.Errorf("Begin = %v", err)
	}
	ended(2)
	if stats := pool.Stats(); stats.OpenConnections != 0 {
		t.Errorf("%d connections, %d in use", stats.OpenConnections, stats.InUse)
	}
}
