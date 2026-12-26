package sqldb

import (
	"context"
	"database/sql"
	"slices"
	"sync"
)

const (
	defaultStatements = 128
	// textRunsAfterFailure is how often a query runs as text after the database
	// refused to prepare it.
	textRunsAfterFailure = 256
)

// Statements prepares the queries that a pool runs again and again. The first
// time a query runs as text, so that a list of unusual length or a rare filter
// costs nothing.
//
// database/sql takes care of the connections: a sql.Stmt is prepared on each one
// that runs it, and forgotten for those that were closed. The databases compile
// a statement again by themselves when the schema has changed.
type Statements struct {
	db  *sql.DB
	max int

	mu      sync.Mutex
	entries map[string]*statement
	pending []*statement // wanted by transactions
	clock   uint64
	closed  bool
}

// statement is a query that was seen before. All fields but the first are guarded
// by Statements.mu.
type statement struct {
	query string
	stmt  *sql.Stmt // nil while the query runs as text
	state statementState
	wait  int    // how often it still runs as text
	used  uint64 // time of the last use
	users int    // calls that hold stmt
}

type statementState uint8

const (
	idle      statementState = iota
	wanted                   // listed in Statements.pending
	preparing                // by one of the callers
	dropped                  // no longer an entry; its last user closes it
)

// NewStatements returns a cache for size statements. Zero is the default size,
// and a negative one returns nil, a cache that prepares nothing.
func NewStatements(pool *sql.DB, size int) *Statements {
	switch {
	case size < 0:
		return nil
	case size == 0:
		size = defaultStatements
	}
	return &Statements{db: pool, max: size, entries: make(map[string]*statement)}
}

// get returns the prepared statement of a query, or nil if the query has to run as
// text. The caller hands it to put afterwards.
//
// Preparing takes a connection. A transaction has one already and must not wait
// for another, so it leaves that to Prepare.
func (s *Statements) get(ctx context.Context, query string, inTx bool) *statement {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.clock++
	e := s.entries[query]
	if e == nil {
		victim := s.add(&statement{query: query})
		s.mu.Unlock()
		closeStatements(victim)
		return nil
	}
	e.used = s.clock
	if e.stmt != nil {
		e.users++
		s.mu.Unlock()
		return e
	}
	prepare := false
	switch {
	case e.wait > 0:
		e.wait--
	case e.state == preparing:
	case !inTx:
		prepare, e.state = true, preparing
	case e.state == idle:
		e.state = wanted
		s.pending = append(s.pending, e)
	}
	s.mu.Unlock()
	if prepare && s.prepare(ctx, e) {
		return e
	}
	return nil
}

// add stores an entry and returns the statement that made room for it, if any.
func (s *Statements) add(e *statement) *sql.Stmt {
	var victim *statement
	if s.entries[e.query] == nil && len(s.entries) >= s.max {
		for _, have := range s.entries {
			if victim == nil || have.before(victim) {
				victim = have
			}
		}
	}
	e.used = s.clock
	s.entries[e.query] = e
	if victim == nil {
		return nil
	}
	return s.drop(victim)
}

// before orders entries for removal. One that is not prepared goes first, so that
// a flood of different queries does not push out the useful ones.
func (e *statement) before(other *statement) bool {
	if (e.stmt == nil) != (other.stmt == nil) {
		return e.stmt == nil
	}
	return e.used < other.used
}

// drop removes an entry. It returns the statement if nobody uses it any more.
func (s *Statements) drop(e *statement) *sql.Stmt {
	if s.entries[e.query] == e {
		delete(s.entries, e.query)
	}
	e.state = dropped
	if e.users > 0 {
		return nil
	}
	return e.stmt
}

func closeStatements(list ...*sql.Stmt) {
	for _, stmt := range list {
		if stmt != nil {
			_ = stmt.Close() // a failure concerns a connection that is about to go
		}
	}
}

// prepare completes an entry. On success the caller holds it.
func (s *Statements) prepare(ctx context.Context, e *statement) bool {
	stmt, err := s.db.PrepareContext(ctx, e.query)
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.state == preparing {
		e.state = idle
	}
	if err != nil {
		// Running the query as text either works or explains the error.
		if ctx.Err() == nil {
			e.wait = textRunsAfterFailure
		}
		return false
	}
	e.stmt = stmt
	e.users++
	return true
}

// Prepare prepares what transactions have asked for. The caller must not hold a
// connection.
func (s *Statements) Prepare(ctx context.Context) {
	if s == nil {
		return
	}
	s.mu.Lock()
	list := s.pending
	s.pending = nil
	list = slices.DeleteFunc(list, func(e *statement) bool { return e.state != wanted })
	for _, e := range list {
		e.state = preparing
	}
	s.mu.Unlock()
	for _, e := range list {
		if s.prepare(ctx, e) {
			s.put(e, false)
		}
	}
}

// put ends the use of a statement. It is replaced by its text for a while if the
// database refused to run it.
func (s *Statements) put(e *statement, refused bool) {
	s.mu.Lock()
	e.users--
	var unused *sql.Stmt
	switch {
	case e.state == dropped:
		unused = s.drop(e)
	case refused:
		unused = s.drop(e)
		s.add(&statement{query: e.query, wait: textRunsAfterFailure})
	}
	s.mu.Unlock()
	closeStatements(unused)
}

// Close closes all statements. Queries run as text from then on.
func (s *Statements) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	s.closed = true
	var unused []*sql.Stmt
	for _, e := range s.entries {
		unused = append(unused, s.drop(e))
	}
	s.pending = nil
	s.mu.Unlock()
	closeStatements(unused...)
	return nil
}
