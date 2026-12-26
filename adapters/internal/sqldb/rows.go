package sqldb

import (
	"bytes"
	"database/sql"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// sqlRows scans the rows of database/sql by the kind of their columns.
type sqlRows struct {
	rows   *sql.Rows
	cols   []*db.Column
	peeked bool
	dest   []any
	cells  []cell
}

func (r *sqlRows) Next() bool {
	if r.peeked {
		r.peeked = false
		return true
	}
	return r.rows.Next()
}

func (r *sqlRows) Err() error   { return r.rows.Err() }
func (r *sqlRows) Close() error { return r.rows.Close() }

func (r *sqlRows) Scan(dest ...any) error {
	if len(dest) != len(r.cols) {
		return fmt.Errorf("sqldb: %d destinations for %d columns", len(dest), len(r.cols))
	}
	if r.dest == nil {
		r.dest = make([]any, len(dest))
		r.cells = make([]cell, len(dest))
	}
	for i, d := range dest {
		switch c := r.cols[i]; c.Kind {
		case db.KindTime, db.KindJSON, db.KindStrings, db.KindInts:
			r.cells[i] = cell{c, d}
			r.dest[i] = &r.cells[i]
		default:
			r.dest[i] = d
		}
	}
	return r.rows.Scan(r.dest...)
}

// cell converts the kinds that database/sql does not.
type cell struct {
	col  *db.Column
	dest any
}

func (c *cell) Scan(src any) error {
	if c.col.Kind != db.KindTime {
		var doc []byte
		switch v := src.(type) {
		case nil:
		case []byte:
			doc = v
		case string:
			doc = []byte(v)
		default:
			return fmt.Errorf("column %s: cannot read %T as JSON", c.col.Physical(), src)
		}
		return ScanJSON(c.col, doc, c.dest)
	}
	if src == nil {
		return store[time.Time](c.col, c.dest, nil)
	}
	t, err := parseTime(src)
	if err != nil {
		return fmt.Errorf("column %s: %w", c.col.Physical(), err)
	}
	if d, ok := c.dest.(*time.Time); ok {
		*d = t
		return nil
	}
	return store(c.col, c.dest, new(t))
}

// ScanJSON stores a JSON document in dest. A nil document is NULL.
func ScanJSON(c *db.Column, doc []byte, dest any) error {
	switch d := dest.(type) {
	case *jsontext.Value:
		*d = bytes.Clone(doc)
		return nil
	case *any:
		*d = nil
	case *[]string:
		*d = nil
	case *[]int64:
		*d = nil
	default:
		// Unmarshal merges into structs and maps, so clear them first.
		if err := json.Unmarshal([]byte("null"), dest); err != nil {
			return fmt.Errorf("column %s: %w", c.Physical(), err)
		}
	}
	if doc == nil {
		return nil
	}
	if err := json.Unmarshal(doc, dest); err != nil {
		// The message of the decoder may quote the stored value.
		return fmt.Errorf("column %s: stored value is not valid JSON for %T", c.Physical(), dest)
	}
	return nil
}

// UTC normalizes a time read from or written to the database.
func UTC(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }

// ISO is the format of JavaScript's Date.toISOString.
const ISO = "2006-01-02T15:04:05.000Z"

var timeLayouts = []string{
	ISO,
	time.RFC3339Nano,
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05.999999999Z07:00",
	"2006-01-02T15:04:05.999999999",
	time.DateOnly,
}

func parseTime(src any) (time.Time, error) {
	var s string
	switch v := src.(type) {
	case time.Time:
		return UTC(v), nil
	case int64: // milliseconds, as Date.getTime and Drizzle write them
		return time.UnixMilli(v).UTC(), nil
	case []byte:
		s = string(v)
	case string:
		s = v
	default:
		return time.Time{}, fmt.Errorf("cannot read %T as a time", src)
	}
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return UTC(t), nil
		}
	}
	return time.Time{}, fmt.Errorf("unknown time format %q", s)
}

// store writes v, or NULL if it is nil, to a *T or **T.
func store[T any](c *db.Column, dest any, v *T) error {
	switch d := dest.(type) {
	case *T:
		if v == nil {
			return fmt.Errorf("column %s: unexpected NULL", c.Physical())
		}
		*d = *v
	case **T:
		*d = v
	default:
		return fmt.Errorf("column %s: cannot scan into %T", c.Physical(), dest)
	}
	return nil
}

// buffered holds a completely read result.
type buffered struct {
	cols  []*db.Column
	cells []any // one pointer per column and row
	next  int
}

// buffer reads rows to the end and closes them.
func buffer(rows db.Rows, cols []*db.Column) (*buffered, error) {
	b, _, err := prefetch(rows, cols, math.MaxInt)
	return b, err
}

// prefetch reads up to limit rows. It closes rows if there are no more, which
// done reports, or after an error.
func prefetch(rows db.Rows, cols []*db.Column, limit int) (b *buffered, done bool, err error) {
	b = &buffered{cols: cols}
	for n := 0; n < limit; n++ {
		if !rows.Next() {
			return b, true, finish(rows)
		}
		at := len(b.cells)
		for _, c := range cols {
			b.cells = append(b.cells, newCell(c.Kind))
		}
		if err := rows.Scan(b.cells[at:]...); err != nil {
			rows.Close()
			return nil, false, err
		}
	}
	return b, false, nil
}

// finish closes a result that was read to the end and returns its error.
func finish(rows interface {
	Err() error
	Close() error
}) error {
	err := rows.Err()
	if cerr := rows.Close(); err == nil {
		err = cerr
	}
	return err
}

// continued is a result whose first rows were prefetched.
type continued struct {
	first *buffered
	rest  db.Rows
	live  bool // rest is on a row
}

func (c *continued) Next() bool {
	if c.first.Next() {
		return true
	}
	c.live = c.rest.Next()
	return c.live
}

func (c *continued) Scan(dest ...any) error {
	if c.live {
		return c.rest.Scan(dest...)
	}
	return c.first.Scan(dest...)
}

func (c *continued) Err() error { return c.rest.Err() }

func (c *continued) Close() error {
	c.first.Close()
	return c.rest.Close()
}

func newCell(k db.Kind) any {
	switch k {
	case db.KindString:
		return new(*string)
	case db.KindInt:
		return new(*int64)
	case db.KindFloat:
		return new(*float64)
	case db.KindBool:
		return new(*bool)
	case db.KindTime:
		return new(*time.Time)
	default:
		return new(jsontext.Value)
	}
}

func (b *buffered) len() int {
	if len(b.cols) == 0 {
		return 0
	}
	return len(b.cells) / len(b.cols)
}

func (b *buffered) Next() bool {
	if b.next >= b.len() {
		b.next = b.len() + 1
		return false
	}
	b.next++
	return true
}

func (b *buffered) Err() error { return nil }

func (b *buffered) Close() error {
	b.next = b.len() + 1
	return nil
}

func (b *buffered) Scan(dest ...any) error {
	if len(dest) != len(b.cols) {
		return fmt.Errorf("sqldb: %d destinations for %d columns", len(dest), len(b.cols))
	}
	if b.next < 1 || b.next > b.len() {
		return fmt.Errorf("sqldb: Scan called without a row")
	}
	row := b.cells[(b.next-1)*len(b.cols):]
	for i, c := range b.cols {
		var err error
		switch v := row[i].(type) {
		case **string:
			err = store(c, dest[i], *v)
		case **int64:
			err = store(c, dest[i], *v)
		case **float64:
			err = store(c, dest[i], *v)
		case **bool:
			err = store(c, dest[i], *v)
		case **time.Time:
			err = store(c, dest[i], *v)
		case *jsontext.Value:
			err = ScanJSON(c, *v, dest[i])
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// first returns the string form of a cell in the first row, for ids.
func (b *buffered) first(i int) any {
	switch v := b.cells[i].(type) {
	case **string:
		if *v != nil {
			return **v
		}
	case **int64:
		if *v != nil {
			return **v
		}
	}
	return nil
}

// drop removes the last column, which the caller did not ask for. The result
// must hold at most one row.
func (b *buffered) drop() {
	n := len(b.cols) - 1
	b.cols = b.cols[:n]
	b.cells = b.cells[:min(n, len(b.cells))]
}

// mapped converts the errors that surface while a result is read.
type mapped struct {
	db.Rows
	wrap func(error) error
}

func (m mapped) Err() error { return m.wrap(m.Rows.Err()) }

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r >= 0x80 })
}
