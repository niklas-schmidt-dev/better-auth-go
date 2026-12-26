// Package memory is a storage driver that keeps everything in the memory of
// the process. It is made for tests and prototypes:
//
//	auth, err := betterauth.New(ctx, betterauth.Config{Database: memory.New(), ...})
//
// It behaves like a SQL database with snapshot isolation: a transaction sees
// the state at its start plus its own writes, others see its writes once it
// commits, and a commit fails with [db.ErrTxConflict] if another writer was
// faster on the same row, which makes Conn.InTx run the work again. Unique
// columns, unique indexes and required columns are enforced. Foreign keys are
// not: like Better Auth's own in-memory adapter, it neither checks references
// nor cascades deletes.
package memory

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// DB is an in-memory database. The zero value is empty and ready to use. It
// implements [db.Opener]; everything opened on one DB shares its data.
type DB struct {
	mu     sync.RWMutex
	tables map[string]*table
	clock  uint64         // time of the last commit
	active map[uint64]int // snapshots in use, with their number of transactions
	dirty  []*record      // records with versions that a snapshot kept alive
}

// New returns an empty database.
func New() *DB { return &DB{} }

// Open creates the tables that are missing and returns a driver for them.
func (d *DB) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tables == nil {
		d.tables = map[string]*table{}
		d.active = map[uint64]int{}
	}
	drv := &driver{db: d, bound: make(map[*db.Table]*binding, len(opts.Schema))}
	for _, t := range opts.Schema {
		tbl := d.tables[t.Name]
		if tbl == nil {
			tbl = &table{name: t.Name, columns: map[string]int{}}
			d.tables[t.Name] = tbl
		}
		drv.bound[t] = tbl.bind(t)
	}
	return drv, nil
}

// Rows returns a copy of the committed rows of a table in the order they were
// inserted, by physical table and column names. Columns holding NULL are left
// out. JSON is returned as jsontext.Value.
func (d *DB) Rows(name string) []map[string]any {
	d.mu.RLock()
	defer d.mu.RUnlock()
	t := d.tables[name]
	if t == nil {
		return nil
	}
	var out []map[string]any
	for _, r := range t.records {
		vals := r.committed()
		if vals == nil {
			continue
		}
		row := map[string]any{}
		for name, i := range t.columns {
			if i < len(vals) && vals[i] != nil {
				row[name] = vals[i]
			}
		}
		out = append(out, row)
	}
	return out
}

// table is the storage of one physical table. A row is a slice of values by
// column position. It is never modified once stored, and may be shorter than
// the number of columns, which means NULL.
type table struct {
	name    string
	columns map[string]int
	records []*record // in insertion order
	removed int       // records that are gone but still listed
	indexes []*index
	serial  int64 // last generated id
	seq     uint64
}

// index finds records by the values of its columns. It covers every version
// that is still stored, so hits must be checked against the wanted snapshot.
type index struct {
	columns []int
	name    string
	unique  bool
	records map[any][]*record
}

type record struct {
	table *table
	seq   uint64
	head  *version
	dirty bool // listed in DB.dirty
}

type version struct {
	at   uint64
	vals []any // nil when deleted
	prev *version
}

// latest is the snapshot of statements outside a transaction.
const latest = ^uint64(0)

func (r *record) at(snapshot uint64) []any {
	for v := r.head; v != nil; v = v.prev {
		if v.at <= snapshot {
			return v.vals
		}
	}
	return nil
}

func (r *record) committed() []any { return r.at(latest) }

// binding maps a logical table to its storage.
type binding struct {
	t       *table
	meta    *db.Table
	pos     map[*db.Column]int
	id      int
	serial  bool
	notNull []*db.Column
}

func (t *table) bind(meta *db.Table) *binding {
	b := &binding{t: t, meta: meta, pos: make(map[*db.Column]int, len(meta.Columns))}
	for _, c := range meta.Columns {
		i, ok := t.columns[c.Physical()]
		if !ok {
			i = len(t.columns)
			t.columns[c.Physical()] = i
		}
		b.pos[c] = i
		if c.Name == "id" {
			b.id, b.serial = i, c.Kind == db.KindInt
		} else if !c.Nullable {
			b.notNull = append(b.notNull, c)
		}
		if c.Name == "id" || c.Unique || c.Index {
			t.addIndex(index{columns: []int{i}, unique: c.Unique || c.Name == "id", name: c.Physical()})
		}
	}
	for _, ix := range meta.Indexes {
		if !ix.Unique && len(ix.Columns) > 1 {
			continue // the planner only uses single columns
		}
		idx := index{unique: ix.Unique, name: ix.Name}
		for _, name := range ix.Columns {
			idx.columns = append(idx.columns, b.pos[meta.Column(name)])
		}
		t.addIndex(idx)
	}
	return b
}

func (t *table) addIndex(ix index) {
	for _, o := range t.indexes {
		if slices.Equal(o.columns, ix.columns) {
			o.unique = o.unique || ix.unique
			return
		}
	}
	ix.records = map[any][]*record{}
	t.indexes = append(t.indexes, &ix)
	for _, r := range t.records {
		for v := r.head; v != nil; v = v.prev {
			ix.add(r, v)
		}
	}
}

func value(vals []any, i int) any {
	if i < len(vals) {
		return vals[i]
	}
	return nil
}

// key returns the index key of a row. Rows with NULL in a column have none.
func (ix *index) key(vals []any) (any, bool) {
	if vals == nil {
		return nil, false
	}
	if len(ix.columns) == 1 {
		k := indexKey(value(vals, ix.columns[0]))
		return k, k != nil
	}
	var b strings.Builder
	for _, i := range ix.columns {
		v := indexKey(value(vals, i))
		if v == nil {
			return nil, false
		}
		s := fmt.Sprint(v)
		fmt.Fprintf(&b, "%d:%s", len(s), s)
	}
	return b.String(), true
}

// add enters a version, unless an older one has the same key already.
func (ix *index) add(r *record, v *version) {
	k, ok := ix.key(v.vals)
	if !ok {
		return
	}
	for old := v.prev; old != nil; old = old.prev {
		if o, ok := ix.key(old.vals); ok && o == k {
			return
		}
	}
	ix.records[k] = append(ix.records[k], r)
}

// drop removes the entry of a version unless another version has the same key.
func (ix *index) drop(r *record, vals []any) {
	k, ok := ix.key(vals)
	if !ok {
		return
	}
	for v := r.head; v != nil; v = v.prev {
		if o, ok := ix.key(v.vals); ok && o == k {
			return
		}
	}
	rest := slices.DeleteFunc(ix.records[k], func(o *record) bool { return o == r })
	if len(rest) == 0 {
		delete(ix.records, k)
	} else {
		ix.records[k] = rest
	}
}

// oldest returns the oldest snapshot still in use. The caller holds the lock.
func (d *DB) oldest() uint64 {
	low := d.clock
	for at := range d.active {
		low = min(low, at)
	}
	return low
}

// push commits a new version of a record. The caller holds the lock and has
// checked the version.
func (d *DB) push(r *record, vals []any, at uint64) {
	t := r.table
	if r.head == nil {
		t.records = append(t.records, r)
	}
	r.head = &version{at: at, vals: vals, prev: r.head}
	for _, ix := range t.indexes {
		ix.add(r, r.head)
	}
	if len(d.active) == 0 {
		r.prune(at)
	} else if !r.dirty {
		r.dirty = true
		d.dirty = append(d.dirty, r)
	}
}

// prune forgets versions that no snapshot from oldest on can see. It reports
// whether only one is left.
func (r *record) prune(oldest uint64) bool {
	keep := r.head
	for keep != nil && keep.at > oldest {
		keep = keep.prev
	}
	if keep == nil {
		return r.head.prev == nil
	}
	old := keep.prev
	keep.prev = nil
	gone := keep == r.head && keep.vals == nil
	if gone {
		r.head = nil
		r.table.removed++
	}
	for ; old != nil; old = old.prev {
		for _, ix := range r.table.indexes {
			ix.drop(r, old.vals)
		}
	}
	if t := r.table; gone && t.removed > 32 && t.removed > len(t.records)/2 {
		t.records = slices.DeleteFunc(t.records, func(r *record) bool { return r.head == nil })
		t.removed = 0
	}
	return keep == r.head || gone
}

// release ends the use of a snapshot and cleans up what it kept alive.
func (d *DB) release(snapshot uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.active[snapshot]--; d.active[snapshot] > 0 {
		return
	}
	delete(d.active, snapshot)
	oldest := d.oldest()
	d.dirty = slices.DeleteFunc(d.dirty, func(r *record) bool {
		r.dirty = !r.prune(oldest)
		return !r.dirty
	})
}

func (d *DB) nextSerial(t *table) int64 {
	t.serial++
	return t.serial
}

var errNoTable = errors.New("table was not part of the schema the driver was opened with")
