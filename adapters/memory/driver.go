package memory

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type driver struct {
	db    *DB
	bound map[*db.Table]*binding
}

func (d *driver) Name() string { return "memory" }

func (d *driver) bind(t *db.Table) (*binding, error) {
	if b := d.bound[t]; b != nil {
		return b, nil
	}
	return nil, fmt.Errorf("memory: %s: %w", t.Name, errNoTable)
}

// view is the state a statement works on: a snapshot and, in a transaction,
// its uncommitted writes.
type view struct {
	*driver
	snapshot uint64
	tx       *tx // nil outside a transaction
}

func (v view) read(r *record) []any {
	if v.tx != nil {
		if vals, ok := v.tx.writes[r]; ok {
			return vals
		}
	}
	return r.at(v.snapshot)
}

// match returns the matching rows in insertion order, at most limit unless it
// is 0. The caller holds the lock.
func (v view) match(b *binding, where []db.Cond, limit int) ([]*record, error) {
	conds, err := b.compile(where)
	if err != nil {
		return nil, err
	}
	var out []*record
	check := func(r *record) bool {
		if vals := v.read(r); vals != nil && all(conds, vals) {
			out = append(out, r)
		}
		return limit == 0 || len(out) < limit
	}
	candidates, indexed := b.t.lookup(conds)
	if !indexed {
		candidates = b.t.records
	}
	for _, r := range candidates {
		if !check(r) {
			return out, nil
		}
	}
	if v.tx == nil {
		return out, nil
	}
	// Rows of the transaction are not indexed, and updated ones may have
	// moved to another index entry.
	for _, r := range v.tx.order {
		if r.table != b.t || !indexed && r.head != nil || indexed && slices.Contains(candidates, r) {
			continue // not of this table, or already checked
		}
		if !check(r) {
			break
		}
	}
	return out, nil
}

// lookup returns the records an index offers for one of the conditions.
func (t *table) lookup(conds []predicate) ([]*record, bool) {
	for i := range conds {
		c := &conds[i]
		if c.group != nil || c.fold || c.op != db.OpEq && c.op != db.OpIn {
			continue
		}
		for _, ix := range t.indexes {
			if len(ix.columns) != 1 || ix.columns[0] != c.pos {
				continue
			}
			if c.op == db.OpEq {
				if c.value == nil {
					break
				}
				hits := ix.records[indexKey(c.value)]
				if len(hits) > 1 {
					hits = slices.Clone(hits)
					bySeq(hits)
				}
				return hits, true
			}
			var hits []*record
			for _, k := range c.list {
				for _, r := range ix.records[indexKey(k)] {
					if !slices.Contains(hits, r) {
						hits = append(hits, r)
					}
				}
			}
			bySeq(hits)
			return hits, true
		}
	}
	return nil, false
}

func bySeq(r []*record) {
	slices.SortFunc(r, func(a, b *record) int {
		if a.seq < b.seq {
			return -1
		}
		return 1
	})
}

// conflict returns an error if vals violate a unique index next to other rows.
func (v view) conflict(t *table, self *record, vals []any) error {
	for _, ix := range t.indexes {
		if !ix.unique {
			continue
		}
		k, ok := ix.key(vals)
		if !ok {
			continue
		}
		same := func(r *record) bool {
			o, ok := ix.key(v.read(r))
			return r != self && ok && o == k
		}
		if slices.ContainsFunc(ix.records[k], same) || v.tx != nil && slices.ContainsFunc(v.tx.order, func(r *record) bool { return r.table == t && same(r) }) {
			return fmt.Errorf("memory: %s (%s): %w", t.name, ix.name, db.ErrUnique)
		}
	}
	return nil
}

// write stores a version of a row, or records it in the transaction.
func (v view) write(r *record, vals []any, at uint64) {
	if v.tx != nil {
		v.tx.record(r, vals)
		return
	}
	v.db.push(r, vals, at)
}

func (v view) insert(q *db.Insert) (db.Rows, error) {
	b, err := v.bind(q.Table)
	if err != nil {
		return nil, err
	}
	vals := make([]any, len(b.t.columns))
	for _, a := range q.Values {
		x, err := stored(a.Column, a.Value)
		if err != nil {
			return nil, err
		}
		vals[b.pos[a.Column]] = x
	}
	if vals[b.id] == nil {
		if !b.serial {
			return nil, fmt.Errorf("memory: %s: the database does not generate ids", b.t.name)
		}
		vals[b.id] = v.db.nextSerial(b.t)
	} else if n, ok := vals[b.id].(int64); ok && n > b.t.serial {
		b.t.serial = n
	}
	for _, c := range b.notNull {
		if vals[b.pos[c]] == nil {
			return nil, fmt.Errorf("memory: %s.%s must not be null", b.t.name, c.Physical())
		}
	}
	if err := v.conflict(b.t, nil, vals); err != nil {
		return nil, err
	}
	b.t.seq++
	r := &record{table: b.t, seq: b.t.seq}
	if v.tx == nil {
		v.db.clock++
	}
	v.write(r, vals, v.db.clock)
	if len(q.Returning) == 0 {
		return nil, nil
	}
	return newRows(b.project(vals, q.Returning)), nil
}

func (b *binding) project(vals []any, columns []*db.Column) []any {
	out := make([]any, len(columns))
	for i, c := range columns {
		out[i] = value(vals, b.pos[c])
	}
	return out
}

func (v view) selectRows(q *db.Select) (db.Rows, error) {
	b, err := v.bind(q.Table)
	if err != nil {
		return nil, err
	}
	stop := 0
	if len(q.OrderBy) == 0 && q.Limit > 0 && q.Join == nil {
		stop = q.Offset + q.Limit
	}
	records, err := v.match(b, q.Where, stop)
	if err != nil {
		return nil, err
	}
	if len(q.OrderBy) > 0 {
		slices.SortStableFunc(records, func(x, y *record) int {
			for _, o := range q.OrderBy {
				i := b.pos[o.Column]
				n := order(value(v.read(x), i), value(v.read(y), i))
				if o.Desc {
					n = -n
				}
				if n != 0 {
					return n
				}
			}
			return 0
		})
	}
	out := &rows{}
	skip := q.Offset
	emit := func(row func() []any) bool {
		if skip > 0 {
			skip--
			return true
		}
		out.rows = append(out.rows, row())
		return q.Limit == 0 || len(out.rows) < q.Limit
	}
	if q.Join == nil {
		for _, r := range records {
			if !emit(func() []any { return b.project(v.read(r), q.Columns) }) {
				break
			}
		}
		return out, nil
	}

	j, err := v.bind(q.Join.Table)
	if err != nil {
		return nil, err
	}
	for _, r := range records {
		left := value(v.read(r), b.pos[q.Join.Left])
		if left == nil {
			continue
		}
		on := db.Cond{Column: q.Join.Right, Op: db.OpEq, Value: left}
		found, err := v.match(j, append([]db.Cond{on}, q.Join.Where...), 0)
		if err != nil {
			return nil, err
		}
		for _, o := range found {
			if !emit(func() []any {
				return append(b.project(v.read(r), q.Columns), j.project(v.read(o), q.Join.Columns)...)
			}) {
				return out, nil
			}
		}
	}
	return out, nil
}

func (v view) count(t *db.Table, where []db.Cond) (int64, error) {
	b, err := v.bind(t)
	if err != nil {
		return 0, err
	}
	records, err := v.match(b, where, 0)
	return int64(len(records)), err
}

func (v view) update(q *db.Update) (db.Rows, int64, error) {
	b, err := v.bind(q.Table)
	if err != nil {
		return nil, 0, err
	}
	limit := 0
	if q.One {
		limit = 1
	}
	records, err := v.match(b, q.Where, limit)
	if err != nil {
		return nil, 0, err
	}
	set := make([]any, len(q.Set))
	for i, a := range q.Set {
		if set[i], err = stored(a.Column, a.Value); err != nil {
			return nil, 0, err
		}
		if set[i] == nil && !a.Column.Nullable {
			return nil, 0, fmt.Errorf("memory: %s.%s must not be null", b.t.name, a.Column.Physical())
		}
	}
	// The statement is atomic: nothing is written before every row is valid.
	next := make([][]any, len(records))
	for i, r := range records {
		vals := make([]any, len(b.t.columns))
		copy(vals, v.read(r))
		for i, a := range q.Set {
			p := b.pos[a.Column]
			if a.Add {
				vals[p] = sum(vals[p], set[i])
			} else {
				vals[p] = set[i]
			}
		}
		next[i] = vals
	}
	staged := v
	if len(records) > 1 {
		// Check the new rows against each other, too.
		staged.tx = &tx{writes: map[*record][]any{}}
		if v.tx != nil {
			staged.tx.writes, staged.tx.order = maps.Clone(v.tx.writes), slices.Clone(v.tx.order)
		}
	}
	for i, r := range records {
		if err := staged.conflict(b.t, r, next[i]); err != nil {
			return nil, 0, err
		}
		if len(records) > 1 {
			staged.tx.record(r, next[i])
		}
	}
	if v.tx == nil && len(records) > 0 {
		v.db.clock++
	}
	for i, r := range records {
		v.write(r, next[i], v.db.clock)
	}
	if !q.One {
		return nil, int64(len(records)), nil
	}
	out := &rows{}
	for _, vals := range next {
		out.rows = append(out.rows, b.project(vals, q.Returning))
	}
	return out, int64(len(records)), nil
}

func (v view) delete(q *db.Delete) (db.Rows, int64, error) {
	b, err := v.bind(q.Table)
	if err != nil {
		return nil, 0, err
	}
	limit := 0
	if q.One {
		limit = 1
	}
	records, err := v.match(b, q.Where, limit)
	if err != nil {
		return nil, 0, err
	}
	var out *rows
	if q.One {
		out = &rows{}
		for _, r := range records {
			out.rows = append(out.rows, b.project(v.read(r), q.Returning))
		}
	}
	if v.tx == nil && len(records) > 0 {
		v.db.clock++
	}
	for _, r := range records {
		v.write(r, nil, v.db.clock)
	}
	if out == nil {
		return nil, int64(len(records)), nil
	}
	return out, int64(len(records)), nil
}

// The driver runs every statement on the latest state, under the lock.

func (d *driver) live() view { return view{driver: d, snapshot: latest} }

func (d *driver) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.db.mu.Lock()
	defer d.db.mu.Unlock()
	return d.live().insert(q)
}

func (d *driver) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.db.mu.RLock()
	defer d.db.mu.RUnlock()
	return d.live().selectRows(q)
}

func (d *driver) Count(ctx context.Context, t *db.Table, where []db.Cond) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	d.db.mu.RLock()
	defer d.db.mu.RUnlock()
	return d.live().count(t, where)
}

func (d *driver) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	d.db.mu.Lock()
	defer d.db.mu.Unlock()
	return d.live().update(q)
}

func (d *driver) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	d.db.mu.Lock()
	defer d.db.mu.Unlock()
	return d.live().delete(q)
}

func (d *driver) Begin(ctx context.Context) (db.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d.db.mu.Lock()
	defer d.db.mu.Unlock()
	d.db.active[d.db.clock]++
	return &tx{driver: d, snapshot: d.db.clock, writes: map[*record][]any{}}, nil
}

// tx collects writes on top of a snapshot.
type tx struct {
	*driver
	snapshot uint64

	mu     sync.Mutex
	done   bool
	writes map[*record][]any // nil values for a deleted row
	order  []*record         // keys of writes, in the order of the first write
}

var errTxDone = errors.New("memory: transaction has ended")

func (t *tx) record(r *record, vals []any) {
	if _, ok := t.writes[r]; !ok {
		t.order = append(t.order, r)
	}
	t.writes[r] = vals
}

// enter locks the transaction and the database for a statement. Only inserts
// change shared state before the commit, namely the serial id.
func (t *tx) enter(ctx context.Context, write bool) (view, func(), error) {
	if err := ctx.Err(); err != nil {
		return view{}, nil, err
	}
	t.mu.Lock()
	if t.done {
		t.mu.Unlock()
		return view{}, nil, errTxDone
	}
	lock, unlock := t.db.mu.RLock, t.db.mu.RUnlock
	if write {
		lock, unlock = t.db.mu.Lock, t.db.mu.Unlock
	}
	lock()
	return view{driver: t.driver, snapshot: t.snapshot, tx: t}, func() { unlock(); t.mu.Unlock() }, nil
}

func (t *tx) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	v, leave, err := t.enter(ctx, true)
	if err != nil {
		return nil, err
	}
	defer leave()
	return v.insert(q)
}

func (t *tx) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	v, leave, err := t.enter(ctx, false)
	if err != nil {
		return nil, err
	}
	defer leave()
	return v.selectRows(q)
}

func (t *tx) Count(ctx context.Context, tbl *db.Table, where []db.Cond) (int64, error) {
	v, leave, err := t.enter(ctx, false)
	if err != nil {
		return 0, err
	}
	defer leave()
	return v.count(tbl, where)
}

func (t *tx) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	v, leave, err := t.enter(ctx, false)
	if err != nil {
		return nil, 0, err
	}
	defer leave()
	return v.update(q)
}

func (t *tx) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	v, leave, err := t.enter(ctx, false)
	if err != nil {
		return nil, 0, err
	}
	defer leave()
	return v.delete(q)
}

// Begin implements [db.Driver]. Transactions do not nest.
func (t *tx) Begin(context.Context) (db.Tx, error) { return nil, db.ErrNoTransactions }

func (t *tx) Commit(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return errTxDone
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	t.done = true
	err := t.apply()
	t.db.release(t.snapshot)
	return err
}

func (t *tx) apply() error {
	d := t.db
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range t.order {
		if r.head != nil && r.head.at > t.snapshot {
			return fmt.Errorf("memory: %s: row was changed: %w", r.table.name, db.ErrTxConflict)
		}
	}
	// The latest state may hold rows that the snapshot does not show.
	now := view{driver: t.driver, snapshot: latest, tx: t}
	for _, r := range t.order {
		if vals := t.writes[r]; vals != nil && now.conflict(r.table, r, vals) != nil {
			return fmt.Errorf("memory: %s: unique value was taken: %w", r.table.name, db.ErrTxConflict)
		}
	}
	d.clock++
	for _, r := range t.order {
		vals := t.writes[r]
		if vals == nil && r.head == nil {
			continue // inserted and deleted again
		}
		d.push(r, vals, d.clock)
	}
	return nil
}

func (t *tx) Rollback(context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return nil
	}
	t.done = true
	t.db.release(t.snapshot)
	return nil
}

// rows is a finished result.
type rows struct {
	rows [][]any
	cur  []any
}

func newRows(r ...[]any) *rows { return &rows{rows: r} }

func (r *rows) Next() bool {
	if len(r.rows) == 0 {
		r.cur = nil
		return false
	}
	r.cur, r.rows = r.rows[0], r.rows[1:]
	return true
}

func (r *rows) Err() error { return nil }

func (r *rows) Close() error {
	r.rows, r.cur = nil, nil
	return nil
}

func (r *rows) Scan(dest ...any) error {
	if len(dest) != len(r.cur) {
		return fmt.Errorf("memory: scan of %d columns into %d destinations", len(r.cur), len(dest))
	}
	for i, d := range dest {
		if err := scan(d, r.cur[i]); err != nil {
			return err
		}
	}
	return nil
}
