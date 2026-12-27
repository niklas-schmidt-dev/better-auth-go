package db

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"sync"
)

// Conn stores and loads models through a driver. It is safe for concurrent
// use.
//
// Every method joins the transaction that ctx carries, see [Conn.InTx].
// Without one each call is atomic by itself.
type Conn struct {
	driver Driver
	schema Schema
	ids    IDs
	limit  int
	log    *slog.Logger
	trace  TraceFunc

	mappings   sync.Map // reflect.Type to *compiledMapping
	warnSerial sync.Once
}

type compiledMapping struct {
	m   *mapping
	err error
}

// ConnOptions configures a [Conn].
type ConnOptions struct {
	// IDs must be the strategy the schema was resolved with.
	IDs IDs
	// DefaultLimit caps Find calls without a Limit. The default is 100.
	DefaultLimit int
	// Logger receives failures that cannot be returned. The default is
	// slog.Default().
	Logger *slog.Logger
	// Models are checked against the schema by NewConn. Others are checked on
	// first use.
	Models []Model
	// Trace observes every statement.
	Trace TraceFunc
}

// TraceFunc is called before a statement. The returned context is passed to
// the driver, and the returned function is called with the outcome.
type TraceFunc func(ctx context.Context, op Operation) (context.Context, func(error))

// Operation describes a statement to a [TraceFunc].
type Operation struct {
	// Name is the name Better Auth's tracing uses: "create", "findOne",
	// "findMany", "count", "update", "updateMany", "delete", "deleteMany",
	// "consumeOne".
	Name string
	// Table is the physical table name.
	Table string
}

// NewConn connects models to a driver that was opened for the schema.
func NewConn(driver Driver, schema Schema, opts ConnOptions) (*Conn, error) {
	c := &Conn{driver: driver, schema: schema, ids: opts.IDs, limit: opts.DefaultLimit, log: opts.Logger, trace: opts.Trace}
	if c.limit <= 0 {
		c.limit = 100
	}
	if c.log == nil {
		c.log = slog.Default()
	}
	if c.ids.mode == idCustom && c.ids.generate == nil {
		return nil, errors.New("db: CustomIDs needs a generator")
	}
	if err := schema.validate(opts.IDs); err != nil {
		return nil, err
	}
	var errs []error
	for _, m := range opts.Models {
		t := reflect.TypeOf(m)
		if t.Kind() == reflect.Pointer {
			t = t.Elem()
		}
		if _, err := c.compile(t); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return c, nil
}

// Driver returns the driver, for optional capabilities such as [Migrator]. Its
// statements do not join transactions.
func (c *Conn) Driver() Driver { return c.driver }

// Schema returns the resolved schema. It must not be changed.
func (c *Conn) Schema() Schema { return c.schema }

// Table returns the resolved table of a model.
func (c *Conn) Table[T Model]() (*Table, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return nil, err
	}
	return m.table, nil
}

// ExtraColumns returns the columns of T that have no struct field and live in
// its [Values]: those added by configuration and plugins.
func (c *Conn) ExtraColumns[T Model]() ([]*Column, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return nil, err
	}
	return m.columns[len(m.fields):], nil
}

func (c *Conn) mapping[T Model]() (*mapping, error) {
	t := reflect.TypeFor[T]()
	if v, ok := c.mappings.Load(t); ok {
		e := v.(*compiledMapping)
		return e.m, e.err
	}
	return c.compile(t)
}

func (c *Conn) compile(t reflect.Type) (*mapping, error) {
	e := new(compiledMapping)
	m, err := parseModel(t)
	switch {
	case err != nil:
		e.err = err
	case c.schema.Table(m.key) == nil:
		e.err = fmt.Errorf("db: model %s: %w %q", t, ErrUnknownTable, m.key)
	default:
		e.m, e.err = m.bind(c.schema.Table(m.key), c.ids.Serial())
	}
	v, _ := c.mappings.LoadOrStore(t, e)
	e = v.(*compiledMapping)
	return e.m, e.err
}

// statement is one driver call in progress.
type statement struct {
	d      Driver
	tx     *txState
	op     string
	table  *Table
	finish func(error)
	ended  bool
}

// start selects the driver or transaction for a statement. Statements of one
// transaction run one after the other, also when goroutines share it. The caller
// has to defer abandon, and to call end when the statement is done.
func (c *Conn) start(ctx context.Context, op string, t *Table) (context.Context, statement, error) {
	s := statement{d: c.driver, op: op, table: t}
	if tx := c.txFrom(ctx); tx != nil {
		tx.stmt.Lock()
		if tx.done {
			tx.stmt.Unlock()
			return ctx, s, ErrTxDone
		}
		if tx.tx != nil {
			s.d = tx.tx
		}
		s.tx = tx
	}
	if c.trace != nil {
		traced := false
		defer func() {
			if !traced {
				s.abandon()
			}
		}()
		ctx, s.finish = c.trace(ctx, Operation{Name: op, Table: t.Name})
		traced = true
	}
	return ctx, s, nil
}

var errAbandoned = errors.New("db: panic during the statement")

// abandon ends a statement that a panic has left, for example one in
// Column.Decode. The rollback of the transaction waits for that.
func (s *statement) abandon() {
	if !s.ended {
		s.end(errAbandoned)
	}
}

// end releases the statement and adds context to an error.
func (s *statement) end(err error) error {
	s.ended = true
	if s.tx != nil {
		s.tx.stmt.Unlock()
	}
	if s.finish != nil {
		s.finish(err)
	}
	if err == nil {
		return nil
	}
	return fmt.Errorf("db: %s %s: %w", s.op, s.table.Key, err)
}

// one scans the first row into the struct values and closes rows.
func one(rows Rows, err error, found *bool, scan func(Rows) error) error {
	if err != nil {
		if rows != nil {
			rows.Close()
		}
		return err
	}
	if rows == nil {
		return errors.New("driver returned no rows object")
	}
	defer rows.Close()
	if !rows.Next() {
		return rows.Err()
	}
	if err := scan(rows); err != nil {
		return err
	}
	*found = true
	// Some drivers report the outcome of a write only after the last row.
	for rows.Next() {
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return rows.Close()
}

func (m *mapping) scanOne(rows Rows, v reflect.Value) error {
	s := m.scanner(make([]any, len(m.columns)))
	s.prepare(v)
	if err := rows.Scan(s.dest...); err != nil {
		return err
	}
	return s.finish(v)
}

// First returns the first matching row, or [ErrNotFound].
func (c *Conn) First[T Model](ctx context.Context, q ...Query) (*T, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return nil, err
	}
	v := new(T)
	if err := c.first(ctx, m, q, reflect.ValueOf(v).Elem()); err != nil {
		return nil, err
	}
	return v, nil
}

func (c *Conn) first(ctx context.Context, m *mapping, q []Query, v reflect.Value) error {
	spec, err := compile(m.table, q, useOrder)
	if err != nil {
		return err
	}
	ctx, s, err := c.start(ctx, "findOne", m.table)
	if err != nil {
		return err
	}
	defer s.abandon()
	found := false
	rows, err := s.d.Select(ctx, &Select{Table: m.table, Columns: m.columns, Where: spec.where, OrderBy: spec.order, Limit: 1})
	err = one(rows, err, &found, func(rows Rows) error { return m.scanOne(rows, v) })
	if err := s.end(err); err != nil {
		return err
	}
	if !found {
		return ErrNotFound
	}
	return nil
}

// FirstJoin returns the first pair of rows for which the columns of on are
// equal, or [ErrNotFound], also when only the second row is missing.
// Conditions, orders and columns belong to A; wrap those for B in [Joined].
// The right column must be unique.
func (c *Conn) FirstJoin[A, B Model](ctx context.Context, on On, q ...Query) (*A, *B, error) {
	ma, err := c.mapping[A]()
	if err != nil {
		return nil, nil, err
	}
	mb, err := c.mapping[B]()
	if err != nil {
		return nil, nil, err
	}
	a, b := new(A), new(B)
	if err := c.firstJoin(ctx, ma, mb, on, q, reflect.ValueOf(a).Elem(), reflect.ValueOf(b).Elem()); err != nil {
		return nil, nil, err
	}
	return a, b, nil
}

func (c *Conn) firstJoin(ctx context.Context, ma, mb *mapping, on On, q []Query, a, b reflect.Value) error {
	join, err := joined(ma, mb, on, q, useOrder|useJoin)
	if err != nil {
		return err
	}
	ctx, s, err := c.start(ctx, "findOne", ma.table)
	if err != nil {
		return err
	}
	defer s.abandon()
	found := false
	join.query.Limit = 1
	rows, err := s.d.Select(ctx, &join.query)
	err = one(rows, err, &found, func(rows Rows) error { return join.scanner().scan(rows, a, b) })
	if err := s.end(err); err != nil {
		return err
	}
	if !found {
		return ErrNotFound
	}
	return nil
}

// FindJoin returns the pairs of rows for which the columns of on are equal, in two
// slices of the same length. Rows without a counterpart are left out and do not count
// for a [Limit]. For on and the queries see [Conn.FirstJoin], and for the default
// limit [Conn.Find].
func (c *Conn) FindJoin[A, B Model](ctx context.Context, on On, q ...Query) ([]A, []B, error) {
	ma, err := c.mapping[A]()
	if err != nil {
		return nil, nil, err
	}
	mb, err := c.mapping[B]()
	if err != nil {
		return nil, nil, err
	}
	as, bs := []A{}, []B{}
	err = c.eachJoin(ctx, ma, mb, on, q, func() (a, b reflect.Value) {
		as, bs = append(as, *new(A)), append(bs, *new(B))
		return reflect.ValueOf(&as[len(as)-1]).Elem(), reflect.ValueOf(&bs[len(bs)-1]).Elem()
	})
	if err != nil {
		return nil, nil, err
	}
	return as, bs, nil
}

// eachJoin runs a join and scans every pair into the values target returns.
func (c *Conn) eachJoin(ctx context.Context, ma, mb *mapping, on On, q []Query, target func() (a, b reflect.Value)) error {
	join, err := joined(ma, mb, on, q, useOrder|useLimit|useJoin)
	if err != nil {
		return err
	}
	switch {
	case join.none:
		return nil
	case join.query.Limit == 0:
		join.query.Limit = c.limit
	case join.query.Limit < 0:
		join.query.Limit = 0
	}
	ctx, s, err := c.start(ctx, "findMany", ma.table)
	if err != nil {
		return err
	}
	defer s.abandon()
	return s.end(func() (err error) {
		rows, err := s.d.Select(ctx, &join.query)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, rows.Close()) }()
		pairs := join.scanner()
		for rows.Next() {
			a, b := target()
			if err := pairs.scan(rows, a, b); err != nil {
				return err
			}
		}
		return rows.Err()
	}())
}

// join is a compiled join of two models. The limit of its query is that of
// [compiled].
type join struct {
	a, b  *mapping
	query Select
	none  bool
}

func joined(ma, mb *mapping, on On, q []Query, use usage) (*join, error) {
	spec, err := compile(ma.table, q, use)
	if err != nil {
		return nil, err
	}
	other, err := compile(mb.table, spec.joined, 0)
	if err != nil {
		return nil, err
	}
	left, err := ma.table.lookup(on.Left)
	if err != nil {
		return nil, err
	}
	right, err := mb.table.lookup(on.Right)
	if err != nil {
		return nil, err
	}
	if right.Name != "id" && !right.Unique {
		return nil, &ColumnError{mb.table.Key, right.Name, fmt.Errorf("%w: join column is not unique", ErrInvalidQuery)}
	}
	if left.Kind != right.Kind {
		return nil, &ColumnError{ma.table.Key, left.Name, fmt.Errorf("%w: joined with a column of another type", ErrInvalidQuery)}
	}
	return &join{a: ma, b: mb, none: spec.none, query: Select{
		Table: ma.table, Columns: ma.columns, Where: spec.where, OrderBy: spec.order, Limit: spec.limit, Offset: spec.offset,
		Join: &Join{Table: mb.table, Left: left, Right: right, Columns: mb.columns, Where: other.where},
	}}, nil
}

func (j *join) scanner() pairScanner {
	n := len(j.a.columns)
	dest := make([]any, n+len(j.b.columns))
	return pairScanner{dest, j.a.scanner(dest[:n]), j.b.scanner(dest[n:])}
}

// pairScanner scans rows of a join into two structs each.
type pairScanner struct {
	dest []any
	a, b *scanner
}

func (s pairScanner) scan(rows Rows, a, b reflect.Value) error {
	s.a.prepare(a)
	s.b.prepare(b)
	if err := rows.Scan(s.dest...); err != nil {
		return err
	}
	if err := s.a.finish(a); err != nil {
		return err
	}
	return s.b.finish(b)
}

// Find returns the matching rows, at most ConnOptions.DefaultLimit of them
// unless q has a [Limit] or [NoLimit]. The slice is never nil without an error.
func (c *Conn) Find[T Model](ctx context.Context, q ...Query) ([]T, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return nil, err
	}
	out := []T{}
	err = c.each(ctx, m, q, c.limit, func() reflect.Value {
		out = append(out, *new(T))
		return reflect.ValueOf(&out[len(out)-1]).Elem()
	}, func() bool { return true })
	if err != nil {
		return nil, err
	}
	return out, nil
}

// each runs a select, scans every row into the value target returns and calls
// yield after each.
func (c *Conn) each(ctx context.Context, m *mapping, q []Query, limit int, target func() reflect.Value, yield func() bool) error {
	spec, err := compile(m.table, q, useOrder|useLimit)
	if err != nil {
		return err
	}
	if spec.none {
		return nil
	}
	switch {
	case spec.limit > 0:
		limit = spec.limit
	case spec.limit < 0:
		limit = 0
	}
	ctx, s, err := c.start(ctx, "findMany", m.table)
	if err != nil {
		return err
	}
	defer s.abandon()
	return s.end(func() (err error) {
		rows, err := s.d.Select(ctx, &Select{Table: m.table, Columns: m.columns, Where: spec.where, OrderBy: spec.order, Limit: limit, Offset: spec.offset})
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, rows.Close()) }()
		sc := m.scanner(make([]any, len(m.columns)))
		for rows.Next() {
			v := target()
			sc.prepare(v)
			if err := rows.Scan(sc.dest...); err != nil {
				return err
			}
			if err := sc.finish(v); err != nil {
				return err
			}
			if !yield() {
				return nil
			}
		}
		return rows.Err()
	}())
}

// All iterates over the matching rows without a default limit. An error ends the
// iteration.
//
// The rows are streamed, so the loop holds a connection of the pool until it
// ends, and statements in its body take another one. Inside a transaction the rows
// are read first, so that the loop may use the transaction.
func (c *Conn) All[T Model](ctx context.Context, q ...Query) iter.Seq2[*T, error] {
	return func(yield func(*T, error) bool) {
		m, err := c.mapping[T]()
		if err != nil {
			yield(nil, err)
			return
		}
		var (
			v       *T
			buffer  []*T
			stopped bool
		)
		target := func() reflect.Value {
			v = new(T)
			return reflect.ValueOf(v).Elem()
		}
		// Drivers may keep the connection for a single row, see [Driver].
		single := slices.ContainsFunc(q, func(q Query) bool { return q.kind == queryLimit && q.n == 1 })
		if c.txFrom(ctx) == nil && !single {
			err = c.each(ctx, m, q, 0, target, func() bool {
				stopped = !yield(v, nil)
				return !stopped
			})
		} else {
			err = c.each(ctx, m, q, 0, target, func() bool {
				buffer = append(buffer, v)
				return true
			})
		}
		if err != nil {
			if !stopped {
				yield(nil, err)
			}
			return
		}
		for _, v := range buffer {
			if !yield(v, nil) {
				return
			}
		}
	}
}

// Count returns the number of matching rows.
func (c *Conn) Count[T Model](ctx context.Context, where ...Query) (int, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return 0, err
	}
	spec, err := compile(m.table, where, 0)
	if err != nil {
		return 0, err
	}
	ctx, s, err := c.start(ctx, "count", m.table)
	if err != nil {
		return 0, err
	}
	defer s.abandon()
	n, err := s.d.Count(ctx, m.table, spec.where)
	return int(n), s.end(err)
}

// Insert stores v as a new row with a new id, whatever id v holds, and
// completes v: the id, defaults and generated values are set, and times have
// the stored precision. On error v is unchanged.
//
// A nil pointer means "not given": the column gets its Default or NULL. So
// does a zero value of any other field with a Default, except for bools, whose
// false is stored as is.
func (c *Conn) Insert[T Model](ctx context.Context, v *T) error {
	return c.insertModel[T](ctx, v, false)
}

// InsertWithID is Insert for a row that brings its own id. An empty id, and
// one that does not fit the [IDs] strategy, is replaced by a new one.
func (c *Conn) InsertWithID[T Model](ctx context.Context, v *T) error {
	return c.insertModel[T](ctx, v, true)
}

func (c *Conn) insertModel[T Model](ctx context.Context, v *T, keep bool) error {
	m, err := c.mapping[T]()
	if err != nil {
		return err
	}
	return c.insert(ctx, m, reflect.ValueOf(v).Elem(), keep)
}

func (c *Conn) insert(ctx context.Context, m *mapping, v reflect.Value, keep bool) error {
	if m.partial {
		return fmt.Errorf("%w: insert of the partial model %s", ErrInvalidQuery, m.typ)
	}
	var given Values
	if m.extraAt != nil {
		given = v.FieldByIndex(m.extraAt).Interface().(Values)
	}
	if err := m.checkExtra(given); err != nil {
		return err
	}
	var (
		q      = &Insert{Table: m.table, Values: make([]Assign, 0, len(m.columns))}
		stored = make([]any, len(m.columns))
		// changed marks columns whose stored value may differ from v's.
		changed = make([]bool, len(m.columns))
		newID   any
	)
	for _, i := range m.order {
		f := m.at(i)
		col := f.col
		if col.Name == "id" {
			id, ok := "", false
			if keep {
				id, ok = c.keepID(m.table, m.idOf(v, given))
			} else {
				id, ok = c.newID(m.table)
			}
			changed[i] = true
			if !ok {
				q.Returning = []*Column{col}
				continue
			}
			x, err := col.normalize(id)
			if err != nil {
				return &ColumnError{m.table.Key, col.Name, err}
			}
			stored[i] = x
			q.Values = append(q.Values, Assign{Column: col, Value: x})
			continue
		}

		var x any
		set := false
		if i < len(m.fields) {
			x = f.value(v)
			set = x != nil
		} else {
			x, set = given[col.Name]
		}
		if col.Default != nil && (!set || x == nil && !col.Nullable) {
			x, set, changed[i] = col.Default(), true, true
		}
		x, set, err := col.encode(x, set)
		if err != nil {
			return &ColumnError{m.table.Key, col.Name, err}
		}
		if col.missing(x) {
			return &ColumnError{m.table.Key, col.Name, ErrNull}
		}
		stored[i] = x
		changed[i] = changed[i] || col.Kind == KindTime || col.Encode != nil || col.Decode != nil
		if set {
			q.Values = append(q.Values, Assign{Column: col, Value: x})
		}
	}

	ctx, s, err := c.start(ctx, "create", m.table)
	if err != nil {
		return err
	}
	defer s.abandon()
	rows, err := s.d.Insert(ctx, q)
	switch {
	case q.Returning != nil:
		found := false
		h := holder(q.Returning[0])
		err = one(rows, err, &found, func(rows Rows) error { return rows.Scan(h) })
		if err == nil && !found {
			err = errors.New("driver did not return the generated id")
		}
		newID = held(h)
	case rows != nil:
		if err == nil {
			err = rows.Err()
		}
		err = errors.Join(err, rows.Close())
	}
	if err := s.end(err); err != nil {
		return err
	}
	return m.writeBack(v, stored, changed, newID)
}

func (m *mapping) checkExtra(given Values) error {
	known := 0
	for i := range m.extra {
		if _, ok := given[m.extra[i].col.Name]; ok {
			known++
		}
	}
	if known == len(given) {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(given)) {
		if m.table.Column(name) == nil {
			return &ColumnError{m.table.Key, name, ErrUnknownColumn}
		}
		if !slices.ContainsFunc(m.extra, func(f boundField) bool { return f.col.Name == name }) {
			return &ColumnError{m.table.Key, name, fmt.Errorf("%w: column has a struct field", ErrInvalidValue)}
		}
	}
	return nil
}

func (m *mapping) idOf(v reflect.Value, given Values) string {
	if m.id < 0 {
		id, _ := given["id"].(string)
		return id
	}
	x, _ := KindString.normalize(m.fields[m.id].value(v))
	id, _ := x.(string)
	return id
}

// encode turns an application value into the stored one.
func (c *Column) encode(x any, set bool) (any, bool, error) {
	if c.Encode != nil {
		var err error
		if x, err = c.Encode(x); err != nil {
			return nil, false, err
		}
		set = set || x != nil
	}
	x, err := c.normalize(x)
	if err != nil {
		return nil, false, err
	}
	return x, set, c.checkEnum(x)
}

// missing reports whether a stored value leaves a required column empty. An
// empty string refers to no row.
func (c *Column) missing(x any) bool { return !c.Nullable && (x == nil || x == "" && c.IsID()) }

// writeBack completes a model after an insert.
func (m *mapping) writeBack(v reflect.Value, stored []any, changed []bool, newID any) error {
	var extra Values
	if len(m.extra) > 0 {
		extra = make(Values, len(m.extra))
	}
	for i, x := range stored {
		f := m.at(i)
		if f.col.Name == "id" && newID != nil {
			x = newID
		}
		if i < len(m.fields) && !changed[i] {
			continue
		}
		x, err := f.decoded(x)
		if err == nil {
			if i < len(m.fields) {
				err = assign(v.FieldByIndex(f.index), x)
			} else {
				extra[f.col.Name] = x
			}
		}
		if err != nil {
			return &ColumnError{m.table.Key, f.col.Name, err}
		}
	}
	if extra != nil {
		v.FieldByIndex(m.extraAt).Set(reflect.ValueOf(extra))
	}
	return nil
}

// Patch holds the new values of an update by logical column name. nil is NULL
// and [Add] a relative change.
type Patch map[string]any

// Delta is a relative change of a numeric column.
type Delta struct{ n any }

// Add changes a numeric column by n, atomically with the rest of the update. A
// column that holds NULL counts as zero.
func Add[N ~int | ~int32 | ~int64 | ~float64](n N) Delta { return Delta{n} }

func (m *mapping) assigns(set Patch) ([]Assign, error) {
	out := make([]Assign, 0, len(set)+1)
	used, absolute := 0, len(set) == 0
	for name, v := range set {
		if _, relative := v.(Delta); !relative {
			absolute = true
		}
		if name == "id" {
			return nil, &ColumnError{m.table.Key, name, fmt.Errorf("%w: ids do not change", ErrInvalidValue)}
		}
	}
	for _, col := range m.table.Columns { // also those a partial model leaves out
		fail := func(err error) ([]Assign, error) { return nil, &ColumnError{m.table.Key, col.Name, err} }
		v, ok := set[col.Name]
		if ok {
			used++
		} else if col.OnUpdate != nil && absolute {
			v = col.OnUpdate()
		} else {
			continue
		}
		if d, ok := v.(Delta); ok {
			if col.Kind != KindInt && col.Kind != KindFloat || col.IsID() {
				return fail(invalid("cannot add to a %s column", col.Kind))
			}
			n, err := col.normalize(d.n)
			if err == nil && n == nil {
				err = invalid("zero Delta")
			}
			if err != nil {
				return fail(err)
			}
			out = append(out, Assign{Column: col, Value: n, Add: true})
			continue
		}
		x, _, err := col.encode(v, true)
		if err != nil {
			return fail(err)
		}
		if col.missing(x) {
			return fail(ErrNull)
		}
		out = append(out, Assign{Column: col, Value: x})
	}
	if used < len(set) {
		for _, name := range slices.Sorted(maps.Keys(set)) {
			if m.table.Column(name) == nil {
				return nil, &ColumnError{m.table.Key, name, ErrUnknownColumn}
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrEmptyUpdate, m.table.Key)
	}
	return out, nil
}

// Apply changes v as [Conn.Update] changes a row, for a record that is kept outside
// the database. [Add] counts from the value in v. On error v is unchanged.
func (c *Conn) Apply[T Model](v *T, set Patch) error {
	m, err := c.mapping[T]()
	if err != nil {
		return err
	}
	changes, err := m.assigns(set)
	if err != nil {
		return err
	}
	next := *v
	row := reflect.ValueOf(&next).Elem()
	var extra Values
	if m.extraAt != nil {
		if extra = maps.Clone(row.FieldByIndex(m.extraAt).Interface().(Values)); extra == nil {
			extra = Values{}
		}
	}
	for _, change := range changes {
		i := slices.Index(m.columns, change.Column)
		if i < 0 {
			continue // a partial model leaves it out
		}
		f, x := m.at(i), change.Value
		if change.Add {
			current := extra[f.col.Name]
			if i < len(m.fields) {
				current = f.value(row)
			}
			if x, err = f.col.add(current, x); err != nil {
				return &ColumnError{m.table.Key, f.col.Name, err}
			}
		}
		if x, err = f.decoded(x); err == nil {
			if i < len(m.fields) {
				err = assign(row.FieldByIndex(f.index), x)
			} else {
				extra[f.col.Name] = x
			}
		}
		if err != nil {
			return &ColumnError{m.table.Key, f.col.Name, err}
		}
	}
	if m.extraAt != nil && len(extra) > 0 {
		row.FieldByIndex(m.extraAt).Set(reflect.ValueOf(extra))
	}
	*v = next
	return nil
}

// add returns the sum of a value, of which nil counts as zero, and a stored one.
func (c *Column) add(current, n any) (any, error) {
	current, err := c.normalize(current)
	if current == nil || err != nil {
		return n, err
	}
	switch n := n.(type) {
	case int64:
		return current.(int64) + n, nil
	case float64:
		return current.(float64) + n, nil
	}
	return nil, invalid("cannot add to a %s column", c.Kind)
}

// condition compiles the conditions of a write, which must not be empty.
func (m *mapping) condition(where []Query) ([]Cond, error) {
	spec, err := compile(m.table, where, useEverything)
	if err != nil {
		return nil, err
	}
	if len(spec.where) == 0 && !spec.everything {
		return nil, fmt.Errorf("%w: %s", ErrEmptyWhere, m.table.Key)
	}
	return spec.where, nil
}

// Update changes one matching row and returns it as it is afterwards, or
// [ErrNotFound]. The conditions are checked atomically with the write, so they
// can guard it: of several callers that move a row out of a state named in
// where, one succeeds. Columns with an OnUpdate get their value unless set has
// only relative changes.
func (c *Conn) Update[T Model](ctx context.Context, set Patch, where ...Query) (*T, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return nil, err
	}
	v := new(T)
	if err := c.update(ctx, m, set, where, reflect.ValueOf(v).Elem()); err != nil {
		return nil, err
	}
	return v, nil
}

func (c *Conn) update(ctx context.Context, m *mapping, set Patch, where []Query, v reflect.Value) error {
	conds, err := m.condition(where)
	if err != nil {
		return err
	}
	assigns, err := m.assigns(set)
	if err != nil {
		return err
	}
	if len(conds) == 0 { // Everything: drivers always get a condition for one row
		conds = []Cond{{Column: m.table.Column("id"), Op: OpNe}}
	}
	ctx, s, err := c.start(ctx, "update", m.table)
	if err != nil {
		return err
	}
	defer s.abandon()
	found := false
	rows, _, err := s.d.Update(ctx, &Update{Table: m.table, Set: assigns, Where: conds, One: true, Returning: m.columns})
	err = one(rows, err, &found, func(rows Rows) error { return m.scanOne(rows, v) })
	if err := s.end(err); err != nil {
		return err
	}
	if !found {
		return ErrNotFound
	}
	return nil
}

// UpdateAll changes every matching row and returns how many matched, including
// those that already held the values.
func (c *Conn) UpdateAll[T Model](ctx context.Context, set Patch, where ...Query) (int, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return 0, err
	}
	conds, err := m.condition(where)
	if err != nil {
		return 0, err
	}
	assigns, err := m.assigns(set)
	if err != nil {
		return 0, err
	}
	ctx, s, err := c.start(ctx, "updateMany", m.table)
	if err != nil {
		return 0, err
	}
	defer s.abandon()
	_, n, err := s.d.Update(ctx, &Update{Table: m.table, Set: assigns, Where: conds})
	return int(n), s.end(err)
}

// Delete removes every matching row and returns how many there were.
func (c *Conn) Delete[T Model](ctx context.Context, where ...Query) (int, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return 0, err
	}
	conds, err := m.condition(where)
	if err != nil {
		return 0, err
	}
	op := "deleteMany"
	if slices.ContainsFunc(conds, atMostOne) {
		op = "delete"
	}
	ctx, s, err := c.start(ctx, op, m.table)
	if err != nil {
		return 0, err
	}
	defer s.abandon()
	_, n, err := s.d.Delete(ctx, &Delete{Table: m.table, Where: conds})
	return int(n), s.end(err)
}

// atMostOne reports whether a condition names a single row.
func atMostOne(c Cond) bool {
	return c.Column != nil && c.Op == OpEq && c.Value != nil && !c.Fold && (c.Column.Name == "id" || c.Column.Unique)
}

// Take removes one matching row and returns it, or [ErrNotFound]. Concurrent
// callers never receive the same row, which makes it the way to consume
// single-use tokens.
func (c *Conn) Take[T Model](ctx context.Context, where ...Query) (*T, error) {
	m, err := c.mapping[T]()
	if err != nil {
		return nil, err
	}
	conds, err := m.condition(where)
	if err != nil {
		return nil, err
	}
	if len(conds) == 0 {
		conds = []Cond{{Column: m.table.Column("id"), Op: OpNe}}
	}
	ctx, s, err := c.start(ctx, "consumeOne", m.table)
	if err != nil {
		return nil, err
	}
	defer s.abandon()
	v := new(T)
	found := false
	rows, _, err := s.d.Delete(ctx, &Delete{Table: m.table, Where: conds, One: true, Returning: m.columns})
	err = one(rows, err, &found, func(rows Rows) error { return m.scanOne(rows, reflect.ValueOf(v).Elem()) })
	if err := s.end(err); err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrNotFound
	}
	return v, nil
}
