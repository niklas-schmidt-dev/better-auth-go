package db

import (
	"errors"
	"fmt"
)

// Query is a condition, an order or a limit of a [Conn] call. Conditions are
// joined with AND; use [Or] for alternatives. Columns are logical names.
type Query struct {
	kind   queryKind
	op     Op
	fold   bool
	desc   bool
	column string
	value  any
	n      int
	group  []Query
}

type queryKind uint8

const (
	queryInvalid queryKind = iota
	queryCond
	queryAnd
	queryOr
	queryOrder
	queryLimit
	queryOffset
	queryJoined
	queryEverything
)

func compare(op Op, column string, v any) Query {
	return Query{kind: queryCond, op: op, column: column, value: v}
}

// Eq matches rows whose column equals v. A nil v, also a nil pointer, matches
// NULL.
func Eq(column string, v any) Query { return compare(OpEq, column, v) }

// Ne matches rows whose column differs from v. It skips rows that hold NULL,
// as SQL does. A nil v matches every row that does not hold NULL.
func Ne(column string, v any) Query { return compare(OpNe, column, v) }

// Lt matches rows whose column is less than v.
func Lt(column string, v any) Query { return compare(OpLt, column, v) }

// Lte matches rows whose column is less than or equal to v.
func Lte(column string, v any) Query { return compare(OpLte, column, v) }

// Gt matches rows whose column is greater than v.
func Gt(column string, v any) Query { return compare(OpGt, column, v) }

// Gte matches rows whose column is greater than or equal to v.
func Gte(column string, v any) Query { return compare(OpGte, column, v) }

// In matches rows whose column equals one of the values. No values match no
// row.
func In[E any](column string, values []E) Query { return compare(OpIn, column, list(values)) }

// NotIn matches rows whose column equals none of the values. It skips rows
// that hold NULL, unless values is empty, which matches every row.
func NotIn[E any](column string, values []E) Query { return compare(OpNotIn, column, list(values)) }

func list[E any](values []E) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

// Contains matches rows whose text column contains s, taken literally. Whether
// case matters is up to the database; use [Fold] to ignore it.
func Contains(column, s string) Query { return compare(OpContains, column, s) }

// HasPrefix matches rows whose text column starts with s. See [Contains].
func HasPrefix(column, s string) Query { return compare(OpHasPrefix, column, s) }

// HasSuffix matches rows whose text column ends with s. See [Contains].
func HasSuffix(column, s string) Query { return compare(OpHasSuffix, column, s) }

// Compare builds a condition from an operator chosen at run time. OpIn and
// OpNotIn take a []any.
func Compare(op Op, column string, v any) Query { return compare(op, column, v) }

// Fold makes the string comparisons of a condition or group ignore case.
func Fold(q Query) Query {
	q.fold = true
	return q
}

// And matches rows that match every condition.
func And(q ...Query) Query { return Query{kind: queryAnd, group: q} }

// Or matches rows that match at least one condition, so none without any.
func Or(q ...Query) Query { return Query{kind: queryOr, group: q} }

// OrderBy sorts ascending. Several orders apply in the given sequence.
func OrderBy(column string) Query { return Query{kind: queryOrder, column: column} }

// OrderByDesc sorts descending.
func OrderByDesc(column string) Query { return Query{kind: queryOrder, column: column, desc: true} }

// Limit returns at most n rows.
func Limit(n int) Query { return Query{kind: queryLimit, n: n} }

// NoLimit lifts the default limit of [Conn.Find].
func NoLimit() Query { return Query{kind: queryLimit, n: -1} }

// Offset skips the first n rows.
func Offset(n int) Query { return Query{kind: queryOffset, n: n} }

// Everything states that an update or delete without a condition means every
// row of the table.
func Everything() Query { return Query{kind: queryEverything} }

// On names the two columns that [Conn.FirstJoin] and [Conn.FindJoin] compare: Left
// belongs to the first model, Right to the second.
type On struct{ Left, Right string }

// Joined applies conditions of [Conn.FirstJoin] and [Conn.FindJoin] to the second
// model.
func Joined(q ...Query) Query { return Query{kind: queryJoined, group: q} }

type usage uint8

const (
	useOrder usage = 1 << iota
	useLimit
	useJoin
	useEverything
)

// compiled is a resolved list of queries.
type compiled struct {
	where      []Cond
	joined     []Query
	order      []Order
	limit      int // -1 for none, 0 when not given
	offset     int
	everything bool
	none       bool // Limit(0)
}

func compile(t *Table, queries []Query, use usage) (compiled, error) {
	var c compiled
	if len(queries) == 0 {
		return c, nil
	}
	c.where = make([]Cond, 0, len(queries))
	for i := range queries {
		q := &queries[i]
		allowed := true
		switch q.kind {
		case queryCond, queryAnd, queryOr:
			cond, ok, err := compileCond(t, q, q.fold)
			if err != nil {
				return c, err
			}
			if ok {
				c.where = append(c.where, cond)
			}
		case queryOrder:
			col, err := t.lookup(q.column)
			if err != nil {
				return c, err
			}
			if !scalar(col.Kind) {
				return c, &ColumnError{t.Key, col.Name, invalid("cannot sort by a %s column", col.Kind)}
			}
			c.order = append(c.order, Order{Column: col, Desc: q.desc})
			allowed = use&useOrder != 0
		case queryLimit:
			if q.n < -1 {
				return c, fmt.Errorf("%w: negative limit", ErrInvalidQuery)
			}
			c.limit, c.none = q.n, q.n == 0
			allowed = use&useLimit != 0
		case queryOffset:
			if q.n < 0 {
				return c, fmt.Errorf("%w: negative offset", ErrInvalidQuery)
			}
			c.offset = q.n
			allowed = use&useLimit != 0
		case queryJoined:
			c.joined = append(c.joined, q.group...)
			allowed = use&useJoin != 0
		case queryEverything:
			c.everything = true
			allowed = use&useEverything != 0
		default:
			return c, fmt.Errorf("%w: zero Query", ErrInvalidQuery)
		}
		if !allowed {
			return c, fmt.Errorf("%w: %s does not apply to this call", ErrInvalidQuery, q.kind)
		}
	}
	return c, nil
}

func (k queryKind) String() string {
	switch k {
	case queryOrder:
		return "OrderBy"
	case queryLimit:
		return "Limit"
	case queryOffset:
		return "Offset"
	case queryJoined:
		return "Joined"
	case queryEverything:
		return "Everything"
	}
	return "condition"
}

func scalar(k Kind) bool { return k != KindJSON && k != KindStrings && k != KindInts }

func (t *Table) lookup(name string) (*Column, error) {
	if c := t.Column(name); c != nil {
		return c, nil
	}
	return nil, &ColumnError{t.Key, name, ErrUnknownColumn}
}

// compileCond resolves one condition. It returns false for a condition that is
// always true.
func compileCond(t *Table, q *Query, fold bool) (Cond, bool, error) {
	fold = fold || q.fold
	switch q.kind {
	case queryAnd, queryOr:
		or := q.kind == queryOr
		group := make([]Cond, 0, len(q.group))
		for i := range q.group {
			cond, ok, err := compileCond(t, &q.group[i], fold)
			if err != nil {
				return Cond{}, false, err
			}
			if ok {
				group = append(group, cond)
			} else if or {
				return Cond{}, false, nil // an alternative that is always true
			}
		}
		switch {
		case len(group) == 1:
			return group[0], true, nil
		case len(group) > 0:
			return Cond{Group: group, Or: or}, true, nil
		case or:
			return never(t.Columns[0]), true, nil
		}
		return Cond{}, false, nil
	case queryCond:
	default:
		return Cond{}, false, fmt.Errorf("%w: %s inside a condition", ErrInvalidQuery, q.kind)
	}

	col, err := t.lookup(q.column)
	if err != nil {
		return Cond{}, false, err
	}
	fail := func(err error) (Cond, bool, error) {
		return Cond{}, false, &ColumnError{t.Key, col.Name, err}
	}
	cond := Cond{Column: col, Op: q.op, Fold: fold && col.Kind == KindString}

	if q.op == OpIn || q.op == OpNotIn {
		in, ok := q.value.([]any)
		if !ok {
			return fail(invalid("expected a list"))
		}
		out := make([]any, 0, len(in))
		for _, v := range in {
			n, err := col.normalize(v)
			switch {
			case errors.Is(err, errNotID):
				continue // no row has that id
			case err != nil:
				return fail(err)
			case n == nil:
				return fail(invalid("nil in a list"))
			}
			out = append(out, n)
		}
		if !scalar(col.Kind) {
			return fail(invalid("cannot compare a %s column", col.Kind))
		}
		cond.Value = out
		return cond, true, nil
	}

	v, err := col.normalize(q.value)
	if errors.Is(err, errNotID) {
		if q.op == OpNe {
			return Cond{Column: col, Op: OpNe}, true, nil
		}
		return never(col), true, nil
	}
	if err != nil {
		return fail(err)
	}
	cond.Value = v
	switch q.op {
	case OpEq, OpNe:
		if v != nil && !scalar(col.Kind) {
			return fail(invalid("cannot compare a %s column", col.Kind))
		}
	case OpLt, OpLte, OpGt, OpGte:
		if !scalar(col.Kind) {
			return fail(invalid("cannot compare a %s column", col.Kind))
		}
	case OpContains, OpHasPrefix, OpHasSuffix:
		if col.Kind != KindString || v == nil {
			return fail(invalid("text search needs a string column and value"))
		}
	default:
		return Cond{}, false, fmt.Errorf("%w: unknown operator", ErrInvalidQuery)
	}
	return cond, true, nil
}

// never matches no row.
func never(c *Column) Cond { return Cond{Column: c, Op: OpIn, Value: []any{}} }
