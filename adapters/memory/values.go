package memory

import (
	"cmp"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// stored returns the representation of a value in a row. It shares no memory
// with the caller.
func stored(c *db.Column, v any) (any, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case []string:
		if c.Kind == db.KindStrings {
			return append([]string{}, x...), nil
		}
	case []int64:
		if c.Kind == db.KindInts {
			return append([]int64{}, x...), nil
		}
	}
	if c.Kind == db.KindJSON {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("memory: column %s: %w", c.Physical(), err)
		}
		return jsontext.Value(b), nil
	}
	ok := false
	switch c.Kind {
	case db.KindString:
		_, ok = v.(string)
	case db.KindInt:
		_, ok = v.(int64)
	case db.KindFloat:
		_, ok = v.(float64)
	case db.KindBool:
		_, ok = v.(bool)
	case db.KindTime:
		_, ok = v.(time.Time)
	}
	if !ok {
		return nil, fmt.Errorf("memory: column %s cannot hold a %T", c.Physical(), v)
	}
	return v, nil
}

type timeKey int64

// indexKey returns a comparable form of a stored value, or nil if there is
// none.
func indexKey(v any) any {
	switch x := v.(type) {
	case string, int64, float64, bool:
		return x
	case time.Time:
		return timeKey(x.UnixMilli())
	}
	return nil
}

// predicate is a condition with resolved positions.
type predicate struct {
	pos   int
	op    db.Op
	value any
	list  []any
	fold  bool
	group []predicate
	or    bool
}

func (b *binding) compile(where []db.Cond) ([]predicate, error) {
	if len(where) == 0 {
		return nil, nil
	}
	out := make([]predicate, len(where))
	for i := range where {
		c, p := &where[i], &out[i]
		if c.Group != nil {
			group, err := b.compile(c.Group)
			if err != nil {
				return nil, err
			}
			p.group, p.or = group, c.Or
			continue
		}
		pos, ok := b.pos[c.Column]
		if !ok {
			return nil, fmt.Errorf("memory: %s has no column %s", b.t.name, c.Column.Physical())
		}
		p.pos, p.op, p.fold, p.value = pos, c.Op, c.Fold, c.Value
		if c.Op == db.OpIn || c.Op == db.OpNotIn {
			p.value = nil
			if p.list, ok = c.Value.([]any); !ok {
				return nil, fmt.Errorf("memory: column %s: list expected", c.Column.Physical())
			}
		}
		if !c.Fold {
			continue
		}
		if s, ok := p.value.(string); ok {
			p.value = strings.ToLower(s)
		}
		if p.list != nil {
			p.list = slices.Clone(p.list)
			for i, v := range p.list {
				if s, ok := v.(string); ok {
					p.list[i] = strings.ToLower(s)
				}
			}
		}
	}
	return out, nil
}

func all(conds []predicate, vals []any) bool {
	for i := range conds {
		if !conds[i].match(vals) {
			return false
		}
	}
	return true
}

func (p *predicate) match(vals []any) bool {
	if p.group != nil {
		if !p.or {
			return all(p.group, vals)
		}
		return slices.ContainsFunc(p.group, func(g predicate) bool { return g.match(vals) })
	}
	v := value(vals, p.pos)
	switch p.op {
	case db.OpNotIn:
		if len(p.list) == 0 {
			return true
		}
	case db.OpEq:
		if p.value == nil {
			return v == nil
		}
	case db.OpNe:
		if p.value == nil {
			return v != nil
		}
	}
	if v == nil || p.value == nil && p.list == nil {
		return false
	}
	if p.fold {
		if s, ok := v.(string); ok {
			v = strings.ToLower(s)
		}
	}
	equal := func(o any) bool { return order(v, o) == 0 }
	switch p.op {
	case db.OpEq:
		return equal(p.value)
	case db.OpNe:
		return !equal(p.value)
	case db.OpLt:
		return order(v, p.value) < 0
	case db.OpLte:
		return order(v, p.value) <= 0
	case db.OpGt:
		return order(v, p.value) > 0
	case db.OpGte:
		return order(v, p.value) >= 0
	case db.OpIn:
		return slices.ContainsFunc(p.list, equal)
	case db.OpNotIn:
		return !slices.ContainsFunc(p.list, equal)
	}
	s, _ := v.(string)
	sub, _ := p.value.(string)
	switch p.op {
	case db.OpContains:
		return strings.Contains(s, sub)
	case db.OpHasPrefix:
		return strings.HasPrefix(s, sub)
	case db.OpHasSuffix:
		return strings.HasSuffix(s, sub)
	}
	return false
}

// order compares two values of the same column. NULL sorts first.
func order(a, b any) int {
	if a == nil || b == nil {
		switch {
		case a != nil:
			return 1
		case b != nil:
			return -1
		}
		return 0
	}
	switch x := a.(type) {
	case string:
		y, _ := b.(string)
		return strings.Compare(x, y)
	case int64:
		y, _ := b.(int64)
		return cmp.Compare(x, y)
	case float64:
		y, _ := b.(float64)
		return cmp.Compare(x, y)
	case time.Time:
		y, _ := b.(time.Time)
		return x.Compare(y)
	case bool:
		y, _ := b.(bool)
		switch {
		case x == y:
			return 0
		case x:
			return 1
		}
		return -1
	}
	return 0
}

func sum(current, delta any) any {
	if f, ok := delta.(float64); ok {
		c, _ := current.(float64)
		return c + f
	}
	d, _ := delta.(int64)
	c, _ := current.(int64)
	return c + d
}

func scan(dest, v any) error {
	switch d := dest.(type) {
	case *string:
		return scanTo(d, v)
	case **string:
		return scanNull(d, v)
	case *int64:
		return scanTo(d, v)
	case **int64:
		return scanNull(d, v)
	case *float64:
		return scanTo(d, v)
	case **float64:
		return scanNull(d, v)
	case *bool:
		return scanTo(d, v)
	case **bool:
		return scanNull(d, v)
	case *time.Time:
		return scanTo(d, v)
	case **time.Time:
		return scanNull(d, v)
	}
	switch x := v.(type) {
	case []string:
		if d, ok := dest.(*[]string); ok {
			*d = append([]string{}, x...)
			return nil
		}
	case []int64:
		if d, ok := dest.(*[]int64); ok {
			*d = append([]int64{}, x...)
			return nil
		}
	case nil, jsontext.Value:
		rv := reflect.ValueOf(dest)
		if rv.Kind() != reflect.Pointer || rv.IsNil() {
			break
		}
		rv.Elem().SetZero()
		if v == nil {
			return nil
		}
		return json.Unmarshal(x.(jsontext.Value), dest)
	}
	return fmt.Errorf("memory: cannot scan %T into %T", v, dest)
}

func scanTo[T any](dest *T, v any) error {
	x, ok := v.(T)
	if !ok {
		return fmt.Errorf("memory: cannot scan %T into %T", v, dest)
	}
	*dest = x
	return nil
}

func scanNull[T any](dest **T, v any) error {
	if v == nil {
		*dest = nil
		return nil
	}
	x, ok := v.(T)
	if !ok {
		return fmt.Errorf("memory: cannot scan %T into %T", v, dest)
	}
	*dest = &x
	return nil
}
