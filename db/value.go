package db

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"time"
)

// Values holds columns without a struct field, by logical name. A value has
// the Go type of its column's Kind (string, int64, float64, bool, time.Time,
// []string, []int64, any for JSON) or is nil. Ids are strings, also when the
// database stores integers.
type Values map[string]any

var errNotID = errors.New("not an id")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidValue}, args...)...)
}

func typeName(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64, int64, int:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return reflect.TypeOf(v).String()
}

func (k Kind) String() string {
	switch k {
	case KindString:
		return "string"
	case KindInt, KindFloat:
		return "number"
	case KindBool:
		return "boolean"
	case KindTime:
		return "date"
	case KindJSON:
		return "json"
	case KindStrings:
		return "string[]"
	case KindInts:
		return "number[]"
	}
	return "unknown"
}

// truncate brings a time to the precision and location of stored times.
func truncate(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }

// normalize converts v to the Go type of the kind. It accepts the types JSON
// and Go code produce for it, and the text forms that query strings carry.
func (k Kind) normalize(v any) (any, error) {
	switch x := v.(type) {
	case nil:
		return nil, nil
	case string:
		switch k {
		case KindString, KindJSON:
			return v, nil
		case KindBool:
			if x == "true" || x == "false" {
				return x == "true", nil
			}
		case KindInt, KindFloat:
			if n, err := strconv.ParseFloat(strings.TrimSpace(x), 64); err == nil {
				if i, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil && k == KindInt {
					return i, nil
				}
				return k.number(n)
			}
		case KindTime:
			for _, layout := range []string{time.RFC3339Nano, time.DateOnly} {
				if t, err := time.Parse(layout, x); err == nil {
					return truncate(t), nil
				}
			}
		}
	case int64:
		if k == KindInt {
			return v, nil
		}
	case bool:
		if k == KindBool {
			return v, nil
		}
	case float64:
		if k == KindInt || k == KindFloat {
			return k.number(x)
		}
	case time.Time:
		if k == KindTime {
			return truncate(x), nil
		}
	case []string:
		if k == KindStrings {
			return notNil(x), nil
		}
	case []int64:
		if k == KindInts {
			return notNil(x), nil
		}
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer:
		if rv.IsNil() {
			return nil, nil
		}
		if k != KindJSON {
			return k.normalize(rv.Elem().Interface())
		}
	case reflect.Map, reflect.Slice, reflect.Interface:
		if k == KindJSON && rv.IsNil() {
			return nil, nil
		}
	}
	switch k {
	case KindJSON:
		return v, nil
	case KindString:
		if rv.Kind() == reflect.String {
			return rv.String(), nil
		}
	case KindBool:
		if rv.Kind() == reflect.Bool {
			return rv.Bool(), nil
		}
	case KindInt, KindFloat:
		switch {
		case rv.CanInt():
			if k == KindFloat {
				return float64(rv.Int()), nil
			}
			return rv.Int(), nil
		case rv.CanUint():
			if n := rv.Uint(); n <= math.MaxInt64 {
				return k.normalize(int64(n))
			}
		case rv.CanFloat():
			return k.number(rv.Float())
		}
	case KindStrings, KindInts:
		if rv.Kind() == reflect.Slice {
			return k.slice(rv)
		}
	}
	return nil, invalid("expected %s, received %s", k, typeName(v))
}

func notNil[E any](s []E) []E {
	if s == nil {
		return []E{}
	}
	return s
}

func (k Kind) number(n float64) (any, error) {
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return nil, invalid("expected a finite number")
	}
	if k == KindFloat {
		return n, nil
	}
	if n != math.Trunc(n) || n < math.MinInt64 || n >= math.MaxInt64 {
		return nil, invalid("expected an integer")
	}
	return int64(n), nil
}

func (k Kind) slice(rv reflect.Value) (any, error) {
	if k == KindStrings {
		out := make([]string, rv.Len())
		for i := range out {
			v, err := KindString.normalize(rv.Index(i).Interface())
			if err != nil || v == nil {
				return nil, invalid("expected an array of strings")
			}
			out[i] = v.(string)
		}
		return out, nil
	}
	out := make([]int64, rv.Len())
	for i := range out {
		v, err := KindInt.normalize(rv.Index(i).Interface())
		if err != nil || v == nil {
			return nil, invalid("expected an array of integers")
		}
		out[i] = v.(int64)
	}
	return out, nil
}

// normalize is Kind.normalize plus the string form of integer ids.
func (c *Column) normalize(v any) (any, error) {
	if s, ok := v.(string); ok && c.Kind == KindInt && c.IsID() {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidValue, errNotID)
		}
		return n, nil
	}
	return c.Kind.normalize(v)
}

// checkEnum rejects values outside the column's Enum.
func (c *Column) checkEnum(v any) error {
	s, ok := v.(string)
	if !ok || len(c.Enum) == 0 {
		return nil
	}
	for _, e := range c.Enum {
		if e == s {
			return nil
		}
	}
	return invalid("expected one of %s", strings.Join(c.Enum, ", "))
}
