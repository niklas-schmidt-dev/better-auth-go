package db

import (
	"errors"
	"math"
)

var (
	// ErrFieldNotAllowed reports user input for a read-only column.
	ErrFieldNotAllowed = errors.New("field is not allowed to be set")
	// ErrMissingField reports missing user input for a required column.
	ErrMissingField = errors.New("field is required")
)

// InputError reports user input that a column does not accept. It matches
// [ErrFieldNotAllowed], [ErrMissingField] or [ErrInvalidValue]. Error returns
// text meant for the user.
type InputError struct {
	Field string
	Err   error
}

func (e *InputError) Error() string {
	switch {
	case errors.Is(e.Err, ErrFieldNotAllowed):
		return e.Field + " is not allowed to be set"
	case errors.Is(e.Err, ErrMissingField):
		return e.Field + " is required"
	}
	return e.Err.Error()
}

func (e *InputError) Unwrap() error { return e.Err }

// ParseCreate checks user input for the columns of a new row, which are
// usually [Conn.ExtraColumns], and fills in defaults:
//
//   - A read-only column takes its default whatever the input says. Without
//     one, input for it is an error unless it is a zero value.
//   - A column that is neither nullable nor optional and has no default must
//     be given.
//   - Values are converted to their Go type, run through Column.Validate and
//     matched against Column.Enum.
//
// Input without a column is dropped. Errors are of type [*InputError], except
// those of Column.Validate, which are wrapped in one as they are.
func ParseCreate(columns []*Column, input map[string]any) (Values, error) {
	return parseInput(columns, input, true)
}

// ParseUpdate is [ParseCreate] for the update of a row: it adds no defaults
// and requires no column.
func ParseUpdate(columns []*Column, input map[string]any) (Values, error) {
	return parseInput(columns, input, false)
}

func parseInput(columns []*Column, input map[string]any, create bool) (Values, error) {
	out := Values{}
	for _, c := range columns {
		fail := func(err error) (Values, error) { return nil, &InputError{c.Name, err} }
		v, given := input[c.Name]
		if given && c.ReadOnly {
			if create && c.Default != nil {
				out[c.Name] = c.Default()
			} else if truthy(v) {
				return fail(ErrFieldNotAllowed)
			}
			continue
		}
		if given {
			// The Encode function of a column defines its own input type, and
			// ids are strings also where the database has integers.
			if _, text := v.(string); c.Encode == nil && !(text && c.IsID()) {
				var err error
				if v, err = c.Kind.normalize(v); err != nil {
					return fail(err)
				}
			}
			if v != nil && c.Validate != nil {
				var err error
				if v, err = c.Validate(v); err != nil {
					return fail(err)
				}
			}
			if err := c.checkEnum(v); err != nil {
				return fail(err)
			}
			if v == nil && !c.Nullable {
				if !create {
					return fail(ErrMissingField)
				}
				given = false
			}
		}
		switch {
		case given:
			out[c.Name] = v
		case !create:
		case c.Default != nil:
			out[c.Name] = c.Default()
		case !c.Nullable && !c.Optional:
			return fail(ErrMissingField)
		}
	}
	return out, nil
}

// truthy follows JavaScript: clients send false or "" for fields they do not
// mean to set.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0 && !math.IsNaN(x)
	case int64:
		return x != 0
	case int:
		return x != 0
	}
	return true
}

// Defaults returns the default values of the columns that have one.
func Defaults(columns []*Column) Values {
	out := Values{}
	for _, c := range columns {
		if c.Default != nil {
			out[c.Name] = c.Default()
		}
	}
	return out
}

// Writable returns input without the read-only columns. It is for data from a
// third party, such as an OAuth profile, that must not fail because it has a
// member of that name.
func Writable(columns []*Column, input map[string]any) map[string]any {
	return without(columns, input, func(c *Column) bool { return c.ReadOnly })
}

// Visible returns the values without hidden columns, for use in an API
// response.
func Visible(columns []*Column, v Values) Values {
	return without(columns, v, func(c *Column) bool { return c.Hidden })
}

func without[M ~map[string]any](columns []*Column, in M, drop func(*Column) bool) M {
	if in == nil {
		return nil
	}
	out := make(M, len(in))
	for k, v := range in {
		out[k] = v
	}
	for _, c := range columns {
		if drop(c) {
			delete(out, c.Name)
		}
	}
	return out
}
