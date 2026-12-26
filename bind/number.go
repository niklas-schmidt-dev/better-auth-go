package bind

import (
	"math"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Number is a whole number that a client may send as a number or as text, such as
// the size of a page in a query. Text that is no number counts as 0, like a value
// that is missing. Declare the field with check:"type=string|number,optional".
type Number int

// UnmarshalValue implements [Unmarshaler].
func (n *Number) UnmarshalValue(v any) error {
	f := js.Number(v)
	if math.IsNaN(f) || math.Abs(f) > math.MaxInt32 {
		f = 0
	}
	*n = Number(f)
	return nil
}

// JSONSchema implements [Schemaer].
func (Number) JSONSchema() *Schema {
	return &Schema{AnyOf: []*Schema{{Type: Types{"string"}}, {Type: Types{"number"}}}}
}
