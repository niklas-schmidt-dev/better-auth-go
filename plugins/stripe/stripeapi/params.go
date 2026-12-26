package stripeapi

import (
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Params are the parameters of a request, with the names of Stripe's API
// reference:
//
//	stripeapi.Params{
//		"allow_promotion_codes": true,
//		"custom_text":           stripeapi.Params{"submit": stripeapi.Params{"message": "Welcome"}},
//		"expires_at":            time.Now().Add(time.Hour),
//	}
//
// Values are strings, numbers, booleans, times, maps with string keys and slices
// of those. An empty string or nil clears a value.
type Params map[string]any

// Encode returns the parameters as a form.
func (p Params) Encode() (string, error) {
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(p)) {
		if err := encode(&b, name, reflect.ValueOf(p[name])); err != nil {
			return "", err
		}
	}
	return b.String(), nil
}

// maxDepth is more than any parameter of Stripe needs. Metadata may come from a
// client.
const maxDepth = 32

func encode(b *strings.Builder, name string, v reflect.Value) error {
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Pointer {
		if v.IsNil() {
			if v.Kind() == reflect.Pointer {
				return nil // not given
			}
			break
		}
		v = v.Elem()
	}
	text := ""
	switch {
	case !v.IsValid() || v.Kind() == reflect.Interface:
	case v.Type() == reflect.TypeFor[time.Time]():
		text = strconv.FormatInt(v.Interface().(time.Time).Unix(), 10)
	case v.Kind() == reflect.String:
		text = v.String()
	case v.Kind() == reflect.Bool:
		text = strconv.FormatBool(v.Bool())
	case v.CanInt():
		text = strconv.FormatInt(v.Int(), 10)
	case v.CanUint():
		text = strconv.FormatUint(v.Uint(), 10)
	case v.CanFloat():
		text = js.FormatNumber(v.Float())
	case strings.Count(name, "[") >= maxDepth:
		return fmt.Errorf("stripeapi: parameter %.40s is nested too deeply", name)
	case v.Kind() == reflect.Slice || v.Kind() == reflect.Array:
		for i := range v.Len() {
			if err := encode(b, name+"["+strconv.Itoa(i)+"]", v.Index(i)); err != nil {
				return err
			}
		}
		return nil
	case v.Kind() == reflect.Map && v.Type().Key().Kind() == reflect.String:
		keys := v.MapKeys()
		slices.SortFunc(keys, func(x, y reflect.Value) int { return strings.Compare(x.String(), y.String()) })
		for _, key := range keys {
			if err := encode(b, name+"["+key.String()+"]", v.MapIndex(key)); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("stripeapi: parameter %.40s has the unsupported type %s", name, v.Type())
	}
	if b.Len() > 0 {
		b.WriteByte('&')
	}
	b.WriteString(url.QueryEscape(name))
	b.WriteByte('=')
	b.WriteString(url.QueryEscape(text))
	return nil
}

// Merge returns p with the parameters of q that it does not have, also within
// nested ones. Neither is changed.
func (p Params) Merge(q Params) Params {
	out := maps.Clone(p)
	if out == nil {
		out = make(Params, len(q))
	}
	for name, theirs := range q {
		ours, ok := out[name]
		if !ok {
			out[name] = theirs
			continue
		}
		if x, ok := nested(ours); ok {
			if y, ok := nested(theirs); ok {
				out[name] = x.Merge(y)
			}
		}
	}
	return out
}

func nested(v any) (Params, bool) {
	switch v := v.(type) {
	case Params:
		return v, true
	case map[string]any:
		return v, true
	case map[string]string:
		out := make(Params, len(v))
		for name, value := range v {
			out[name] = value
		}
		return out, true
	}
	return nil, false
}

// Nested returns the parameters below a name, or nil if there are none. The
// result must not be changed.
func (p Params) Nested(name string) Params {
	v, _ := nested(p[name])
	return v
}
