package scim

import (
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// The members of a PATCH value apply in the order in which they were sent, which
// a Go map does not keep. The code that depends on it works on the values that
// jsonx.Parse returns.

// ordered returns v in the form of jsonx.Parse.
func ordered(v any) (any, error) {
	switch v.(type) {
	case nil, bool, string, float64, *jsonx.Object:
		return v, nil
	}
	text, err := jsonx.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jsonx.Parse(text)
}

// plain returns a copy of v in the form of jsonx.Decode, in which documents are
// stored and validated.
func plain(v any) any {
	switch v := v.(type) {
	case []any:
		list := make([]any, len(v))
		for i, item := range v {
			list[i] = plain(item)
		}
		return list
	case *jsonx.Object:
		m := make(map[string]any, v.Len())
		for name, item := range v.All() {
			m[name] = plain(item)
		}
		return m
	}
	return v
}

// single returns the element of a list that has only one. Microsoft Entra ID
// wraps single values like that.
func single(v any) any {
	if list, ok := v.([]any); ok && len(list) == 1 {
		return list[0]
	}
	return v
}
