package social

import (
	"math"
	"strconv"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// claims is a decoded JSON object. Its methods return zero values for members
// that are missing or of another type.
type claims map[string]any

func (c claims) str(name string) string { s, _ := c[name].(string); return s }

// first returns the first non-empty string.
func (c claims) first(names ...string) string {
	for _, name := range names {
		if s := c.str(name); s != "" {
			return s
		}
	}
	return ""
}

// present returns the first member that is not null, even if it is empty.
func (c claims) present(names ...string) string {
	for _, name := range names {
		if c[name] != nil {
			return c.str(name)
		}
	}
	return ""
}

func (c claims) object(name string) claims { return object(c[name]) }

func (c claims) list(name string) []any { l, _ := c[name].([]any); return l }

// flag reads a boolean that may be spelled as a string.
func (c claims) flag(name string) bool { v, _ := oauth.ParseBool(c[name]); return v }

func object(v any) claims { o, _ := v.(map[string]any); return o }

func firstOf(l []any) any {
	if len(l) == 0 {
		return nil
	}
	return l[0]
}

// id returns a function that reads an account id at a path. Numbers are written
// the way JavaScript does, because account ids are shared with TypeScript
// servers.
func id(path ...string) func(claims) string {
	return func(c claims) string {
		last := len(path) - 1
		for _, name := range path[:last] {
			c = c.object(name)
		}
		return idString(c[path[last]])
	}
}

func idString(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		if math.Abs(v) < 1e21 {
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}

// anyID tries several top-level members.
func anyID(names ...string) func(claims) string {
	return func(c claims) string {
		for _, name := range names {
			if s := idString(c[name]); s != "" {
				return s
			}
		}
		return ""
	}
}

// placeholderEmail returns the address of a user whose provider has none.
func placeholderEmail(email, subject, namespace string) string {
	if email != "" {
		return email
	}
	placeholder, err := netx.PlaceholderEmail(subject, namespace)
	if err != nil {
		return "" // core reports the missing address
	}
	return placeholder
}
