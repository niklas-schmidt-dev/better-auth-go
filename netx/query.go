package netx

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Query is a list of URL query parameters in their order. Unlike [url.Values]
// it reads and writes them like URLSearchParams: a semicolon does not separate,
// a broken escape is kept as text, and the order is preserved.
type Query []Param

// Param is one query parameter.
type Param struct{ Name, Value string }

// ParseQuery parses a query string or form body. It accepts any text.
func ParseQuery(s string) Query {
	var q Query
	for pair := range strings.SplitSeq(strings.TrimPrefix(s, "?"), "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		q = append(q, Param{UnescapeForm(name), UnescapeForm(value)})
	}
	return q
}

// Params builds a Query from names and values in turn. It panics if the last name
// has no value.
func Params(namesAndValues ...string) Query {
	if len(namesAndValues)%2 != 0 {
		panic("netx: Params needs a value for every name")
	}
	q := make(Query, 0, len(namesAndValues)/2)
	for i := 0; i < len(namesAndValues); i += 2 {
		q = append(q, Param{namesAndValues[i], namesAndValues[i+1]})
	}
	return q
}

// Get returns the first value of a parameter and whether it exists.
func (q Query) Get(name string) (string, bool) {
	for _, p := range q {
		if p.Name == name {
			return p.Value, true
		}
	}
	return "", false
}

// Has reports whether a parameter exists.
func (q Query) Has(name string) bool {
	_, ok := q.Get(name)
	return ok
}

// Add appends a parameter.
func (q *Query) Add(name, value string) { *q = append(*q, Param{name, value}) }

// Set replaces the first parameter with the name, or appends one, and removes
// further ones.
func (q *Query) Set(name, value string) {
	out, found := (*q)[:0], false
	for _, p := range *q {
		if p.Name == name {
			if found {
				continue
			}
			found, p.Value = true, value
		}
		out = append(out, p)
	}
	*q = out
	if !found {
		q.Add(name, value)
	}
}

// Del removes all parameters with the name.
func (q *Query) Del(name string) {
	out := (*q)[:0]
	for _, p := range *q {
		if p.Name != name {
			out = append(out, p)
		}
	}
	*q = out
}

// Values converts to [url.Values], losing the order between names.
func (q Query) Values() url.Values {
	v := make(url.Values, len(q))
	for _, p := range q {
		v.Add(p.Name, p.Value)
	}
	return v
}

// String encodes the parameters without a question mark.
func (q Query) String() string {
	var buf []byte
	for i, p := range q {
		if i > 0 {
			buf = append(buf, '&')
		}
		buf = append(appendForm(buf, p.Name), '=')
		buf = appendForm(buf, p.Value)
	}
	return string(buf)
}

func appendForm(buf []byte, s string) []byte {
	s = js.ToWellFormed(s)
	for i := range len(s) {
		if s[i] == ' ' {
			buf = append(buf, '+')
			continue
		}
		buf = appendEncoded(buf, s[i], formSet)
	}
	return buf
}

// EscapeForm escapes a name or value of a query string or form body like
// [Query.String]. It differs from [url.QueryEscape] in two characters: it escapes
// '~' and leaves '*' alone.
func EscapeForm(s string) string { return string(appendForm(nil, s)) }

// UnescapeForm decodes a single name or value. A broken escape stays as it is.
func UnescapeForm(s string) string {
	return js.ToWellFormed(percentDecode(strings.ReplaceAll(s, "+", " ")))
}

// EscapeComponent escapes a query value or path segment like the JavaScript
// function encodeURIComponent.
func EscapeComponent(s string) string { return percentEncode(s, componentSet) }

var errAmbiguousURL = errors.New("netx: not an absolute or root-relative URL")

// AppendQuery adds parameters before the fragment of an absolute or
// root-relative URL and keeps the existing query text as it is. It only builds
// URLs; validate untrusted input first.
func AppendQuery(target string, params Query) (string, error) {
	relative := strings.HasPrefix(target, "/")
	if strings.HasPrefix(target, "//") || strings.HasPrefix(target, `/\`) {
		return "", errAmbiguousURL
	}
	var u *URL
	var err error
	if relative {
		u, err = ownURL.Resolve(target)
	} else {
		u, err = ParseURL(target)
	}
	if err != nil {
		return "", err
	}
	// A path that begins with two slashes would name a host.
	if relative && (u.Origin() != ownOrigin || strings.HasPrefix(u.Path, "//")) {
		return "", errAmbiguousURL
	}
	if len(params) == 0 {
		return target, nil
	}
	query := params.String()
	if u.Query != "" {
		if strings.HasSuffix(u.Query, "&") {
			query = u.Query + query
		} else {
			query = u.Query + "&" + query
		}
	}
	text := u.WithQuery(query).String()
	if relative {
		text = text[len(ownOrigin):]
	}
	return text, nil
}

// IsBrowserFetch reports whether a request comes from fetch in a browser, which
// cannot follow a redirect to another origin.
func IsBrowserFetch(h http.Header) bool { return h.Get("Sec-Fetch-Mode") == "cors" }
