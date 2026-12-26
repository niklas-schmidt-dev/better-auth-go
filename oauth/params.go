package oauth

import (
	"iter"
	"slices"
	"strings"
	"unicode/utf8"
)

// Params is an ordered list of query or form parameters. Unlike url.Values it
// keeps insertion order, and it encodes the way browsers and other URL Standard
// implementations do. The zero Params is empty and ready to use.
type Params struct {
	pairs []param
}

type param struct{ name, value string }

// NewParams returns the parameters given as alternating names and values. It
// panics when a value is missing.
func NewParams(namesAndValues ...string) Params {
	if len(namesAndValues)%2 != 0 {
		panic("oauth: NewParams needs a value for every name")
	}
	var p Params
	for pair := range slices.Chunk(namesAndValues, 2) {
		p.Add(pair[0], pair[1])
	}
	return p
}

// Set replaces the first parameter called name and removes the others, or
// appends one.
func (p *Params) Set(name, value string) {
	i := slices.IndexFunc(p.pairs, func(q param) bool { return q.name == name })
	if i < 0 {
		p.Add(name, value)
		return
	}
	p.pairs[i].value = value
	rest := slices.DeleteFunc(p.pairs[i+1:], func(q param) bool { return q.name == name })
	p.pairs = p.pairs[:i+1+len(rest)]
}

// Add appends a parameter and keeps existing ones with the same name.
func (p *Params) Add(name, value string) {
	p.pairs = append(p.pairs, param{name, value})
}

// Del removes every parameter called name.
func (p *Params) Del(name string) {
	p.pairs = slices.DeleteFunc(p.pairs, func(q param) bool { return q.name == name })
}

// Get returns the first value of name, or "".
func (p *Params) Get(name string) string {
	for _, q := range p.pairs {
		if q.name == name {
			return q.value
		}
	}
	return ""
}

// Has reports whether a parameter called name exists.
func (p *Params) Has(name string) bool {
	return slices.ContainsFunc(p.pairs, func(q param) bool { return q.name == name })
}

// Len returns the number of parameters.
func (p *Params) Len() int { return len(p.pairs) }

// All iterates over the parameters in order.
func (p *Params) All() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, q := range p.pairs {
			if !yield(q.name, q.value) {
				return
			}
		}
	}
}

// Clone returns an independent copy.
func (p Params) Clone() Params { return Params{pairs: slices.Clone(p.pairs)} }

// Encode returns the application/x-www-form-urlencoded form.
func (p *Params) Encode() string {
	var b strings.Builder
	for i, q := range p.pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		formEscape(&b, q.name)
		b.WriteByte('=')
		formEscape(&b, q.value)
	}
	return b.String()
}

const upperHex = "0123456789ABCDEF"

// formEscape differs from url.QueryEscape in two characters: the URL Standard
// escapes '~' and leaves '*' alone. RFC 6749 credentials are compared after
// this encoding, so it has to be exact.
func formEscape(b *strings.Builder, s string) {
	s = strings.ToValidUTF8(s, string(utf8.RuneError))
	for i := range len(s) {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			c == '*', c == '-', c == '.', c == '_':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&15])
		}
	}
}

// formUnescape decodes a single name or value. Invalid percent escapes stay as
// they are, as the URL Standard requires.
func formUnescape(s string) string {
	if !strings.ContainsAny(s, "+%") {
		return strings.ToValidUTF8(s, string(utf8.RuneError))
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			out = append(out, ' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			out = append(out, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		default:
			out = append(out, c)
		}
	}
	return strings.ToValidUTF8(string(out), string(utf8.RuneError))
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	default:
		return c - 'a' + 10
	}
}
