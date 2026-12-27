package cookie

import (
	"cmp"
	"encoding/base64"
	"iter"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Jar holds the cookies of a request. It is immutable; the zero value is empty.
//
// Two readings of the Cookie header exist and differ for malformed input. Get
// and GetSigned accept any name and value and prefer the first of several
// cookies with a name. All, and the chunks of GetChunked, skip cookies with
// illegal characters and prefer the last one.
type Jar struct{ header string }

// Parse reads the value of a Cookie header.
func Parse(header string) Jar { return Jar{header} }

// FromHeader reads the Cookie headers of a request.
func FromHeader(h http.Header) Jar { return Parse(requestHeader(h)) }

func requestHeader(h http.Header) string { return strings.Join(h.Values("Cookie"), "; ") }

func trimSpace(s string) string { return strings.Trim(s, " \t\n\v\f\r") }

// Get returns the decoded value of a cookie, or "" if there is none.
//
// It searches the header: a request asks for few cookies, and a browser may send
// many large ones that belong to other applications.
func (j Jar) Get(name string) string {
	for key, value := range j.loose() {
		if key == name {
			return looseValue(value)
		}
	}
	return ""
}

// Values returns what Get returns for all names that keep accepts. It reads the
// header once, for those who need many of its cookies.
func (j Jar) Values(keep func(name string) bool) map[string]string {
	values := map[string]string{}
	for name, value := range j.loose() {
		if _, known := values[name]; !known && keep(name) {
			values[name] = looseValue(value)
		}
	}
	return values
}

// loose yields the names and values in the header as they are, valid or not.
func (j Jar) loose() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for rest := j.header; rest != ""; {
			var part string
			part, rest, _ = strings.Cut(rest, ";")
			if name, value, ok := strings.Cut(part, "="); ok && !yield(trimSpace(name), value) {
				return
			}
		}
	}
}

func looseValue(value string) string {
	value = trimSpace(value)
	if strings.HasPrefix(value, `"`) {
		value = value[1:max(len(value)-1, 1)]
	}
	return decodeComponent(value)
}

// GetSigned returns the value of a signed cookie if its signature is valid.
func (j Jar) GetSigned(keys *secret.Keyring, name string) (string, bool) {
	return Verify(keys, j.Get(name))
}

// GetChunked returns a value stored with [Cookie.Split], whether it was split
// or not, or "" if there is none.
func (j Jar) GetChunked(name string) string {
	if value := j.Get(name); value != "" {
		return value
	}
	type chunk struct {
		index int
		value string
	}
	var chunks []chunk
	size := 0
	for name, value := range j.chunks(name) {
		chunks = append(chunks, chunk{chunkIndex(name), value})
		size += len(value)
	}
	slices.SortStableFunc(chunks, func(a, b chunk) int { return cmp.Compare(a.index, b.index) })
	var b strings.Builder
	b.Grow(size)
	for _, c := range chunks {
		b.WriteString(c.value)
	}
	return b.String()
}

// All yields the well-formed cookies in header order with decoded values.
func (j Jar) All() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		for _, p := range parseStrict(j.header) {
			if !yield(p.name, p.value) {
				return
			}
		}
	}
}

// chunks yields the cookies name.0, name.1, ... in header order.
func (j Jar) chunks(name string) iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		if !strings.Contains(j.header, name+".") {
			return
		}
		for candidate, value := range j.All() {
			if isChunk(candidate, name) && !yield(candidate, value) {
				return
			}
		}
	}
}

// isChunk reports whether candidate is name.0, name.1, ...
func isChunk(candidate, name string) bool {
	base, _, ok := cutLast(candidate, ".")
	return ok && base == name && chunkIndex(candidate) >= 0
}

// chunkIndex returns n for the canonical name "x.n" and -1 for anything else.
func chunkIndex(name string) int {
	_, suffix, _ := cutLast(name, ".")
	n, err := strconv.Atoi(suffix)
	if err != nil || n < 0 || strconv.Itoa(n) != suffix {
		return -1
	}
	return n
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

type pair struct{ name, value string }

type pairs []pair

// set replaces the value in place, or appends the pair.
func (p *pairs) set(name, value string) {
	if i := slices.IndexFunc(*p, func(have pair) bool { return have.name == name }); i >= 0 {
		(*p)[i].value = value
		return
	}
	*p = append(*p, pair{name, value})
}

func (p pairs) String() string {
	var b strings.Builder
	for i, c := range p {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(c.name)
		b.WriteByte('=')
		encodeComponent(&b, c.value)
	}
	return b.String()
}

// parseStrict takes linear time, since a client may send thousands of cookies.
func parseStrict(header string) pairs {
	var out pairs
	index := map[string]int{}
	for part := range strings.SplitSeq(header, ";") {
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		name = strings.Trim(name, " \t")
		value = unquote(strings.Trim(value, " \t"))
		if !isToken(name) || !isCookieValue(value) {
			continue
		}
		value = decodeComponent(value)
		if i, ok := index[name]; ok {
			out[i].value = value
			continue
		}
		index[name] = len(out)
		out = append(out, pair{name, value})
	}
	return out
}

// isCookieValue allows the characters of RFC 6265 plus space and comma, which
// are common in practice.
func isCookieValue(s string) bool {
	for i := range len(s) {
		if c := s[i]; c < ' ' || c > '~' || c == '"' || c == ';' || c == '\\' {
			return false
		}
	}
	return true
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

// SetOnRequest adds or replaces a cookie in the Cookie header of a request and
// drops malformed ones. A malformed name is ignored.
func SetOnRequest(h http.Header, name, value string) {
	cookies := parseStrict(requestHeader(h))
	if isToken(name) {
		cookies.set(name, value)
	}
	h.Set("Cookie", cookies.String())
}

// ApplyToRequest merges Set-Cookie header values into the Cookie header of a
// request. Only names and values count: expiry, domain and path are ignored,
// so it suits a single follow-up request, not a cookie store.
func ApplyToRequest(h http.Header, setCookies ...string) {
	cookies := parseStrict(requestHeader(h))
	for _, header := range setCookies {
		for _, c := range ParseSetCookie(header) {
			if isToken(c.Name) {
				cookies.set(c.Name, c.Value)
			}
		}
	}
	h.Set("Cookie", cookies.String())
}

const signatureLength = 44 // of 32 bytes in padded base64

var strictBase64 = base64.StdEncoding.Strict()

// Sign appends the signature that [Jar.GetSigned] checks to a cookie value.
func Sign(keys *secret.Keyring, value string) string {
	return value + "." + base64.StdEncoding.EncodeToString(keys.Sign([]byte(value)))
}

// Verify returns the value inside the decoded output of [Sign] if its
// signature is valid.
func Verify(keys *secret.Keyring, signed string) (value string, ok bool) {
	value, encoded, _ := cutLast(signed, ".")
	if value == "" || len(encoded) != signatureLength {
		return "", false
	}
	var signature [signatureLength / 4 * 3]byte
	n, err := strictBase64.Decode(signature[:], []byte(encoded))
	if err != nil || !keys.Verify([]byte(value), signature[:n]) {
		return "", false
	}
	return value, true
}

// FindSession returns the raw session token cookie, signature included, for
// optimistic checks that have no server instance at hand. Empty arguments mean
// the defaults "better-auth" and "session_token". A __Secure- cookie hides an
// insecure one. The value is not verified.
func FindSession(j Jar, prefix, name string) string {
	prefix, name = cmp.Or(prefix, "better-auth"), cmp.Or(name, "session_token")
	cookies := map[string]string{}
	for name, value := range j.All() {
		cookies[name] = value
	}
	for _, separator := range []string{".", "-"} {
		full := prefix + separator + name
		value, ok := cookies[SecurePrefix+full]
		if !ok {
			value = cookies[full]
		}
		if value != "" {
			return value
		}
	}
	return ""
}
