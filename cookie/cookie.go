// Package cookie reads and writes cookies exactly like the Better Auth
// JavaScript server: percent-encoded values, the same attribute order, the same
// leniency towards malformed headers, signed values, and large values split
// over several cookies.
package cookie

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Name prefixes that browsers enforce.
const (
	SecurePrefix = "__Secure-"
	HostPrefix   = "__Host-"
)

// maxLifetime is the limit browsers apply to Max-Age and Expires.
const maxLifetime = 400 * 24 * time.Hour

// ErrInvalid reports a cookie that cannot be written: a malformed name, path or
// domain, or a lifetime above 400 days.
var ErrInvalid = errors.New("cookie: invalid cookie")

// Attributes are the attributes of a Set-Cookie header.
type Attributes struct {
	Domain string
	Path   string
	// MaxAge in whole seconds. Zero omits the attribute, which makes a cookie
	// that ends with the browser session. A negative value deletes the cookie.
	MaxAge      time.Duration
	Expires     time.Time
	HTTPOnly    bool
	Secure      bool
	SameSite    http.SameSite
	Partitioned bool
}

// Cookie is a cookie to be set. Value is the plain value; encoding happens when
// the cookie is written.
type Cookie struct {
	Name  string
	Value string
	Attributes
}

// Expired returns the cookie that deletes c in the browser. Its attributes
// stay, since a browser only replaces a cookie with the same path and domain.
func (c Cookie) Expired() Cookie {
	c.Value, c.MaxAge = "", -1
	return c
}

// Encode returns the Set-Cookie header value. The __Secure- and __Host- name
// prefixes, Partitioned and SameSite=None force the attributes that browsers
// require for them.
func (c Cookie) Encode() (string, error) {
	switch {
	case hasPrefixFold(c.Name, HostPrefix):
		c.Secure, c.Path, c.Domain = true, "/", ""
	case hasPrefixFold(c.Name, SecurePrefix), c.Partitioned, c.SameSite == http.SameSiteNoneMode:
		c.Secure = true
	}
	switch {
	case !isToken(c.Name):
		return "", fmt.Errorf("%w: malformed name %q", ErrInvalid, c.Name)
	case !isAttributeValue(c.Path):
		return "", fmt.Errorf("%w: malformed path %q", ErrInvalid, c.Path)
	case !isAttributeValue(c.Domain):
		return "", fmt.Errorf("%w: malformed domain %q", ErrInvalid, c.Domain)
	case c.MaxAge > maxLifetime:
		return "", fmt.Errorf("%w: Max-Age is above 400 days", ErrInvalid)
	case !c.Expires.IsZero() && time.Until(c.Expires) > maxLifetime:
		return "", fmt.Errorf("%w: Expires is more than 400 days ahead", ErrInvalid)
	}

	var b strings.Builder
	b.Grow(len(c.Name) + len(c.Value) + 96)
	b.WriteString(c.Name)
	b.WriteByte('=')
	encodeComponent(&b, c.Value)
	if c.MaxAge != 0 {
		b.WriteString("; Max-Age=")
		b.WriteString(strconv.FormatInt(int64(max(c.MaxAge, 0)/time.Second), 10))
	}
	if c.Domain != "" {
		b.WriteString("; Domain=")
		b.WriteString(c.Domain)
	}
	if c.Path != "" {
		b.WriteString("; Path=")
		b.WriteString(c.Path)
	}
	if !c.Expires.IsZero() {
		b.WriteString("; Expires=")
		b.WriteString(c.Expires.UTC().Format(http.TimeFormat))
	}
	if c.HTTPOnly {
		b.WriteString("; HttpOnly")
	}
	if c.Secure {
		b.WriteString("; Secure")
	}
	switch c.SameSite {
	case http.SameSiteLaxMode:
		b.WriteString("; SameSite=Lax")
	case http.SameSiteStrictMode:
		b.WriteString("; SameSite=Strict")
	case http.SameSiteNoneMode:
		b.WriteString("; SameSite=None")
	}
	if c.Partitioned {
		b.WriteString("; Partitioned")
	}
	return b.String(), nil
}

// BaseName returns name without a leading __Secure- or __Host-.
func BaseName(name string) string {
	if base, ok := strings.CutPrefix(name, SecurePrefix); ok {
		return base
	}
	return strings.TrimPrefix(name, HostPrefix)
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func isToken(s string) bool {
	for i := range len(s) {
		c := s[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte(`"(),/:;<=>?@[\]{}`, c) >= 0 {
			return false
		}
	}
	return s != ""
}

func isAttributeValue(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f || r == ';' })
}
