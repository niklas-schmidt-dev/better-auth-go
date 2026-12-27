package cookie

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// SplitSetCookie splits a Set-Cookie value into which several headers were
// joined with commas. Commas inside Expires stay.
func SplitSetCookie(header string) []string {
	var cookies []string
	start := 0
	for i := 0; i < len(header); i++ {
		if header[i] != ',' {
			continue
		}
		// A comma separates cookies only if "name=" follows it.
		rest := strings.TrimLeft(header[i+1:], " ")
		if end := strings.IndexAny(rest, "=;,"); end < 0 || rest[end] != '=' {
			continue
		}
		if part := trimSpace(header[start:i]); part != "" {
			cookies = append(cookies, part)
		}
		start = len(header) - len(rest)
		i = start - 1
	}
	if last := trimSpace(header[start:]); last != "" {
		cookies = append(cookies, last)
	}
	return cookies
}

// ParseSetCookie reads a Set-Cookie value, joined or not. Of several cookies
// with one name the last wins. Unknown attributes are dropped.
func ParseSetCookie(header string) []Cookie {
	var cookies []Cookie
	index := map[string]int{}
	for _, line := range SplitSetCookie(header) {
		first, rest, _ := strings.Cut(line, ";")
		name, value, _ := strings.Cut(trimSpace(first), "=")
		if name == "" {
			continue
		}
		c := Cookie{Name: name, Value: decodeComponent(unquote(value))}
		for attribute := range strings.SplitSeq(rest, ";") {
			name, value, _ := strings.Cut(attribute, "=")
			c.setAttribute(strings.ToLower(trimSpace(name)), trimSpace(value))
		}
		if i, ok := index[name]; ok {
			cookies[i] = c
			continue
		}
		index[name] = len(cookies)
		cookies = append(cookies, c)
	}
	return cookies
}

func (a *Attributes) setAttribute(name, value string) {
	switch name {
	case "max-age":
		a.MaxAge = parseMaxAge(value)
	case "expires":
		a.Expires = parseExpires(value)
	case "domain":
		a.Domain = value
	case "path":
		a.Path = value
	case "secure":
		a.Secure = true
	case "httponly":
		a.HTTPOnly = true
	case "partitioned":
		a.Partitioned = true
	case "samesite":
		switch strings.ToLower(value) {
		case "lax":
			a.SameSite = http.SameSiteLaxMode
		case "strict":
			a.SameSite = http.SameSiteStrictMode
		case "none":
			a.SameSite = http.SameSiteNoneMode
		default:
			a.SameSite = 0
		}
	}
}

func parseMaxAge(s string) time.Duration {
	seconds, err := strconv.ParseInt(s, 10, 64)
	switch {
	case err != nil && seconds == 0:
		return 0
	case seconds <= 0:
		return -1
	}
	return time.Duration(min(seconds, math.MaxInt64/int64(time.Second))) * time.Second
}

func parseExpires(s string) time.Time {
	for _, layout := range []string{http.TimeFormat, "Mon, 02-Jan-2006 15:04:05 GMT", "Monday, 02-Jan-06 15:04:05 GMT", time.ANSIC} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// Add appends the cookie to the response headers.
func Add(h http.Header, c Cookie) error {
	line, err := c.Encode()
	if err != nil {
		return err
	}
	h.Add("Set-Cookie", line)
	return nil
}

// Expire deletes the cookie in the browser. It also removes values of c and its
// chunks that this response has already set, so that a session revoked in the
// request that created it never leaves the server.
func Expire(h http.Header, c Cookie) error {
	var kept []string
	for _, line := range h.Values("Set-Cookie") {
		if !sets(line, c.Name) {
			kept = append(kept, line)
		}
	}
	h.Del("Set-Cookie")
	if len(kept) > 0 {
		h["Set-Cookie"] = kept
	}
	return Add(h, c.Expired())
}

// Pending reports whether the response already sets the cookie or a chunk of
// it.
func Pending(h http.Header, name string) bool {
	for _, line := range h.Values("Set-Cookie") {
		if sets(line, name) {
			return true
		}
	}
	return false
}

// sets reports whether a Set-Cookie line is for the cookie or a chunk of it.
func sets(line, name string) bool {
	candidate, _, _ := strings.Cut(line, "=")
	return candidate == name || isChunk(candidate, name)
}
