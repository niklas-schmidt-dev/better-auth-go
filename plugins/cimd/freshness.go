package cimd

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// cacheHeaders are what a server says about the lifetime of its document.
type cacheHeaders struct {
	control, vary, expires, date, age, etag, lastModified string
}

func readCacheHeaders(h http.Header) cacheHeaders {
	get := func(name string) string { return strings.Join(h.Values(name), ", ") }
	return cacheHeaders{
		control: get("Cache-Control"), vary: get("Vary"), expires: get("Expires"), date: get("Date"), age: get("Age"),
		etag: get("ETag"), lastModified: get("Last-Modified"),
	}
}

// or fills in what a 304 response has left out.
func (h cacheHeaders) or(previous cacheHeaders) cacheHeaders {
	pick := func(value *string, previous string) {
		if *value == "" {
			*value = previous
		}
	}
	pick(&h.control, previous.control)
	pick(&h.vary, previous.vary)
	pick(&h.expires, previous.expires)
	pick(&h.date, previous.date)
	pick(&h.age, previous.age)
	pick(&h.etag, previous.etag)
	pick(&h.lastModified, previous.lastModified)
	return h
}

// lifetime returns how long a response received at now may be used without asking
// again, at most limit. keep is false if it must not be stored at all. The rules
// are those for a shared cache (RFC 9111); what is ambiguous has expired.
func (h cacheHeaders) lifetime(now time.Time, limit time.Duration) (lifetime time.Duration, keep bool) {
	directives, repeated := map[string]string{}, map[string]bool{}
	for part := range strings.SplitSeq(h.control, ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(part), "=")
		if name = strings.ToLower(name); name == "" {
			continue
		}
		_, repeated[name] = directives[name]
		directives[name] = strings.Trim(strings.TrimSpace(value), `"`)
	}
	has := func(name string) bool { _, ok := directives[name]; return ok }
	if has("no-store") || has("private") {
		return 0, false
	}
	for field := range strings.SplitSeq(h.vary, ",") {
		if strings.TrimSpace(field) == "*" {
			return 0, false
		}
	}
	if has("no-cache") {
		return 0, true
	}

	age, _ := seconds(h.age)
	date, err := http.ParseTime(h.date)
	if err != nil {
		date = now
	}
	age = max(age, now.Sub(date))
	origin := limit
	for _, name := range []string{"s-maxage", "max-age"} {
		if !has(name) {
			continue
		}
		maxAge, ok := seconds(directives[name])
		if !ok || repeated[name] {
			return 0, true
		}
		return max(min(limit, maxAge-age), 0), true
	}
	if h.expires != "" {
		// Anything that is no date, such as the usual "0", is in the past.
		expires, err := http.ParseTime(h.expires)
		if err != nil {
			return 0, true
		}
		origin = expires.Sub(date) - age
	}
	return max(min(limit, origin), 0), true
}

// seconds parses a number of seconds. Large ones are cut (RFC 9111 §1.2.2).
func seconds(s string) (time.Duration, bool) {
	n, err := strconv.ParseUint(s, 10, 53)
	return time.Duration(min(n, 1<<31)) * time.Second, err == nil
}
