package netx

import (
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Origins is a compiled list of trusted origins. An entry is one of:
//
//	https://app.example.com    exactly this origin
//	https://*.example.com      a wildcard over the whole origin
//	*.example.com              a wildcard over the host, for any scheme that has
//	                           no URLs that run code
//	myapp://                   every URL of a custom scheme
//	myapp://callback/path      a custom scheme with this host, and this path or
//	                           one below it
//
// Wildcards are those of [Glob]. A host pattern made only of digits, dots and
// wildcards names an address range and admits nothing but IPv4 addresses, so
// 192.168.* does not match 192.168.evil.com.
type Origins struct{ patterns []originPattern }

type originPattern struct {
	text     string
	wildcard bool
	hostOnly bool   // a wildcard without scheme
	glob     *Glob  // over the host or the origin
	hosts    string // host part of a wildcard over an origin

	custom        customURL
	customOK      bool
	authorityGlob *Glob
	pathGlob      *Glob
}

// ParseOrigins compiles patterns. Empty ones are skipped.
func ParseOrigins(patterns ...string) Origins {
	list := make([]originPattern, 0, len(patterns))
	for _, text := range patterns {
		if text == "" {
			continue
		}
		p := originPattern{text: text, wildcard: hasWildcard(text)}
		scheme := strings.Index(text, "://")
		if p.wildcard {
			p.glob = ParseGlob(text)
			p.hostOnly = scheme < 0
			p.hosts = text
			if scheme >= 0 {
				p.hosts = text[scheme+3:]
			}
		}
		if !p.hostOnly {
			p.custom, p.customOK = parseCustomURL(text, p.wildcard)
			if p.wildcard {
				p.authorityGlob = ParseGlob(p.custom.authority)
				p.pathGlob = ParseGlob(p.custom.path)
			}
		}
		list = append(list, p)
	}
	return Origins{list}
}

// With returns a list that has further patterns.
func (o Origins) With(patterns ...string) Origins {
	return Origins{append(slices.Clip(o.patterns), ParseOrigins(patterns...).patterns...)}
}

// Trusts reports whether an absolute URL has a trusted origin.
func (o Origins) Trusts(url string) bool {
	if strings.HasPrefix(url, "/") || len(o.patterns) == 0 {
		return false
	}
	parsed, err := ParseURL(url)
	if err == nil && isDangerous(parsed.Scheme) {
		return false
	}
	web := err != nil || parsed.Scheme == "http" || parsed.Scheme == "https"
	host, origin := "", ""
	if err == nil {
		host, origin = parsed.Host(), parsed.Origin()
	}
	var custom customURL
	customOK := false
	if !web {
		custom, customOK = parseCustomURL(url, false)
	}
	for i := range o.patterns {
		p := &o.patterns[i]
		switch {
		case p.hostOnly:
			if host != "" && p.glob.Match(host) && admitsHost(p.hosts, host) {
				return true
			}
		case web:
			if origin == "" {
				continue
			}
			if !p.wildcard {
				if p.text == origin {
					return true
				}
			} else if p.glob.Match(origin) && admitsHost(p.hosts, origin[strings.Index(origin, "://")+3:]) {
				return true
			}
		case customOK && p.customOK && p.matchCustom(custom):
			return true
		}
	}
	return false
}

// Lists reports whether origin is an entry of its own, not one that a wildcard
// admits.
func (o Origins) Lists(origin string) bool {
	return slices.ContainsFunc(o.patterns, func(p originPattern) bool { return !p.wildcard && p.text == origin })
}

// TrustsRedirect is Trusts that also accepts a safe path on the own origin.
func (o Origins) TrustsRedirect(target string) bool {
	if strings.HasPrefix(target, "/") {
		return IsSafePath(target)
	}
	return o.Trusts(target)
}

func (p *originPattern) matchCustom(u customURL) bool {
	want := &p.custom
	if u.scheme != want.scheme {
		return false
	}
	if p.wildcard {
		// Userinfo is never part of an app origin, and a wildcard must not
		// reach past it to the real host.
		if strings.Contains(u.authority, "@") {
			return false
		}
		if want.authority != "" && !(p.authorityGlob.Match(u.authority) && admitsHost(want.authority, u.authority)) {
			return false
		}
		path := u.path
		if path == "" {
			path = "/"
		}
		return want.path == "" || p.pathGlob.Match(path)
	}
	if want.authority != "" && u.authority != want.authority {
		return false
	}
	return want.path == "" || u.path == want.path || strings.HasPrefix(u.path, want.path+"/")
}

// admitsHost keeps address range patterns from matching names.
func admitsHost(pattern, authority string) bool {
	pattern, _, _ = strings.Cut(pattern, ":")
	digits := false
	for i := range len(pattern) {
		switch c := pattern[i]; {
		case isDigit(int(c)):
			digits = true
		case c != '*' && c != '?' && c != '.':
			return true
		}
	}
	if !digits {
		return true
	}
	host, _, _ := strings.Cut(authority, ":")
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Is4()
}

// customURL is the origin of a URL with an application-defined scheme. It is
// split with plain string operations, because URL parsers disagree on what the
// host of such a URL is.
type customURL struct {
	scheme, authority string // lower case
	path              string // decoded and resolved, "" for the root
}

func parseCustomURL(s string, pattern bool) (customURL, bool) {
	if hasControl(s) {
		return customURL{}, false
	}
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || scheme == "" {
		return customURL{}, false
	}
	u := customURL{scheme: js.ToLower(scheme)}
	authorityEnd, pathEnd := "/?#", "?#"
	if pattern { // where a question mark is a wildcard
		authorityEnd, pathEnd = "/#", "#"
	}
	if after, ok := strings.CutPrefix(rest, "//"); ok {
		end := strings.IndexAny(after, authorityEnd)
		if end < 0 {
			end = len(after)
		}
		u.authority, rest = js.ToLower(after[:end]), after[end:]
	}
	if end := strings.IndexAny(rest, pathEnd); end >= 0 {
		rest = rest[:end]
	}
	u.path = resolvePath(rest)
	return u, true
}

// resolvePath decodes a path and resolves its dot segments, so that a pattern
// for /cb is not satisfied by /cb/../evil in any spelling.
func resolvePath(path string) string {
	if decoded, ok := decodeURIComponent(path); ok {
		path = decoded
	}
	var segments []string
	for segment := range strings.SplitSeq(path, "/") {
		switch segment {
		case "", ".":
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
		default:
			segments = append(segments, segment)
		}
	}
	if len(segments) == 0 {
		return ""
	}
	return "/" + strings.Join(segments, "/")
}

// decodeURIComponent fails on an incomplete escape and on invalid UTF-8.
func decodeURIComponent(s string) (string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) || unhex(s[i+1]) < 0 || unhex(s[i+2]) < 0 {
			return "", false
		}
		i += 2
	}
	decoded := percentDecode(s)
	return decoded, utf8.ValidString(decoded)
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r <= 0x1f || r >= 0x7f && r <= 0x9f })
}

const ownOrigin = "https://better-auth.invalid"

var ownURL, _ = ParseURL(ownOrigin)

// IsSafePath reports whether s is a path, with optional query and fragment, that
// browsers and routers agree stays on the own origin, also after its dot segments
// are resolved.
func IsSafePath(s string) bool {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.Contains(s, `\`) || hasControl(s) {
		return false
	}
	path := s
	if end := strings.IndexAny(s, "?#"); end >= 0 {
		path = s[:end]
	}
	for _, escape := range []string{"%2f", "%2F", "%5c", "%5C"} {
		if strings.Contains(path, escape) {
			return false
		}
	}
	u, err := ownURL.Resolve(s)
	return err == nil && u.Origin() == ownOrigin && !strings.HasPrefix(u.Path, "//")
}
