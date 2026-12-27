package netx

import (
	"regexp"
	"strings"
)

// Glob is a compiled path or host pattern. A star matches any run of characters
// except slashes, a question mark one of them, and ** as a whole segment any
// number of segments. "/**" at the end matches a path itself and everything below
// it: "/a/**" matches "/a" and "/a/b/c", but not "/ab". A backslash escapes the
// next character. A slash matches one or more slashes or backslashes, and
// trailing ones are optional.
type Glob struct{ re *regexp.Regexp }

// ParseGlob compiles a pattern. Every text is a valid pattern.
func ParseGlob(pattern string) *Glob {
	const (
		char     = `[^/\\]`
		required = `[/\\]+`
		optional = `[/\\]*`
		below    = `(?:[/\\](?s:.)*)?`
	)
	segments := strings.Split(strings.ToValidUTF8(pattern, "\ufffd"), "/")
	var b strings.Builder
	b.WriteString(`\A(?:`)
	separated := true // the segment follows a slash or nothing
	for i, segment := range segments {
		if segment == "" && i > 0 {
			continue
		}
		separator := optional
		if i < len(segments)-1 {
			separator = required
			if segments[i+1] == "**" {
				separator = ""
			}
		}
		if segment == "**" {
			switch {
			case separator == optional && !separated:
				b.WriteString(below)
			case separator != "":
				if i > 0 {
					b.WriteString(separator)
				}
				b.WriteString("(?:" + char + "*" + separator + ")*")
				separated = true
			}
			continue
		}
		escaped := false
		for _, r := range segment {
			switch {
			case escaped:
				b.WriteString(regexp.QuoteMeta(string(r)))
				escaped = false
			case r == '\\':
				escaped = true
			case r == '?':
				b.WriteString(char)
			case r == '*':
				b.WriteString(char + "*")
			default:
				b.WriteString(regexp.QuoteMeta(string(r)))
			}
		}
		b.WriteString(separator)
		separated = separator != ""
	}
	b.WriteString(`)\z`)
	return &Glob{regexp.MustCompile(b.String())}
}

// Match reports whether the whole of s matches.
func (g *Glob) Match(s string) bool { return g.re.MatchString(s) }

func hasWildcard(s string) bool { return strings.ContainsAny(s, "*?") }
