package scim

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Filters and the paths of PATCH operations share the grammar of RFC 7644,
// section 3.4.2.2, reduced to what a lookup by an index can answer:
//
//	filter     = comparison *( SP "and" SP comparison )
//	comparison = path SP operator SP value
//	path       = name [ "[" comparison "]" ] [ "." name ]
//	value      = a JSON value
//
// The parser accepts any word as operator, so that an error can name the one that
// is not supported.

// comparison is an expression such as userName eq "ada".
type comparison struct {
	path     attributePath
	operator string // as it was written
	value    literal
}

// attributePath names an attribute, such as emails[type eq "work"].value.
type attributePath struct {
	source    string // as it was written
	name      string
	selector  *comparison
	attribute string // the sub-attribute, or ""
	// spaced marks blanks around the brackets or the dot, which are not part of
	// the grammar. Microsoft Entra ID sends them in PATCH operations.
	spaced bool
	// malformed paths only have a source.
	malformed bool
}

// literal is the right side of a comparison.
type literal struct {
	source string
	value  any
	valid  bool // the source is JSON
}

func (c *comparison) equals() bool { return equalFold(c.operator, "eq") }

// String returns the comparison in its shortest form.
func (c *comparison) String() string {
	return c.path.String() + " " + c.operator + " " + c.value.source
}

// String returns the path without the blanks that spaced reports.
func (p *attributePath) String() string {
	if p.malformed {
		return p.source
	}
	s := p.name
	if p.selector != nil {
		s += "[" + p.selector.String() + "]"
	}
	if p.attribute != "" {
		s += "." + p.attribute
	}
	return s
}

type tokenKind uint8

const (
	symbolToken tokenKind = iota // any other character
	wordToken                    // ASCII letters
	stringToken                  // in double quotes
	openToken
	closeToken
)

// token is a part of an expression. Blanks are not tokens.
type token struct {
	kind       tokenKind
	start, end int
	depth      int // the number of brackets around it
}

// scan splits an expression into tokens. It fails if a quote or bracket has no
// counterpart.
func scan(src string) ([]token, bool) {
	var tokens []token
	depth := 0
	for i := 0; i < len(src); {
		start, kind := i, symbolToken
		switch c := src[i]; {
		case isLetter(c):
			kind = wordToken
			for i < len(src) && isLetter(src[i]) {
				i++
			}
		case c == '"':
			kind = stringToken
			for i++; i < len(src) && src[i] != '"'; i++ {
				if src[i] == '\\' {
					i++
				}
			}
			if i >= len(src) {
				return nil, false
			}
			i++
		case c == '[':
			kind = openToken
			i++
		case c == ']':
			if depth == 0 {
				return nil, false
			}
			kind = closeToken
			depth--
			i++
		default:
			r, size := utf8.DecodeRuneInString(src[i:])
			i += size
			if isSpace(r) {
				continue
			}
		}
		tokens = append(tokens, token{kind, start, i, depth})
		if kind == openToken {
			depth++
		}
	}
	return tokens, depth == 0
}

func isLetter(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

// isSpace reports whether JavaScript counts r as white space.
func isSpace(r rune) bool { return r != '\u0085' && unicode.IsSpace(r) || r == '\ufeff' }

// separate reports whether a token is a word of its own between blanks.
func separate(src string, t token) bool {
	if t.kind != wordToken || t.depth > 0 {
		return false
	}
	before, _ := utf8.DecodeLastRuneInString(src[:t.start])
	after, _ := utf8.DecodeRuneInString(src[t.end:])
	return isSpace(before) && isSpace(after)
}

// splitConjunction returns the expressions between the words "and".
func splitConjunction(src string) (parts []string, ok bool) {
	tokens, ok := scan(src)
	if !ok {
		return nil, false
	}
	start := 0
	for _, t := range tokens {
		if separate(src, t) && equalFold(src[t.start:t.end], "and") {
			parts = append(parts, js.TrimSpace(src[start:t.start]))
			start = t.end
		}
	}
	return append(parts, js.TrimSpace(src[start:])), true
}

// parseComparison parses an expression without blanks around it. The operator is
// the first word of its own.
func parseComparison(src string) (*comparison, bool) {
	tokens, ok := scan(src)
	if !ok {
		return nil, false
	}
	i := slices.IndexFunc(tokens, func(t token) bool { return separate(src, t) })
	if i < 0 {
		return nil, false
	}
	op := tokens[i]
	c := &comparison{operator: src[op.start:op.end], value: literal{source: js.TrimSpace(src[op.end:])}}
	c.path = parsePath(js.TrimSpace(src[:op.start]))
	if v, err := jsonx.Decode([]byte(c.value.source)); err == nil {
		c.value.value, c.value.valid = v, true
	}
	return c, true
}

// parsePath parses an attribute path without the URI of a schema.
func parsePath(src string) attributePath {
	p, ok := parsePathParts(src)
	if !ok {
		return attributePath{source: src, malformed: true}
	}
	p.source = src
	return p
}

func parsePathParts(src string) (p attributePath, ok bool) {
	open := strings.IndexByte(src, '[')
	if open < 0 {
		name, attribute, dotted := strings.Cut(src, ".")
		p.name, p.attribute = name, attribute
		return p, isName(name) && (!dotted || isName(attribute))
	}
	tokens, ok := scan(src[open:])
	if !ok {
		return p, false
	}
	end := slices.IndexFunc(tokens, func(t token) bool { return t.kind == closeToken && t.depth == 0 })
	if end < 0 {
		return p, false
	}
	end = open + tokens[end].start
	if p.selector, ok = parseComparison(js.TrimSpace(src[open+1 : end])); !ok || p.selector.path.selector != nil {
		return p, false
	}
	p.name = js.TrimSpace(src[:open])
	tail := js.TrimSpace(src[end+1:])
	p.spaced = len(p.name) < open || len(tail) < len(src)-end-1
	if tail != "" {
		attribute, dotted := strings.CutPrefix(tail, ".")
		p.attribute = js.TrimSpace(attribute)
		p.spaced = p.spaced || len(p.attribute) < len(attribute)
		if !dotted || !isName(p.attribute) {
			return p, false
		}
	}
	return p, isName(p.name)
}

// isName reports whether s can be the name of an attribute.
func isName(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !isLetter(c) && c != '$' && (i == 0 || (c < '0' || c > '9') && c != '_' && c != '-') {
			return false
		}
	}
	return s != ""
}

// maxComparisons limits the conditions of a query.
const maxComparisons = 10

// lookup turns the value of a comparison into a condition of a query.
type lookup func(connection, value string) db.Query

// Every lookup is answered by an index. The keys are lowercase paths; [work]
// stands for the only selector that can be searched for.
var userLookups = map[string]lookup{
	"id":       func(_, v string) db.Query { return db.Eq("id", v) },
	"username": func(c, v string) db.Query { return db.Eq("userNameKey", userNameKey(c, v)) },
	"externalid": func(c, v string) db.Query {
		return db.Eq("externalIdKey", deref(userExternalKey(c, v)))
	},
	"emails.value":       func(_, v string) db.Query { return db.Contains("emailValueIndex", "|"+emailToken(v)+"|") },
	"emails[work].value": func(_, v string) db.Query { return db.Contains("workEmailValueIndex", "|"+emailToken(v)+"|") },
}

var groupLookups = map[string]lookup{
	"id":          func(_, v string) db.Query { return db.Eq("id", v) },
	"displayname": func(c, v string) db.Query { return db.Eq("displayNameKey", groupNameKey(c, v)) },
	"externalid": func(c, v string) db.Query {
		return db.Eq("externalIdKey", deref(groupExternalKey(c, v)))
	},
}

// condition is a comparison that a resource type supports.
type condition struct {
	attribute string // a key of the lookups
	value     string
}

// parseFilter parses the filter of a list request. A blank one selects
// everything.
func (r *resource) parseFilter(src string) ([]condition, error) {
	if js.TrimSpace(src) == "" {
		return nil, nil
	}
	parts, ok := splitConjunction(src)
	switch {
	case !ok:
		return nil, invalid(InvalidFilter, "filter contains malformed quotes or brackets")
	case slices.Contains(parts, ""):
		return nil, invalid(InvalidFilter, "filter contains an invalid conjunction")
	case len(parts) > maxComparisons:
		return nil, invalid(InvalidFilter, "filter supports at most 10 equality expressions")
	}
	conditions := make([]condition, len(parts))
	for i, part := range parts {
		c, ok := parseComparison(part)
		if !ok {
			return nil, invalid(InvalidFilter, `filter must use the form attribute eq "value"`)
		}
		if !c.equals() {
			return nil, invalid(InvalidFilter, "filter operator "+c.operator+" is not supported")
		}
		attribute, ok := r.searchable(&c.path)
		if !ok {
			return nil, invalid(InvalidFilter, "filter attribute "+c.path.source+" is not supported for "+r.kind)
		}
		value, isString := c.value.value.(string)
		switch {
		case !c.value.valid:
			return nil, invalid(InvalidFilter, "filter equality value must be a valid quoted JSON string")
		case !isString:
			return nil, invalid(InvalidFilter, "filter equality value must be a quoted string")
		}
		conditions[i] = condition{attribute, value}
	}
	return conditions, nil
}

// searchable returns the key of the lookup for a path.
func (r *resource) searchable(p *attributePath) (string, bool) {
	path := *p
	if rest := r.unqualified(p.source); rest != p.source {
		path = parsePath(rest)
	}
	if path.malformed || path.spaced {
		return "", false
	}
	key := strings.ToLower(path.name)
	if s := path.selector; s != nil {
		typ, _ := s.value.value.(string)
		if !s.equals() || !equalFold(s.path.String(), "type") || !equalFold(typ, "work") {
			return "", false
		}
		key += "[work]"
	}
	if path.attribute != "" {
		key += "." + strings.ToLower(path.attribute)
	}
	_, ok := r.lookups[key]
	return key, ok
}
