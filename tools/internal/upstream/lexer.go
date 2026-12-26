package upstream

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type kind uint8

const (
	identifier kind = iota
	punctuation
	stringLiteral
	templateLiteral
	otherLiteral // numbers and regular expressions
)

type token struct {
	kind kind
	// text is the source of identifiers and punctuation, the value of strings
	// and the raw content of templates.
	text       string
	start, end int // byte offsets
}

func (t token) is(text string) bool { return t.kind == punctuation && t.text == text }

// lex splits TypeScript into tokens. It understands what is needed to find
// calls and match brackets: comments, strings, templates and regular
// expressions. It never fails; malformed input yields odd tokens.
func lex(src string) []token {
	var tokens []token
	add := func(k kind, text string, start, end int) {
		tokens = append(tokens, token{k, text, start, end})
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case strings.HasPrefix(src[i:], "//"):
			i = indexFrom(src, "\n", i)
		case strings.HasPrefix(src[i:], "/*"):
			i = min(indexFrom(src, "*/", i+2)+2, len(src))
		case c == '\'' && i > 0 && isWord(rune(src[i-1])):
			i++ // An apostrophe in JSX text.
		case c == '"' || c == '\'':
			value, end := scanString(src, i)
			add(stringLiteral, value, i, end)
			i = end
		case c == '`':
			end := scanTemplate(src, i)
			add(templateLiteral, strings.TrimSuffix(src[i+1:end], "`"), i, end)
			i = end
		case c == '/' && regexpMayFollow(tokens):
			end := scanRegexp(src, i)
			add(otherLiteral, src[i:end], i, end)
			i = end
		case c >= '0' && c <= '9':
			end := i + 1
			for end < len(src) && (isWord(rune(src[end])) || src[end] == '.') {
				end++
			}
			add(otherLiteral, src[i:end], i, end)
			i = end
		case strings.HasPrefix(src[i:], "=>"):
			add(punctuation, "=>", i, i+2)
			i += 2
		default:
			r, size := utf8.DecodeRuneInString(src[i:])
			if !isWord(r) && r != '#' {
				add(punctuation, src[i:i+size], i, i+size)
				i += size
				continue
			}
			end := i + size
			for end < len(src) {
				r, size := utf8.DecodeRuneInString(src[end:])
				if !isWord(r) {
					break
				}
				end += size
			}
			add(identifier, src[i:end], i, end)
			i = end
		}
	}
	return tokens
}

func isWord(r rune) bool {
	return r == '_' || r == '$' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func indexFrom(s, sub string, from int) int {
	if from >= len(s) {
		return len(s)
	}
	if i := strings.Index(s[from:], sub); i >= 0 {
		return from + i
	}
	return len(s)
}

// regexpMayFollow tells a regular expression from a division.
func regexpMayFollow(tokens []token) bool {
	if len(tokens) == 0 {
		return true
	}
	last := tokens[len(tokens)-1]
	switch last.kind {
	case identifier:
		switch last.text {
		case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "await", "yield":
			return true
		}
		return false
	case punctuation:
		// "</div>" in JSX is not a regular expression either.
		return last.text != ")" && last.text != "]" && last.text != "}" && last.text != "<"
	}
	return false
}

func scanString(src string, start int) (value string, end int) {
	quote := src[start]
	var b strings.Builder
	i := start + 1
	for i < len(src) {
		switch c := src[i]; c {
		case quote:
			return b.String(), i + 1
		case '\n': // Text in JSX can contain a lone apostrophe.
			return b.String(), i
		case '\\':
			r, size := unescape(src[i:])
			if r >= 0 {
				b.WriteRune(r)
			}
			i += size
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), i
}

// unescape decodes the escape sequence at the start of s. A line continuation
// is -1.
func unescape(s string) (r rune, size int) {
	if len(s) < 2 {
		return '\\', 1
	}
	hex := func(from, to int) (rune, int) {
		if to <= len(s) {
			if n, err := strconv.ParseUint(s[from:to], 16, 32); err == nil {
				return rune(n), to
			}
		}
		return rune(s[1]), 2
	}
	switch s[1] {
	case 'n':
		return '\n', 2
	case 't':
		return '\t', 2
	case 'r':
		return '\r', 2
	case 'b':
		return '\b', 2
	case 'f':
		return '\f', 2
	case 'v':
		return '\v', 2
	case '0':
		return 0, 2
	case '\n':
		return -1, 2
	case 'x':
		return hex(2, 4)
	case 'u':
		if len(s) > 2 && s[2] == '{' {
			if end := strings.IndexByte(s, '}'); end > 0 {
				if n, err := strconv.ParseUint(s[3:end], 16, 32); err == nil {
					return rune(n), end + 1
				}
			}
		}
		return hex(2, 6)
	}
	r, n := utf8.DecodeRuneInString(s[1:])
	return r, 1 + n
}

// scanTemplate returns the offset after the closing backquote.
func scanTemplate(src string, start int) int {
	i := start + 1
	for i < len(src) {
		switch {
		case src[i] == '\\':
			i += 2
		case src[i] == '`':
			return i + 1
		case strings.HasPrefix(src[i:], "${"):
			i = scanSubstitution(src, i+2)
		default:
			i++
		}
	}
	return len(src)
}

// scanSubstitution returns the offset after the brace that closes ${.
func scanSubstitution(src string, i int) int {
	for depth := 1; i < len(src); {
		switch c := src[i]; {
		case c == '{':
			depth++
			i++
		case c == '}':
			depth--
			i++
			if depth == 0 {
				return i
			}
		case c == '`':
			i = scanTemplate(src, i)
		case c == '"' || c == '\'':
			_, i = scanString(src, i)
		case strings.HasPrefix(src[i:], "/*"):
			i = min(indexFrom(src, "*/", i+2)+2, len(src))
		default:
			i++
		}
	}
	return len(src)
}

func scanRegexp(src string, start int) int {
	class := false
	for i := start + 1; i < len(src); i++ {
		switch src[i] {
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '\n':
			return start + 1 // It was a slash after all.
		case '/':
			if !class {
				i++
				for i < len(src) && isWord(rune(src[i])) {
					i++
				}
				return i
			}
		}
	}
	return start + 1
}
