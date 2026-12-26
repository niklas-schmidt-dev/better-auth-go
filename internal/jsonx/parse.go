package jsonx

import (
	"fmt"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

// maxDepth bounds nesting so that hostile input cannot grow the stack. It stays
// below the limit for writing, 10000 levels, because a value that was accepted is
// later written inside of others: one that is too deep then would make every
// response fail that contains it.
const maxDepth = 9900

// SyntaxError reports text that is not JSON.
type SyntaxError struct {
	Offset int // position in the input, in bytes
	msg    string
}

func (e *SyntaxError) Error() string {
	return fmt.Sprintf("jsonx: %s at offset %d", e.msg, e.Offset)
}

// Decode parses one JSON value into nil, bool, float64, string, []any and
// map[string]any. A leading byte order mark is skipped, and surrogates without
// a partner become U+FFFD.
func Decode(data []byte) (any, error) {
	if len(data) >= 3 && string(data[:3]) == "\ufeff" {
		data = data[3:]
	}
	return parse(data, false)
}

// Parse is JSON.parse with the member order kept: it returns nil, bool,
// float64, string, []any and *Object. Strings may hold surrogates without a
// partner in their three-byte form; [Stringify] writes them back unchanged.
func Parse(data []byte) (any, error) { return parse(data, true) }

func parse(data []byte, ordered bool) (any, error) {
	p := parser{data: data, ordered: ordered}
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.pos != len(p.data) {
		return nil, p.unexpected()
	}
	return v, nil
}

type parser struct {
	data    []byte
	pos     int
	ordered bool
}

func (p *parser) fail(msg string) error { return &SyntaxError{Offset: p.pos, msg: msg} }

func (p *parser) unexpected() error {
	if p.pos >= len(p.data) {
		return p.fail("unexpected end of input")
	}
	return p.fail("unexpected character " + strconv.QuoteRune(rune(p.data[p.pos])))
}

func (p *parser) space() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

// next returns the next byte after white space, or 0 at the end.
func (p *parser) next() byte {
	p.space()
	if p.pos < len(p.data) {
		return p.data[p.pos]
	}
	return 0
}

func (p *parser) literal(word string, v any) (any, error) {
	if len(p.data)-p.pos < len(word) || string(p.data[p.pos:p.pos+len(word)]) != word {
		return nil, p.unexpected()
	}
	p.pos += len(word)
	return v, nil
}

func (p *parser) value(depth int) (any, error) {
	if depth > maxDepth {
		return nil, p.fail("nesting too deep")
	}
	switch c := p.next(); {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.string()
	case c == 't':
		return p.literal("true", true)
	case c == 'f':
		return p.literal("false", false)
	case c == 'n':
		return p.literal("null", nil)
	case c == '-' || c >= '0' && c <= '9':
		return p.number()
	}
	return nil, p.unexpected()
}

func (p *parser) object(depth int) (any, error) {
	var obj *Object
	var m map[string]any
	if p.ordered {
		obj = new(Object)
	} else {
		m = map[string]any{}
	}
	p.pos++
	if p.next() == '}' {
		p.pos++
	} else {
		for {
			if p.next() != '"' {
				return nil, p.unexpected()
			}
			name, err := p.string()
			if err != nil {
				return nil, err
			}
			if p.next() != ':' {
				return nil, p.unexpected()
			}
			p.pos++
			v, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			if p.ordered {
				obj.Set(name, v)
			} else {
				m[name] = v
			}
			c := p.next()
			if c != ',' && c != '}' {
				return nil, p.unexpected()
			}
			p.pos++
			if c == '}' {
				break
			}
		}
	}
	if p.ordered {
		obj.sort()
		return obj, nil
	}
	return m, nil
}

func (p *parser) array(depth int) (any, error) {
	list := []any{}
	p.pos++
	if p.next() == ']' {
		p.pos++
		return list, nil
	}
	for {
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		list = append(list, v)
		c := p.next()
		if c != ',' && c != ']' {
			return nil, p.unexpected()
		}
		p.pos++
		if c == ']' {
			return list, nil
		}
	}
}

func (p *parser) digits() bool {
	start := p.pos
	for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
		p.pos++
	}
	return p.pos > start
}

func (p *parser) at(chars string) bool {
	if p.pos < len(p.data) {
		for i := range len(chars) {
			if p.data[p.pos] == chars[i] {
				return true
			}
		}
	}
	return false
}

func (p *parser) number() (any, error) {
	start := p.pos
	if p.at("-") {
		p.pos++
	}
	if p.at("0") {
		p.pos++
	} else if !p.digits() {
		return nil, p.unexpected()
	}
	if p.at(".") {
		p.pos++
		if !p.digits() {
			return nil, p.unexpected()
		}
	}
	if p.at("eE") {
		p.pos++
		if p.at("+-") {
			p.pos++
		}
		if !p.digits() {
			return nil, p.unexpected()
		}
	}
	text := p.data[start:p.pos]
	f, _ := strconv.ParseFloat(unsafe.String(unsafe.SliceData(text), len(text)), 64)
	return f, nil // the only possible error is overflow, which yields ±Inf
}

func (p *parser) string() (string, error) {
	p.pos++
	start := p.pos
	for i := start; i < len(p.data); i++ {
		switch c := p.data[i]; {
		case c == '"':
			p.pos = i + 1
			return string(p.data[start:i]), nil
		case c == '\\' || c >= utf8.RuneSelf:
			return p.stringSlow(start, i)
		case c < 0x20:
			p.pos = i
			return "", p.fail("control character in string")
		}
	}
	p.pos = len(p.data)
	return "", p.unexpected()
}

// stringSlow continues a string that starts at start with an escape or a
// non-ASCII character at i.
func (p *parser) stringSlow(start, i int) (string, error) {
	buf := append(make([]byte, 0, i-start+32), p.data[start:i]...)
	for i < len(p.data) {
		c := p.data[i]
		switch {
		case c == '"':
			p.pos = i + 1
			return string(buf), nil
		case c < 0x20:
			p.pos = i
			return "", p.fail("control character in string")
		case c == '\\':
			p.pos = i
			if i+1 >= len(p.data) {
				p.pos = len(p.data)
				return "", p.unexpected()
			}
			i += 2
			switch e := p.data[i-1]; e {
			case '"', '\\', '/':
				buf = append(buf, e)
			case 'b':
				buf = append(buf, '\b')
			case 'f':
				buf = append(buf, '\f')
			case 'n':
				buf = append(buf, '\n')
			case 'r':
				buf = append(buf, '\r')
			case 't':
				buf = append(buf, '\t')
			case 'u':
				r, ok := p.hex4(i)
				if !ok {
					return "", p.fail("invalid escape")
				}
				i += 4
				if utf16.IsSurrogate(r) {
					if i+1 < len(p.data) && p.data[i] == '\\' && p.data[i+1] == 'u' {
						if low, ok := p.hex4(i + 2); ok {
							if pair := utf16.DecodeRune(r, low); pair != utf8.RuneError {
								buf = utf8.AppendRune(buf, pair)
								i += 6
								continue
							}
						}
					}
					if p.ordered {
						buf = append(buf, 0xe0|byte(r>>12), 0x80|byte(r>>6)&0x3f, 0x80|byte(r)&0x3f)
						continue
					}
				}
				buf = utf8.AppendRune(buf, r) // U+FFFD for a surrogate
			default:
				return "", p.fail("invalid escape")
			}
		case c < utf8.RuneSelf:
			buf = append(buf, c)
			i++
		default:
			r, size := utf8.DecodeRune(p.data[i:])
			buf = utf8.AppendRune(buf, r)
			i += size
		}
	}
	p.pos = len(p.data)
	return "", p.unexpected()
}

func (p *parser) hex4(i int) (rune, bool) {
	if i+4 > len(p.data) {
		return 0, false
	}
	var r rune
	for _, c := range p.data[i : i+4] {
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		case c >= 'A' && c <= 'F':
			c -= 'A' - 10
		default:
			return 0, false
		}
		r = r<<4 | rune(c)
	}
	return r, true
}
