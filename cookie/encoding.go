package cookie

import (
	"strings"
	"unicode/utf8"
)

const upperHex = "0123456789ABCDEF"

// encodeComponent writes s like JavaScript's encodeURIComponent.
func encodeComponent(b *strings.Builder, s string) {
	for i := range len(s) {
		c := s[i]
		if 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(upperHex[c>>4])
		b.WriteByte(upperHex[c&15])
	}
}

// decodeComponent reverses encodeComponent. Text that is not a valid encoding
// is returned unchanged, because a cookie set by someone else is no error.
func decodeComponent(s string) string {
	first := strings.IndexByte(s, '%')
	if first < 0 {
		return s
	}
	out := append(make([]byte, 0, len(s)), s[:first]...)
	for i := first; i < len(s); {
		if s[i] != '%' {
			out = append(out, s[i])
			i++
			continue
		}
		// The escapes of one character must form valid UTF-8 on their own.
		start := len(out)
		for {
			c, ok := unhex(s, i)
			if !ok {
				return s
			}
			out, i = append(out, c), i+3
			if utf8.FullRune(out[start:]) {
				break
			}
		}
		if r, size := utf8.DecodeRune(out[start:]); r == utf8.RuneError && size <= 1 || size != len(out)-start {
			return s
		}
	}
	return string(out)
}

// unhex reads the escape "%XX" at s[i:].
func unhex(s string, i int) (byte, bool) {
	if i+2 >= len(s) || s[i] != '%' {
		return 0, false
	}
	hi, lo := hexDigit(s[i+1]), hexDigit(s[i+2])
	return hi<<4 | lo, hi < 16 && lo < 16
}

func hexDigit(c byte) byte {
	switch {
	case '0' <= c && c <= '9':
		return c - '0'
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10
	}
	return 0xff
}
