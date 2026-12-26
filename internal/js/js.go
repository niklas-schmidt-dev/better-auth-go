// Package js holds the few JavaScript language rules that decide observable
// results: number formatting and parsing, whitespace, case mapping and the
// conversions String(x), Number(x) and Boolean(x) for values from JSON.
//
// Values are the ones encoding/json produces for any: nil, bool, float64,
// string, []any and map[string]any.
package js

import (
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/language"
)

// Undefined is the type of a value that is absent, as opposed to null.
type Undefined struct{}

// AppendNumber appends f the way Number.prototype.toString does.
func AppendNumber(dst []byte, f float64) []byte {
	switch {
	case math.IsNaN(f):
		return append(dst, "NaN"...)
	case math.IsInf(f, 1):
		return append(dst, "Infinity"...)
	case math.IsInf(f, -1):
		return append(dst, "-Infinity"...)
	case f == 0: // also -0
		return append(dst, '0')
	}
	if abs := math.Abs(f); abs >= 1e-6 && abs < 1e21 {
		return strconv.AppendFloat(dst, f, 'f', -1, 64)
	}
	dst = strconv.AppendFloat(dst, f, 'e', -1, 64)
	// Go pads the exponent to two digits, JavaScript does not.
	if n := len(dst); dst[n-2] == '0' && (dst[n-3] == '-' || dst[n-3] == '+') {
		dst[n-2] = dst[n-1]
		dst = dst[:n-1]
	}
	return dst
}

// FormatNumber returns f the way Number.prototype.toString does.
func FormatNumber(f float64) string { return string(AppendNumber(nil, f)) }

// ParseNumber is Number(s): NaN for text that is not a number, 0 for blank
// text.
func ParseNumber(s string) float64 {
	s = TrimSpace(s)
	if s == "" {
		return 0
	}
	if len(s) > 2 && s[0] == '0' {
		if base := radix(s[1]); base != 0 {
			return integer(s[2:], base)
		}
	}
	switch s {
	case "Infinity", "+Infinity":
		return math.Inf(1)
	case "-Infinity":
		return math.Inf(-1)
	}
	if decimalPrefix(s) != len(s) {
		return math.NaN()
	}
	f, _ := strconv.ParseFloat(s, 64) // out of range is ±Inf, as wanted
	return f
}

func radix(c byte) int {
	switch c {
	case 'x', 'X':
		return 16
	case 'o', 'O':
		return 8
	case 'b', 'B':
		return 2
	}
	return 0
}

// decimalPrefix returns the length of the longest decimal literal at the start
// of s, or 0.
func decimalPrefix(s string) int {
	digits := func(i int) int {
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		return i
	}
	start := 0
	if start < len(s) && (s[0] == '+' || s[0] == '-') {
		start = 1
	}
	i := digits(start)
	n := i - start
	if i < len(s) && s[i] == '.' {
		end := digits(i + 1)
		n += end - i - 1
		i = end
	}
	if n == 0 {
		return 0
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if end := digits(j); end > j {
			i = end
		}
	}
	return i
}

// ParseInt is parseInt(s): the integer at the start of s, or NaN.
func ParseInt(s string) float64 {
	s = TrimSpace(s)
	sign := 1.0
	if s != "" && (s[0] == '+' || s[0] == '-') {
		if s[0] == '-' {
			sign = -1
		}
		s = s[1:]
	}
	base := 10
	if len(s) > 1 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		base, s = 16, s[2:]
	}
	end := 0
	for end < len(s) && digit(s[end]) < base {
		end++
	}
	return sign * integer(s[:end], base)
}

// maxDigits is more than the largest finite float64 has in any base.
const maxDigits = 1100

// integer returns the number that digits stand for, or NaN if they are none. It
// does not look at more of them than matter, since the input may be as long as
// the body of a request.
func integer(digits string, base int) float64 {
	if digits == "" || strings.ContainsFunc(digits, func(r rune) bool { return r >= utf8.RuneSelf || digit(byte(r)) >= base }) {
		return math.NaN()
	}
	if digits = strings.TrimLeft(digits, "0"); len(digits) > maxDigits {
		return math.Inf(1)
	}
	n, _ := new(big.Int).SetString("0"+digits, base)
	f, _ := new(big.Float).SetInt(n).Float64()
	return f
}

// digit returns the value of a hexadecimal digit, or a larger number.
func digit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c|0x20 >= 'a' && c|0x20 <= 'f':
		return int(c|0x20-'a') + 10
	}
	return math.MaxInt
}

// isSpace reports whether r is white space or a line terminator.
// unicode.IsSpace differs in U+0085 and U+FEFF.
func isSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// TrimSpace is s.trim().
func TrimSpace(s string) string { return strings.TrimFunc(s, isSpace) }

// ToLower is s.toLowerCase(), which maps İ to two code points and knows the
// final sigma.
func ToLower(s string) string {
	if IsASCII(s) {
		return strings.ToLower(s)
	}
	return cases.Lower(language.Und, cases.HandleFinalSigma(true)).String(s)
}

// ToUpper is s.toUpperCase().
func ToUpper(s string) string {
	if IsASCII(s) {
		return strings.ToUpper(s)
	}
	return cases.Upper(language.Und).String(s)
}

// IsASCII reports whether s holds only ASCII characters.
func IsASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// ToWellFormed decodes s as UTF-8 the way TextDecoder does: every maximal
// invalid part becomes one U+FFFD.
func ToWellFormed(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	out, err := unicode.UTF8.NewDecoder().String(s)
	if err != nil {
		return strings.ToValidUTF8(s, "\ufffd")
	}
	return out
}

// Len is s.length: the number of UTF-16 code units.
func Len(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xffff {
			n++
		}
	}
	return n
}

// String is String(v).
func String(v any) string {
	switch v := v.(type) {
	case nil:
		return "null"
	case Undefined:
		return "undefined"
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return FormatNumber(v)
	case time.Time:
		return FormatTime(v)
	case []any:
		var b strings.Builder
		writeList(&b, v)
		return b.String()
	}
	return "[object Object]"
}

// writeList copies every text once, however deep it is nested.
func writeList(b *strings.Builder, list []any) {
	for i, e := range list {
		if i > 0 {
			b.WriteByte(',')
		}
		switch e := e.(type) {
		case nil:
		case []any:
			writeList(b, e)
		default:
			b.WriteString(String(e))
		}
	}
}

// Number is Number(v).
func Number(v any) float64 {
	switch v := v.(type) {
	case nil:
		return 0
	case bool:
		if v {
			return 1
		}
		return 0
	case float64:
		return v
	case string:
		return ParseNumber(v)
	case time.Time:
		return float64(v.UnixMilli())
	case []any:
		return ParseNumber(String(v))
	}
	return math.NaN()
}

// Bool is Boolean(v).
func Bool(v any) bool {
	switch v := v.(type) {
	case nil, Undefined:
		return false
	case bool:
		return v
	case float64:
		return v != 0 && !math.IsNaN(v)
	case string:
		return v != ""
	}
	return true
}

// AppendTime appends t like Date.prototype.toISOString: UTC, always three
// fractional digits, and a signed six-digit year outside 0 to 9999.
func AppendTime(dst []byte, t time.Time) []byte {
	t = t.UTC()
	year := t.Year()
	if year >= 0 && year <= 9999 {
		return t.AppendFormat(dst, "2006-01-02T15:04:05.000Z")
	}
	sign := byte('+')
	if year < 0 {
		sign, year = '-', -year
	}
	dst = append(dst, sign)
	for div := 100000; div > 0; div /= 10 {
		dst = append(dst, byte('0'+year/div%10))
	}
	return t.AppendFormat(dst, "-01-02T15:04:05.000Z")
}

// FormatTime returns t like Date.prototype.toISOString.
func FormatTime(t time.Time) string { return string(AppendTime(nil, t)) }

// Now returns the current time in the precision of a JavaScript Date, which is that
// of stored times.
func Now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// Seconds converts a number of seconds from a client. It may be far too large for a
// time.Duration, so the result is limited to a century in both directions.
func Seconds(n float64) time.Duration {
	const century = 100 * 365 * 24 * time.Hour
	return time.Duration(max(-1, min(n/century.Seconds(), 1)) * float64(century))
}
