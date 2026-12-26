package bind

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// check is one compiled constraint.
type check struct {
	name string
	msg  string

	bound     float64
	low, high float64 // range of the Go type for int, if low < high
	text      string
	re        *regexp.Regexp
	values    []any
}

// isSize reports whether the check looks at a length. Such a check runs even
// after a type error, on whatever has a length.
func (c *check) isSize(numeric bool) bool {
	switch c.name {
	case "min", "max", "length", "nonempty":
		return !numeric
	}
	return false
}

// cap returns the most items a list may have, if the check limits them.
func (c *check) cap() (int, bool) {
	return int(c.bound), c.name == "max" || c.name == "length"
}

func (d *decoder) fail(c *check, i Issue) {
	if c.msg != "" {
		i.Message = c.msg
	}
	d.add(i)
}

// checkSize checks a length. origin is what has it: "string", "array" or
// "unknown".
func (d *decoder) checkSize(c *check, size float64, origin string, e effect) {
	unit, have := "", " to be "
	switch origin {
	case "string":
		unit, have = " characters", " to have "
	case "array":
		unit, have = " items", " to have "
	}
	fail := func(big bool, op string) {
		issue := Issue{Code: CodeTooSmall, Message: "Too small", effect: e}
		if big {
			issue = Issue{Code: CodeTooBig, Message: "Too big", effect: e}
		}
		issue.Message += ": expected " + origin + have + op + js.FormatNumber(c.bound) + unit
		d.fail(c, issue)
	}
	// Written so that a length that is not a number fails.
	switch {
	case c.name == "length" && size != c.bound:
		fail(size > c.bound, "exactly ")
	case c.name == "max" && !(size <= c.bound):
		fail(true, "<=")
	case (c.name == "min" || c.name == "nonempty") && !(size >= c.bound):
		fail(false, ">=")
	}
}

// lengthOf returns the length checks see. Strings count code points. An object
// has a length if it has a member of that name.
func lengthOf(v any) (size float64, origin string, ok bool) {
	switch v := v.(type) {
	case string:
		return float64(utf8.RuneCountInString(v)), "string", true
	case []any:
		return float64(len(v)), "array", true
	case map[string]any:
		size, ok := v["length"]
		return js.Number(canonical(size)), "unknown", ok
	}
	return 0, "", false
}

// checkString runs the checks of a string after its type was checked; v is the
// value as it came. The issues of this value are those from start on. It returns
// the string, which checks may change.
func (d *decoder) checkString(checks []check, v any, s string, start int) string {
	aborted := d.aborted(start)
	for i := range checks {
		c := &checks[i]
		before := len(d.issues)
		if c.isSize(false) {
			if d.stopped(start) {
				continue
			}
			if !aborted {
				d.checkSize(c, float64(utf8.RuneCountInString(s)), "string", proceed)
			} else if n, origin, ok := lengthOf(v); ok {
				d.checkSize(c, n, origin, proceed)
			}
		} else if aborted {
			continue
		} else {
			s = d.checkText(c, s, start)
		}
		if !aborted && len(d.issues) > before {
			aborted = d.aborted(before)
		}
	}
	return s
}

func (d *decoder) format(c *check, message string) {
	d.fail(c, Issue{Code: CodeInvalidFormat, Message: message})
}

func (d *decoder) checkText(c *check, s string, start int) string {
	switch c.name {
	case "trim":
		return js.TrimSpace(s)
	case "lower":
		return js.ToLower(s)
	case "upper":
		return js.ToUpper(s)
	case "email":
		if !netx.IsEmail(s) {
			d.format(c, "Invalid email address")
		}
	case "url":
		return d.checkURL(c, s)
	case "redirecturi", "safeurl":
		s = d.checkURL(c, s)
		rule := netx.CheckRedirectURI
		if c.name == "safeurl" {
			rule = netx.CheckSafeURL
		}
		if err := rule(s); err != nil {
			e := proceed
			if errors.Is(err, netx.ErrUnparsableURL) {
				e = stop
			}
			for _, issue := range issuesOf(err, e) {
				d.fail(c, issue)
			}
		}
	case "ipv4":
		if addr, ok := netx.ParseIP(s); !ok || !addr.Is4() || strings.Contains(s, ":") {
			d.format(c, "Invalid IPv4 address")
		}
	case "ipv6":
		if _, ok := netx.ParseIP(s); !ok || !strings.Contains(s, ":") {
			d.format(c, "Invalid IPv6 address")
		}
	case "regex":
		if !c.re.MatchString(s) {
			d.format(c, "Invalid string: must match pattern "+c.text)
		}
	case "startswith":
		if !strings.HasPrefix(s, c.text) {
			d.format(c, `Invalid string: must start with "`+c.text+`"`)
		}
	case "endswith":
		if !strings.HasSuffix(s, c.text) {
			d.format(c, `Invalid string: must end with "`+c.text+`"`)
		}
	case "includes":
		if !strings.Contains(s, c.text) {
			d.format(c, `Invalid string: must include "`+c.text+`"`)
		}
	case "oneof":
		// This is a second validator behind the string, which only sees a
		// string that is valid so far.
		if len(d.issues) == start {
			d.checkOneOf(c, s)
		}
	}
	return s
}

func (d *decoder) checkURL(c *check, s string) string {
	trimmed := js.TrimSpace(s)
	if _, err := netx.ParseURL(trimmed); err != nil {
		d.format(c, "Invalid URL")
		return s
	}
	// The parser ignored these characters, so nobody else may see them.
	return strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(trimmed)
}

// checkOneOf reports whether v is an allowed value.
func (d *decoder) checkOneOf(c *check, v any) bool {
	for _, allowed := range c.values {
		if v == allowed {
			return true
		}
	}
	message := "Invalid input: expected " + quoteValue(c.values[0])
	if len(c.values) > 1 {
		parts := make([]string, len(c.values))
		for i, allowed := range c.values {
			parts[i] = quoteValue(allowed)
		}
		message = "Invalid option: expected one of " + strings.Join(parts, "|")
	}
	d.fail(c, Issue{Code: CodeInvalidValue, Message: message, Values: c.values, effect: skip})
	return false
}

func quoteValue(v any) string {
	if s, ok := v.(string); ok {
		return `"` + s + `"`
	}
	return js.String(v)
}

const maxSafeInteger = 1<<53 - 1

func (d *decoder) checkNumber(checks []check, v any, f float64, start int) {
	aborted := d.aborted(start)
	for i := range checks {
		c := &checks[i]
		if aborted {
			continue
		}
		before := len(d.issues)
		switch c.name {
		case "int":
			if f != math.Trunc(f) {
				d.fail(c, typeIssue("int", v, stop))
			} else if f > maxSafeInteger {
				d.tooBig(c, "int", maxSafeInteger, false)
			} else if f < -maxSafeInteger {
				d.tooSmall(c, "int", -maxSafeInteger, false)
			} else if c.low < c.high && f < c.low {
				d.tooSmall(c, "number", c.low, false)
			} else if c.low < c.high && f > c.high {
				d.tooBig(c, "number", c.high, false)
			}
		case "min", "nonnegative":
			if f < c.bound {
				d.tooSmall(c, "number", c.bound, false)
			}
		case "gt", "positive":
			if f <= c.bound {
				d.tooSmall(c, "number", c.bound, true)
			}
		case "max":
			if f > c.bound {
				d.tooBig(c, "number", c.bound, false)
			}
		case "lt":
			if f >= c.bound {
				d.tooBig(c, "number", c.bound, true)
			}
		}
		if len(d.issues) > before {
			aborted = d.aborted(before)
		}
	}
}

func (d *decoder) tooBig(c *check, origin string, bound float64, exclusive bool) {
	op := "<="
	if exclusive {
		op = "<"
	}
	d.fail(c, Issue{Code: CodeTooBig, Message: "Too big: expected " + origin + " to be " + op + js.FormatNumber(bound)})
}

func (d *decoder) tooSmall(c *check, origin string, bound float64, exclusive bool) {
	op := ">="
	if exclusive {
		op = ">"
	}
	d.fail(c, Issue{Code: CodeTooSmall, Message: "Too small: expected " + origin + " to be " + op + js.FormatNumber(bound)})
}

func (d *decoder) checkList(checks []check, v any, start int) {
	for i := range checks {
		if d.stopped(start) {
			return
		}
		if n, origin, ok := lengthOf(v); ok {
			d.checkSize(&checks[i], n, origin, proceed)
		}
	}
}

// typeSet says which constraints a type has.
type typeSet uint8

const (
	forString typeSet = 1 << iota
	forNumber
	forBool
	forList
	forAny
)

var checkTypes = map[string]typeSet{
	"min": forString | forNumber | forList, "max": forString | forNumber | forList, "length": forString | forList, "nonempty": forString | forList,
	"email": forString, "url": forString, "redirecturi": forString, "safeurl": forString, "ipv4": forString, "ipv6": forString,
	"trim": forString, "lower": forString, "upper": forString,
	"regex": forString, "startswith": forString, "endswith": forString, "includes": forString, "string": forString,
	"oneof": forString | forNumber | forBool, "coerce": forString | forNumber | forBool,
	"int": forNumber, "positive": forNumber, "nonnegative": forNumber, "gt": forNumber, "lt": forNumber,
	"single": forList, "type": forAny, "never": forAny,
}

// takesValue holds the constraints written as name=value.
var takesValue = map[string]bool{
	"min": true, "max": true, "length": true, "gt": true, "lt": true, "regex": true,
	"startswith": true, "endswith": true, "includes": true, "oneof": true, "type": true,
}

// parseCheck compiles one constraint of a tag for a type.
func parseCheck(name, value string, hasValue bool, kind typeSet) (check, error) {
	c := check{name: name, text: value}
	types, known := checkTypes[name]
	switch {
	case !known:
		return c, fmt.Errorf("unknown constraint %q", name)
	case types&kind == 0:
		return c, fmt.Errorf("constraint %q does not apply to this type", name)
	case takesValue[name] && !hasValue:
		return c, fmt.Errorf("constraint %q needs a value", name)
	case !takesValue[name] && hasValue:
		return c, fmt.Errorf("constraint %q takes no value", name)
	}
	switch name {
	case "min", "max", "length", "gt", "lt":
		bound, err := strconv.ParseFloat(value, 64)
		if err != nil || kind != forNumber && (bound < 0 || bound != math.Trunc(bound)) {
			return c, fmt.Errorf("constraint %q has the invalid bound %q", name, value)
		}
		c.bound = bound
	case "nonempty":
		c.bound = 1
	case "regex":
		re, err := regexp.Compile(value)
		if err != nil {
			return c, err
		}
		c.re, c.text = re, scriptRegexp(value)
	case "oneof":
		for text := range strings.SplitSeq(value, " ") {
			v, err := parseScalar(text, kind)
			if err != nil {
				return c, err
			}
			c.values = append(c.values, v)
		}
	}
	return c, nil
}

func parseScalar(text string, kind typeSet) (any, error) {
	switch kind {
	case forBool:
		return strconv.ParseBool(text)
	case forNumber:
		return strconv.ParseFloat(text, 64)
	}
	return text, nil
}

// scriptRegexp writes a pattern as a JavaScript regular expression literal,
// which is how messages show it.
func scriptRegexp(pattern string) string {
	flags := ""
	if rest, ok := strings.CutPrefix(pattern, "(?i)"); ok {
		pattern, flags = rest, "i"
	}
	var b strings.Builder
	b.WriteByte('/')
	class := false
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			b.WriteByte('\\')
			i++
			if i == len(pattern) {
				continue
			}
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				b.WriteByte('\\')
			}
		}
		b.WriteByte(pattern[i])
	}
	return b.String() + "/" + flags
}
