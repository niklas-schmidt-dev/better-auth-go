package bind

import (
	"errors"
	"strconv"
	"strings"
)

// Code classifies an [Issue].
type Code string

const (
	CodeInvalidType      Code = "invalid_type"
	CodeInvalidValue     Code = "invalid_value" // not one of the allowed values
	CodeInvalidFormat    Code = "invalid_format"
	CodeInvalidUnion     Code = "invalid_union"
	CodeTooSmall         Code = "too_small"
	CodeTooBig           Code = "too_big"
	CodeUnrecognizedKeys Code = "unrecognized_keys"
	CodeCustom           Code = "custom" // from Validate or UnmarshalValue
)

// Issue is one problem with the input. It holds no input except names of unknown
// members.
type Issue struct {
	Code    Code
	Path    Path
	Message string

	// Expected and Received are the types of a CodeInvalidType issue. Received
	// is "undefined" for a missing value.
	Expected string
	Received string
	// Values are the allowed values of a CodeInvalidValue issue.
	Values []any
	// Keys are the unknown members of a CodeUnrecognizedKeys issue, sorted.
	Keys []string

	effect effect
}

// Missing reports whether the problem is that a required value is absent.
func (i Issue) Missing() bool { return i.Code == CodeInvalidType && i.Received == "undefined" }

// effect says which later checks of the same value still run.
type effect uint8

const (
	// proceed runs all of them.
	proceed effect = iota
	// skip runs only checks of a length.
	skip
	// stop runs none.
	stop
)

// Path locates a value: member names are strings, positions in a list ints.
type Path []any

// String joins the path with dots, as in "keys.0.kid".
func (p Path) String() string {
	var b strings.Builder
	for i, step := range p {
		if i > 0 {
			b.WriteByte('.')
		}
		writeStep(&b, step)
	}
	return b.String()
}

func writeStep(b *strings.Builder, step any) {
	switch step := step.(type) {
	case string:
		b.WriteString(step)
	case int:
		b.WriteString(strconv.Itoa(step))
	}
}

// Expr renders the path like a JavaScript expression, as in "keys[0].kid".
func (p Path) Expr() string {
	var b strings.Builder
	for _, step := range p {
		name, ok := step.(string)
		switch {
		case !ok:
			b.WriteByte('[')
			writeStep(&b, step)
			b.WriteByte(']')
		case strings.ContainsFunc(name, func(r rune) bool {
			return r != '_' && r != '$' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
		}):
			b.WriteString("[" + strconv.Quote(name) + "]")
		default:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(name)
		}
	}
	return b.String()
}

// Field returns the member name the path starts with, or "".
func (p Path) Field() string {
	if len(p) == 0 {
		return ""
	}
	name, _ := p[0].(string)
	return name
}

// Error reports invalid input. Its text goes to the client.
type Error struct {
	// In is the part of the request: "body", "query" or "params". It is empty
	// for DecodeValue and Invalid.
	In     string
	Issues []Issue
}

// Error lists all issues, as in "[body.email] Invalid email address".
func (e *Error) Error() string {
	var b strings.Builder
	for i, issue := range e.Issues {
		if i > 0 {
			b.WriteString("; ")
		}
		if e.In != "" || len(issue.Path) > 0 {
			b.WriteByte('[')
			b.WriteString(e.In)
			if e.In != "" && len(issue.Path) > 0 {
				b.WriteByte('.')
			}
			b.WriteString(issue.Path.String())
			b.WriteString("] ")
		}
		b.WriteString(issue.Message)
	}
	return b.String()
}

// Invalid is the error to return from Validate or UnmarshalValue for a problem
// with one member, given by its path of names and positions. Join several with
// [errors.Join]. Any other error is a problem with the value as a whole, and its
// text goes to the client.
func Invalid(message string, path ...any) error {
	return &Error{Issues: []Issue{{Code: CodeCustom, Path: path, Message: message}}}
}

// issuesOf splits the error of a Validate or UnmarshalValue method.
func issuesOf(err error, fallback effect) []Issue {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		var all []Issue
		for _, e := range joined.Unwrap() {
			all = append(all, issuesOf(e, fallback)...)
		}
		return all
	}
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Issues
	}
	return []Issue{{Code: CodeCustom, Message: err.Error(), effect: fallback}}
}
