package scim

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

const errorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"

// ErrorType classifies a refused request, see RFC 7644, section 3.12.
type ErrorType string

const (
	InvalidFilter ErrorType = "invalidFilter"
	InvalidPath   ErrorType = "invalidPath"
	InvalidSyntax ErrorType = "invalidSyntax"
	InvalidValue  ErrorType = "invalidValue"
	Mutability    ErrorType = "mutability"
	NoTarget      ErrorType = "noTarget"
	Uniqueness    ErrorType = "uniqueness"
)

// Error is the reason a directory is given for a refused request. Calls from Go
// find it with
//
//	if e, ok := errors.AsType[*scim.Error](err); ok && e.Type == scim.Uniqueness { ... }
type Error struct {
	// Status is the HTTP status.
	Status int
	// Type is empty for problems RFC 7644 does not name.
	Type   ErrorType
	Detail string
	// Err is the cause. It is logged and never sent to the directory.
	Err error
}

// Error implements error. The text includes the cause and is meant for logs.
func (e *Error) Error() string {
	if e.Err != nil {
		return e.Detail + ": " + e.Err.Error()
	}
	return e.Detail
}

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.Err }

// refuse returns the error for a directory. An empty type is left out.
func refuse(status int, typ ErrorType, detail string) *betterauth.Error {
	return answer(&Error{Status: status, Type: typ, Detail: detail})
}

func answer(e *Error) *betterauth.Error {
	body := map[string]any{"schemas": []string{errorSchema}, "status": strconv.Itoa(e.Status), "detail": e.Detail}
	if e.Type != "" {
		body["scimType"] = e.Type
	}
	return &betterauth.Error{Status: e.Status, Extra: body, Err: e}
}

func invalid(typ ErrorType, detail string) *betterauth.Error {
	return refuse(http.StatusBadRequest, typ, detail)
}

func conflict(detail string) *betterauth.Error { return refuse(http.StatusConflict, "", detail) }

func taken(detail string) *betterauth.Error {
	return refuse(http.StatusConflict, Uniqueness, detail)
}

func notFound(detail string) *betterauth.Error { return refuse(http.StatusNotFound, "", detail) }

// broken reports state in the database that the plugin cannot have written.
func broken(detail string) *betterauth.Error {
	return refuse(http.StatusInternalServerError, "", detail)
}

func isType(err error, typ ErrorType) bool {
	e, ok := errors.AsType[*Error](err)
	return ok && e.Type == typ
}

// asAnswer returns err as an error for a directory if it is one for clients of
// the server, such as the refusal of betterauth.UserConfig.Validate.
func asAnswer(err error) error {
	if _, ok := errors.AsType[*Error](err); ok {
		return err
	}
	e, ok := errors.AsType[*betterauth.Error](err)
	if !ok {
		return err
	}
	out := &Error{Status: e.Status, Detail: e.Message, Err: e.Err}
	if out.Status == 0 {
		out.Status = http.StatusInternalServerError
	}
	if errors.Is(e, betterauth.ErrValidationError) && e.Status == http.StatusBadRequest {
		out.Type = InvalidValue
	}
	a := answer(out)
	a.Header = e.Header
	return a
}

// callback turns the failure of a function of the application into an error
// with a detail that is safe to send. Errors meant for clients pass.
func callback(detail string, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*betterauth.Error](err); ok {
		return err
	}
	return answer(&Error{Status: http.StatusInternalServerError, Detail: detail, Err: err})
}

// conflictError reports that somebody else changed a row between reading and
// writing it, so that the transaction has to start again.
type conflictError struct{ what string }

func (e *conflictError) Error() string {
	return "the SCIM " + e.what + " changed concurrently"
}

var (
	errIdentityChanged = &conflictError{"identity"}
	errGroupChanged    = &conflictError{"Group"}
)

// attempts bounds how often a write starts again after a conflict.
const attempts = 3

// retry runs a transaction again after a conflict. When all attempts are used up,
// the directory is asked to repeat the request.
func (p *Plugin) retry(ctx context.Context, what string, tx func(ctx context.Context) error) error {
	for range attempts {
		err := p.db().InTx(ctx, tx)
		if _, conflicted := errors.AsType[*conflictError](err); !conflicted {
			return err
		}
	}
	return conflict("The SCIM " + what + " changed concurrently; retry the request")
}
