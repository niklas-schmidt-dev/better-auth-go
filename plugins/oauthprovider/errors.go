package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Error codes of OAuth responses.
const (
	codeInvalidRequest       = "invalid_request"
	codeInvalidClient        = "invalid_client"
	codeInvalidGrant         = "invalid_grant"
	codeInvalidScope         = "invalid_scope"
	codeInvalidTarget        = "invalid_target"
	codeInvalidToken         = "invalid_token"
	codeInvalidMetadata      = "invalid_client_metadata"
	codeInvalidRedirectURI   = "invalid_redirect_uri"
	codeInvalidProof         = "invalid_dpop_proof"
	codeUnauthorizedClient   = "unauthorized_client"
	codeUnsupportedGrant     = "unsupported_grant_type"
	codeUnsupportedTokenType = "unsupported_token_type"
	codeAccessDenied         = "access_denied"
	codeServerError          = "server_error"
	codeUnavailable          = "temporarily_unavailable"
	codeNotFound             = "not_found"
)

// Error returns an error in the format of RFC 6749 §5.2, the body
// {"error": code, "error_description": description}. Extensions use it for
// everything a client did wrong. The description goes to the client.
func Error(status int, code, description string) *betterauth.Error {
	e := &betterauth.Error{Status: status, Extra: map[string]any{}, Err: errors.New(strings.TrimPrefix(code+": "+description, ": "))}
	if code != "" {
		e.Extra["error"] = code
	}
	if description != "" {
		e.Extra["error_description"] = description
	}
	return e
}

func badRequest(code, description string) *betterauth.Error {
	return Error(http.StatusBadRequest, code, description)
}

// bare is an error without a body, only with a status.
func bare(status int) *betterauth.Error { return &betterauth.Error{Status: status} }

// ErrorCode returns the OAuth error code of err, or "".
func ErrorCode(err error) string { return errorMember(err, "error") }

func errorDescription(err error) string { return errorMember(err, "error_description") }

func errorMember(err error, name string) string {
	if e, ok := errors.AsType[*betterauth.Error](err); ok {
		s, _ := e.Extra[name].(string)
		return s
	}
	return ""
}

// isAnswer reports whether err is meant for the client, as opposed to a failure.
func isAnswer(err error) bool {
	_, ok := errors.AsType[*betterauth.Error](err)
	return ok
}

const (
	headerChallenge = "WWW-Authenticate"
	headerExpose    = "Access-Control-Expose-Headers"
	basicChallenge  = `Basic realm="oauth"`
)

// challenged adds an authentication challenge. Browsers hide the header from
// scripts on other origins, such as an MCP client, unless it is exposed.
func challenged(e *betterauth.Error, challenge string) *betterauth.Error {
	return e.WithHeader(headerChallenge, challenge).WithHeader(headerExpose, headerChallenge)
}

// fieldCodes maps a member of the input to the code of an error in it.
type fieldCodes struct {
	fields map[string]fieldCode
	other  string // invalid_request by default
}

// fieldCode distinguishes a member that is missing from one of the right type whose
// value is not accepted. Empty codes fall back to fieldCodes.other. any applies to every
// problem.
type fieldCode struct{ missing, unsupported, any string }

func (c fieldCodes) translate(invalid *bind.Error) (code, description string) {
	other := c.other
	if other == "" {
		other = codeInvalidRequest
	}
	if len(invalid.Issues) == 0 {
		return other, "Invalid request."
	}
	issue := invalid.Issues[0]
	mapping := c.fields[issue.Path.Field()]
	switch {
	case mapping.any != "":
		code = mapping.any
	case issue.Missing():
		code = mapping.missing
	case issue.Code == bind.CodeInvalidValue || issue.Code == bind.CodeCustom:
		code = mapping.unsupported
	}
	if code == "" {
		code = other
	}
	return code, describe(&issue)
}

func describe(issue *bind.Issue) string {
	field := issue.Path.Expr()
	switch {
	case field == "":
		return issue.Message
	case issue.Missing():
		return field + " is required"
	case issue.Code == bind.CodeInvalidType && issue.Received == "array":
		return field + " must not appear more than once"
	case issue.Code == bind.CodeInvalidType:
		return field + " must be a " + issue.Expected
	case issue.Code == bind.CodeInvalidValue && len(issue.Values) > 0:
		values := make([]string, len(issue.Values))
		for i, v := range issue.Values {
			values[i] = js.String(v)
		}
		return field + " must be one of: " + strings.Join(values, ", ")
	}
	return field + ": " + issue.Message
}

// answer is a Spec.OnInvalid.
func (c fieldCodes) answer(_ context.Context, r *betterauth.Request, invalid *bind.Error) error {
	return uncached(r, badRequest(c.translate(invalid)))
}

func invalidField(field, message string) error { return bind.Invalid(message, field) }
