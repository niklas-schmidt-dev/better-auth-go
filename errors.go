package betterauth

import (
	"errors"
	"fmt"
	"maps"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Error is an error that is shown to the client as
// {"code": ..., "message": ...} with an HTTP status.
//
// Errors are compared by code: errors.Is(err, ErrInvalidPassword) holds for
// every Error with that code, whatever its status or message.
type Error struct {
	// Status is the HTTP status, 500 when it is 0.
	Status  int
	Code    string
	Message string
	// Extra holds further members of the response body.
	Extra map[string]any
	// Header is added to the response.
	Header http.Header
	// Err is the cause. It is logged and never sent to the client.
	Err error
}

// NewError declares an error code. Plugins declare theirs as package variables
// and register them with [Registry.Errors].
func NewError(code, message string) *Error { return &Error{Code: code, Message: message} }

// With returns a copy of e with the given status.
func (e *Error) With(status int) *Error {
	c := *e
	c.Status = status
	return &c
}

// Because returns a copy of e that wraps cause.
func (e *Error) Because(cause error) *Error {
	c := *e
	c.Err = cause
	return &c
}

// WithMessage returns a copy of e with another message.
func (e *Error) WithMessage(message string) *Error {
	c := *e
	c.Message = message
	return &c
}

// WithExtra returns a copy of e with another member in the response body.
func (e *Error) WithExtra(name string, value any) *Error {
	c := *e
	c.Extra = maps.Clone(e.Extra)
	if c.Extra == nil {
		c.Extra = map[string]any{}
	}
	c.Extra[name] = value
	return &c
}

// WithHeader returns a copy of e that sets a response header.
func (e *Error) WithHeader(name, value string) *Error {
	c := *e
	c.Header = e.Header.Clone()
	if c.Header == nil {
		c.Header = http.Header{}
	}
	c.Header.Set(name, value)
	return &c
}

// Error implements error. The text includes the cause and is meant for logs.
func (e *Error) Error() string {
	s := e.Message
	if s == "" {
		s = e.Code
	}
	if s == "" {
		s = http.StatusText(e.status())
	}
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", s, e.Err)
	}
	return s
}

// Unwrap returns the cause.
func (e *Error) Unwrap() error { return e.Err }

// Is compares by code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code != "" && t.Code == e.Code
}

func (e *Error) status() int {
	if e.Status == 0 {
		return http.StatusInternalServerError
	}
	return e.Status
}

func (e *Error) response() *Response {
	body := map[string]any{}
	maps.Copy(body, e.Extra)
	if e.Message != "" {
		body["message"] = e.Message
	}
	if e.Code != "" {
		body["code"] = e.Code
	}
	res := &Response{Status: e.status(), Header: http.Header{}}
	if len(body) > 0 {
		res.Body, _ = jsonx.Marshal(body)
	}
	res.Header.Set("Content-Type", "application/json")
	return res
}

// Status returns an error with a status, a message and no code.
func Status(status int, message string) *Error { return &Error{Status: status, Message: message} }

// redirect is returned as an error so that a handler can leave from any depth.
type redirect struct{ location string }

func (r *redirect) Error() string { return "redirect to " + r.location }

// Redirect returns an error that answers with 302 Found. Handlers return it
// like any other error. The caller is responsible for the location being
// trusted.
func Redirect(location string) error { return &redirect{location} }

// RedirectLocation returns the target if err is a redirect.
func RedirectLocation(err error) (string, bool) {
	r, ok := errors.AsType[*redirect](err)
	if !ok {
		return "", false
	}
	return r.location, true
}

// The error codes of the core. Handlers add the status with [Error.With].
var (
	ErrAccountNotFound                      = NewError("ACCOUNT_NOT_FOUND", "Account not found")
	ErrAsyncValidationNotSupported          = NewError("ASYNC_VALIDATION_NOT_SUPPORTED", "Async validation is not supported")
	ErrBodyMustBeAnObject                   = NewError("BODY_MUST_BE_AN_OBJECT", "Body must be an object")
	ErrCallbackURLRequired                  = NewError("CALLBACK_URL_REQUIRED", "callbackURL is required")
	ErrChangeEmailDisabled                  = NewError("CHANGE_EMAIL_DISABLED", "Change email is disabled")
	ErrCredentialAccountNotFound            = NewError("CREDENTIAL_ACCOUNT_NOT_FOUND", "Credential account not found")
	ErrCrossSiteNavigationLoginBlocked      = NewError("CROSS_SITE_NAVIGATION_LOGIN_BLOCKED", "Cross-site navigation login blocked. This request appears to be a CSRF attack.")
	ErrEmailAlreadyVerified                 = NewError("EMAIL_ALREADY_VERIFIED", "Email is already verified")
	ErrEmailCanNotBeUpdated                 = NewError("EMAIL_CAN_NOT_BE_UPDATED", "Email can not be updated")
	ErrEmailMismatch                        = NewError("EMAIL_MISMATCH", "Email mismatch")
	ErrEmailNotVerified                     = NewError("EMAIL_NOT_VERIFIED", "Email not verified")
	ErrFailedToCreateSession                = NewError("FAILED_TO_CREATE_SESSION", "Failed to create session")
	ErrFailedToCreateUser                   = NewError("FAILED_TO_CREATE_USER", "Failed to create user")
	ErrFailedToCreateVerification           = NewError("FAILED_TO_CREATE_VERIFICATION", "Unable to create verification")
	ErrFailedToDeleteUser                   = NewError("FAILED_TO_DELETE_USER", "Failed to delete user")
	ErrFailedToGetSession                   = NewError("FAILED_TO_GET_SESSION", "Failed to get session")
	ErrFailedToGetUserInfo                  = NewError("FAILED_TO_GET_USER_INFO", "Failed to get user info")
	ErrFailedToUnlinkLastAccount            = NewError("FAILED_TO_UNLINK_LAST_ACCOUNT", "You can't unlink your last account")
	ErrFailedToUpdateUser                   = NewError("FAILED_TO_UPDATE_USER", "Failed to update user")
	ErrFieldNotAllowed                      = NewError("FIELD_NOT_ALLOWED", "Field not allowed to be set")
	ErrIDTokenNotSupported                  = NewError("ID_TOKEN_NOT_SUPPORTED", "id_token not supported")
	ErrInvalidCallbackURL                   = NewError("INVALID_CALLBACK_URL", "Invalid callbackURL")
	ErrInvalidEmail                         = NewError("INVALID_EMAIL", "Invalid email")
	ErrInvalidEmailOrPassword               = NewError("INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")
	ErrInvalidErrorCallbackURL              = NewError("INVALID_ERROR_CALLBACK_URL", "Invalid errorCallbackURL")
	ErrInvalidNewUserCallbackURL            = NewError("INVALID_NEW_USER_CALLBACK_URL", "Invalid newUserCallbackURL")
	ErrInvalidOrigin                        = NewError("INVALID_ORIGIN", "Invalid origin")
	ErrInvalidPassword                      = NewError("INVALID_PASSWORD", "Invalid password")
	ErrInvalidRedirectURL                   = NewError("INVALID_REDIRECT_URL", "Invalid redirectURL")
	ErrInvalidToken                         = NewError("INVALID_TOKEN", "Invalid token")
	ErrInvalidUser                          = NewError("INVALID_USER", "Invalid user")
	ErrLinkedAccountAlreadyExists           = NewError("LINKED_ACCOUNT_ALREADY_EXISTS", "Linked account already exists")
	ErrMethodNotAllowedDeferSessionRequired = NewError("METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED", "POST method requires deferSessionRefresh to be enabled in session config")
	ErrMissingField                         = NewError("MISSING_FIELD", "Field is required")
	ErrMissingOrNullOrigin                  = NewError("MISSING_OR_NULL_ORIGIN", "Missing or null Origin")
	ErrPasswordAlreadySet                   = NewError("PASSWORD_ALREADY_SET", "User already has a password set")
	ErrPasswordTooLong                      = NewError("PASSWORD_TOO_LONG", "Password too long")
	ErrPasswordTooShort                     = NewError("PASSWORD_TOO_SHORT", "Password too short")
	ErrProviderNotFound                     = NewError("PROVIDER_NOT_FOUND", "Provider not found")
	ErrSessionExpired                       = NewError("SESSION_EXPIRED", "Session expired. Re-authenticate to perform this action.")
	ErrSessionNotFresh                      = NewError("SESSION_NOT_FRESH", "Session is not fresh")
	ErrSocialAccountAlreadyLinked           = NewError("SOCIAL_ACCOUNT_ALREADY_LINKED", "Social account already linked")
	ErrTokenExpired                         = NewError("TOKEN_EXPIRED", "Token expired")
	ErrUserAlreadyExists                    = NewError("USER_ALREADY_EXISTS", "User already exists.")
	ErrUserAlreadyExistsUseAnotherEmail     = NewError("USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", "User already exists. Use another email.")
	ErrUserAlreadyHasPassword               = NewError("USER_ALREADY_HAS_PASSWORD", "User already has a password. Provide that to delete the account.")
	ErrUserEmailNotFound                    = NewError("USER_EMAIL_NOT_FOUND", "User email not found")
	ErrUserNotFound                         = NewError("USER_NOT_FOUND", "User not found")
	ErrValidationError                      = NewError("VALIDATION_ERROR", "Validation Error")
	ErrVerificationEmailNotEnabled          = NewError("VERIFICATION_EMAIL_NOT_ENABLED", "Verification email isn't enabled")
)
