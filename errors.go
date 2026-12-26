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
// every Error with that code, whatever its status or message. The codes of the
// core are the variables of this package that begin with Err. Handlers add the
// status:
//
//	return nil, betterauth.ErrUserNotFound.WithStatus(http.StatusNotFound)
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

// WithStatus returns a copy of e with the given status.
func (e *Error) WithStatus(status int) *Error {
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

// StatusError returns an error with a status, a message and no code.
func StatusError(status int, message string) *Error { return &Error{Status: status, Message: message} }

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

// Refusals of a sign-in or a sign-up.
var (
	ErrInvalidEmail                     = NewError("INVALID_EMAIL", "Invalid email")
	ErrInvalidEmailOrPassword           = NewError("INVALID_EMAIL_OR_PASSWORD", "Invalid email or password")
	ErrEmailNotVerified                 = NewError("EMAIL_NOT_VERIFIED", "Email not verified")
	ErrUserAlreadyExistsUseAnotherEmail = NewError("USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", "User already exists. Use another email.")
	ErrFailedToCreateUser               = NewError("FAILED_TO_CREATE_USER", "Failed to create user")
	ErrFailedToCreateSession            = NewError("FAILED_TO_CREATE_SESSION", "Failed to create session")
)

// Passwords.
var (
	ErrInvalidPassword           = NewError("INVALID_PASSWORD", "Invalid password")
	ErrPasswordTooShort          = NewError("PASSWORD_TOO_SHORT", "Password too short")
	ErrPasswordTooLong           = NewError("PASSWORD_TOO_LONG", "Password too long")
	ErrPasswordAlreadySet        = NewError("PASSWORD_ALREADY_SET", "User already has a password set")
	ErrCredentialAccountNotFound = NewError("CREDENTIAL_ACCOUNT_NOT_FOUND", "Credential account not found")
)

// Sessions. ErrSessionNotFresh and ErrSessionExpired ask for a recent sign-in.
var (
	ErrFailedToGetSession                   = NewError("FAILED_TO_GET_SESSION", "Failed to get session")
	ErrSessionNotFresh                      = NewError("SESSION_NOT_FRESH", "Session is not fresh")
	ErrSessionExpired                       = NewError("SESSION_EXPIRED", "Session expired. Re-authenticate to perform this action.")
	ErrMethodNotAllowedDeferSessionRequired = NewError("METHOD_NOT_ALLOWED_DEFER_SESSION_REQUIRED", "POST method requires deferSessionRefresh to be enabled in session config")
)

// Users, their addresses and mailed tokens.
var (
	ErrUserNotFound                = NewError("USER_NOT_FOUND", "User not found")
	ErrInvalidUser                 = NewError("INVALID_USER", "Invalid user")
	ErrFailedToUpdateUser          = NewError("FAILED_TO_UPDATE_USER", "Failed to update user")
	ErrFailedToDeleteUser          = NewError("FAILED_TO_DELETE_USER", "Failed to delete user")
	ErrEmailMismatch               = NewError("EMAIL_MISMATCH", "Email mismatch")
	ErrEmailAlreadyVerified        = NewError("EMAIL_ALREADY_VERIFIED", "Email is already verified")
	ErrEmailCanNotBeUpdated        = NewError("EMAIL_CAN_NOT_BE_UPDATED", "Email can not be updated")
	ErrChangeEmailDisabled         = NewError("CHANGE_EMAIL_DISABLED", "Change email is disabled")
	ErrVerificationEmailNotEnabled = NewError("VERIFICATION_EMAIL_NOT_ENABLED", "Verification email isn't enabled")
	ErrFailedToCreateVerification  = NewError("FAILED_TO_CREATE_VERIFICATION", "Unable to create verification")
	ErrInvalidToken                = NewError("INVALID_TOKEN", "Invalid token")
	ErrTokenExpired                = NewError("TOKEN_EXPIRED", "Token expired")
)

// Identity providers and linked accounts. Flows with redirects report an [OAuthCode] instead.
var (
	ErrProviderNotFound           = NewError("PROVIDER_NOT_FOUND", "Provider not found")
	ErrIDTokenNotSupported        = NewError("ID_TOKEN_NOT_SUPPORTED", "id_token not supported")
	ErrInvalidIDTokenNonce        = NewError("INVALID_ID_TOKEN_NONCE", "Missing, expired, or unknown id_token nonce")
	ErrIDTokenNonceNotEnabled     = NewError("ID_TOKEN_NONCE_NOT_ENABLED", "Issued id_token nonces are not enabled for this provider")
	ErrFailedToGetUserInfo        = NewError("FAILED_TO_GET_USER_INFO", "Failed to get user info")
	ErrUserEmailNotFound          = NewError("USER_EMAIL_NOT_FOUND", "User email not found")
	ErrAccountNotFound            = NewError("ACCOUNT_NOT_FOUND", "Account not found")
	ErrSocialAccountAlreadyLinked = NewError("SOCIAL_ACCOUNT_ALREADY_LINKED", "Social account already linked")
	ErrFailedToUnlinkLastAccount  = NewError("FAILED_TO_UNLINK_LAST_ACCOUNT", "You can't unlink your last account")
)

// Requests that are refused before they reach an endpoint.
var (
	ErrInvalidOrigin                   = NewError("INVALID_ORIGIN", "Invalid origin")
	ErrMissingOrNullOrigin             = NewError("MISSING_OR_NULL_ORIGIN", "Missing or null Origin")
	ErrCrossSiteNavigationLoginBlocked = NewError("CROSS_SITE_NAVIGATION_LOGIN_BLOCKED", "Cross-site navigation login blocked. This request appears to be a CSRF attack.")
	ErrInvalidCallbackURL              = NewError("INVALID_CALLBACK_URL", "Invalid callbackURL")
	ErrInvalidErrorCallbackURL         = NewError("INVALID_ERROR_CALLBACK_URL", "Invalid errorCallbackURL")
	ErrInvalidNewUserCallbackURL       = NewError("INVALID_NEW_USER_CALLBACK_URL", "Invalid newUserCallbackURL")
	ErrInvalidRedirectURL              = NewError("INVALID_REDIRECT_URL", "Invalid redirectURL")
	ErrCallbackURLRequired             = NewError("CALLBACK_URL_REQUIRED", "callbackURL is required")
)

// Input.
var (
	ErrValidationError = NewError("VALIDATION_ERROR", "Validation Error")
	ErrMissingField    = NewError("MISSING_FIELD", "Field is required")
	ErrFieldNotAllowed = NewError("FIELD_NOT_ALLOWED", "Field not allowed to be set")
)

// Codes that TypeScript declares and that no operation of this server returns.
var (
	errAsyncValidationNotSupported = NewError("ASYNC_VALIDATION_NOT_SUPPORTED", "Async validation is not supported")
	errBodyMustBeAnObject          = NewError("BODY_MUST_BE_AN_OBJECT", "Body must be an object")
	errLinkedAccountAlreadyExists  = NewError("LINKED_ACCOUNT_ALREADY_EXISTS", "Linked account already exists")
	errUserAlreadyExists           = NewError("USER_ALREADY_EXISTS", "User already exists.")
	errUserAlreadyHasPassword      = NewError("USER_ALREADY_HAS_PASSWORD", "User already has a password. Provide that to delete the account.")
)

func coreErrors() []*Error {
	return []*Error{
		ErrInvalidEmail, ErrInvalidEmailOrPassword, ErrEmailNotVerified, ErrUserAlreadyExistsUseAnotherEmail, ErrFailedToCreateUser, ErrFailedToCreateSession,
		ErrInvalidPassword, ErrPasswordTooShort, ErrPasswordTooLong, ErrPasswordAlreadySet, ErrCredentialAccountNotFound,
		ErrFailedToGetSession, ErrSessionNotFresh, ErrSessionExpired, ErrMethodNotAllowedDeferSessionRequired,
		ErrUserNotFound, ErrInvalidUser, ErrFailedToUpdateUser, ErrFailedToDeleteUser, ErrEmailMismatch, ErrEmailAlreadyVerified, ErrEmailCanNotBeUpdated, ErrChangeEmailDisabled, ErrVerificationEmailNotEnabled, ErrFailedToCreateVerification, ErrInvalidToken, ErrTokenExpired,
		ErrProviderNotFound, ErrIDTokenNotSupported, ErrInvalidIDTokenNonce, ErrIDTokenNonceNotEnabled, ErrFailedToGetUserInfo, ErrUserEmailNotFound, ErrAccountNotFound, ErrSocialAccountAlreadyLinked, ErrFailedToUnlinkLastAccount,
		ErrInvalidOrigin, ErrMissingOrNullOrigin, ErrCrossSiteNavigationLoginBlocked, ErrInvalidCallbackURL, ErrInvalidErrorCallbackURL, ErrInvalidNewUserCallbackURL, ErrInvalidRedirectURL, ErrCallbackURLRequired,
		ErrValidationError, ErrMissingField, ErrFieldNotAllowed,
		errAsyncValidationNotSupported, errBodyMustBeAnObject, errLinkedAccountAlreadyExists, errUserAlreadyExists, errUserAlreadyHasPassword,
	}
}
