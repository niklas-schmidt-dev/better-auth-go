package betterauth

import (
	"cmp"
	"errors"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Codes of failed flows, as they appear in the error parameter of the redirect
// to the application. The provider and UserConfig.Validate add their own.
const (
	OAuthServerError       = "internal_server_error"
	OAuthInvalidCallback   = "invalid_callback_request"
	OAuthStateNotFound     = "state_not_found"
	OAuthStateInvalid      = "state_invalid"
	OAuthStateMismatch     = "state_mismatch"
	OAuthNoCode            = "no_code"
	OAuthInvalidCode       = "invalid_code"
	OAuthNoCallbackURL     = "no_callback_url"
	OAuthProviderNotFound  = "oauth_provider_not_found"
	OAuthIssuerMismatch    = "issuer_mismatch"
	OAuthNonceMissing      = "nonce_binding_missing"
	OAuthNoUserInfo        = "unable_to_get_user_info"
	OAuthEmailNotFound     = "email_not_found"
	OAuthEmailNotVerified  = "email_not_verified"
	OAuthEmailMismatch     = "email_does_not_match"
	OAuthSignUpDisabled    = "signup_disabled"
	OAuthNotLinked         = "account_not_linked"
	OAuthLinkFailed        = "unable_to_link_account"
	OAuthLinkedToOtherUser = "account_already_linked_to_different_user"
	OAuthUserNotCreated    = "unable_to_create_user"
	OAuthAccountNotUpdated = "unable_to_update_account"
	OAuthSessionNotCreated = "unable_to_create_session"
)

// OAuthError is a sign-in or link with an external identity that did not work.
// Two of them match with errors.Is if their codes are equal.
type OAuthError struct {
	Code string
	// Description is optional text for the application.
	Description string
	// ErrorURL is where the flow wants its failures reported, if that is known.
	ErrorURL string
	// Err is the cause. It never leaves the server.
	Err error
}

func (e *OAuthError) Error() string {
	s := "oauth: " + e.Code
	if e.Description != "" {
		s += " (" + e.Description + ")"
	}
	if e.Err != nil {
		s += ": " + e.Err.Error()
	}
	return s
}

// Unwrap returns the cause.
func (e *OAuthError) Unwrap() error { return e.Err }

// Is compares by code.
func (e *OAuthError) Is(target error) bool {
	t, ok := target.(*OAuthError)
	return ok && t.Code == e.Code
}

// Text returns the code as words, "account not linked". Endpoints that answer
// with JSON use it as the message.
func (e *OAuthError) Text() string {
	if e.Code == OAuthEmailNotVerified {
		return e.Code
	}
	return strings.ReplaceAll(e.Code, "_", " ")
}

// RedirectOAuthError turns err into a redirect that reports it to the
// application, if it is an [*OAuthError] or an [*Error] with a code. Any other
// error is returned as it is. The user goes to errorURL, else to the ErrorURL of
// err, else to the error page of the server. The caller has checked errorURL.
func (r *Request) RedirectOAuthError(errorURL string, err error) error {
	var code, description string
	if e, ok := errors.AsType[*OAuthError](err); ok {
		code, description, errorURL = e.Code, e.Description, cmp.Or(errorURL, e.ErrorURL)
	} else if e, ok := errors.AsType[*Error](err); ok && e.Code != "" {
		code, description = e.Code, e.Message
	} else {
		return err
	}
	params := netx.Params("error", code)
	if description != "" {
		params.Add("error_description", description)
	}
	target, err := netx.AppendQuery(cmp.Or(errorURL, r.errorPageURL()), params)
	if err != nil {
		return err
	}
	return Redirect(target)
}

func (r *Request) errorPageURL() string { return cmp.Or(r.auth.config.OnError.URL, r.baseURL+"/error") }
