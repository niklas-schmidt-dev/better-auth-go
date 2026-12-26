package betterauth

import (
	"cmp"
	"errors"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// OAuthCode says why a flow failed. It appears in the error parameter of the
// redirect to the application. The provider and UserConfig.Validate add codes of
// their own.
type OAuthCode string

const (
	OAuthServerError       OAuthCode = "internal_server_error"
	OAuthInvalidCallback   OAuthCode = "invalid_callback_request"
	OAuthStateNotFound     OAuthCode = "state_not_found"
	OAuthStateInvalid      OAuthCode = "state_invalid"
	OAuthStateMismatch     OAuthCode = "state_mismatch"
	OAuthNoCode            OAuthCode = "no_code"
	OAuthInvalidCode       OAuthCode = "invalid_code"
	OAuthNoCallbackURL     OAuthCode = "no_callback_url"
	OAuthProviderNotFound  OAuthCode = "oauth_provider_not_found"
	OAuthIssuerMismatch    OAuthCode = "issuer_mismatch"
	OAuthNonceMissing      OAuthCode = "nonce_binding_missing"
	OAuthNoUserInfo        OAuthCode = "unable_to_get_user_info"
	OAuthEmailNotFound     OAuthCode = "email_not_found"
	OAuthEmailNotVerified  OAuthCode = "email_not_verified"
	OAuthEmailMismatch     OAuthCode = "email_does_not_match"
	OAuthSignUpDisabled    OAuthCode = "signup_disabled"
	OAuthNotLinked         OAuthCode = "account_not_linked"
	OAuthLinkFailed        OAuthCode = "unable_to_link_account"
	OAuthLinkedToOtherUser OAuthCode = "account_already_linked_to_different_user"
	OAuthUserNotCreated    OAuthCode = "unable_to_create_user"
	OAuthAccountNotUpdated OAuthCode = "unable_to_update_account"
	OAuthSessionNotCreated OAuthCode = "unable_to_create_session"
)

// OAuthError is a sign-in or link with an external identity that did not work.
// Two of them match with errors.Is if their codes are equal.
type OAuthError struct {
	Code OAuthCode
	// Description is optional text for the application.
	Description string
	// ErrorURL is where the flow wants its failures reported, if that is known.
	ErrorURL string
	// Err is the cause. It never leaves the server.
	Err error
}

func (e *OAuthError) Error() string {
	s := "oauth: " + string(e.Code)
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
		return string(e.Code)
	}
	return strings.ReplaceAll(string(e.Code), "_", " ")
}

// RedirectError turns err into a redirect that reports it to the
// application, if it is an [*OAuthError] or an [*Error] with a code. Any other
// error is returned as it is. The user goes to errorURL, else to the ErrorURL of
// err, else to the error page of the server. The caller has checked errorURL.
func (f OAuthFlow) RedirectError(errorURL string, err error) error {
	r := f.r
	var code, description string
	if e, ok := errors.AsType[*OAuthError](err); ok {
		code, description, errorURL = string(e.Code), e.Description, cmp.Or(errorURL, e.ErrorURL)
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
