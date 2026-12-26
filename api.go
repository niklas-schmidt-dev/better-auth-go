package betterauth

import "reflect"

// API holds the endpoints of the core, for calls from Go:
//
//	res, err := auth.API.SignUpEmail.Call(ctx, betterauth.SignUpEmailInput{
//		Name: "Ada", Email: "ada@example.com", Password: "correct horse",
//	})
//
// The first type parameter of an endpoint is its input and the second one its
// output. Plugins have an API of their own.
type API struct {
	SignUpEmail *Endpoint[SignUpEmailInput, SignUpEmailResult]
	SignInEmail *Endpoint[SignInEmailInput, SignInEmailResult]
	SignOut     *Endpoint[SignOutInput, SignOutResult]

	// SignInSocial starts a sign-in at an identity provider, or signs in with an
	// ID token. CallbackOAuth is where the provider sends the user afterwards.
	SignInSocial  *Endpoint[SignInSocialInput, SignInSocialResult]
	CallbackOAuth *Endpoint[OAuthCallbackInput, None]
	// IssueIDTokenNonce returns a nonce for an ID token of a provider with
	// oauth.Policy.RequireIssuedNonce. The application passes it to the SDK of the
	// provider, and then with the token to SignInSocial or LinkSocialAccount.
	IssueIDTokenNonce *Endpoint[IDTokenNonceInput, NonceResult]

	// GetSession returns the session of the request, or nil.
	GetSession          *Endpoint[GetSessionInput, *GetSessionResult]
	ListSessions        *Endpoint[None, []PublicSession]
	UpdateSession       *Endpoint[UpdateSessionInput, UpdateSessionResult]
	RevokeSession       *Endpoint[RevokeSessionInput, StatusResult]
	RevokeSessions      *Endpoint[None, StatusResult]
	RevokeOtherSessions *Endpoint[None, StatusResult]

	UpdateUser  *Endpoint[UpdateUserInput, StatusResult]
	ChangeEmail *Endpoint[ChangeEmailInput, StatusResult]
	// DeleteUser deletes the user, or mails a link that leads to
	// DeleteUserCallback.
	DeleteUser         *Endpoint[DeleteUserInput, DeleteUserResult]
	DeleteUserCallback *Endpoint[DeleteUserCallbackInput, DeleteUserResult]

	// SendVerificationEmail mails a link that leads to VerifyEmail.
	SendVerificationEmail *Endpoint[SendVerificationEmailInput, StatusResult]
	VerifyEmail           *Endpoint[VerifyEmailInput, VerifyEmailResult]

	ChangePassword *Endpoint[ChangePasswordInput, ChangePasswordResult]
	// VerifyPassword checks the password of the signed-in user.
	VerifyPassword *Endpoint[VerifyPasswordInput, StatusResult]
	// SetPassword adds a password to the signed-in user, who must not have one.
	// It is not reachable over HTTP, since the application has to make sure
	// that the user means it.
	SetPassword *Endpoint[SetPasswordInput, StatusResult]
	// RequestPasswordReset mails a link that leads to
	// RequestPasswordResetCallback, which sends the user to a page of the
	// application with the token for ResetPassword.
	RequestPasswordReset         *Endpoint[RequestPasswordResetInput, RequestPasswordResetResult]
	RequestPasswordResetCallback *Endpoint[RequestPasswordResetCallbackInput, None]
	ResetPassword                *Endpoint[ResetPasswordInput, StatusResult]

	ListUserAccounts  *Endpoint[None, []LinkedAccount]
	LinkSocialAccount *Endpoint[LinkSocialInput, LinkSocialResult]
	UnlinkAccount     *Endpoint[UnlinkAccountInput, StatusResult]
	// GetAccessToken, RefreshToken and AccountInfo act on an account of the
	// signed-in user or, in a call from Go without headers, of the user in the
	// selector.
	GetAccessToken *Endpoint[AccountSelector, AccessTokenResult]
	RefreshToken   *Endpoint[AccountSelector, RefreshTokenResult]
	AccountInfo    *Endpoint[AccountInfoInput, AccountInfoResult]

	// OK is the health check. Error is the page for failures of redirects that
	// cannot return to the application.
	OK    *Endpoint[None, OKResult]
	Error *Endpoint[None, *Response]
}

func newAPI(a *Auth) *API {
	api := &API{}
	a.pageEndpoints(api)
	a.signUpEndpoints(api)
	a.signInEndpoints(api)
	a.socialEndpoints(api)
	a.accountEndpoints(api)
	a.passwordEndpoints(api)
	a.emailVerificationEndpoints(api)
	a.userEndpoints(api)
	a.sessionEndpoints(api)
	a.signOutEndpoints(api)
	return api
}

// endpointsOf returns every *Endpoint field of a struct, including those of
// embedded structs. Fields that are nil are left out.
func endpointsOf(v reflect.Value) []AnyEndpoint {
	var out []AnyEndpoint
	for i := range v.NumField() {
		f, t := v.Field(i), v.Type().Field(i)
		if t.Anonymous && f.Kind() == reflect.Struct {
			out = append(out, endpointsOf(f)...)
			continue
		}
		if !t.IsExported() {
			continue
		}
		if e, ok := f.Interface().(AnyEndpoint); ok && !f.IsNil() {
			out = append(out, e)
		}
	}
	return out
}
