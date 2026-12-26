package betterauth

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

func (a *Auth) socialEndpoints(api *API) {
	api.SignInSocial = NewEndpoint(Spec{
		Name: "signInSocial", Methods: []string{http.MethodPost}, Path: "/sign-in/social",
		Doc: Doc{OperationID: "socialSignIn", Description: "Sign in with a social provider"},
	}, a.signInSocial)
	api.CallbackOAuth = NewEndpoint(Spec{
		Name: "callbackOAuth", Methods: []string{http.MethodGet, http.MethodPost}, Path: "/callback/{id}", MediaTypes: formOrJSON,
		Doc: Doc{OperationID: "handleOAuthCallback", Hidden: true},
	}, a.callbackOAuth)
	api.IssueIDTokenNonce = NewEndpoint(Spec{
		Name: "issueIdTokenNonce", Methods: []string{http.MethodPost}, Path: "/id-token/nonce", NoStore: true,
		Doc: Doc{Description: "Issue a single-use nonce to bind a provider ID token to one sign-in or account-linking request"},
	}, a.issueIDTokenNonce)
}

// AuthorizationParams are additional query parameters for the URL of a
// provider, such as "prompt". Parameters the flow depends on are refused, see
// [oauth.ReservedAuthorizationParams].
type AuthorizationParams map[string]string

// Validate implements bind.Validator.
func (p AuthorizationParams) Validate() error {
	reserved := oauth.ReservedAuthorizationParams()
	for name := range p {
		if slices.Contains(reserved, name) {
			return errors.New("additionalParams cannot include reserved OAuth parameters: " + strings.Join(reserved, ", "))
		}
	}
	return nil
}

// Query returns the parameters in alphabetical order.
func (p AuthorizationParams) Query() netx.Query {
	q := make(netx.Query, 0, len(p))
	for _, name := range slices.Sorted(maps.Keys(p)) {
		q.Add(name, p[name])
	}
	return q
}

// SignInSocialInput selects the provider of [API.SignInSocial].
type SignInSocialInput struct {
	// Provider is the id of the provider, such as "google".
	Provider string `json:"provider" msg.type:"Invalid input"`
	// CallbackURL, NewUserCallbackURL and ErrorCallbackURL are where the user
	// goes after the sign-in, after signing up and after a failure.
	CallbackURL        string `json:"callbackURL" check:"optional" doc:"Callback URL to redirect to after the user has signed in"`
	NewUserCallbackURL string `json:"newUserCallbackURL" check:"optional"`
	ErrorCallbackURL   string `json:"errorCallbackURL" check:"optional" doc:"Callback URL to redirect to if an error happens"`
	// DisableRedirect only returns the URL of the provider.
	DisableRedirect bool `json:"disableRedirect" check:"optional" doc:"Disable automatic redirection to the provider. Useful for handling the redirection yourself"`
	// IDToken signs in with a token that the application already got from the
	// provider, without a redirect.
	IDToken *SignInIDToken `json:"idToken"`
	// Scopes are requested in addition to the configured ones.
	Scopes []string `json:"scopes" check:"optional" doc:"Array of scopes to request from the provider. This will override the default scopes passed."`
	// RequestSignUp allows new users at providers with DisableImplicitSignUp.
	RequestSignUp bool `json:"requestSignUp" check:"optional" doc:"Explicitly request sign-up. Useful when disableImplicitSignUp is true for this provider"`
	// LoginHint preselects an account at the provider.
	LoginHint        string              `json:"loginHint" check:"optional" doc:"The login hint to use for the authorization code request"`
	AdditionalParams AuthorizationParams `json:"additionalParams" check:"optional" doc:"Extra query parameters to append to the provider authorization URL (e.g. Cognito identity_provider, Google hd)."`
	// AdditionalData is available as OAuthState.ClientData after the redirect.
	AdditionalData map[string]any `json:"additionalData" check:"optional" doc:"Additional data to be passed through the OAuth flow"`
}

// IDTokenInput is an ID token that an application got from a provider, and the
// tokens issued with it.
type IDTokenInput struct {
	Token string `json:"token" doc:"ID token from the provider"`
	// Nonce is compared with the claim in the token.
	Nonce        string `json:"nonce" check:"optional" doc:"Nonce used to generate the token"`
	AccessToken  string `json:"accessToken" check:"optional" doc:"Access token from the provider"`
	RefreshToken string `json:"refreshToken" check:"optional" doc:"Refresh token from the provider"`
}

// SignInIDToken is the ID token of a sign-in.
type SignInIDToken struct {
	IDTokenInput
	// ExpiresAt is accepted for compatibility and has no effect.
	ExpiresAt float64 `json:"expiresAt" check:"optional" doc:"Expiry date of the token"`
	// User is what some providers, such as Apple, send next to the token.
	User *IDTokenUser `json:"user" doc:"The user object from the provider. Only available for some providers like Apple."`
}

// IDTokenUser describes the user of an ID token.
type IDTokenUser struct {
	Name *struct {
		FirstName string `json:"firstName" check:"optional"`
		LastName  string `json:"lastName" check:"optional"`
	} `json:"name"`
	Email string `json:"email" check:"optional"`
}

// SignInSocialResult has a URL to send the user to, or, after a sign-in with an
// ID token, the new session, see [API.SignInSocial].
type SignInSocialResult struct {
	Redirect bool        `json:"redirect"`
	URL      string      `json:"url,omitzero"`
	Token    string      `json:"token,omitzero"`
	User     *PublicUser `json:"user,omitzero"`
}

// signInProvider returns the provider a client has asked for.
func (a *Auth) signInProvider(ctx context.Context, id string) (oauth.Provider, error) {
	p, ok := a.Provider(id)
	if !ok {
		a.log.ErrorContext(ctx, "Provider not found. Make sure to add the provider in your auth config", "provider", id)
		return nil, ErrProviderNotFound.WithStatus(http.StatusNotFound)
	}
	return p, nil
}

func (a *Auth) signInSocial(ctx context.Context, r *Request, in *SignInSocialInput) (SignInSocialResult, error) {
	p, err := a.signInProvider(ctx, in.Provider)
	if err != nil {
		return SignInSocialResult{}, err
	}
	if in.IDToken != nil {
		return a.signInIDToken(ctx, r, p, in)
	}
	target, err := r.OAuth().Start(ctx, p, &OAuthState{
		CallbackURL: in.CallbackURL, NewUserURL: in.NewUserCallbackURL, ErrorURL: in.ErrorCallbackURL,
		RequestSignUp: in.RequestSignUp, ClientData: in.AdditionalData,
	}, oauth.AuthorizationRequest{Scopes: in.Scopes, LoginHint: in.LoginHint, Extra: in.AdditionalParams.Query()})
	if err != nil {
		return SignInSocialResult{}, err
	}
	if !in.DisableRedirect {
		r.ResponseHeader().Set("Location", target.String())
	}
	return SignInSocialResult{Redirect: !in.DisableRedirect, URL: target.String()}, nil
}

// signUpDisabled reports whether the provider only lets existing users in.
func signUpDisabled(p oauth.Policy, requested bool) bool {
	return p.DisableSignUp || p.DisableImplicitSignUp && !requested
}

// verifyIDToken checks a posted ID token and returns the user it belongs to and
// the tokens as the provider would have sent them.
func (a *Auth) verifyIDToken(ctx context.Context, p oauth.Provider, in *IDTokenInput, hint oauth.ProfileHint) (*oauth.Profile, *oauth.Tokens, error) {
	if policy := p.Policy(); policy.RequireIssuedNonce && !policy.DisableIDTokenSignIn {
		if err := a.TakeNonce(ctx, idTokenNonce(p), in.Nonce); err != nil {
			return nil, nil, err
		}
	}
	err := oauth.VerifyIDToken(ctx, p, in.Token, in.Nonce)
	if errors.Is(err, oauth.ErrIDTokenNotSupported) {
		a.log.ErrorContext(ctx, "Provider does not support id token verification", "provider", p.ID())
		return nil, nil, ErrIDTokenNotSupported.WithStatus(http.StatusNotFound)
	}
	if err != nil {
		a.log.WarnContext(ctx, "Invalid id token", "provider", p.ID(), "error", err)
		return nil, nil, ErrInvalidToken.WithStatus(http.StatusUnauthorized)
	}
	tokens := &oauth.Tokens{IDToken: in.Token, AccessToken: in.AccessToken, RefreshToken: in.RefreshToken}
	var profile *oauth.Profile
	err = errors.ErrUnsupported
	if direct, ok := p.(oauth.IDTokenProfiler); ok {
		profile, err = direct.ProfileFromIDToken(ctx, in.Token)
	}
	if errors.Is(err, errors.ErrUnsupported) {
		profile, err = p.Profile(ctx, tokens, hint)
	}
	if err != nil && !errors.Is(err, oauth.ErrNoProfile) {
		return nil, nil, err
	}
	if err != nil || profile == nil {
		a.log.ErrorContext(ctx, "Failed to get user info", "provider", p.ID(), "error", err)
		return nil, nil, ErrFailedToGetUserInfo.WithStatus(http.StatusUnauthorized)
	}
	if profile.Email == "" {
		a.logMissingEmail(ctx, p.ID())
		return nil, nil, ErrUserEmailNotFound.WithStatus(http.StatusUnauthorized)
	}
	if !validSubject(profile.Subject) {
		return nil, nil, ErrFailedToGetUserInfo.WithStatus(http.StatusUnauthorized).Because(errInvalidSubject)
	}
	return profile, tokens, nil
}

func (a *Auth) signInIDToken(ctx context.Context, r *Request, p oauth.Provider, in *SignInSocialInput) (SignInSocialResult, error) {
	var hint oauth.ProfileHint
	if u := in.IDToken.User; u != nil {
		hint.Email = u.Email
		if u.Name != nil {
			hint.FirstName, hint.LastName = u.Name.FirstName, u.Name.LastName
		}
	}
	profile, tokens, err := a.verifyIDToken(ctx, p, &in.IDToken.IDTokenInput, hint)
	if err != nil {
		return SignInSocialResult{}, err
	}
	id := NewExternalIdentity(p.ID(), profile, tokens)
	// Only linking stores a refresh token that a client sent.
	id.Account.RefreshToken = nil
	if id.Account.Extra, err = a.accountFields(ctx, p, tokens, profile); err != nil {
		return SignInSocialResult{}, err
	}
	s, err := r.OAuth().SignIn(ctx, ExternalSignIn{
		Identity: id, CallbackURL: in.CallbackURL, DisableSignUp: signUpDisabled(p.Policy(), in.RequestSignUp),
	})
	if refused, ok := errors.AsType[*OAuthError](err); ok {
		if refused.Code == OAuthEmailNotVerified {
			return SignInSocialResult{}, ErrEmailNotVerified.WithStatus(http.StatusForbidden)
		}
		return SignInSocialResult{}, &Error{Status: http.StatusUnauthorized, Code: "OAUTH_LINK_ERROR", Message: refused.Text(), Err: refused.Err}
	}
	if err != nil {
		return SignInSocialResult{}, err
	}
	if err := r.StartSession(ctx, &s.SessionUser); err != nil {
		return SignInSocialResult{}, err
	}
	return SignInSocialResult{Token: s.Session.Token, User: a.PublicUser(&s.User)}, nil
}

// OAuthCallbackInput holds what a provider sends along with the user, in the URL
// or, from some providers, in a form.
type OAuthCallbackInput struct {
	_ struct{} `check:"optional"`
	// Provider is the id of the provider.
	Provider         string  `path:"id"`
	Code             *string `json:"code" query:"code"`
	Error            *string `json:"error" query:"error"`
	DeviceID         *string `json:"device_id" query:"device_id"`
	ErrorDescription *string `json:"error_description" query:"error_description"`
	State            *string `json:"state" query:"state"`
	User             *string `json:"user" query:"user"`
	Issuer           *string `json:"iss" query:"iss"`
}

// asRedirect returns the query of the redirect with the same content as a form
// post. Parameters of its URL take precedence.
func (in *OAuthCallbackInput) asRedirect(r *Request) string {
	params := netx.Params()
	for _, p := range []struct {
		name  string
		value *string
	}{
		{"code", in.Code}, {"error", in.Error}, {"device_id", in.DeviceID}, {"error_description", in.ErrorDescription},
		{"state", in.State}, {"user", in.User}, {"iss", in.Issuer},
	} {
		if r.Query.Has(p.name) {
			params.Add(p.name, r.Query.Get(p.name))
		} else if p.value != nil {
			params.Add(p.name, *p.value)
		}
	}
	return params.String()
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// callbackOAuth finishes a sign-in or link when the provider sends the user
// back.
func (a *Auth) callbackOAuth(ctx context.Context, r *Request, in *OAuthCallbackInput) (None, error) {
	return None{}, a.finishOAuth(ctx, r, in)
}

func (a *Auth) finishOAuth(ctx context.Context, r *Request, in *OAuthCallbackInput) error {
	if r.Method == http.MethodPost {
		// Browsers leave SameSite=Lax cookies out of a form post from another
		// site. They send them along with a redirect to the own one.
		return Redirect(r.baseURL + "/callback/" + in.Provider + "?" + in.asRedirect(r))
	}
	provider, known := a.Provider(in.Provider)
	if in.State == nil && deref(in.Code) != "" && known && provider.Policy().AllowIDPInitiated {
		// The user came from a portal of the provider. A flow of our own proves
		// that it is not somebody else's code.
		target, err := r.OAuth().Start(ctx, provider, &OAuthState{}, oauth.AuthorizationRequest{})
		if err != nil {
			return err
		}
		return Redirect(target.String())
	}
	var opts OAuthStateOptions
	if known {
		opts.Provider = provider.ID()
	}
	st, err := r.OAuth().Load(ctx, deref(in.State), opts)
	if err != nil {
		return r.OAuth().RedirectError("", err)
	}
	fail := func(code OAuthCode) error { return r.OAuth().RedirectError(st.ErrorURL, &OAuthError{Code: code}) }
	if code := deref(in.Error); code != "" {
		return r.OAuth().RedirectError(st.ErrorURL, &OAuthError{Code: OAuthCode(code), Description: deref(in.ErrorDescription)})
	}
	if deref(in.Code) == "" {
		a.log.WarnContext(ctx, "Code not found", "provider", in.Provider)
		return fail(OAuthNoCode)
	}
	if !known {
		a.log.WarnContext(ctx, "OAuth provider not found", "provider", in.Provider)
		return fail(OAuthProviderNotFound)
	}
	id, tokens, err := r.exchangeOAuthCode(ctx, provider, st, OAuthCallback{
		Code: *in.Code, Issuer: deref(in.Issuer), DeviceID: deref(in.DeviceID), User: deref(in.User),
	})
	if refused, ok := errors.AsType[*OAuthError](err); ok {
		return fail(refused.Code)
	}
	if err != nil {
		return err
	}
	if st.CallbackURL == "" {
		a.log.ErrorContext(ctx, "No callback URL found")
		return fail(OAuthNoCallbackURL)
	}
	if id.Account.Extra, err = a.accountFields(ctx, provider, tokens, &id.Profile); err != nil {
		if e, ok := errors.AsType[*Error](err); ok && e.Code != "" {
			return r.OAuth().RedirectError(st.ErrorURL, e)
		}
		a.log.ErrorContext(ctx, "the provider's AccountFields failed", "provider", in.Provider, "error", err)
		return fail(OAuthNoUserInfo)
	}
	policy := provider.Policy()
	return r.OAuth().Complete(ctx, st, ExternalSignIn{
		Identity: id, DisableSignUp: signUpDisabled(policy, st.RequestSignUp), UpdateUserInfo: policy.UpdateUserInfo,
	})
}
