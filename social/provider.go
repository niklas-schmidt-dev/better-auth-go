package social

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// spec describes a provider. For most of them the data fields are enough; the
// function fields are for those that leave the standard.
type spec struct {
	id, name  string
	endpoints oauth.Endpoints
	scopes    []string
	features  feature

	// authorize holds the fixed parts of the authorization request.
	authorize oauth.AuthorizationOptions
	// prepare changes the request after the scopes are complete.
	prepare func(req *oauth.AuthorizationRequest, opts *oauth.AuthorizationOptions)
	// buildURL replaces the standard authorization URL.
	buildURL func(p *provider, req oauth.AuthorizationRequest, opts *oauth.AuthorizationOptions) (*url.URL, error)

	// auth is the client authentication of token requests, refreshAuth that of
	// refresh requests if it differs.
	auth, refreshAuth oauth.ClientAuth
	exchangeOptions   *oauth.TokenOptions
	refreshOptions    *oauth.TokenOptions
	exchange          func(ctx context.Context, p *provider, req oauth.CodeExchange) (*oauth.Tokens, error)
	refresh           func(ctx context.Context, p *provider, refreshToken string) (*oauth.Tokens, error)

	// profile loads the user and maps it. The engine adds the subject.
	profile loader
	// userInfoMethod is that of userinfo requests, GET by default, and
	// userInfoParams go into their query, also with an endpoint of the user.
	userInfoMethod string
	userInfoParams netx.Query
	// subject returns the account id from the raw profile.
	subject func(claims) string
	// guard runs before a custom Config.LoadProfile.
	guard func(ctx context.Context, p *provider, t *oauth.Tokens) error

	idToken *oauth.IDTokenRules
	// issuerKeys has the URLs of the keys of issuers that do not use KeysURL.
	issuerKeys       map[string]string
	verifyIDToken    func(ctx context.Context, p *provider, token, nonce string) error
	idTokenToProfile func(claims) *oauth.Profile

	// err is a configuration error.
	err error
}

type feature uint

const (
	// pkce sends the code challenge and the code verifier.
	pkce feature = 1 << iota
	loginHint
	display
	prompt
	deviceID
	// noScopes ignores scopes entirely.
	noScopes
	// noExtra ignores additional parameters.
	noExtra
	// requestScopesFirst puts the scopes of the sign-in before Config.Scopes.
	requestScopesFirst
	// noRefresh marks providers without refresh tokens.
	noRefresh
	// needsSecret and needsVerifier are checked before the user is sent away.
	needsSecret
	needsVerifier
	// needsEmail rejects profiles without an email address.
	needsEmail
)

type loader func(ctx context.Context, p *provider, t *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error)

// provider implements [oauth.Provider] for a spec.
type provider struct {
	spec
	cfg    Config
	client oauth.Client
	keys   map[string]jose.KeySource // by issuer, see issuerKeys

	registered sync.Once
}

// build returns the provider for a spec and the user's configuration.
func build(c Config, s spec) oauth.Provider {
	s.endpoints = c.Endpoints.Or(s.endpoints)
	if s.features&prompt != 0 {
		s.authorize.Prompt = cmp.Or(c.Prompt, s.authorize.Prompt)
	}
	if s.idToken != nil && s.idToken.Audiences == nil {
		s.idToken.Audiences = c.clientIDs()
	}
	p := &provider{spec: s, cfg: c, client: oauth.Client{
		ID: c.ClientID, Secret: c.ClientSecret, RedirectURI: c.RedirectURI, Endpoints: s.endpoints, Auth: s.auth,
	}}
	p.setHTTPClient(c.HTTPClient)
	return p
}

func (p *provider) ID() string   { return p.id }
func (p *provider) Name() string { return p.name }

func (p *provider) setHTTPClient(client *http.Client) {
	p.cfg.HTTPClient, p.client.HTTPClient = client, client
	if p.idToken != nil {
		p.idToken.Keys = jose.NewRemoteKeySet(p.endpoints.KeysURL, jose.RemoteOptions{Client: client})
	}
	p.keys = make(map[string]jose.KeySource, len(p.issuerKeys))
	for issuer, keys := range p.issuerKeys {
		p.keys[issuer] = jose.NewRemoteKeySet(keys, jose.RemoteOptions{Client: client})
	}
}

// UseHTTPClient implements [oauth.HTTPClientUser].
func (p *provider) UseHTTPClient(client *http.Client) {
	p.registered.Do(func() {
		if p.cfg.HTTPClient == nil {
			p.setHTTPClient(client)
		}
	})
}

// Validate implements [oauth.Validator].
func (p *provider) Validate() error { return p.err }

func (p *provider) Policy() oauth.Policy {
	return oauth.Policy{
		DisableSignUp:            p.cfg.DisableSignUp,
		DisableImplicitSignUp:    p.cfg.DisableImplicitSignUp,
		DisableIDTokenSignIn:     p.cfg.DisableIDTokenSignIn,
		RequireIssuedNonce:       p.cfg.RequireIssuedNonce,
		RequireEmailVerification: p.cfg.RequireEmailVerification,
		UpdateUserInfo:           p.cfg.UpdateUserInfo,
		AccountFields:            p.cfg.AccountFields,
	}
}

func (p *provider) AuthorizationURL(_ context.Context, req oauth.AuthorizationRequest) (*url.URL, error) {
	switch {
	case p.err != nil:
		return nil, p.err
	case p.features&needsSecret != 0 && (p.cfg.ClientID == "" || p.cfg.ClientSecret == ""):
		return nil, fmt.Errorf("%w for %s", ErrMissingCredentials, p.name)
	case p.features&needsVerifier != 0 && req.CodeVerifier == "":
		return nil, fmt.Errorf("%w for %s", ErrMissingCodeVerifier, p.name)
	}
	req.Scopes = p.scopesFor(req.Scopes)
	if p.features&pkce == 0 {
		req.CodeVerifier = ""
	}
	if p.features&loginHint == 0 {
		req.LoginHint = ""
	}
	if p.features&display == 0 {
		req.Display = ""
	}
	if p.features&noExtra != 0 {
		req.Extra = nil
	}
	opts := p.authorize
	if p.prepare != nil {
		p.prepare(&req, &opts)
	}
	if p.buildURL != nil {
		return p.buildURL(p, req, &opts)
	}
	return p.client.AuthorizationURL(req, &opts)
}

// manualURL sets params and the extra parameters of req on the authorization
// endpoint, for providers whose parameter names are not standard. blocked is the
// name they use for the client id.
func (p *provider) manualURL(req oauth.AuthorizationRequest, params netx.Query, blocked string) (*url.URL, error) {
	if p.cfg.ClientID == "" {
		return nil, oauth.ErrMissingClientID
	}
	req.ApplyExtra(&params, blocked)
	return oauth.EndpointURL(p.endpoints.AuthorizationURL, params)
}

// scopesFor returns the default, configured and requested scopes.
func (p *provider) scopesFor(requested []string) []string {
	if p.features&noScopes != 0 {
		return nil
	}
	defaults := p.scopes
	if p.cfg.DisableDefaultScopes {
		defaults = nil
	}
	if p.features&requestScopesFirst != 0 {
		return slices.Concat(defaults, requested, p.cfg.Scopes)
	}
	return slices.Concat(defaults, p.cfg.Scopes, requested)
}

func (p *provider) Exchange(ctx context.Context, req oauth.CodeExchange) (*oauth.Tokens, error) {
	if p.err != nil {
		return nil, p.err
	}
	if p.features&pkce == 0 {
		req.CodeVerifier = ""
	}
	if p.features&deviceID == 0 {
		req.DeviceID = ""
	}
	if p.exchange != nil {
		return p.exchange(ctx, p, req)
	}
	return p.client.Exchange(ctx, req, p.exchangeOptions)
}

// Refresh implements [oauth.Refresher].
func (p *provider) Refresh(ctx context.Context, refreshToken string) (*oauth.Tokens, error) {
	switch {
	case p.features&noRefresh != 0:
		return nil, fmt.Errorf("social: %s has no refresh tokens: %w", p.name, errors.ErrUnsupported)
	case p.err != nil:
		return nil, p.err
	case refreshToken == "":
		return nil, errors.New("social: the refresh token is empty")
	case p.cfg.RefreshTokens != nil:
		return p.cfg.RefreshTokens(ctx, refreshToken)
	case p.refresh != nil:
		return p.refresh(ctx, p, refreshToken)
	}
	client := p.client
	if p.refreshAuth != nil {
		client.Auth = p.refreshAuth
	}
	return client.Refresh(ctx, refreshToken, p.refreshOptions)
}

// VerifyIDToken implements [oauth.IDTokenVerifier].
func (p *provider) VerifyIDToken(ctx context.Context, token, nonce string) error {
	switch {
	case p.err != nil:
		return p.err
	case p.cfg.DisableIDTokenSignIn:
		return oauth.ErrIDTokenNotSupported
	}
	return p.checkIDToken(ctx, token, nonce)
}

func (p *provider) checkIDToken(ctx context.Context, token, nonce string) error {
	switch {
	case p.cfg.VerifyIDToken != nil:
		return p.cfg.VerifyIDToken(ctx, token, nonce)
	case p.verifyIDToken != nil:
		return p.verifyIDToken(ctx, p, token, nonce)
	case p.idToken != nil:
		rules := *p.idToken
		if len(p.keys) > 0 {
			// The rules still decide whether the issuer is one of the provider.
			if raw, err := decodeIDToken(token); err == nil && p.keys[raw.str("iss")] != nil {
				rules.Keys = p.keys[raw.str("iss")]
			}
		}
		_, err := rules.Verify(ctx, token, nonce)
		return err
	}
	return oauth.ErrIDTokenNotSupported
}

func (p *provider) Profile(ctx context.Context, t *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
	if p.err != nil {
		return nil, p.err
	}
	if hint.Nonce != "" && t.IDToken != "" {
		if err := p.checkIDToken(ctx, t.IDToken, hint.Nonce); err != nil {
			return nil, noProfile(err)
		}
	}
	if p.cfg.LoadProfile != nil {
		if p.guard != nil {
			if err := p.guard(ctx, p, t); err != nil {
				return nil, err
			}
		}
		return p.customProfile(ctx, t)
	}
	profile, err := p.profile(ctx, p, t, hint)
	if err != nil {
		return nil, err
	}
	return p.finish(ctx, profile)
}

// ProfileFromIDToken implements [oauth.IDTokenProfiler].
func (p *provider) ProfileFromIDToken(ctx context.Context, token string) (*oauth.Profile, error) {
	if p.idTokenToProfile == nil {
		return nil, errors.ErrUnsupported
	}
	if p.cfg.LoadProfile != nil {
		return p.customProfile(ctx, &oauth.Tokens{IDToken: token})
	}
	raw, err := decodeIDToken(token)
	if err != nil {
		return nil, noProfile(err)
	}
	return p.finish(ctx, p.idTokenToProfile(raw))
}

func (p *provider) customProfile(ctx context.Context, t *oauth.Tokens) (*oauth.Profile, error) {
	profile, err := p.cfg.LoadProfile(ctx, t)
	if err != nil {
		return nil, err
	}
	if profile == nil {
		return nil, noProfile(errors.New("LoadProfile returned none"))
	}
	if profile.Subject == "" {
		profile.Subject = p.subject(profile.Raw)
	}
	return profile, checkSubject(profile.Subject)
}

// finish adds the subject to a mapped profile and lets the user's mapper change
// the rest.
func (p *provider) finish(ctx context.Context, profile *oauth.Profile) (*oauth.Profile, error) {
	subject := p.subject(profile.Raw)
	if err := checkSubject(subject); err != nil {
		return nil, err
	}
	profile.Subject = subject
	if p.cfg.MapProfile != nil {
		if profile.Extra == nil {
			profile.Extra = map[string]any{}
		}
		if err := p.cfg.MapProfile(ctx, profile); err != nil {
			return nil, err
		}
		profile.Subject = subject
	}
	if p.features&needsEmail != 0 && profile.Email == "" {
		return nil, noProfile(errors.New("the profile has no email address"))
	}
	return profile, nil
}

// checkSubject refuses values that would make different users share an account.
// The two words are what broken mappers in JavaScript apps have stored.
func checkSubject(subject string) error {
	if s := strings.TrimSpace(subject); s == "" || s == "undefined" || s == "null" {
		return noProfile(errors.New("the profile does not identify an account"))
	}
	return nil
}

var errNoUser = errors.New("the response contains no user")

func noProfile(err error) error { return fmt.Errorf("%w: %w", oauth.ErrNoProfile, err) }

// fetch sends a request for profile data and decodes the response into out.
// These requests follow redirects, since some providers move users to a
// regional host. The access token stays on the origin, see [oauth.Fetcher].
func (p *provider) fetch(req *http.Request, out any) error {
	f := oauth.Fetcher{Client: p.cfg.HTTPClient, FollowRedirects: true}
	if err := f.JSON(req, out); err != nil {
		return noProfile(err)
	}
	return nil
}

// bearer builds a GET request with the access token.
func bearer(ctx context.Context, endpoint string, t *oauth.Tokens) (*http.Request, error) {
	if t.AccessToken == "" {
		return nil, noProfile(errors.New("there is no access token"))
	}
	return oauth.GetBearer(ctx, endpoint, t.AccessToken)
}

// userInfoRequest builds the request to the userinfo endpoint with params.
func (p *provider) userInfoRequest(ctx context.Context, t *oauth.Tokens, params netx.Query) (*http.Request, error) {
	endpoint := p.endpoints.UserInfoURL
	if len(params) > 0 {
		u, err := oauth.EndpointURL(endpoint, params)
		if err != nil {
			return nil, err
		}
		endpoint = u.String()
	}
	req, err := bearer(ctx, endpoint, t)
	if err == nil && p.userInfoMethod != "" {
		req.Method = p.userInfoMethod
	}
	return req, err
}

// sameSubject refuses the profile of another user than that of the ID token, if
// there is one. Its raw profile has to have the claim sub.
func sameSubject(load loader) loader {
	return func(ctx context.Context, p *provider, t *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
		profile, err := load(ctx, p, t, hint)
		if err != nil || t.IDToken == "" {
			return profile, err
		}
		token, err := decodeIDToken(t.IDToken)
		if err != nil {
			return nil, noProfile(err)
		}
		if token.str("sub") != claims(profile.Raw).str("sub") {
			return nil, noProfile(errOtherSubject)
		}
		return profile, nil
	}
}

var errOtherSubject = errors.New("the profile and the ID token belong to different users")

// fromUserInfo loads the profile from the userinfo endpoint. header is added to
// the request. mapping returns nil for a response without a user, and sets Raw
// if the user is only a part of the response.
func fromUserInfo(header http.Header, mapping func(claims) *oauth.Profile) loader {
	return func(ctx context.Context, p *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
		req, err := p.userInfoRequest(ctx, t, p.userInfoParams)
		if err != nil {
			return nil, err
		}
		for name, values := range header {
			req.Header[name] = values
		}
		return p.mapResponse(req, mapping)
	}
}

func (p *provider) mapResponse(req *http.Request, mapping func(claims) *oauth.Profile) (*oauth.Profile, error) {
	var raw claims
	if err := p.fetch(req, &raw); err != nil {
		return nil, err
	}
	if raw == nil { // JSON null
		return nil, noProfile(errNoUser)
	}
	profile := mapping(raw)
	if profile == nil {
		return nil, noProfile(errNoUser)
	}
	if profile.Raw == nil {
		profile.Raw = raw
	}
	return profile, nil
}

// fromIDToken reads the profile from the ID token. The token is not verified
// again: it came directly from the token endpoint, or the caller verified it.
func fromIDToken(mapping func(claims) *oauth.Profile) loader {
	return func(_ context.Context, _ *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
		raw, err := decodeIDToken(t.IDToken)
		if err != nil {
			return nil, noProfile(err)
		}
		profile := mapping(raw)
		if profile.Raw == nil {
			profile.Raw = raw
		}
		return profile, nil
	}
}

func decodeIDToken(token string) (claims, error) {
	if token == "" {
		return nil, errors.New("there is no ID token")
	}
	decoded, err := jose.DecodeUnverified[claims](token)
	if err != nil {
		return nil, fmt.Errorf("ID token: %w", err)
	}
	if decoded.Claims == nil {
		return nil, errors.New("ID token: no claims")
	}
	return decoded.Claims, nil
}
