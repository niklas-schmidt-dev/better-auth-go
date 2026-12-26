package genericoauth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// provider implements oauth.Provider and its optional interfaces.
type provider struct {
	cfg  ProviderConfig
	http *http.Client
	// proofs is nil without a DPoPKey. bound is http with proofs then.
	proofs *proofSigner
	bound  *http.Client
	log    *slog.Logger
	// state is nil until the discovery document is loaded.
	state atomic.Pointer[endpoints]
}

var (
	_ oauth.Provider        = (*provider)(nil)
	_ oauth.Availability    = (*provider)(nil)
	_ oauth.Refresher       = (*provider)(nil)
	_ oauth.IDTokenVerifier = (*provider)(nil)
	_ oauth.IDTokenProfiler = (*provider)(nil)
	_ oauth.EndSessionURLer = (*provider)(nil)
	_ oauth.HTTPClientUser  = (*provider)(nil)
)

var errNotAvailable = errors.New("genericoauth: the discovery document is not loaded")

func (p *provider) ID() string { return p.cfg.ID }

func (p *provider) Name() string {
	if p.cfg.Name != "" {
		return p.cfg.Name
	}
	return p.cfg.ID
}

// Available implements oauth.Availability.
func (p *provider) Available() bool { return p.state.Load() != nil }

// UseHTTPClient implements oauth.HTTPClientUser. It runs before discovery.
func (p *provider) UseHTTPClient(client *http.Client) {
	if p.http = p.cfg.HTTPClient; p.http == nil {
		p.http = client
	}
	if p.proofs != nil {
		bound := http.Client{}
		if p.http != nil {
			bound = *p.http
		}
		bound.Transport = &oauth.DPoPTransport{Key: p.proofs.key, Base: bound.Transport, Nonces: &p.proofs.nonces}
		p.bound = &bound
	}
}

// proofSigner is a DPoPKey with the nonces that servers have sent for it.
type proofSigner struct {
	key        *jose.Key
	thumbprint string
	nonces     oauth.MemoryNonceCache
}

func newProofSigner(key *jose.Key) (*proofSigner, error) {
	// Mistakes should not wait for the first sign-in.
	if _, err := oauth.NewDPoPProof(key, oauth.DPoPProofRequest{Method: http.MethodPost, URL: "https://example.com/"}); err != nil {
		return nil, err
	}
	jwk, err := key.PublicJWK()
	if err != nil {
		return nil, err
	}
	thumbprint, err := jwk.Thumbprint()
	return &proofSigner{key: key, thumbprint: thumbprint}, err
}

func (p *provider) Policy() oauth.Policy {
	c := &p.cfg
	policy := oauth.Policy{
		DisableSignUp: c.DisableSignUp, DisableImplicitSignUp: c.DisableImplicitSignUp,
		RequireEmailVerification: c.RequireEmailVerification, UpdateUserInfo: c.UpdateUserInfo,
		AllowIDPInitiated: c.AllowIDPInitiated, DisableIDTokenSignIn: true,
	}
	if s := p.state.Load(); s != nil {
		policy.Issuer = s.issuer
		policy.DisableIDTokenSignIn = s.idToken == nil
		policy.RequireNonce = s.idToken != nil && !c.DisableNonce
	}
	return policy
}

// client returns the registration, for requests with the client of the provider.
func (p *provider) client(s *endpoints) *oauth.Client {
	client := s.client
	if client.HTTPClient = p.http; p.bound != nil {
		client.HTTPClient = p.bound
	}
	return &client
}

func (p *provider) AuthorizationURL(ctx context.Context, req oauth.AuthorizationRequest) (*url.URL, error) {
	s := p.state.Load()
	if s == nil {
		return nil, errNotAvailable
	}
	if s.client.Endpoints.AuthorizationURL == "" {
		return nil, ErrInvalidConfiguration.WithStatus(http.StatusBadRequest)
	}
	c := &p.cfg
	req.Scopes = slices.Concat(req.Scopes, c.Scopes)
	if s.oidc && !slices.Contains(req.Scopes, "openid") {
		req.Scopes = slices.Insert(req.Scopes, 0, "openid")
	}
	if c.DisablePKCE {
		req.CodeVerifier = ""
	}
	req.Display = ""
	opts := oauth.AuthorizationOptions{
		ResponseType: c.ResponseType, ResponseMode: c.ResponseMode, Prompt: c.Prompt, AccessType: c.AccessType,
	}
	for _, p := range c.AuthorizationParams {
		if !oauth.IsReservedAuthorizationParam(p.Name) {
			opts.Defaults.Set(p.Name, p.Value)
		}
	}
	if p.proofs != nil {
		// Binds the code as well (RFC 9449 §10).
		opts.Fixed.Set("dpop_jkt", p.proofs.thumbprint)
	}
	client := p.client(s)
	target, err := client.AuthorizationURL(req, &opts)
	if err != nil || !s.push {
		return target, err
	}
	if target, err = client.Push(ctx, target, &oauth.TokenOptions{Header: c.TokenHeader}); err != nil {
		p.log.ErrorContext(ctx, "the pushed authorization request failed", "error", err)
		return nil, ErrPushFailed.WithStatus(http.StatusBadGateway)
	}
	return target, nil
}

func (p *provider) Exchange(ctx context.Context, req oauth.CodeExchange) (*oauth.Tokens, error) {
	s, c := p.state.Load(), &p.cfg
	var tokens *oauth.Tokens
	var err error
	switch {
	case s == nil:
		return nil, errNotAvailable
	case c.Exchange != nil:
		tokens, err = c.Exchange(ctx, req)
	case s.client.Endpoints.TokenURL == "":
		return nil, ErrTokenURLNotFound.WithStatus(http.StatusBadRequest)
	default:
		if c.DisablePKCE {
			req.CodeVerifier = ""
		}
		req.DeviceID = ""
		tokens, err = p.client(s).Exchange(ctx, req, &oauth.TokenOptions{Header: c.TokenHeader, Params: c.TokenParams})
	}
	if tokens == nil || err != nil {
		return nil, err
	}
	tokens.ExpiresInDefault(c.AccessTokenExpiresIn)
	return tokens, nil
}

// Refresh implements oauth.Refresher.
func (p *provider) Refresh(ctx context.Context, refreshToken string) (*oauth.Tokens, error) {
	s, c := p.state.Load(), &p.cfg
	if s == nil {
		return nil, errNotAvailable
	}
	if s.client.Endpoints.TokenURL == "" {
		return nil, ErrTokenURLNotFound.WithStatus(http.StatusBadRequest)
	}
	if refreshToken == "" {
		return nil, errors.New("the refresh token is empty")
	}
	opts := &oauth.TokenOptions{Header: c.TokenHeader}
	if c.RefreshParams != nil {
		params, err := c.RefreshParams(ctx)
		if err != nil {
			return nil, err
		}
		opts.Params = params
	}
	tokens, err := p.client(s).Refresh(ctx, refreshToken, opts)
	if err != nil {
		return nil, err
	}
	tokens.ExpiresInDefault(c.AccessTokenExpiresIn)
	return tokens, nil
}

// VerifyIDToken implements oauth.IDTokenVerifier.
func (p *provider) VerifyIDToken(ctx context.Context, token, nonce string) error {
	s := p.state.Load()
	if s == nil || s.idToken == nil {
		return oauth.ErrIDTokenNotSupported
	}
	_, err := s.idToken.Verify(ctx, token, nonce)
	return err
}

// ProfileFromIDToken implements oauth.IDTokenProfiler. An access token that a
// client sends along may belong to somebody else, so it is not used.
func (p *provider) ProfileFromIDToken(ctx context.Context, token string) (*oauth.Profile, error) {
	s := p.state.Load()
	if s == nil {
		return nil, errNotAvailable
	}
	claims, err := decode(token)
	if err != nil {
		return nil, noProfile(err)
	}
	return p.profile(ctx, s, &oauth.Tokens{IDToken: token}, claims)
}

func (p *provider) Profile(ctx context.Context, t *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
	s := p.state.Load()
	if s == nil {
		return nil, errNotAvailable
	}
	if t.IDToken == "" || s.idToken == nil {
		return p.profile(ctx, s, t, nil)
	}
	claims, err := s.idToken.Verify(ctx, t.IDToken, hint.Nonce)
	if err != nil {
		return nil, noProfile(err)
	}
	return p.profile(ctx, s, t, claims)
}

// profile loads the user. verified are the claims of a verified ID token.
func (p *provider) profile(ctx context.Context, s *endpoints, t *oauth.Tokens, verified map[string]any) (*oauth.Profile, error) {
	c := &p.cfg
	var profile *oauth.Profile
	custom := true
	switch {
	case c.LoadProfile != nil:
		loaded, err := c.LoadProfile(ctx, t)
		if err != nil {
			return nil, err
		}
		if loaded == nil {
			return nil, noProfile(errors.New("LoadProfile returned none"))
		}
		copied := *loaded
		if profile = &copied; profile.Raw == nil {
			profile.Raw = rawProfile(profile)
		}
	default:
		var raw map[string]any
		var err error
		if c.load != nil {
			raw, err = c.load(ctx, p.http, t)
		} else {
			custom = false
			raw, err = p.userInfo(ctx, s, t, verified)
		}
		if err != nil {
			return nil, err
		}
		profile = fromRaw(raw)
	}

	if verified["sub"] != nil {
		// The verified token says who this is. The rest only describes the user.
		sub := profile.Raw["sub"]
		if (!custom || sub != nil) && idString(sub) != idString(verified["sub"]) {
			return nil, noProfile(errors.New("the user info belongs to another subject than the ID token"))
		}
	}
	subject, err := p.subject(ctx, s, t, profile, verified)
	if err != nil {
		return nil, err
	}
	if c.MapProfile != nil {
		if profile.Extra == nil {
			profile.Extra = map[string]any{}
		}
		if err := c.MapProfile(ctx, profile); err != nil {
			return nil, err
		}
	}
	profile.Subject = subject
	return profile, nil
}

// subject returns what identifies the account. Which value that is depends on
// the provider alone and never on what a response happens to contain.
func (p *provider) subject(ctx context.Context, s *endpoints, t *oauth.Tokens, profile *oauth.Profile, verified map[string]any) (string, error) {
	switch {
	case p.cfg.AccountSubject != nil:
		return p.cfg.AccountSubject(ctx, t, profile)
	case !s.oidc && profile.Subject != "":
		return profile.Subject, nil
	case !s.oidc:
		return idString(profile.Raw["id"]), nil
	case verified != nil:
		return idString(verified["sub"]), nil
	}
	return idString(profile.Raw["sub"]), nil
}

// userInfo returns the claims of the ID token if they are complete, else the
// answer of the user info endpoint.
func (p *provider) userInfo(ctx context.Context, s *endpoints, t *oauth.Tokens, verified map[string]any) (map[string]any, error) {
	claims := verified
	if claims == nil && t.IDToken != "" {
		// Not verified, but it came straight from the token endpoint.
		claims, _ = decode(t.IDToken)
	}
	if js.Bool(claims["sub"]) && js.Bool(claims["email"]) {
		raw := map[string]any{"id": claims["sub"], "emailVerified": flag(claims["email_verified"])}
		setPresent(raw, "image", claims["picture"])
		maps.Copy(raw, claims)
		return raw, nil
	}
	if s.client.Endpoints.UserInfoURL == "" || t.AccessToken == "" {
		return nil, noProfile(errors.New("there is no user info endpoint or access token"))
	}
	raw, err := p.fetchUserInfo(ctx, s.client.Endpoints.UserInfoURL, t)
	if err != nil {
		return nil, err
	}
	raw["emailVerified"] = flag(raw["email_verified"])
	delete(raw, "image")
	setPresent(raw, "image", raw["picture"])
	return raw, nil
}

// fetchUserInfo sends a proof if the access token is bound to the key. A provider
// may still issue bearer tokens to a client with a key, and stored tokens have
// lost their type, so for these a refusal tells.
func (p *provider) fetchUserInfo(ctx context.Context, endpoint string, t *oauth.Tokens) (map[string]any, error) {
	if p.bound != nil && (t.TokenType == "" || strings.EqualFold(t.TokenType, oauth.SchemeDPoP)) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", oauth.SchemeDPoP+" "+t.AccessToken)
		raw, err := fetch(p.bound, req)
		if e, ok := errors.AsType[*oauth.ResponseError](err); !ok || t.TokenType != "" || e.StatusCode != http.StatusUnauthorized {
			return raw, err
		}
	}
	return fetchUser(ctx, p.http, endpoint, t.AccessToken)
}

// EndSessionURL implements oauth.EndSessionURLer.
func (p *provider) EndSessionURL(ctx context.Context, req oauth.EndSessionRequest) (*url.URL, error) {
	s, c := p.state.Load(), &p.cfg
	if s == nil || c.DisableProviderLogout || s.client.Endpoints.EndSessionURL == "" {
		return nil, nil
	}
	u, err := netx.ParseURL(s.client.Endpoints.EndSessionURL)
	if err != nil {
		return nil, nil
	}
	query := netx.ParseQuery(u.Query)
	if req.IDToken != "" {
		query.Set("id_token_hint", req.IDToken)
	}
	target := req.PostLogoutRedirectURI
	if target == "" {
		target = c.PostLogoutRedirectURI
	}
	if target != "" {
		if target, err = absolute(ctx, target); err != nil {
			return nil, err
		}
		query.Set("post_logout_redirect_uri", target)
		query.Set("client_id", c.ClientID)
		if req.State != "" {
			query.Set("state", req.State)
		}
	} else if req.IDToken == "" {
		query.Set("client_id", c.ClientID)
	}
	return url.Parse(u.WithQuery(query.String()).String())
}

// absolute resolves a target against the URL of the server.
func absolute(ctx context.Context, target string) (string, error) {
	if u, err := netx.ParseURL(target); err == nil {
		return u.String(), nil
	}
	r, ok := betterauth.RequestFrom(ctx)
	if !ok {
		return "", fmt.Errorf("genericoauth: PostLogoutRedirectURI %q is not absolute", target)
	}
	base, err := netx.ParseURL(r.BaseURL())
	if err != nil {
		return "", err
	}
	u, err := base.Resolve(target)
	if err != nil {
		return "", err
	}
	return u.String(), nil
}

func noProfile(err error) error { return fmt.Errorf("%w: %w", oauth.ErrNoProfile, err) }

func decode(token string) (map[string]any, error) {
	t, err := jose.DecodeUnverified[map[string]any](token)
	if err != nil {
		return nil, err
	}
	return t.Claims, nil
}

// fetchUser asks an endpoint that takes the access token as a bearer token.
func fetchUser(ctx context.Context, client *http.Client, endpoint, accessToken string) (map[string]any, error) {
	req, err := oauth.GetBearer(ctx, endpoint, accessToken)
	if err != nil {
		return nil, err
	}
	return fetch(client, req)
}

func fetch(client *http.Client, req *http.Request) (map[string]any, error) {
	var raw map[string]any
	if err := (oauth.Fetcher{Client: client, FollowRedirects: true}).JSON(req, &raw); err != nil {
		return nil, noProfile(err)
	}
	if raw == nil {
		return nil, noProfile(errors.New("the response contains no user"))
	}
	return raw, nil
}

// fromRaw reads the members that user info responses of this package have.
func fromRaw(raw map[string]any) *oauth.Profile {
	return &oauth.Profile{
		Subject: idString(raw["id"]), Email: str(raw["email"]), Name: str(raw["name"]), Image: str(raw["image"]),
		EmailVerified: flag(raw["emailVerified"]), Raw: raw,
	}
}

// rawProfile is the inverse of fromRaw, for callbacks that do not set Raw.
func rawProfile(p *oauth.Profile) map[string]any {
	raw := map[string]any{"emailVerified": p.EmailVerified}
	for name, value := range map[string]string{"id": p.Subject, "email": p.Email, "name": p.Name, "image": p.Image} {
		if value != "" {
			raw[name] = value
		}
	}
	return raw
}

func setPresent(raw map[string]any, name string, value any) {
	if value != nil {
		raw[name] = value
	}
}

func str(v any) string { s, _ := v.(string); return s }

func flag(v any) bool { b, _ := oauth.ParseBool(v); return b }

// idString returns an account id. Numbers are written like in JavaScript, since
// both servers may share a database.
func idString(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case float64:
		return js.FormatNumber(v)
	}
	return ""
}
