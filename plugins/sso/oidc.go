package sso

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// flowError ends an OpenID Connect flow with a redirect that has this code and
// description.
func flowError(code betterauth.OAuthCode, description string) *betterauth.OAuthError {
	return &betterauth.OAuthError{Code: code, Description: description}
}

func invalidProvider(description string) *betterauth.OAuthError {
	return flowError("invalid_provider", description)
}

func (p *Plugin) callback(ctx context.Context, r *betterauth.Request, in *ProviderCallbackInput) (betterauth.None, error) {
	if !r.Query.Has("state") && in.Code != "" {
		if err := p.restart(ctx, r, in.ProviderID); err != nil {
			return betterauth.None{}, err
		}
	}
	st, err := r.OAuth().Load(ctx, in.State, betterauth.OAuthStateOptions{})
	if err != nil {
		return betterauth.None{}, r.OAuth().RedirectError("", err)
	}
	return betterauth.None{}, p.finish(ctx, r, in.ProviderID, st, &in.CallbackInput)
}

func (p *Plugin) sharedCallback(ctx context.Context, r *betterauth.Request, in *CallbackInput) (betterauth.None, error) {
	st, err := r.OAuth().Load(ctx, in.State, betterauth.OAuthStateOptions{})
	if err != nil {
		return betterauth.None{}, r.OAuth().RedirectError("", err)
	}
	ref := parseReference(st.ServerData[referenceKey])
	if ref == nil {
		return betterauth.None{}, r.OAuth().RedirectError(st.ErrorURL, flowError("invalid_state", "missing_sso_provider_reference"))
	}
	return betterauth.None{}, p.finish(ctx, r, ref.ProviderID, st, in)
}

// restart begins a flow of its own if a provider sends a user that nobody asked
// for, and the provider may do that. The code it brings is dropped: without a
// state it could have been planted by an attacker.
func (p *Plugin) restart(ctx context.Context, r *betterauth.Request, providerID string) error {
	provider, err := p.find(ctx, providerID, ProtocolOIDC)
	if provider == nil || err != nil {
		return err
	}
	c, err := provider.OIDC()
	if err != nil {
		return err
	}
	if c == nil || !c.AllowIDPInitiated {
		return nil
	}
	if c, err = p.complete(ctx, r, provider, c); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "cannot start a flow for a user the provider has sent", "provider", providerID, "error", err)
		return nil
	}
	target, err := p.authorizationURL(ctx, r, provider, c, &betterauth.OAuthState{}, oauth.AuthorizationRequest{})
	if err != nil {
		return err
	}
	return betterauth.Redirect(target)
}

// finish completes a flow. It always returns an error, usually a redirect.
func (p *Plugin) finish(ctx context.Context, r *betterauth.Request, providerID string, st *betterauth.OAuthState, in *CallbackInput) error {
	s, err := p.authenticateOIDC(ctx, r, providerID, st, in)
	if err != nil {
		return p.redirectError(ctx, r, st, err)
	}
	if err := r.StartSession(ctx, &s.SessionUser); err != nil {
		return err
	}
	if s.Created {
		return betterauth.Redirect(cmp.Or(st.NewUserURL, st.CallbackURL))
	}
	return betterauth.Redirect(st.CallbackURL)
}

// redirectError reports a refusal to the application. Codes of the core have
// spaces instead of underscores here, as in the TypeScript server.
func (p *Plugin) redirectError(ctx context.Context, r *betterauth.Request, st *betterauth.OAuthState, err error) error {
	if e, ok := errors.AsType[*betterauth.OAuthError](err); ok && e.Description == "" {
		err = flowError(betterauth.OAuthCode(e.Text()), "")
	} else if ok && e.Err != nil {
		p.Auth().Logger().ErrorContext(ctx, "sign-in with an SSO provider failed", "error", e)
	}
	return r.OAuth().RedirectError(st.ErrorURL, err)
}

func (p *Plugin) authenticateOIDC(ctx context.Context, r *betterauth.Request, providerID string, st *betterauth.OAuthState, in *CallbackInput) (*betterauth.ExternalSession, error) {
	if in.Code == "" || in.Error != "" {
		return nil, flowError(betterauth.OAuthCode(cmp.Or(in.Error, "invalid_request")), cmp.Or(in.ErrorDescription, in.Error, "authorization_code_not_found"))
	}
	provider, err := p.find(ctx, providerID, ProtocolOIDC)
	if err != nil {
		return nil, err
	}
	if provider == nil {
		return nil, invalidProvider("provider not found")
	}
	ref := parseReference(st.ServerData[referenceKey])
	if ref == nil {
		return nil, flowError("invalid_state", "missing_sso_provider_reference")
	}
	if ok, err := p.current(provider, ref); err != nil {
		return nil, err
	} else if !ok {
		return nil, flowError("invalid_state", "sso_provider_changed_during_authentication")
	}
	if p.config.DomainVerification.Enabled && !provider.DomainVerified() {
		return nil, errDomainNotVerified
	}
	c, err := provider.OIDC()
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, invalidProvider("provider not found")
	}
	if c, err = p.complete(ctx, r, provider, c); err != nil {
		if e, ok := errors.AsType[*DiscoveryError](err); ok {
			return nil, &betterauth.OAuthError{Code: "discovery_failed", Description: e.Message, Err: err}
		}
		return nil, &betterauth.OAuthError{Code: "discovery_failed", Description: "unexpected_discovery_error", Err: err}
	}

	tokens, err := p.exchange(ctx, r, provider, c, st, in.Code)
	if err != nil {
		return nil, err
	}
	claims, idToken, err := p.claims(ctx, r, provider, c, tokens)
	if err != nil {
		return nil, err
	}
	return p.signInClaims(ctx, r, provider, c, st, ref, tokens, claims, idToken)
}

// exchange trades the code for tokens.
func (p *Plugin) exchange(ctx context.Context, r *betterauth.Request, provider *Provider, c *OIDCConfig, st *betterauth.OAuthState, code string) (*oauth.Tokens, error) {
	client := oauth.Client{
		ID: c.ClientID, Secret: c.ClientSecret, Endpoints: c.Endpoints, Auth: oauth.AuthBasic,
		// What discovery and ID tokens are checked against, too.
		Issuer:     provider.Issuer,
		HTTPClient: p.fetch.clientFor(tokenEndpoint, r.TrustsTarget),
	}
	switch c.TokenEndpointAuth {
	case oauth.AuthPost:
		client.Auth = oauth.AuthPost
	case oauth.AuthPrivateKeyJWT:
		assertion, err := p.clientAssertion(ctx, provider, c)
		if err != nil {
			return nil, err
		}
		client.Secret, client.Auth = "", assertion
	}
	req := oauth.CodeExchange{Code: code, RedirectURI: p.config.redirectURI(r.BaseURL(), provider.ProviderID)}
	if !c.DisablePKCE {
		req.CodeVerifier = st.CodeVerifier
	}
	tokens, err := client.Exchange(ctx, req, nil)
	if err != nil {
		return nil, endpointFailure(err, "token_response_error")
	}
	return tokens, nil
}

// endpointFailure describes the error of an endpoint to the application, in the
// words of the provider if it has any.
func endpointFailure(err error, fallback string) error {
	out := &betterauth.OAuthError{Code: "invalid_provider", Description: fallback, Err: err}
	if e, ok := errors.AsType[*DiscoveryError](err); ok {
		out.Description = e.Message
		return out
	}
	if _, ok := errors.AsType[networkError](err); ok {
		// The cause could tell about the network of this server.
		out.Description = "fetch failed"
		return out
	}
	e, ok := errors.AsType[*oauth.ResponseError](err)
	if !ok {
		return out
	}
	body, _ := jsonx.Decode(e.Body)
	members, _ := body.(map[string]any)
	nested, _ := members["error"].(map[string]any)
	str := func(m map[string]any, name string) string { s, _ := m[name].(string); return s }
	out.Description = cmp.Or(
		str(nested, "error_description"), str(members, "error_description"), str(nested, "message"), str(members, "message"),
		http.StatusText(e.StatusCode), str(nested, "error"), str(members, "error"), "HTTP "+strconv.Itoa(e.StatusCode),
	)
	return out
}

// clientAssertion returns the authentication with a private key.
func (p *Plugin) clientAssertion(ctx context.Context, provider *Provider, c *OIDCConfig) (oauth.ClientAuth, error) {
	var key *jose.Key
	if configured := p.config.configured(provider.ProviderID); configured != nil {
		key = configured.PrivateKey
	}
	if key == nil && p.config.ResolvePrivateKey != nil {
		var err error
		if key, err = p.config.ResolvePrivateKey(ctx, PrivateKeyRequest{provider.ProviderID, c.PrivateKeyID, c.Issuer}); err != nil {
			return nil, err
		}
	}
	if key == nil {
		return nil, invalidProvider("no_private_key_available")
	}
	key, err := withAlgorithm(key, c.PrivateKeyAlgorithm)
	if err != nil {
		return nil, &betterauth.OAuthError{Code: "invalid_provider", Description: "token_response_error", Err: err}
	}
	if c.PrivateKeyID != "" {
		key = key.WithID(c.PrivateKeyID)
	}
	// Many providers know no audience but their token endpoint.
	assertion, err := oauth.SignedAssertion(key, oauth.AssertionOptions{Audience: cmp.Or(c.AssertionAudience, oauth.AudienceTokenEndpoint)})
	if err != nil {
		return nil, &betterauth.OAuthError{Code: "invalid_provider", Description: "token_response_error", Err: err}
	}
	return assertion, nil
}

var assertionAlgorithms = []jose.Algorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

// withAlgorithm returns the key for the algorithm that a provider asks for. One
// that is not known is ignored.
func withAlgorithm(key *jose.Key, algorithm jose.Algorithm) (*jose.Key, error) {
	if algorithm == key.Algorithm() || !slices.Contains(assertionAlgorithms, algorithm) {
		return key, nil
	}
	private, err := key.PrivateJWK()
	if err != nil {
		return nil, err
	}
	private.Algorithm = ""
	other, err := private.Key(algorithm)
	if err != nil {
		return nil, err
	}
	return other.WithID(key.ID()), nil
}

// claims returns what the provider says about the user, from the userinfo
// endpoint if there is one, and the claims of the verified ID token, if there is
// one. If there are both, they have to be about the same user.
func (p *Plugin) claims(ctx context.Context, r *betterauth.Request, provider *Provider, c *OIDCConfig, tokens *oauth.Tokens) (claims, idToken map[string]any, err error) {
	if tokens.IDToken != "" {
		if c.KeysURL == "" {
			return nil, nil, invalidProvider("jwks_endpoint_not_found")
		}
		idToken, err = p.verifyIDToken(ctx, tokens.IDToken, c, provider.Issuer, r.TrustsTarget)
		if e, ok := errors.AsType[*DiscoveryError](err); ok {
			return nil, nil, &betterauth.OAuthError{Code: "invalid_provider", Description: e.Message, Err: err}
		}
		if err != nil {
			return nil, nil, &betterauth.OAuthError{Code: "invalid_provider", Description: "token_not_verified", Err: err}
		}
		if stringOf(idToken, "sub") == "" {
			return nil, nil, invalidProvider("id_token_subject_missing")
		}
	}
	if p.config.ResolveUser != nil && idToken == nil {
		return nil, nil, invalidProvider("id_token_required_for_user_resolution")
	}
	if c.UserInfoURL == "" {
		if idToken == nil {
			return nil, nil, invalidProvider("user_info_endpoint_not_found")
		}
		return idToken, idToken, nil
	}
	req, err := oauth.GetBearer(ctx, c.UserInfoURL, tokens.AccessToken)
	if err != nil {
		return nil, nil, err
	}
	if err := (oauth.Fetcher{Client: p.fetch.clientFor(userInfoEndpoint, r.TrustsTarget)}).JSON(req, &claims); err != nil {
		return nil, nil, endpointFailure(err, "userinfo_response_error")
	}
	if claims == nil {
		return nil, nil, invalidProvider("userinfo_response_not_found")
	}
	if idToken != nil && claims["sub"] != idToken["sub"] {
		return nil, nil, invalidProvider("id_token_userinfo_subject_mismatch")
	}
	return claims, idToken, nil
}

const idTokenLeeway = 30 * time.Second

func (p *Plugin) verifyIDToken(ctx context.Context, token string, c *OIDCConfig, issuer string, trusts func(string) bool) (map[string]any, error) {
	if c.ClientID == "" {
		return nil, errors.New("ID token audience is not configured")
	}
	verified, err := jose.Verify[map[string]any](ctx, token, p.keys.get(p.fetch, c.KeysURL, trusts(c.KeysURL)), jose.Expect{
		Algorithms: idTokenAlgorithms, Issuers: []string{issuer}, Audiences: []string{c.ClientID},
		Required: []string{"exp", "iat", "sub"}, Leeway: idTokenLeeway,
	})
	if err != nil {
		return nil, err
	}
	return verified.Claims, checkAuthorizedParty(verified.Claims, c.ClientID)
}

// idTokenAlgorithms leaves out HMAC, whose key would be public.
var idTokenAlgorithms = append(slices.Clone(assertionAlgorithms), jose.Ed25519)

// checkAuthorizedParty applies the rules for a token with several audiences
// (OpenID Connect Core 3.1.3.7).
func checkAuthorizedParty(claims map[string]any, clientID string) error {
	party, given := claims["azp"]
	audiences, _ := claims["aud"].([]any)
	if !given && len(audiences) > 1 || given && party != clientID {
		return errors.New("OIDC ID token authorized party does not match the client")
	}
	return nil
}

// stringOf returns a member that is a string.
func stringOf(m map[string]any, name string) string { s, _ := m[name].(string); return s }

// emailClaim also accepts a list of addresses, as Azure AD B2C sends it.
func emailClaim(v any) string {
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	for _, v := range list {
		if s, _ := v.(string); s != "" {
			return s
		}
	}
	return ""
}

// signInClaims signs in the user that the claims describe.
func (p *Plugin) signInClaims(ctx context.Context, r *betterauth.Request, provider *Provider, c *OIDCConfig, st *betterauth.OAuthState, ref *Reference, tokens *oauth.Tokens, claims, idToken map[string]any) (*betterauth.ExternalSession, error) {
	m := c.Mapping
	if m == nil {
		m = &OIDCMapping{}
	}
	profile := oauth.Profile{
		Subject: stringOf(claims, "sub"), Email: emailClaim(claims[cmp.Or(m.Email, "email")]),
		Name: stringOf(claims, cmp.Or(m.Name, "name")), Image: stringOf(claims, cmp.Or(m.Image, "picture")),
		Raw: claims, Extra: map[string]any{},
	}
	if p.config.TrustEmailVerified {
		profile.EmailVerified, _ = oauth.ParseBool(claims[cmp.Or(m.EmailVerified, "email_verified")])
	}
	if profile.Subject == "" {
		return nil, invalidProvider("missing_user_info")
	}
	id := Identity{
		Protocol: ProtocolOIDC, ProviderID: provider.ProviderID, Profile: profile, Reference: *ref,
		Account: IdentityKey{Issuer: cmp.Or(stringOf(idToken, "iss"), provider.Issuer), AccountID: profile.Subject},
		Claims:  claims, IDTokenClaims: idToken,
	}
	profile, err := p.mapProfile(ctx, id)
	if err != nil {
		return nil, err
	}
	if profile.Email == "" {
		p.Auth().Logger().ErrorContext(ctx, "the user has no address: map a claim with one, or set it in Config.MapProfile", "provider", provider.ProviderID)
		return nil, invalidProvider("missing_user_info")
	}
	info := map[string]any{}
	for name, claim := range m.ExtraFields {
		if v, ok := claims[claim]; ok {
			info[name], profile.Extra[name] = v, v
		}
	}
	info["id"], info["email"], info["emailVerified"], info["name"] = profile.Subject, profile.Email, profile.EmailVerified, profile.Name
	delete(profile.Extra, "name")
	delete(profile.Extra, "image")
	if delete(info, "image"); profile.Image != "" {
		info["image"] = profile.Image
	}
	s, err := p.authenticate(ctx, r, &authentication{
		provider: provider, reference: ref, identity: id,
		signIn: betterauth.ExternalSignIn{
			Identity:       betterauth.NewExternalIdentity(provider.ProviderID, &profile, tokens),
			CallbackURL:    st.CallbackURL,
			DisableSignUp:  p.config.DisableImplicitSignUp && !st.RequestSignUp,
			UpdateUserInfo: c.UpdateUserInfo,
			Source:         betterauth.ProvisioningSource{Method: betterauth.MethodOIDC},
		},
	})
	if err != nil {
		return nil, err
	}
	in := Provisioning{User: &s.User, UserInfo: info, Tokens: tokens, Provider: provider}
	return s, p.provision(ctx, in, s.Created, nil)
}
