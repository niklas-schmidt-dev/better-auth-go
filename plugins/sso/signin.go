package sso

import (
	"context"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

var defaultScopes = []string{"openid", "email", "profile", "offline_access"}

// signIn sends the user to the identity provider that is responsible.
func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, in *SignInInput) (SignInResult, error) {
	provider, use, err := p.choose(ctx, in)
	if err != nil {
		return SignInResult{}, err
	}
	if p.config.DomainVerification.Enabled && !provider.DomainVerified() {
		return SignInResult{}, errDomainNotVerified
	}
	target := ""
	if use == ProtocolOIDC {
		target, err = p.startOIDC(ctx, r, provider, in)
	} else {
		target, err = p.startSAML(ctx, r, provider, in)
	}
	if err != nil {
		return SignInResult{}, err
	}
	return SignInResult{URL: target, Redirect: true}, nil
}

var errDomainNotVerified = betterauth.StatusError(http.StatusUnauthorized, "Provider domain has not been verified")

// choose finds the provider for a sign-in and the protocol to use.
func (p *Plugin) choose(ctx context.Context, in *SignInInput) (*Provider, Protocol, error) {
	domain := in.Domain
	if domain == "" {
		if _, domain, _ = strings.Cut(in.Email, "@"); domain != "" {
			domain, _, _ = strings.Cut(domain, "@")
		}
	}
	if len(p.config.Providers) == 0 && in.Email == "" && in.OrganizationSlug == "" && in.Domain == "" && in.ProviderID == "" {
		return nil, "", badRequest("email, organizationSlug, domain or providerId is required")
	}
	organizationID := ""
	if in.OrganizationSlug != "" {
		var err error
		if organizationID, err = p.organizationBySlug(ctx, in.OrganizationSlug); err != nil {
			return nil, "", err
		}
	}
	configured := p.config.configured(in.ProviderID)
	if in.ProviderID == "" {
		for i := range p.config.Providers {
			if matchesDomain(domain, p.config.Providers[i].Domain) {
				configured = &p.config.Providers[i]
				break
			}
		}
	}

	var provider *Provider
	var err error
	switch {
	case configured != nil:
		issuer := ""
		if use := protocolFor(in.ProviderType, configured.OIDC != nil); use == ProtocolOIDC && configured.OIDC != nil {
			issuer = configured.OIDC.Issuer
		} else if configured.SAML != nil {
			issuer = configured.SAML.Issuer
		}
		provider, err = p.fromConfig(configured, issuer)
	case in.ProviderID != "":
		provider, err = p.byID(ctx, in.ProviderID)
	case organizationID != "":
		provider, err = p.stored(ctx, db.Eq("organizationId", organizationID))
	case domain == "":
		return nil, "", badRequest("providerId, orgId or domain is required")
	default:
		if provider, err = p.stored(ctx, db.Eq("domain", domain)); err == nil && provider == nil {
			var found []Provider
			if found, err = p.byDomain(ctx, js.ToLower(js.TrimSpace(domain))); len(found) > 0 {
				provider = &found[0]
			}
		}
	}
	if err != nil {
		return nil, "", err
	}
	if provider == nil {
		return nil, "", betterauth.StatusError(http.StatusNotFound, "No provider found for the issuer")
	}

	hasOIDC, hasSAML := provider.OIDCConfig != nil && *provider.OIDCConfig != "", provider.SAMLConfig != nil && *provider.SAMLConfig != ""
	use := protocolFor(in.ProviderType, hasOIDC)
	switch {
	case in.ProviderType == ProtocolOIDC && !hasOIDC:
		return nil, "", badRequest("OIDC provider is not configured")
	case in.ProviderType == ProtocolSAML && !hasSAML:
		return nil, "", badRequest("SAML provider is not configured")
	case !hasOIDC && !hasSAML:
		return nil, "", badRequest("Invalid SSO provider")
	}
	return provider, use, nil
}

// protocolFor prefers OpenID Connect if both are configured.
func protocolFor(asked Protocol, hasOIDC bool) Protocol {
	if hasOIDC && asked != ProtocolSAML {
		return ProtocolOIDC
	}
	return ProtocolSAML
}

func (p *Plugin) startOIDC(ctx context.Context, r *betterauth.Request, provider *Provider, in *SignInInput) (string, error) {
	c, err := provider.OIDC()
	if err != nil {
		return "", err
	}
	if c, err = p.complete(ctx, r, provider, c); err != nil {
		return "", discoveryResponse(err)
	}
	if c.AuthorizationURL == "" {
		return "", badRequest("Invalid OIDC configuration. Authorization URL not found.")
	}
	req := oauth.AuthorizationRequest{Scopes: in.Scopes, LoginHint: in.LoginHint, Extra: in.AdditionalParams.Query()}
	if req.LoginHint == "" {
		req.LoginHint = in.Email
	}
	return p.authorizationURL(ctx, r, provider, c, &betterauth.OAuthState{
		CallbackURL: in.CallbackURL, ErrorURL: in.ErrorCallbackURL, NewUserURL: in.NewUserCallbackURL, RequestSignUp: in.RequestSignUp,
	}, req)
}

// stateProvider names a provider in the state of a flow. Its id could be that of a
// social provider.
func stateProvider(p *Provider) string { return "sso:" + p.ProviderID }

// authorizationURL starts a flow and returns where the user has to go.
func (p *Plugin) authorizationURL(ctx context.Context, r *betterauth.Request, provider *Provider, c *OIDCConfig, st *betterauth.OAuthState, req oauth.AuthorizationRequest) (string, error) {
	ref, err := p.reference(provider)
	if err != nil {
		return "", err
	}
	st.Provider, st.ServerData = stateProvider(provider), map[string]any{referenceKey: ref}
	if st.CallbackURL == "" {
		if st.CallbackURL = p.Auth().Config().BaseURL; st.CallbackURL == "" {
			return "", betterauth.ErrCallbackURLRequired.WithStatus(http.StatusBadRequest)
		}
	}
	if err := r.OAuth().Save(ctx, st, betterauth.OAuthStateOptions{}); err != nil {
		return "", err
	}
	req.State = st.State
	req.RedirectURI = p.config.redirectURI(r.BaseURL(), provider.ProviderID)
	if !c.DisablePKCE {
		req.CodeVerifier = st.CodeVerifier
	}
	if req.Scopes == nil {
		if req.Scopes = c.Scopes; req.Scopes == nil {
			req.Scopes = defaultScopes
		}
	}
	client := oauth.Client{ID: c.ClientID, Endpoints: c.Endpoints}
	target, err := client.AuthorizationURL(req, nil)
	if err != nil {
		return "", err
	}
	return target.String(), nil
}

// relayState are the options for the state of SAML flows. The browser posts the
// answer from the site of the identity provider, so it does not send the cookie.
// The signature of the answer and the request it refers to take its place.
var relayState = betterauth.OAuthStateOptions{Cookie: "relay_state", DisableCookieCheck: true}

// requestRecord remembers a request that was sent, under its id.
type requestRecord struct {
	ID         string     `json:"id"`
	ProviderID string     `json:"providerId"`
	Reference  *Reference `json:"providerReference"`
	CreatedAt  int64      `json:"createdAt"`
	ExpiresAt  int64      `json:"expiresAt"`
}

// Prefixes of verification identifiers.
const (
	requestPrefix       = "saml-authn-request:"
	usedAssertionPrefix = "saml-used-assertion:"
	samlSessionPrefix   = "saml-session:"
	samlSessionByID     = "saml-session-by-id:"
	logoutRequestPrefix = "saml-logout-request:"
)

func (p *Plugin) startSAML(ctx context.Context, r *betterauth.Request, provider *Provider, in *SignInInput) (string, error) {
	if in.AdditionalParams != nil {
		return "", badRequest("additionalParams is not supported for SAML providers; the SAML AuthnRequest is signed and cannot carry caller-supplied query parameters.")
	}
	c, err := provider.SAML()
	if err != nil {
		return "", err
	}
	if c.AuthnRequestsSigned && c.SP.PrivateKey == "" && c.PrivateKey == "" {
		return "", badRequest("authnRequestsSigned is enabled but no privateKey provided in spMetadata or samlConfig")
	}
	if in.CallbackURL == "" {
		return "", badRequest("callbackURL is required")
	}
	ref, err := p.reference(provider)
	if err != nil {
		return "", err
	}
	st := &betterauth.OAuthState{
		CallbackURL: in.CallbackURL, ErrorURL: in.ErrorCallbackURL, NewUserURL: in.NewUserCallbackURL, RequestSignUp: in.RequestSignUp,
		Provider: stateProvider(provider), ServerData: map[string]any{referenceKey: ref},
	}
	if err := r.OAuth().Save(ctx, st, relayState); err != nil {
		return "", err
	}
	sp, idp, err := p.entities(r, provider.ProviderID, c, false)
	if err != nil {
		return "", err
	}
	now := time.Now()
	req, err := sp.AuthnRequest(idp, st.State, now)
	if err != nil {
		return "", err
	}
	if p.config.SAML.DisableRequestValidation {
		return req.URL, nil
	}
	expires := now.Add(p.config.SAML.RequestExpiresIn)
	record, err := jsonx.Marshal(requestRecord{req.ID, provider.ProviderID, ref, now.UnixMilli(), expires.UnixMilli()})
	if err != nil {
		return "", err
	}
	err = p.Auth().Verifications.Create(ctx, &betterauth.Verification{Identifier: requestPrefix + req.ID, Value: string(record), ExpiresAt: expires})
	return req.URL, vetoed(err)
}
