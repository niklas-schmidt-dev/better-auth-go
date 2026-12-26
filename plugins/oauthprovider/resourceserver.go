package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// AccessTokenVerifier returns a verifier for an API in the same process:
//
//	verifier, err := provider.AccessTokenVerifier(oauth.AccessTokenConfig{
//		Expect: jose.Expect{Audiences: []string{"https://api.example.com"}},
//		Scopes: []string{"files:read"},
//	})
//	mux.Handle("/files/", verifier.RequireToken(files))
//
// The audience, which is the identifier of the resource, is required. What is
// left out comes from the provider: the issuer, the signing keys without a
// request to the server itself, the type of access tokens, a record of used DPoP
// proofs that all instances share, nonces for proofs if Config.DPoP demands them, and
// the URLs of the metadata documents that challenges point to.
//
// This accepts JWT access tokens and does not learn that one was revoked. Set
// c.Introspect to [Plugin.Introspect] to look every token up instead, which also accepts
// opaque ones. That is the default with Config.OpaqueTokens.
//
// Call it after betterauth.New. A server without a static base URL has no issuer
// of its own, so set c.Expect.Issuers there.
func (p *Plugin) AccessTokenVerifier(c oauth.AccessTokenConfig) (*oauth.AccessTokenVerifier, error) {
	if c.Introspect == nil && c.Introspection == nil && c.Keys == nil && p.jwt == nil {
		c.Introspect = p.Introspect
	}
	if len(c.Expect.Issuers) == 0 {
		remote := p.jwt != nil && p.jwt.Config().Keys.RemoteURL != ""
		c.Expect.Issuers = p.expectedIssuers(c.Introspect == nil && (c.Keys != nil || remote))
	}
	if c.Introspect == nil && c.Keys == nil && p.jwt != nil {
		c.Keys = p.jwt.PublishedKeys()
	}
	if c.Expect.Type == "" {
		c.Expect.Type = accessTokenType // session tokens of the jwt plugin have the same keys
	}
	if c.DPoP.Replays == nil {
		policy := p.dpopPolicy(p.replays())
		if c.DPoP.MaxAge != 0 {
			policy.MaxAge = c.DPoP.MaxAge
		}
		if c.DPoP.Algorithms != nil {
			policy.Algorithms = c.DPoP.Algorithms
		}
		if c.DPoP.Nonces != nil {
			policy.Nonces = c.DPoP.Nonces
		}
		c.DPoP = policy
	}
	if c.ResourceMetadata == nil {
		for _, audience := range c.Expect.Audiences {
			if u, err := ResourceMetadataURL(audience); err == nil {
				c.ResourceMetadata = append(c.ResourceMetadata, u)
			}
		}
	}
	if c.Logger == nil {
		c.Logger = p.Auth().Logger()
	}
	return oauth.NewAccessTokenVerifier(c)
}

// expectedIssuers returns the issuer of access tokens for a verifier in this process. That
// is also the one from the configuration as it is written there, which tokens of older
// versions have, unless the keys come from somewhere else (RFC 9068 §4).
func (p *Plugin) expectedIssuers(foreignKeys bool) []string {
	switch configured := p.configuredIssuer(nil); {
	case configured == "":
		return nil
	case foreignKeys:
		return []string{cleanIssuer(configured)}
	}
	return p.acceptedIssuers(nil)
}

const pathResourceMetadata = "/.well-known/oauth-protected-resource"

// ResourceMetadataURL returns where the metadata of a resource is published: the
// well-known path comes before the path of the resource (RFC 9728 §3.1). A
// resource that is no http URL has none.
func ResourceMetadataURL(resource string) (string, error) {
	u, err := netx.ParseURL(resource)
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("oauthprovider: the resource %s is no URL with a metadata document", resource)
	}
	at := u.Origin() + pathResourceMetadata + strings.TrimSuffix(u.Path, "/")
	if u.Query != "" {
		at += "?" + strings.TrimPrefix(u.Query, "?")
	}
	return at, nil
}

// ResourceMetadata is the discovery document of an API (RFC 9728).
type ResourceMetadata struct {
	// Resource is the identifier, which is also the audience of tokens.
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers,omitzero"`
	JWKSURI              string   `json:"jwks_uri,omitzero"`
	Scopes               []string `json:"scopes_supported,omitzero"`
	// BearerMethods are "header", "body" and "query".
	BearerMethods []string `json:"bearer_methods_supported,omitzero"`
	// SigningAlgorithms are those of signed responses.
	SigningAlgorithms    []jose.Algorithm `json:"resource_signing_alg_values_supported,omitzero"`
	Name                 string           `json:"resource_name,omitzero"`
	Documentation        string           `json:"resource_documentation,omitzero"`
	PolicyURI            string           `json:"resource_policy_uri,omitzero"`
	TermsURI             string           `json:"resource_tos_uri,omitzero"`
	CertificateBound     bool             `json:"tls_client_certificate_bound_access_tokens,omitzero"`
	AuthorizationDetails []string         `json:"authorization_details_types_supported,omitzero"`
	DPoPAlgorithms       []jose.Algorithm `json:"dpop_signing_alg_values_supported,omitzero"`
	DPoPRequired         bool             `json:"dpop_bound_access_tokens_required,omitzero"`
	// Extra holds further members.
	Extra map[string]any `json:",embed"`
}

// ResourceMetadata completes the document of an API, which has to publish it at
// [ResourceMetadataURL]; see [MetadataResponse] for an answer. This server is the
// authorization server unless m names others.
//
// The scopes have to be ones of this server, without openid. External are those of
// other authorization servers, which m has to name.
func (p *Plugin) ResourceMetadata(ctx context.Context, m ResourceMetadata, external ...string) (*ResourceMetadata, error) {
	issuer := p.issuerIn(ctx)
	if m.Resource == "" {
		if m.Resource = p.Auth().BaseURL(); m.Resource == "" {
			return nil, errors.New("oauthprovider: Resource is required")
		}
	}
	if len(external) > 0 && len(m.AuthorizationServers) < 2 {
		return nil, errors.New("oauthprovider: external scopes need another authorization server")
	}
	for _, scope := range m.Scopes {
		switch {
		case scope == scopeOpenID:
			return nil, errors.New("oauthprovider: the scope openid is for the authorization server, not for an API")
		case !slices.Contains(p.config.Scopes, scope) && !slices.Contains(external, scope):
			return nil, fmt.Errorf("oauthprovider: the scope %q is neither in Config.Scopes nor external", scope)
		}
	}
	if m.AuthorizationServers == nil && issuer != "" {
		m.AuthorizationServers = []string{issuer}
	}
	if m.DPoPAlgorithms == nil {
		m.DPoPAlgorithms = p.dpopAlgorithms()
	}
	return &m, nil
}
