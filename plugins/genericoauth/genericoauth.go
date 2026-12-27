// Package genericoauth signs users in with any OAuth 2.0 or OpenID Connect
// provider.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{
//			{
//				ID:           "acme",
//				DiscoveryURL: "https://id.acme.com/.well-known/openid-configuration",
//				ClientID:     id,
//				ClientSecret: secret,
//				Scopes:       []string{"openid", "email", "profile"},
//			},
//			genericoauth.Okta("https://dev-1.okta.com/oauth2/default", genericoauth.ProviderConfig{ClientID: id, ClientSecret: secret}),
//		}})},
//		...
//	})
//
// The providers work like those of package social: with the endpoints
// /sign-in/social and /link-social, and the callback URL /callback/{id}.
//
// Discovery documents are loaded while the server starts. A provider whose
// document cannot be loaded does not keep the server from starting. It is
// unknown until a request that names it finds the document. So is one whose
// document names another issuer than the one that DiscoveryURL belongs to, see
// ProviderConfig.Issuer.
package genericoauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Error codes of the plugin.
var (
	ErrInvalidConfiguration = betterauth.NewError("INVALID_OAUTH_CONFIGURATION", "Invalid OAuth configuration")
	ErrTokenURLNotFound     = betterauth.NewError("TOKEN_URL_NOT_FOUND", "Invalid OAuth configuration. Token URL not found.")
	// ErrPushFailed keeps the reason to the log.
	ErrPushFailed = betterauth.NewError("PUSHED_AUTHORIZATION_REQUEST_FAILED", "The pushed authorization request failed")
)

// ProviderConfig describes a provider. ID and ClientID are required, and either
// DiscoveryURL or the URLs of the endpoints.
type ProviderConfig struct {
	// ID is part of the callback URL and stored with accounts.
	ID string
	// Name is shown to users. It defaults to ID.
	Name string

	ClientID     string
	ClientSecret string
	// Auth authenticates token requests and pushed authorization requests. By
	// default the secret is in the body, as with oauth.AuthPost; oauth.AuthBasic,
	// oauth.AuthNone and oauth.PrivateKeyJWT are others.
	Auth oauth.ClientAuth

	// DiscoveryURL is that of the OpenID Connect discovery document. URLs that
	// are set below replace those of the document.
	DiscoveryURL string
	// Issuer is what the document has to give as the issuer. By default that is the
	// issuer whose well-known URL is DiscoveryURL. Set it if DiscoveryURL is no
	// well-known URL, or if it has another name for the issuer, such as the domain
	// of a tenant instead of its id. A provider with another issuer is not used.
	Issuer string
	// DiscoveryHeader is sent with the request for the document, and for the
	// keys if they are on the same origin. Redirects to other origins are
	// refused if it is set.
	DiscoveryHeader http.Header
	// RequireVerifiedIDToken keeps a provider from being used if discovery does
	// not yield the issuer and the keys to verify ID tokens. Set it if the
	// identity of users comes from claims.
	RequireVerifiedIDToken bool
	// Endpoints has the URLs of the provider. KeysURL needs a DiscoveryURL, whose
	// document has the issuer that ID tokens are checked against.
	oauth.Endpoints

	Scopes []string
	// RedirectURI replaces the callback URL of the server.
	RedirectURI string
	// ResponseType is "code" by default. ResponseMode, Prompt and AccessType are
	// sent if they are set.
	ResponseType string
	ResponseMode string
	Prompt       string
	AccessType   string
	// DisablePKCE is for providers that reject the code challenge.
	DisablePKCE bool
	// DisableNonce is for providers that do not repeat the nonce in ID tokens.
	// Tokens can then be replayed.
	DisableNonce bool
	// PushedAuthorization sends authorization requests straight to
	// PushedAuthorizationURL instead of through the browser (RFC 9126). By default
	// that is done if the discovery document demands it. Turn it on for a provider
	// that demands it without saying so.
	PushedAuthorization betterauth.Switch
	// DPoPKey binds authorization codes and tokens to this private key (RFC 9449),
	// so that nobody else can use them. Keep it for as long as tokens are stored: a
	// provider accepts them only with the same key. jose.GenerateKey(jose.ES256)
	// makes one. Exchange and LoadProfile have to send their own proofs, see
	// oauth.DPoPTransport.
	DPoPKey *jose.Key

	// AuthorizationParams are added to the authorization URL, TokenParams and
	// TokenHeader to token requests. TokenHeader is sent with refresh requests and
	// pushed authorization requests, too. It cannot set Authorization, which an
	// oauth.ClientAuthFunc in Auth can.
	AuthorizationParams netx.Query
	TokenParams         netx.Query
	TokenHeader         http.Header
	// RefreshParams returns parameters for a refresh request, such as a scope or
	// a tenant. betterauth.RequestFrom gives access to the request. What comes
	// from its headers must be checked against the rights of the user first.
	RefreshParams func(ctx context.Context) (netx.Query, error)
	// AccessTokenExpiresIn is the lifetime of access tokens if the provider does
	// not report one. Without it they are never refreshed.
	AccessTokenExpiresIn time.Duration

	// Exchange replaces the token request.
	Exchange func(ctx context.Context, req oauth.CodeExchange) (*oauth.Tokens, error)
	// LoadProfile replaces the request for the user. Set Subject to what
	// identifies the account, unless AccountSubject is set or ID tokens are
	// verified: their sub claim identifies it then, and one in Raw has to be the
	// same. Return oauth.ErrNoProfile if there is no user.
	LoadProfile func(ctx context.Context, t *oauth.Tokens) (*oauth.Profile, error)
	// AccountSubject returns what identifies the account, for providers where it
	// is not the sub claim (OpenID Connect) or the member id (others). It must
	// never change for a user. p.Raw is the response of the provider.
	AccountSubject func(ctx context.Context, t *oauth.Tokens, p *oauth.Profile) (string, error)
	// MapProfile changes the profile before it becomes a user. Values for
	// additional columns go into p.Extra. Changes to p.Subject have no effect.
	MapProfile func(ctx context.Context, p *oauth.Profile) error

	// PostLogoutRedirectURI is where the provider sends users after a logout
	// there. DisableProviderLogout only ends the own session.
	PostLogoutRedirectURI string
	DisableProviderLogout bool

	// These have the meaning of the fields in social.Config.
	DisableSignUp            bool
	DisableImplicitSignUp    bool
	RequireEmailVerification bool
	UpdateUserInfo           bool
	// AllowIDPInitiated accepts users who come from a portal of the provider. It
	// starts a flow for them.
	AllowIDPInitiated bool

	// HTTPClient sends the requests. The default is that of the server.
	HTTPClient *http.Client

	// load is LoadProfile of the ready-made providers. It returns the raw
	// profile.
	load func(ctx context.Context, client *http.Client, t *oauth.Tokens) (map[string]any, error)
	err  error
}

// Plugin adds the providers to a server.
type Plugin struct {
	betterauth.Base

	providers []*provider
}

// Config configures the plugin.
type Config struct {
	Providers []ProviderConfig
}

// New returns the plugin. Mistakes in the configuration are reported by
// betterauth.New.
func New(c Config) *Plugin {
	p := &Plugin{}
	for _, c := range c.Providers {
		p.providers = append(p.providers, &provider{cfg: c})
	}
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "generic-oauth" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	reg.Errors(ErrInvalidConfiguration, ErrTokenURLNotFound, ErrPushFailed)
	var ids, twice []string
	proofs := map[string]*proofSigner{}
	list := make([]oauth.Provider, len(p.providers))
	for i, provider := range p.providers {
		c := &provider.cfg
		if err := c.check(); err != nil {
			return fmt.Errorf("provider %q: %w", c.ID, err)
		}
		if slices.Contains(ids, c.ID) && !slices.Contains(twice, c.ID) {
			twice = append(twice, c.ID)
		}
		ids = append(ids, c.ID)
		if _, shadows := p.Auth().Provider(c.ID); shadows {
			p.Auth().Logger().Warn("a generic OAuth provider shadows a social provider with the same id", "provider", c.ID)
		}
		provider.log = p.Auth().Logger().With("provider", c.ID)
		if c.DPoPKey != nil {
			signer, err := newProofSigner(c.DPoPKey)
			if err != nil {
				return fmt.Errorf("provider %q: DPoPKey: %w", c.ID, err)
			}
			// Providers with the same key share what servers have sent for it.
			id := string(c.DPoPKey.Algorithm()) + " " + signer.thumbprint
			if proofs[id] == nil {
				proofs[id] = signer
			}
			provider.proofs = proofs[id]
		}
		if c.DiscoveryURL == "" {
			provider.state.Store(provider.fixed())
		}
		list[i] = provider
	}
	if len(twice) > 0 {
		p.Auth().Logger().Warn("duplicate provider ids found, the first one wins: " + strings.Join(twice, ", "))
	}
	reg.Providers(list...)

	reg.OnInit(func(ctx context.Context) error {
		var g group.Group
		g.SetLimit(8)
		for _, provider := range p.providers {
			g.Go(func() error { provider.discover(ctx); return nil })
		}
		return g.Wait()
	})
	reg.Before(func(r *betterauth.Request) bool { return p.pending(r) != nil }, func(ctx context.Context, r *betterauth.Request) error {
		if provider := p.pending(r); provider != nil {
			provider.discover(ctx)
		}
		return nil
	})
	return nil
}

// pending returns the provider that a request names if its discovery document
// is still missing.
func (p *Plugin) pending(r *betterauth.Request) *provider {
	i := slices.IndexFunc(p.providers, func(provider *provider) bool { return !provider.Available() })
	if i < 0 {
		return nil
	}
	body := r.Body()
	named := []any{body["provider"], body["providerId"]}
	if r.Query.Has("provider") {
		named = append(named, r.Query.Get("provider"))
	}
	if id, ok := r.Params["id"]; ok {
		named = append(named, id)
	}
	for _, v := range named {
		if v == nil {
			continue
		}
		for _, provider := range p.providers[i:] {
			if provider.cfg.ID == v && !provider.Available() {
				return provider
			}
		}
		return nil
	}
	return nil
}

func (c *ProviderConfig) check() error {
	switch {
	case c.err != nil:
		return c.err
	case c.ID == "" || strings.ContainsAny(c.ID, "/?#"):
		return errors.New("ID must not be empty or contain a slash")
	case c.RequireVerifiedIDToken && c.DiscoveryURL == "":
		return errors.New("RequireVerifiedIDToken needs a DiscoveryURL, whose document has the issuer and the keys")
	case c.KeysURL != "" && c.DiscoveryURL == "":
		return errors.New("KeysURL needs a DiscoveryURL, whose document has the issuer")
	case c.Issuer != "" && c.DiscoveryURL == "":
		return errors.New("Issuer needs a DiscoveryURL, whose document it is compared with")
	case c.PushedAuthorization == betterauth.On && c.PushedAuthorizationURL == "" && c.DiscoveryURL == "":
		return errors.New("PushedAuthorization needs a PushedAuthorizationURL or a DiscoveryURL")
	}
	for name := range c.TokenHeader {
		if strings.EqualFold(name, "Authorization") {
			return errors.New(`TokenHeader cannot set "Authorization"; set Auth to an oauth.ClientAuthFunc instead`)
		}
	}
	return oauth.CheckClientAuth(c.Auth, c.ClientSecret != "")
}
