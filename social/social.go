// Package social provides ready-made sign-in providers.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Social: []oauth.Provider{
//			social.GitHub(social.Config{ClientID: id, ClientSecret: secret}),
//			social.Google(social.GoogleConfig{
//				ClientID: id, ClientSecret: secret,
//				HostedDomain: "example.com",
//			}),
//		},
//	})
//
// Providers without settings of their own take a [Config], the others a struct
// that embeds it. All providers are safe for concurrent use.
package social

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// ErrMissingCredentials is returned when a provider needs a client id and a
// client secret and one of them is not configured.
var ErrMissingCredentials = errors.New("social: client id and client secret are required")

// ErrMissingCodeVerifier is returned when a provider insists on PKCE and the
// authorization request has no code verifier.
var ErrMissingCodeVerifier = errors.New("social: a code verifier is required")

// Config holds the settings all providers share.
type Config struct {
	ClientID     string
	ClientSecret string
	// AdditionalClientIDs belong to other platforms of the same app, such as
	// the iOS and Android clients. ID tokens issued to them are accepted next
	// to those for ClientID.
	AdditionalClientIDs []string

	// Scopes are requested in addition to the provider's default scopes.
	Scopes               []string
	DisableDefaultScopes bool
	// Prompt is sent by the providers that support it: Atlassian, Cognito,
	// Discord, GitHub, Google, Microsoft, Paybin, PayPal, Polar and Roblox.
	Prompt string
	// RedirectURI replaces the callback URL of the auth server.
	RedirectURI string
	// Endpoints replaces URLs of the provider, for sandboxes and tests. Empty ones
	// keep their default. What the provider has next to the replaced URL moves with
	// it, such as the email addresses of GitHub. EndSessionURL and
	// PushedAuthorizationURL have no effect.
	oauth.Endpoints

	// MapProfile changes the profile before it becomes a user. Profile.Raw is
	// the provider's response, and values for additional user columns go into
	// Profile.Extra. Changes to Profile.Subject have no effect.
	MapProfile func(ctx context.Context, p *oauth.Profile) error
	// LoadProfile replaces the request for the profile, and MapProfile with it.
	// Raw needs the provider's usual shape unless Subject is set.
	LoadProfile func(ctx context.Context, t *oauth.Tokens) (*oauth.Profile, error)
	// RefreshTokens replaces the refresh token request.
	RefreshTokens func(ctx context.Context, refreshToken string) (*oauth.Tokens, error)
	// VerifyIDToken replaces the check of directly posted ID tokens, and adds
	// support for them to any provider.
	VerifyIDToken func(ctx context.Context, token, nonce string) error
	// AccountFields computes additional account columns.
	AccountFields func(ctx context.Context, t *oauth.Tokens, p *oauth.Profile) (map[string]any, error)

	// DisableSignUp lets only existing users sign in.
	DisableSignUp bool
	// DisableImplicitSignUp creates users only when the sign-in asks for it.
	DisableImplicitSignUp bool
	// DisableIDTokenSignIn rejects directly posted ID tokens.
	DisableIDTokenSignIn bool
	// RequireIssuedNonce accepts a directly posted ID token only with a nonce from
	// API.IssueIDTokenNonce, which works once.
	RequireIssuedNonce bool
	// RequireEmailVerification creates no session until the user's email address is
	// verified. Some providers never report it as verified.
	RequireEmailVerification bool
	// UpdateUserInfo overwrites the user with the profile at every
	// sign-in.
	UpdateUserInfo bool

	// HTTPClient sends the requests to the provider. The default is that of the
	// server, or one with a timeout of ten seconds without a server.
	HTTPClient *http.Client
}

func (c *Config) clientIDs() []string {
	return append([]string{c.ClientID}, c.AdditionalClientIDs...)
}

// IDs returns the ids of all providers in this package.
func IDs() []string { return slices.Clone(ids) }

var ids = []string{
	"apple", "atlassian", "cloudflare", "cognito", "discord", "facebook", "figma", "github", "microsoft", "google",
	"huggingface", "slack", "spotify", "twitch", "twitter", "dropbox", "kick", "linear", "linkedin", "gitlab",
	"tiktok", "reddit", "roblox", "salesforce", "vk", "zoom", "notion", "kakao", "naver", "line", "paybin",
	"paypal", "polar", "railway", "vercel", "wechat",
}
