// Package oauth is the OAuth 2.0 and OpenID Connect client used for social
// sign-in, generic OAuth and SSO.
//
// [Provider] is what sign-in needs from an identity provider; package social has
// ready-made ones. [Client] sends the underlying requests, and [IDTokenRules]
// verify ID tokens.
//
// [AccessTokenVerifier] protects an API with access tokens:
//
//	verifier, err := oauth.NewAccessTokenVerifier(oauth.AccessTokenConfig{
//		Keys: jose.NewRemoteKeySet("https://auth.example.com/api/auth/jwks", jose.RemoteOptions{}),
//		Expect: jose.Expect{
//			Issuers:   []string{"https://auth.example.com/api/auth"},
//			Audiences: []string{"https://api.example.com"},
//		},
//		Scopes: []string{"files:read"},
//	})
//	...
//	http.Handle("/files/", verifier.RequireToken(files))
package oauth

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// ErrNoProfile is matched by errors of [Provider.Profile] when the provider did
// not yield a usable identity: it rejected the token, was unreachable, or left
// out what identifies the account. Other errors come from application code such
// as a profile mapper.
var ErrNoProfile = errors.New("oauth: provider returned no usable profile")

// Provider signs users in with an external identity provider. The interfaces
// below it are optional capabilities, discovered with type assertions.
type Provider interface {
	// ID is the stable provider id ("github"), part of callback URLs and
	// stored on linked accounts.
	ID() string
	Name() string
	AuthorizationURL(ctx context.Context, req AuthorizationRequest) (*url.URL, error)
	// Exchange trades an authorization code for tokens.
	Exchange(ctx context.Context, req CodeExchange) (*Tokens, error)
	// Profile loads the user the tokens belong to. The error matches
	// ErrNoProfile if there is none.
	Profile(ctx context.Context, tokens *Tokens, hint ProfileHint) (*Profile, error)
	// Policy returns the sign-up and account rules configured for the provider.
	Policy() Policy
}

// Refresher is implemented by providers that issue refresh tokens. The error
// matches [errors.ErrUnsupported] if this one does not. That includes an empty
// refreshToken, with which a caller asks for it; no request is sent then.
type Refresher interface {
	Refresh(ctx context.Context, refreshToken string) (*Tokens, error)
}

// IDTokenVerifier is implemented by providers that accept a directly posted
// ID token (native apps, One Tap). An invalid token is an error, which matches
// [errors.ErrUnsupported] if the provider accepts none at all.
type IDTokenVerifier interface {
	VerifyIDToken(ctx context.Context, token, nonce string) error
}

// IDTokenProfiler is implemented by providers whose directly posted ID tokens
// carry the whole profile. The caller has verified the token. Other providers
// get such tokens through Profile, also those whose error matches
// [errors.ErrUnsupported].
type IDTokenProfiler interface {
	ProfileFromIDToken(ctx context.Context, token string) (*Profile, error)
}

// Validator is implemented by providers that can be misconfigured. Validate is
// called once, when the provider is registered.
type Validator interface {
	Validate() error
}

// HTTPClientUser is implemented by providers that send requests with the client
// of the server unless they were given one of their own. UseHTTPClient is called
// once, when the provider is registered.
type HTTPClientUser interface {
	UseHTTPClient(client *http.Client)
}

// Availability is implemented by providers that have to load their configuration
// first, such as a discovery document. One that is not available is treated as
// unknown.
type Availability interface {
	Available() bool
}

// EndSessionURLer is implemented by providers with RP-initiated logout. The URL
// may be nil if this one has none.
type EndSessionURLer interface {
	EndSessionURL(ctx context.Context, req EndSessionRequest) (*url.URL, error)
}

// Endpoints are the URLs of an identity provider.
type Endpoints struct {
	AuthorizationURL string
	TokenURL         string
	UserInfoURL      string
	// KeysURL is that of the JSON Web Key Set for ID tokens.
	KeysURL string
	// EndSessionURL is where a user signs out at the provider.
	EndSessionURL string
	// PushedAuthorizationURL receives authorization requests from the server, see
	// [Client.Push].
	PushedAuthorizationURL string
}

// Or returns e with its empty fields filled from fallback.
func (e Endpoints) Or(fallback Endpoints) Endpoints {
	return Endpoints{
		AuthorizationURL:       cmp.Or(e.AuthorizationURL, fallback.AuthorizationURL),
		TokenURL:               cmp.Or(e.TokenURL, fallback.TokenURL),
		UserInfoURL:            cmp.Or(e.UserInfoURL, fallback.UserInfoURL),
		KeysURL:                cmp.Or(e.KeysURL, fallback.KeysURL),
		EndSessionURL:          cmp.Or(e.EndSessionURL, fallback.EndSessionURL),
		PushedAuthorizationURL: cmp.Or(e.PushedAuthorizationURL, fallback.PushedAuthorizationURL),
	}
}

// AuthorizationRequest is one attempt to sign in, see [Provider.AuthorizationURL].
type AuthorizationRequest struct {
	State string
	// CodeVerifier is the PKCE secret. The URL gets its challenge.
	CodeVerifier string
	RedirectURI  string
	// Scopes are requested in addition to those of the provider.
	Scopes []string
	// Display and LoginHint are ignored by providers that do not support them.
	Display   string
	LoginHint string
	Nonce     string
	// Extra are further parameters. [ReservedAuthorizationParams] are ignored.
	Extra netx.Query
}

// CodeExchange trades an authorization code for tokens, see [Provider.Exchange].
type CodeExchange struct {
	Code string
	// CodeVerifier and RedirectURI are those of the authorization request.
	CodeVerifier string
	RedirectURI  string
	// DeviceID comes with the code from providers such as VK.
	DeviceID string
}

// EndSessionRequest asks a provider to end the session of a user there, see
// [EndSessionURLer].
type EndSessionRequest struct {
	IDToken               string
	PostLogoutRedirectURI string
	State                 string
}

// Tokens is a token endpoint response. Zero times mean "not reported".
type Tokens struct {
	TokenType             string
	AccessToken           string
	RefreshToken          string
	IDToken               string
	AccessTokenExpiresAt  time.Time
	RefreshTokenExpiresAt time.Time
	Scopes                []string
	Raw                   map[string]any
}

// ProfileHint carries data that arrives next to the tokens.
type ProfileHint struct {
	// Nonce is the value the ID token must carry, if any.
	Nonce string
	// Name and Email come from providers that only send them once, in the
	// callback form (Apple).
	FirstName, LastName, Email string
}

// Profile is the provider's user, mapped to Better Auth fields.
type Profile struct {
	// Subject identifies the account at the provider.
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Image         string
	// Extra holds additional user columns from MapProfile.
	Extra map[string]any
	// Raw is the unmapped provider response.
	Raw map[string]any
}

// Policy holds the provider options that core enforces.
type Policy struct {
	// Issuer is compared with the RFC 9207 iss callback parameter.
	Issuer string
	// CallbackPath overrides /callback/{id}.
	CallbackPath             string
	DisableSignUp            bool
	DisableImplicitSignUp    bool
	DisableIDTokenSignIn     bool
	RequireEmailVerification bool
	UpdateUserInfo           bool
	AllowIDPInitiated        bool
	RequireNonce             bool
	// RequireIssuedNonce accepts a directly posted ID token only with a nonce that
	// the server has issued for it. The nonce works once, so somebody who gets hold
	// of a token cannot use it again.
	RequireIssuedNonce bool
	// AccountFields computes additional account columns.
	AccountFields func(ctx context.Context, tokens *Tokens, profile *Profile) (map[string]any, error)
}
