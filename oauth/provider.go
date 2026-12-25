// Package oauth is the OAuth 2.0 and OpenID Connect client used for social
// sign-in, generic OAuth and SSO.
package oauth

import (
	"context"
	"net/url"
	"time"
)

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
	// Profile loads the user the tokens belong to.
	Profile(ctx context.Context, tokens *Tokens, hint ProfileHint) (*Profile, error)
	// Policy returns the sign-up and account rules configured for the provider.
	Policy() Policy
}

// Refresher is implemented by providers that issue refresh tokens.
type Refresher interface {
	Refresh(ctx context.Context, refreshToken string) (*Tokens, error)
}

// Revoker is implemented by providers that can revoke tokens.
type Revoker interface {
	Revoke(ctx context.Context, token string) error
}

// IDTokenVerifier is implemented by providers that accept a directly posted
// ID token (native apps, One Tap). An invalid token is an error.
type IDTokenVerifier interface {
	VerifyIDToken(ctx context.Context, token, nonce string) error
}

// EndSessionURLer is implemented by providers with RP-initiated logout.
type EndSessionURLer interface {
	EndSessionURL(ctx context.Context, req EndSessionRequest) (*url.URL, error)
}

type AuthorizationRequest struct {
	State        string
	CodeVerifier string
	RedirectURI  string
	Scopes       []string
	Display      string
	LoginHint    string
	Nonce        string
	Extra        url.Values
}

type CodeExchange struct {
	Code         string
	CodeVerifier string
	RedirectURI  string
	DeviceID     string
}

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
	CallbackPath           string
	DisableSignUp          bool
	DisableImplicitSignUp  bool
	DisableIDTokenSignIn   bool
	RequireEmailVerified   bool
	UpdateUserInfoOnSignIn bool
	AllowIDPInitiated      bool
	RequireNonce           bool
	// AccountFields computes additional account columns.
	AccountFields func(ctx context.Context, tokens *Tokens, profile *Profile) (map[string]any, error)
}
