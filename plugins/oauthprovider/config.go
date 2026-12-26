package oauthprovider

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// The scopes that mean something to the provider itself.
const (
	scopeOpenID  = "openid"
	scopeProfile = "profile"
	scopeEmail   = "email"
	scopeOffline = "offline_access"
)

// DefaultScopes returns the scopes of a provider that configures none.
func DefaultScopes() []string { return []string{scopeOpenID, scopeProfile, scopeEmail, scopeOffline} }

// Config configures the provider. LoginPage and ConsentPage are required.
type Config struct {
	// LoginPage is where users without a session are sent. The query it gets
	// has to be passed on as oauth_query when the user signs in, which the
	// JavaScript client does by itself.
	LoginPage string
	// ConsentPage asks the user to grant scopes and calls API.Consent.
	ConsentPage   string
	SignUp        SignUp
	SelectAccount SelectAccount
	PostLogin     PostLogin
	// AllowPrelogin lets pages show the client before the user has signed in,
	// see API.GetClientPrelogin.
	AllowPrelogin bool

	// Scopes are all that exist. Without "openid" the server is not an OpenID
	// provider. The default is DefaultScopes.
	Scopes []string
	// RequireOpenID refuses authorization requests without the scope "openid".
	RequireOpenID bool
	// Advertised changes what the discovery documents list.
	Advertised Advertised

	// AccessTokenClaims, IDTokenClaims and UserInfoClaims add claims. Names the
	// provider owns, such as iss and sub, are dropped with a warning. A nil value is
	// null in the token.
	AccessTokenClaims func(ctx context.Context, in ClaimsInput) (map[string]any, error)
	IDTokenClaims     func(ctx context.Context, in ClaimsInput) (map[string]any, error)
	UserInfoClaims    func(ctx context.Context, in UserInfoInput) (map[string]any, error)
	// ResponseFields adds members to the token response. It cannot replace the
	// standard ones.
	ResponseFields func(ctx context.Context, in Issuance) (map[string]any, error)
	// BeforeIssue refuses tokens with an error, which the client gets if it is one
	// of [Error]. It runs for every grant after everything has been checked and
	// before a device code or something like it is used up. An authorization code
	// is used up by then.
	BeforeIssue func(ctx context.Context, in Issuance) error
	// BeforeAuthorization decides about an authorization request that is valid,
	// each time the browser comes with it: before the user signs in, and again
	// after every page. With login true the user has to sign in again. An [Error]
	// goes to the client.
	BeforeAuthorization func(ctx context.Context, a AuthorizationAttempt) (login bool, err error)
	// AuthContext says how users have signed in. Without it ID tokens have the acr
	// "0".
	AuthContext AuthContextConfig
	// PairwiseSecret gives clients that ask for it an own identifier per user, so
	// that they cannot compare notes. It needs 32 characters and must not change.
	PairwiseSecret string
	// PairwiseAccessTokens puts the identifier for the client into JWT access
	// tokens as well. The user id is in them only encrypted. They still have the id of
	// the session in sid, which is the same for all clients the user signs in to.
	PairwiseAccessTokens bool

	// GrantTypes are authorization_code, client_credentials and refresh_token by
	// default. Extensions add theirs.
	GrantTypes []string
	// CheckRedirect replaces the comparison of redirect URIs. Accept only hosts
	// that you control: whoever receives the redirect receives the code.
	CheckRedirect func(ctx context.Context, c RedirectCheck) (bool, error)
	// AllowHTTPRedirect accepts http redirect URIs that are refused otherwise,
	// for private networks and web clients on localhost.
	AllowHTTPRedirect func(ctx context.Context, u *netx.URL) (bool, error)

	// TrustedClients are ids of clients that are kept in memory after their first
	// use. They cannot be changed through the API.
	TrustedClients []string
	// ClientOwner returns the reference that owns the clients a user creates,
	// such as the id of an organization. An empty one means the user.
	ClientOwner func(ctx context.Context, s *betterauth.SessionUser) (string, error)
	// AuthorizeClient decides who may manage clients. Without it every user may
	// manage their own.
	AuthorizeClient func(ctx context.Context, a ClientAction) (bool, error)
	Registration    Registration
	Assertions      Assertions
	// AllowKeyRotation lets clients replace their keys, see API.RotateKeys.
	AllowKeyRotation bool

	// Resources are created in the database at startup.
	Resources []ResourceConfig
	// Seed says what happens to resources that exist already.
	Seed SeedMode
	// AnyClientResource lets every client request every resource, instead of only
	// those it is linked to.
	AnyClientResource bool
	// CachedResources are identifiers of resources that are kept in memory until
	// this server changes them.
	CachedResources []string
	// AccessTokenFormat is that of access tokens for resources without their own
	// setting, FormatJWT by default. Tokens for no resource are always opaque.
	AccessTokenFormat TokenFormat
	// CheckResource replaces the rule that identifiers are absolute URIs.
	CheckResource func(ctx context.Context, identifier string) (bool, error)
	// AuthorizeResource decides who may manage resources. Without it every user
	// may, so set it before you expose those operations.
	AuthorizeResource func(ctx context.Context, a ResourceAction) (bool, error)

	Lifetimes Lifetimes
	// ReuseInterval is how long a refresh token that was already used gets the
	// same answer again, for clients that lost it. By default any reuse is
	// treated as theft and ends the grant, which is also what a negative value says.
	ReuseInterval time.Duration
	// RevocableJWTs lets clients revoke JWT access tokens, also by revoking the
	// refresh token of the same grant. This server then looks into the database
	// for every token it checks. An API that checks tokens by itself does not learn
	// about it.
	RevocableJWTs bool
	// DisableRevokeOnPasswordReset keeps the grants of a user whose password is
	// reset. Otherwise they end if EmailPassword.RevokeSessionsOnReset is set.
	DisableRevokeOnPasswordReset bool
	// OnTokenRevoked is told that a client has revoked a token, or used a code or
	// refresh token twice. Errors are logged.
	OnTokenRevoked func(ctx context.Context, t RevokedToken) error
	// OpaqueTokens issues only opaque access tokens and signs ID tokens with the
	// client secret. The provider then works without the jwt plugin.
	OpaqueTokens bool
	DPoP         DPoP
	// PushedRequests configures pushed authorization requests (RFC 9126).
	PushedRequests PushedRequests
	// ResolveRequestURI returns the parameters behind a request_uri that does not
	// come from PushedRequests, or nil if there are none.
	ResolveRequestURI func(ctx context.Context, u RequestURI) (netx.Query, error)

	// ClientSecretStorage is the form in which client secrets are stored. The
	// default is secret.Hashed or, with OpaqueTokens, whose ID tokens are signed
	// with the secret, secret.Encrypted.
	ClientSecretStorage secret.Storage
	// HashToken replaces the SHA-256 hash of stored codes and tokens. It must be
	// a one-way function without a random salt.
	HashToken func(ctx context.Context, t Token) (string, error)
	// Prefix marks credentials, so that secret scanners recognize them.
	Prefix Prefix
	// GenerateClientID and the others replace the random values, which have 32
	// letters.
	GenerateClientID     func(ctx context.Context) (string, error)
	GenerateClientSecret func(ctx context.Context) (string, error)
	GenerateAccessToken  func(ctx context.Context) (string, error)
	GenerateRefreshToken func(ctx context.Context) (string, error)
	// RefreshFormat changes the form refresh tokens have outside.
	RefreshFormat *RefreshFormat

	RateLimits RateLimits
	Extensions []*Extension
	// Tables renames the tables and their columns or adds some.
	Tables Tables
}

// Tables has options for each table of the provider.
type Tables struct {
	Client          db.TableOptions // oauthClient
	Resource        db.TableOptions // oauthResource
	ClientResource  db.TableOptions // oauthClientResource
	RefreshToken    db.TableOptions // oauthRefreshToken
	AccessToken     db.TableOptions // oauthAccessToken
	Consent         db.TableOptions // oauthConsent
	ClientAssertion db.TableOptions // oauthClientAssertion
}

// Interaction describes an authorization request of a signed-in user.
type Interaction struct {
	User    *betterauth.User
	Session *betterauth.Session
	Scopes  []string
	// Query is a copy of the request, with the parameters the client has added.
	Query netx.Query
	// Continued is true when the user returns from the page. The browser can
	// claim that at any time, so check the state of the session.
	Continued bool
	// Consent is set for PostLogin.Reference when the user accepts.
	Consent *ConsentChoice
}

// ConsentChoice is what the user has chosen on the consent page.
type ConsentChoice struct {
	// ReferenceID is the reference_id of the page, or "". Check that the user may
	// consent for it.
	ReferenceID string
}

// AuthorizationAttempt is a valid authorization request that a browser has come
// with.
type AuthorizationAttempt struct {
	// Query is a copy of the parameters, without credentials and request_uri.
	Query  netx.Query
	Client *Client
	// Session is nil before the user has signed in.
	Session *betterauth.SessionUser
	// Pushed is true for a request that was pushed to this server.
	Pushed bool
}

// AuthContextConfig says how strong a sign-in was, for the claims acr and amr of
// ID tokens (OpenID Connect Core §2).
type AuthContextConfig struct {
	// Supported are the values of acr that Resolve may return. The discovery
	// documents list them.
	Supported []string
	// Resolve judges a session when the user approves a request. It needs
	// Supported.
	Resolve func(ctx context.Context, in AuthContextInput) (AuthContext, error)
}

// AuthContextInput is a session to judge.
type AuthContextInput struct {
	User    *betterauth.User
	Session *betterauth.Session
	Client  *Client
	Scopes  []string
	// Requested are the acr values the client prefers, the best one first.
	Requested []string
	// AMR is what the caller of [Plugin.IssueCode] says.
	AMR []string
}

// AuthContext describes a sign-in.
type AuthContext struct {
	// ACR is the authentication context class, "0" by default.
	ACR string
	// AMR are the methods, such as "pwd" and "otp" (RFC 8176).
	AMR []string
}

// PushedRequests lets clients send authorization requests directly to the server,
// so that the browser carries only a reference.
type PushedRequests struct {
	Enabled bool
	// Required refuses all other requests. A client can ask for that itself.
	Required bool
	// ExpiresIn is how long the browser may take to come with the reference. It must
	// be below ten minutes. The default is one minute.
	ExpiresIn time.Duration
}

// RevokedToken is a token or grant that has just been revoked.
type RevokedToken struct {
	// Kind is KindAccessToken for a single token. With KindRefreshToken and KindCode
	// the whole grant has ended.
	Kind TokenKind
	// Reused is true for a code or refresh token that was used twice, and false if
	// the client has asked for the revocation.
	Reused   bool
	ClientID string
	UserID   string // for a refresh token
	// GrantID is empty for an access token, and for refresh tokens of older
	// versions.
	GrantID string
	// TokenID is the jti of a JWT access token.
	TokenID string
	// ExpiresAt is when the last of the revoked access tokens has expired.
	ExpiresAt time.Time
}

// SignUp configures prompt=create.
type SignUp struct {
	// Page defaults to LoginPage. It calls API.Continue with Created.
	Page string
	// Next returns the page on which the user still has to complete the
	// registration, or "".
	Next func(ctx context.Context, i Interaction) (page string, err error)
}

// SelectAccount configures prompt=select_account.
type SelectAccount struct {
	// Page calls API.Continue with Selected. Without it the prompt is refused.
	Page string
	// Needed reports whether the user has to choose an account although the
	// client did not ask for it.
	Needed func(ctx context.Context, i Interaction) (bool, error)
}

// PostLogin is a step between login and consent, such as the choice of an
// organization.
type PostLogin struct {
	// Page calls API.Continue with PostLogin.
	Page string
	// Needed reports whether the user has to go there. It is required with Page.
	Needed func(ctx context.Context, i Interaction) (bool, error)
	// Reference returns what the consent is for, such as an organization. It also
	// ends up in the tokens' ReferenceID.
	Reference func(ctx context.Context, i Interaction) (string, error)
}

func (p *PostLogin) enabled() bool { return p.Needed != nil }

// Advertised overrides parts of the discovery documents. It does not change what
// the server accepts.
type Advertised struct {
	Scopes []string
	Claims []string
	// AuthMethods are the token_endpoint_auth_methods_supported. By default
	// "none" is listed if anybody can register or an extension finds clients.
	AuthMethods []string
}

// RedirectCheck is the input of Config.CheckRedirect.
type RedirectCheck struct {
	URI        string
	Registered []string
	// Matches is the result of the usual comparison.
	Matches bool
}

// RequestURI is a request_uri parameter and the client that has sent it.
type RequestURI struct {
	URI      string
	ClientID string
}

// Action is something a user wants to do with a client or a resource.
type Action string

// The actions of users.
const (
	ActionCreate Action = "create"
	ActionRead   Action = "read"
	ActionUpdate Action = "update"
	ActionDelete Action = "delete"
	ActionList   Action = "list"
	// ActionRotate replaces the secret of a client, and ActionConfigureScopes
	// chooses its scopes for the client_credentials grant.
	ActionRotate          Action = "rotate"
	ActionConfigureScopes Action = "configure-client-credentials-scopes"
	// ActionLink and ActionUnlink change which clients may request a resource.
	ActionLink   Action = "link"
	ActionUnlink Action = "unlink"
)

// ClientAction is something a user wants to do with a client.
type ClientAction struct {
	User    *betterauth.User
	Session *betterauth.Session
	Action  Action
	// ClientID is that of the request. The client may not exist or belong to
	// somebody else. It is empty for actions without a client.
	ClientID string
}

// ResourceAction is something a user wants to do with a resource.
type ResourceAction struct {
	User       *betterauth.User
	Session    *betterauth.Session
	Action     Action
	Identifier string
}

// Registration configures dynamic client registration (RFC 7591).
type Registration struct {
	// Enabled opens POST /oauth2/register for signed-in users.
	Enabled bool
	// Anonymous opens it for everybody.
	Anonymous bool
	// VerifyToken opens it for holders of an initial access token. It returns nil
	// for a token that is not valid. Compare tokens in constant time.
	VerifyToken func(ctx context.Context, t InitialToken) (*InitialGrant, error)

	// Scopes are those of registered clients, Config.Scopes by default.
	// AdditionalScopes may be requested on top.
	Scopes           []string
	AdditionalScopes []string
	// Resources are linked to every new client, also one that is not registered
	// dynamically. AdditionalResources may be requested on top.
	Resources           []string
	AdditionalResources []string

	// OptionalPKCE does not require PKCE of registered clients with a secret.
	OptionalPKCE bool
	// ApplicationType applies to clients that do not state theirs. The default is
	// ApplicationWeb.
	ApplicationType ApplicationType
	// SecretExpiresIn is the lifetime of a client's secret. By default it is
	// unlimited.
	SecretExpiresIn time.Duration
	// AllowEndSession lets a client sign users out, as Client.EnableEndSession says.
	// It is asked once, when the client is created by somebody who is no
	// administrator. By default no such client may.
	AllowEndSession func(ctx context.Context, c NewClient) (bool, error)
}

// NewClient is a client that is about to be created.
type NewClient struct {
	Source ClientSource
	// Document is what the client says about itself, valid and with the defaults filled
	// in. The post-logout redirect URIs then must be on origins of the client.
	Document *ClientDocument
}

// ClientSource says how a client comes to the server.
type ClientSource string

const (
	SourceRegistration ClientSource = "dynamic"                // API.Register
	SourceDocument     ClientSource = "clientMetadataDocument" // Plugin.RegisterDiscovered
	SourceUser         ClientSource = "createOAuthClient"      // API.CreateClient
)

// ApplicationType decides which redirect URIs a client may have.
type ApplicationType string

const (
	ApplicationWeb    ApplicationType = "web"
	ApplicationNative ApplicationType = "native"
	// ApplicationInferred judges by the redirect URIs. It is a value for
	// Registration only.
	ApplicationInferred ApplicationType = "infer"
)

// InitialToken is an initial access token with the registration it is for.
type InitialToken struct {
	Token string
	// Metadata is what the client claims about itself.
	Metadata *RegisterInput
}

// InitialGrant allows a registration.
type InitialGrant struct {
	// ReferenceID owns the client. It may be empty.
	ReferenceID string
	// MachineScopes are Client.MachineScopes of the new client, which has to register
	// the grant type client_credentials.
	MachineScopes []string
}

// Assertions configures private_key_jwt.
type Assertions struct {
	MaxLifetime time.Duration // default 5 minutes
	// Leeway accepts clocks that are off, by at most one minute.
	Leeway time.Duration
	// AcceptEndpoint accepts assertions that are made for the URL of an endpoint,
	// and not only those for the issuer alone. Use it only until your clients have
	// changed: with it, another server can get an assertion that works here.
	AcceptEndpoint bool
}

// ResourceConfig is a resource to create at startup. Zero values follow the
// configuration.
type ResourceConfig struct {
	// Identifier is an absolute URI.
	Identifier            string
	Name                  string // defaults to Identifier
	AccessTokenExpiresIn  time.Duration
	RefreshTokenExpiresIn time.Duration
	// Algorithm and KeyID choose the key that signs access tokens. The jwt plugin
	// creates keys for its own algorithm and those in its Keys.Additional.
	Algorithm jose.Algorithm
	KeyID     string
	// AccessTokenFormat overrides Config.AccessTokenFormat.
	AccessTokenFormat TokenFormat
	// AllowedScopes limits the scopes of tokens. nil allows all, and an empty list is
	// an error, since it would do the same.
	AllowedScopes []string
	Claims        map[string]any
	DPoPRequired  bool
	Disabled      bool
	Metadata      map[string]any
}

// SeedMode says how Config.Resources affects resources in the database.
type SeedMode uint8

const (
	// SeedMissing only adds resources, so that changes made at run time stay.
	SeedMissing SeedMode = iota
	// SeedMerge also writes the fields that are set in the configuration.
	SeedMerge
	// SeedOverwrite makes the configuration the only truth.
	SeedOverwrite
)

// Lifetimes are the default lifetimes of codes and tokens.
type Lifetimes struct {
	AccessToken time.Duration // default 1 hour
	// ForGrant replaces AccessToken. It decides for each token of a user, and may
	// return at most MaxAccessToken.
	ForGrant       func(ctx context.Context, in LifetimeInput) (time.Duration, error)
	MaxAccessToken time.Duration // default 1 hour
	MachineToken   time.Duration // without a user, default 1 hour
	IDToken        time.Duration // default 10 hours
	RefreshToken   time.Duration // default 30 days, from each use
	Code           time.Duration // default 10 minutes
	// SignedQuery is how long a user may stay on a page such as the login.
	SignedQuery time.Duration // default Code
	// Scopes shortens access tokens that have certain scopes.
	Scopes map[string]time.Duration
}

// LifetimeInput describes an access token that is about to be issued.
type LifetimeInput struct {
	GrantType string
	Client    *Client
	User      *betterauth.User
	Scopes    []string
}

// DPoP configures the proofs of RFC 9449. Whether a proof is needed depends on
// client and resource.
type DPoP struct {
	MaxAge     time.Duration    // default 5 minutes
	Algorithms []jose.Algorithm // default oauth.DPoPAlgorithms
	Nonce      DPoPNonce
}

// DPoPNonce configures nonces of this server in proofs (RFC 9449 §8), so that no
// proof can be made in advance.
type DPoPNonce struct {
	// Required refuses proofs without one. The client gets it with the refusal.
	Required  bool
	ExpiresIn time.Duration // default 5 minutes
}

// TokenKind says what a stored hash belongs to.
type TokenKind string

// The kinds of tokens the provider stores.
const (
	KindAccessToken  TokenKind = "access_token"
	KindRefreshToken TokenKind = "refresh_token"
	KindCode         TokenKind = "authorization_code"
	KindRequestURI   TokenKind = "request_uri"
	// KindAuthRequestID is the auth_req_id of package ciba.
	KindAuthRequestID TokenKind = "auth_req_id"
)

// Token is a code or token as it is issued, to be hashed.
type Token struct {
	Kind  TokenKind
	Value string
}

// Prefix holds prefixes of credentials. They are not stored, so set them before
// the first ones are issued.
type Prefix struct {
	AccessToken  string // opaque ones
	RefreshToken string
	ClientSecret string
}

// SessionToken is a refresh token and the id of its session, if it has one.
type SessionToken struct {
	Token     string
	SessionID string
}

// RefreshFormat converts between stored refresh tokens and those clients see,
// for example to encrypt them. The prefix is handled by the provider.
type RefreshFormat struct {
	Encode func(ctx context.Context, t SessionToken) (string, error)
	// Decode returns an error that matches ErrForeignToken for a value that is no
	// refresh token, since introspection also tries access tokens. Other errors
	// are failures.
	Decode func(ctx context.Context, encoded string) (string, error)
}

// ErrForeignToken is returned by RefreshFormat.Decode for values that Encode has
// not made. Errors of package jose for malformed or forged tokens count, too.
var ErrForeignToken = errors.New("oauthprovider: not a refresh token of this server")

// RateLimits are the limits per client address. The zero value of each has a
// default for one minute; a negative Max leaves only the limit of the server.
type RateLimits struct {
	Token      betterauth.RateLimitRule // 20
	Authorize  betterauth.RateLimitRule // 30
	Push       betterauth.RateLimitRule // 20
	Introspect betterauth.RateLimitRule // 100
	Revoke     betterauth.RateLimitRule // 30
	Register   betterauth.RateLimitRule // 5
	RotateKeys betterauth.RateLimitRule // 5
	UserInfo   betterauth.RateLimitRule // 60
}

const (
	maxLeeway = time.Minute
	// longestMaximum is a sanity check: revocations are remembered for this long.
	longestMaximum = 10 * 365 * 24 * time.Hour
)

func (c *Config) applyDefaults() {
	if c.Scopes == nil {
		c.Scopes = DefaultScopes()
	}
	c.Scopes = unique(slices.DeleteFunc(slices.Clone(c.Scopes), func(s string) bool { return s == "" }))
	if c.GrantTypes == nil {
		c.GrantTypes = []string{oauth.GrantAuthorizationCode, oauth.GrantClientCredentials, oauth.GrantRefreshToken}
	}
	if c.ClientSecretStorage == nil {
		c.ClientSecretStorage = secret.Hashed
		if c.OpaqueTokens {
			c.ClientSecretStorage = secret.Encrypted
		}
	}
	l := &c.Lifetimes
	l.AccessToken = cmp.Or(l.AccessToken, time.Hour)
	l.MachineToken = cmp.Or(l.MachineToken, time.Hour)
	l.IDToken = cmp.Or(l.IDToken, 10*time.Hour)
	l.RefreshToken = cmp.Or(l.RefreshToken, 30*24*time.Hour)
	l.Code = cmp.Or(l.Code, 10*time.Minute)
	l.SignedQuery = cmp.Or(l.SignedQuery, l.Code)
	c.ReuseInterval = max(c.ReuseInterval, 0)
	c.Assertions.MaxLifetime = cmp.Or(c.Assertions.MaxLifetime, 5*time.Minute)
	c.Assertions.Leeway = min(max(c.Assertions.Leeway, 0), maxLeeway)
	c.Registration.ApplicationType = cmp.Or(c.Registration.ApplicationType, ApplicationWeb)
	l.MaxAccessToken = cmp.Or(l.MaxAccessToken, time.Hour)
	c.PushedRequests.ExpiresIn = cmp.Or(c.PushedRequests.ExpiresIn, time.Minute)
	c.DPoP.Nonce.ExpiresIn = cmp.Or(c.DPoP.Nonce.ExpiresIn, oauth.DefaultDPoPNonceLifetime)
	c.AccessTokenFormat = cmp.Or(c.AccessTokenFormat, FormatJWT)
}

// check finds settings that cannot work.
func (c *Config) check() error {
	if c.LoginPage == "" || c.ConsentPage == "" {
		return errors.New("LoginPage and ConsentPage are required")
	}
	if c.PostLogin.Needed != nil && c.PostLogin.Page == "" {
		return errors.New("PostLogin.Needed needs PostLogin.Page")
	}
	for _, s := range slices.Concat(c.Registration.Scopes, c.Registration.AdditionalScopes) {
		if !slices.Contains(c.Scopes, s) {
			return fmt.Errorf("Registration: scope %q is not in Scopes", s)
		}
	}
	for _, s := range c.Advertised.Scopes {
		if !slices.Contains(c.Scopes, s) {
			return fmt.Errorf("Advertised: scope %q is not in Scopes", s)
		}
	}
	if c.RequireOpenID && !slices.Contains(c.Scopes, scopeOpenID) {
		return errors.New(`RequireOpenID needs "openid" in Scopes`)
	}
	for _, r := range c.Resources {
		if r.AllowedScopes != nil && len(r.AllowedScopes) == 0 {
			return fmt.Errorf("Resources: AllowedScopes of %s must not be empty: nil allows all scopes, and Disabled issues no tokens", r.Identifier)
		}
	}
	for _, id := range slices.Concat(c.Registration.Resources, c.Registration.AdditionalResources) {
		if !slices.ContainsFunc(c.Resources, func(r ResourceConfig) bool { return r.Identifier == id }) {
			return fmt.Errorf("Registration: resource %q is not in Resources", id)
		}
	}
	switch c.Registration.ApplicationType {
	case ApplicationWeb, ApplicationNative, ApplicationInferred:
	default:
		return fmt.Errorf("Registration.ApplicationType %q must be web, native or infer", c.Registration.ApplicationType)
	}
	if methods := c.Advertised.AuthMethods; methods != nil {
		if len(methods) == 0 {
			return errors.New("Advertised.AuthMethods must not be empty; leave it out to derive the list")
		}
		if len(unique(methods)) != len(methods) {
			return errors.New("Advertised.AuthMethods lists a method more than once")
		}
	}
	if s := c.PairwiseSecret; s != "" && len(s) < 32 {
		return errors.New("PairwiseSecret needs at least 32 characters")
	}
	switch l := &c.Lifetimes; {
	case c.PairwiseAccessTokens && c.PairwiseSecret == "":
		return errors.New("PairwiseAccessTokens needs PairwiseSecret")
	case c.AccessTokenFormat != FormatJWT && c.AccessTokenFormat != FormatOpaque:
		return fmt.Errorf("AccessTokenFormat %q must be jwt or opaque", c.AccessTokenFormat)
	case l.MaxAccessToken < time.Second || l.MaxAccessToken > longestMaximum:
		return fmt.Errorf("Lifetimes.MaxAccessToken %v must be between a second and ten years", l.MaxAccessToken)
	case c.DPoP.Nonce.ExpiresIn < time.Second:
		return fmt.Errorf("DPoP.Nonce.ExpiresIn %v must be at least a second", c.DPoP.Nonce.ExpiresIn)
	}
	if slices.Contains(c.GrantTypes, oauth.GrantRefreshToken) && !slices.Contains(c.GrantTypes, oauth.GrantAuthorizationCode) {
		return errors.New("GrantTypes: refresh_token needs authorization_code")
	}
	switch s := c.ClientSecretStorage; {
	case c.OpaqueTokens && secret.Searchable(s) && !secret.Reversible(s):
		return errors.New("ClientSecretStorage must not hash with OpaqueTokens, since the secrets sign ID tokens")
	case !c.OpaqueTokens && secret.Reversible(s) && !secret.Searchable(s):
		return errors.New("ClientSecretStorage may only encrypt with OpaqueTokens; hash the secrets instead")
	}
	if f := c.RefreshFormat; f != nil && (f.Encode == nil || f.Decode == nil) {
		return errors.New("RefreshFormat needs Encode and Decode")
	}
	return errors.Join(c.AuthContext.check(), c.PushedRequests.check())
}

// registrationScopes are the scopes of dynamically registered clients.
func (c *Config) registrationScopes() []string {
	base := c.Registration.Scopes
	if base == nil {
		base = c.Scopes
	}
	return unique(slices.Concat(base, c.Registration.AdditionalScopes))
}
