package betterauth

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures a server. The zero value of every field is the default;
// docs/configuration.md lists the names the TypeScript options have here.
type Config struct {
	// AppName is shown to users, for example in authenticator apps. The
	// default is "Better Auth".
	AppName string

	// BaseURL is the public URL, such as "https://example.com". It defaults to
	// the environment variable BETTER_AUTH_URL. See DynamicBaseURL for servers
	// with several names.
	BaseURL string
	// DynamicBaseURL derives the URL from each request instead.
	DynamicBaseURL *DynamicBaseURL
	// BasePath is where the endpoints are mounted, "/api/auth" by default.
	BasePath string

	// Secret signs and encrypts. It defaults to BETTER_AUTH_SECRET, then
	// AUTH_SECRET.
	Secret string
	// Secrets are rotating secrets, the current one first. Secret then only
	// opens older data. The default is BETTER_AUTH_SECRETS.
	Secrets []secret.Version

	// Database stores users, sessions, accounts and plugin data. Without one
	// the server is stateless: sessions live in encrypted cookies.
	Database db.Opener
	// SecondaryStorage holds sessions, verifications and rate limits outside
	// the database.
	SecondaryStorage db.KV

	EmailPassword     EmailPassword
	EmailVerification EmailVerification
	// Social are the external identity providers users can sign in with.
	Social []oauth.Provider

	User         UserConfig
	Session      SessionConfig
	Account      AccountConfig
	Verification VerificationConfig

	// TrustedOrigins may call the server and be redirected to, besides its own
	// origin. "https://*.example.com" matches subdomains and "myapp://" a
	// custom scheme. BETTER_AUTH_TRUSTED_ORIGINS adds a comma-separated list.
	TrustedOrigins []string
	// TrustedOriginsFunc adds origins per request. The request is nil during
	// New and for calls from Go without one.
	TrustedOriginsFunc func(ctx context.Context, r *http.Request) ([]string, error)

	RateLimit RateLimit
	Plugins   []Plugin

	// Hooks run around every endpoint, before those of plugins.
	Hooks EndpointHooks
	// DatabaseHooks run around writes to the core tables, after those of
	// plugins.
	DatabaseHooks DatabaseHooks

	// DisabledPaths answer 404, for example "/sign-up/email". They stay
	// callable from Go.
	DisabledPaths []string
	OnError       ErrorConfig
	Advanced      Advanced

	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Trace observes requests, hooks and statements, for example to create
	// OpenTelemetry spans.
	Trace TraceFunc
	// HTTPClient sends all outgoing requests that have no client of their own.
	HTTPClient *http.Client
}

// DynamicBaseURL is the base URL of a server that is reached under several
// hosts, such as preview deployments.
type DynamicBaseURL struct {
	// AllowedHosts are hosts with an optional port and wildcards. It must not
	// be empty.
	AllowedHosts []string
	// Protocol is "http", "https" or, by default, that of the request.
	Protocol string
	// Fallback is used for requests from other hosts, which fail without it.
	Fallback string
}

// EmailPassword configures sign-in with a password.
type EmailPassword struct {
	Enabled       bool
	DisableSignUp bool
	// RequireEmailVerification refuses sign-in until the address is verified.
	RequireEmailVerification bool
	// DisableAutoSignIn does not sign users in when they sign up.
	DisableAutoSignIn bool
	MinPasswordLength int // default 8
	MaxPasswordLength int // default 128

	// SendResetPassword enables password resets.
	SendResetPassword   func(ctx context.Context, m ResetPasswordMail) error
	ResetTokenExpiresIn time.Duration // default 1 hour
	OnPasswordReset     func(ctx context.Context, u *User) error
	// RevokeSessionsOnReset signs the user out everywhere after a reset.
	RevokeSessionsOnReset bool

	// OnExistingUserSignUp is called when somebody signs up with the address of
	// an existing user while the response does not reveal that.
	OnExistingUserSignUp func(ctx context.Context, u *User) error
	// SyntheticUser builds the response for such a sign-up. Set it when
	// plugins or database hooks add fields to real responses, so that both
	// look the same.
	SyntheticUser func(u User) (User, error)

	// Hasher replaces the default scrypt hashing.
	Hasher PasswordHasher
}

// PasswordHasher hashes passwords. *secret.Hasher is the default.
type PasswordHasher interface {
	Hash(ctx context.Context, password string) (string, error)
	Verify(ctx context.Context, hash, password string) (bool, error)
}

// ResetPasswordMail is a request to mail a password reset link.
type ResetPasswordMail struct {
	User  *User
	URL   string
	Token string
}

// EmailVerification configures how addresses are verified.
type EmailVerification struct {
	// Send enables verification mails.
	Send func(ctx context.Context, m VerificationMail) error
	// SendOnSignUp sends one after sign-up. By default that happens if
	// EmailPassword.RequireEmailVerification is set; NoSendOnSignUp prevents it.
	SendOnSignUp   bool
	NoSendOnSignUp bool
	// SendOnSignIn sends one when sign-in fails because of a missing
	// verification.
	SendOnSignIn bool
	// AutoSignIn signs the user in when they open the link.
	AutoSignIn bool
	ExpiresIn  time.Duration // default 1 hour

	BeforeVerify func(ctx context.Context, u *User) error
	AfterVerify  func(ctx context.Context, u *User) error
}

// VerificationMail is a request to mail a verification link.
type VerificationMail struct {
	User  *User
	URL   string
	Token string
}

// UserConfig configures the user table and what users may do themselves.
type UserConfig struct {
	Table db.TableOptions

	ChangeEmail ChangeEmail
	DeleteUser  DeleteUser

	// Validate decides whether a user may be created, linked or signed in. Return
	// a *Rejection to refuse. u may lack fields the provider did not send.
	Validate func(ctx context.Context, u *User, src ProvisioningSource) error
}

// Rejection is returned by UserConfig.Validate to refuse a user. Reason is a
// machine-readable code that is shown to the client.
type Rejection struct {
	Reason      string
	Description string
}

func (r *Rejection) Error() string { return "user rejected: " + r.Reason }

// ProvisioningSource says how a user came to the server.
type ProvisioningSource struct {
	// Action is "create-user", "link-account" or "sign-in".
	Action string
	// Method is "oauth", "sso-oidc", "sso-saml", "email-password",
	// "magic-link", "email-otp", "anonymous", "siwe", "phone-number", "admin"
	// or a plugin's own.
	Method string
	// ProviderID and Profile are set for external identities. Profile is the
	// provider's raw data.
	ProviderID string
	Profile    map[string]any
}

// ChangeEmail lets users change their address.
type ChangeEmail struct {
	Enabled bool
	// SendConfirmation asks for approval at the current address first.
	SendConfirmation func(ctx context.Context, m ChangeEmailMail) error
	// UpdateWithoutVerification changes an unverified address right away.
	UpdateWithoutVerification bool
}

// ChangeEmailMail is a request to mail a confirmation to the current address.
type ChangeEmailMail struct {
	User     *User
	NewEmail string
	URL      string
	Token    string
}

// DeleteUser lets users delete themselves.
type DeleteUser struct {
	Enabled bool
	// SendVerification requires a mailed confirmation.
	SendVerification func(ctx context.Context, m DeleteUserMail) error
	TokenExpiresIn   time.Duration // default 24 hours
	// BeforeDelete may return an error to keep the user.
	BeforeDelete func(ctx context.Context, u *User) error
	AfterDelete  func(ctx context.Context, u *User) error
}

// DeleteUserMail is a request to mail a deletion link.
type DeleteUserMail struct {
	User  *User
	URL   string
	Token string
}

// SessionConfig configures sessions.
type SessionConfig struct {
	Table db.TableOptions

	ExpiresIn time.Duration // default 7 days
	// UpdateAge is how old a session must be to be extended on use. The
	// default is 1 day; use AlwaysUpdate to extend it every time.
	UpdateAge    time.Duration
	AlwaysUpdate bool
	// DisableRefresh never extends sessions.
	DisableRefresh bool
	// DeferRefresh keeps GET /get-session free of writes and reports
	// needsRefresh instead. The client then sends a POST.
	DeferRefresh bool
	// FreshAge is how long after sign-in sensitive operations are allowed. The
	// default is 1 day; NoFreshAge turns the check off.
	FreshAge   time.Duration
	NoFreshAge bool

	// StoreInDatabase also writes sessions to the database when
	// SecondaryStorage is set, and PreserveInDatabase keeps them there after
	// they are revoked.
	StoreInDatabase    bool
	PreserveInDatabase bool

	CookieCache CookieCache
}

// CookieCache keeps a copy of the session in a cookie, so that most requests
// need no database query. A revoked session stays usable until MaxAge.
type CookieCache struct {
	Enabled bool
	MaxAge  time.Duration // default 5 minutes
	// Strategy is CacheCompact, CacheJWT or CacheJWE. The default is
	// CacheCompact, or CacheJWE for a stateless server.
	Strategy CacheStrategy
	// Refresh renews the cookie without a database. RefreshAge is the
	// remaining lifetime at which it does; the default is a fifth of MaxAge.
	// It only applies to stateless servers and is on for them unless NoRefresh
	// is set, which ends sessions MaxAge after the last sign-in or change.
	Refresh    bool
	NoRefresh  bool
	RefreshAge time.Duration
	// Version invalidates all cached sessions when it changes. VersionFunc
	// computes it per session.
	Version     string
	VersionFunc func(ctx context.Context, s *SessionUser) (string, error)
}

// CacheStrategy is the format of a cached session.
type CacheStrategy uint8

const (
	// CacheCompact is signed base64url JSON, the smallest format.
	CacheCompact CacheStrategy = iota + 1
	// CacheJWT is a signed JWT that other services can read.
	CacheJWT
	// CacheJWE is an encrypted JWT.
	CacheJWE
)

// AccountConfig configures linked accounts.
type AccountConfig struct {
	Table db.TableOptions

	// KeepOnSignIn does not update stored tokens when a user signs in again.
	KeepOnSignIn bool
	Linking      AccountLinking
	// EncryptTokens encrypts OAuth tokens in the database.
	EncryptTokens bool
	// StoreStateInCookie keeps OAuth state in an encrypted cookie instead of
	// the verification table. Stateless servers always do.
	StoreStateInCookie bool
	// SkipStateCookieCheck turns off a CSRF protection of the OAuth flow. It is
	// meant for setups in which the callback reaches another domain.
	SkipStateCookieCheck bool
	// StoreInCookie keeps the account of the current session in a cookie. It
	// is always on without a database.
	StoreInCookie bool
}

// AccountLinking configures how a sign-in with a new provider finds an existing
// user.
type AccountLinking struct {
	Disabled bool
	// DisableImplicit links only on request of a signed-in user.
	DisableImplicit bool
	// AllowUnverifiedLocalEmail links to a user whose own address is not
	// verified. That allows whoever registered the address first to keep
	// access to the account.
	AllowUnverifiedLocalEmail bool
	// TrustedProviders may link even if they do not confirm the address.
	TrustedProviders     []string
	TrustedProvidersFunc func(ctx context.Context, r *http.Request) ([]string, error)
	// AllowDifferentEmails links accounts with another address on request.
	AllowDifferentEmails bool
	// AllowUnlinkingAll lets users remove their last account.
	AllowUnlinkingAll bool
	// UpdateUserInfo copies name and image from a newly linked account.
	UpdateUserInfo bool
}

// VerificationConfig configures stored verification values.
type VerificationConfig struct {
	Table db.TableOptions

	// DisableCleanup keeps expired values.
	DisableCleanup bool
	// Identifiers decides how identifiers are stored, by their prefix, such as
	// "reset-password". The key "" is the default for all others.
	Identifiers map[string]IdentifierStorage
	// StoreInDatabase also writes them to the database when SecondaryStorage
	// is set.
	StoreInDatabase bool
}

// IdentifierStorage is how a verification identifier is stored. The zero value
// stores it as is.
type IdentifierStorage struct {
	// Hashed stores the SHA-256 hash.
	Hashed bool
	// Hash is a custom one-way function.
	Hash func(identifier string) (string, error)
}

// RateLimit configures request limits per client and path.
type RateLimit struct {
	// Mode is RateLimitAuto by default.
	Mode   RateLimitMode
	Window time.Duration // default 10 seconds
	Max    int           // default 100
	// Rules override the limits of paths, which may contain the wildcards of
	// netx.Glob, as in "/sign-in/*". The path of a request takes precedence over
	// a wildcard and a longer pattern over a shorter one.
	Rules   map[string]RateLimitRule
	Storage RateLimitStorage
	Table   db.TableOptions
	// Limiter replaces the built-in storage.
	Limiter Limiter
}

// RateLimitMode turns rate limiting on or off.
type RateLimitMode uint8

const (
	// RateLimitAuto enables it unless Advanced.Development is set.
	RateLimitAuto RateLimitMode = iota
	RateLimitOn
	RateLimitOff
)

// RateLimitStorage is where counters live.
type RateLimitStorage uint8

const (
	// RateLimitDefault uses SecondaryStorage if there is one, else memory.
	RateLimitDefault RateLimitStorage = iota
	RateLimitMemory
	RateLimitDatabase
	RateLimitSecondary
)

// RateLimitRule is the limit of one path. Zero values of a rule in
// RateLimit.Rules keep the limit that would apply without it.
type RateLimitRule struct {
	Window time.Duration
	Max    int
	// Disabled exempts the path.
	Disabled bool
	// Func decides per request, starting from the rule that would apply.
	Func func(ctx context.Context, r *http.Request, current RateLimitRule) (RateLimitRule, error)
}

// ErrorConfig configures how errors are reported.
type ErrorConfig struct {
	// Handle is called with errors that are not the regular answer of an
	// endpoint, instead of logging them: unexpected ones, and [*Error] values
	// for requests that were refused before they reached an endpoint.
	Handle func(ctx context.Context, err error)
	// Propagate makes ServeHTTP panic with unexpected errors, so that outer
	// middleware can handle them. Handle is not called for these.
	Propagate bool
	// URL is a page of the application that shows errors of redirect flows
	// instead of the built-in one.
	URL string
	// Page customizes the built-in error page and shows it in production.
	Page *ErrorPage
}

// ErrorPage styles the built-in error page. Empty values keep the default, others
// go into the style sheet as they are.
type ErrorPage struct {
	Colors                   ErrorPageColors
	Sizes                    ErrorPageSizes
	DefaultFont, MonoFont    string // font families
	DisableTitleBorder       bool
	DisableCornerDecorations bool
	DisableBackgroundGrid    bool
}

// ErrorPageColors are CSS colors.
type ErrorPageColors struct {
	Background, Foreground, CardBackground string
	Primary, PrimaryForeground             string
	MutedForeground, Border, Destructive   string
	TitleBorder, TitleColor                string
	GridColor, CornerBorder                string
}

// ErrorPageSizes are CSS lengths.
type ErrorPageSizes struct {
	RadiusSm, TextSm, Text2xl, Text4xl, Text6xl string
}

// Advanced holds settings most applications never need.
type Advanced struct {
	// Development relaxes checks that need a production setup: the default
	// secret is accepted, rate limiting is off, clients without an address
	// count as local, and the error page shows details. By default it is on if
	// the environment variable BETTER_AUTH_ENV is "development" or "test".
	Development bool

	ClientIP netx.ClientIP
	// TrustProxyHeaders accepts X-Forwarded-Host and X-Forwarded-Proto.
	TrustProxyHeaders bool

	// Cookies configures the names and attributes of all cookies.
	Cookies CookieConfig

	// DisableCSRFCheck accepts requests from any site.
	DisableCSRFCheck bool
	// DisableOriginCheck accepts any redirect target, which makes the server an
	// open redirect, and requests from any site.
	DisableOriginCheck bool
	// OriginCheckExempt has the same effect for these paths and those below
	// them, such as "/sign-in/social".
	OriginCheckExempt []string

	// IDs selects how primary keys are generated.
	IDs db.IDs
	// SnakeCase and PluralTables change the default names in the database.
	SnakeCase    bool
	PluralTables bool
	// DefaultFindLimit caps lists without a limit, 100 by default.
	DefaultFindLimit int
	// SchemaCheck compares the database with the configuration before the first
	// request and fails requests with a clear error if they do not match.
	SkipSchemaCheck bool

	// IgnoreTrailingSlash serves "/ok/" like "/ok".
	IgnoreTrailingSlash bool
	// MaxBodyBytes limits request bodies, 10 MiB by default.
	MaxBodyBytes int64
	// Background runs work that should not delay the response, such as sending
	// mail. By default the response waits for it, as upstream does. Set
	// RunInBackground to use goroutines that Close waits for.
	RunInBackground bool
}

// CookieConfig configures cookies.
type CookieConfig struct {
	// Prefix defaults to "better-auth".
	Prefix string
	// Secure forces the Secure attribute and the __Secure- prefix, Insecure
	// prevents them. By default they follow the scheme of the base URL.
	Secure, Insecure bool
	// CrossSubDomain shares cookies with subdomains of Domain, which defaults
	// to the host of the base URL.
	CrossSubDomain bool
	Domain         string
	// Customize may change any cookie. The key is its name without prefix, such
	// as "session_token".
	Customize func(key string, c *cookie.Cookie)
}
