package betterauth

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures a server. The zero value of every field is the default, and
// these rules hold for all sections and plugins:
//
//   - A flag that turns off what is on by default is called DisableX. A [Switch]
//     has a default that depends on other settings.
//   - A negative duration or limit means off or unlimited, where that makes
//     sense.
//   - Paths are those below BasePath, such as "/sign-up/email", and may contain
//     the wildcards described at [Paths]: "/sign-in/*", "/scim/**".
//   - Functions get the context of the operation. [RequestFrom] returns the
//     request it belongs to.
//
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
	DynamicBaseURL *DynamicBaseURLConfig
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

	EmailPassword     EmailPasswordConfig
	EmailVerification EmailVerificationConfig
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
	// TrustedOriginsFunc adds origins per request, see [RequestFrom].
	TrustedOriginsFunc func(ctx context.Context) ([]string, error)

	RateLimit RateLimitConfig
	Plugins   []Plugin

	// Hooks run around every endpoint, before those of plugins.
	Hooks EndpointHooks
	// DatabaseHooks run around writes to the core tables, after those of
	// plugins.
	DatabaseHooks DatabaseHooks

	// DisabledPaths answer 404. The operations stay callable from Go.
	DisabledPaths []string
	OnError       ErrorConfig
	Advanced      AdvancedConfig

	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Trace observes requests, hooks and statements, for example to create
	// OpenTelemetry spans.
	Trace TraceFunc
	// HTTPClient sends all outgoing requests that have no client of their own. Some
	// go to URLs that strangers have chosen, see [Auth.PublicClient]. That only
	// checked addresses are connected to is certain if the Transport is an
	// *http.Transport without a proxy, and not one that wraps it.
	HTTPClient *http.Client
	// LookupHost returns the addresses of a host before the server connects to it
	// on behalf of somebody else, see [Auth.PublicClient]. The default is that of
	// net.DefaultResolver.
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)
}

// DynamicBaseURLConfig is the base URL of a server that is reached under several
// hosts, such as preview deployments.
type DynamicBaseURLConfig struct {
	// AllowedHosts are hosts with an optional port and wildcards. It must not
	// be empty.
	AllowedHosts []string
	// Protocol is that of the request by default. The hosts are then trusted
	// origins with https, and localhost also with http.
	Protocol Protocol
	// Fallback is used for requests from other hosts, which fail without it.
	Fallback string
}

// Protocol is how the hosts of a [DynamicBaseURLConfig] are reached.
type Protocol string

const (
	HTTP  Protocol = "http"
	HTTPS Protocol = "https"
	// HTTPOrHTTPS is that of the request, and origins with either are trusted.
	HTTPOrHTTPS Protocol = "auto"
)

// Switch is a setting whose default depends on other settings.
type Switch uint8

const (
	// Auto stands for the default that is described at the setting.
	Auto Switch = iota
	On
	Off
)

// SwitchOf returns On or Off.
func SwitchOf(on bool) Switch {
	if on {
		return On
	}
	return Off
}

// Or reports whether s is On or, if it is Auto, returns the default.
func (s Switch) Or(auto bool) bool { return s == On || s == Auto && auto }

// EmailPasswordConfig configures sign-in with a password.
type EmailPasswordConfig struct {
	Enabled       bool
	DisableSignUp bool
	// RequireEmailVerification refuses sign-in until the address is verified.
	RequireEmailVerification bool
	// DisableAutoSignIn does not sign users in when they sign up.
	DisableAutoSignIn bool
	MinPasswordLength int // default 8, negative for none
	MaxPasswordLength int // default 128, negative for none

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
	SyntheticUser func(ctx context.Context, u User) (User, error)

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

// EmailVerificationConfig configures how addresses are verified.
type EmailVerificationConfig struct {
	// Send enables verification mails.
	Send func(ctx context.Context, m VerificationMail) error
	// SendOnSignUp sends one after sign-up. By default that happens if signing in
	// requires a verified address, see EmailPassword.RequireEmailVerification.
	SendOnSignUp Switch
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

	ChangeEmail EmailChangeConfig
	DeleteUser  UserDeletionConfig

	// Validate decides whether a user may be created, linked or signed in. Return
	// a *Rejection to refuse.
	Validate func(ctx context.Context, p Provisioning) error
}

// Rejection is returned by UserConfig.Validate to refuse a user. Reason is a
// machine-readable code that is shown to the client.
type Rejection struct {
	Reason      string
	Description string
}

func (r *Rejection) Error() string { return "user rejected: " + r.Reason }

// Provisioning is a user who is about to be created, linked or signed in.
type Provisioning struct {
	// User may lack fields that an identity provider did not send.
	User *User
	ProvisioningSource
}

// EmailChangeConfig lets users change their address.
type EmailChangeConfig struct {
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

// UserDeletionConfig lets users delete themselves.
type UserDeletionConfig struct {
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
	// default is 1 day. A negative one extends it every time.
	UpdateAge time.Duration
	// DisableRefresh never extends sessions.
	DisableRefresh bool
	// DeferRefresh keeps GET /get-session free of writes and reports
	// needsRefresh instead. The client then sends a POST.
	DeferRefresh bool
	// FreshAge is how long after sign-in sensitive operations are allowed. The
	// default is 1 day. A negative one turns the check off.
	FreshAge time.Duration

	// StoreInDatabase also writes sessions to the database when
	// SecondaryStorage is set, and PreserveInDatabase keeps them there after
	// they are revoked.
	StoreInDatabase    bool
	PreserveInDatabase bool

	CookieCache CookieCacheConfig
}

// CookieCacheConfig keeps a copy of the session in a cookie, so that most requests
// need no database query. A revoked session stays usable until ExpiresIn.
type CookieCacheConfig struct {
	Enabled   bool
	ExpiresIn time.Duration // default 5 minutes
	// Strategy is CacheCompact, CacheJWT or CacheJWE. The default is
	// CacheCompact, or CacheJWE for a stateless server.
	Strategy CacheStrategy
	// Refresh renews the cookie of a stateless server, which is on by default
	// for them and does not apply to others. Without it a session ends ExpiresIn
	// after the last sign-in or change. RefreshAge is the remaining lifetime at
	// which the cookie is renewed; the default is a fifth of ExpiresIn.
	Refresh    Switch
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

	// DisableUpdateOnSignIn does not update stored tokens when a user signs in again.
	DisableUpdateOnSignIn bool
	Linking               AccountLinkingConfig
	// EncryptTokens encrypts OAuth tokens in the database.
	EncryptTokens bool
	// StoreStateInCookie keeps OAuth state in an encrypted cookie instead of
	// the verification table. Stateless servers always do.
	StoreStateInCookie bool
	// DisableStateCookieCheck turns off a CSRF protection of the OAuth flow. It is
	// meant for setups in which the callback reaches another domain.
	DisableStateCookieCheck bool
	// StoreInCookie keeps the account of the current session in a cookie. It
	// is always on without a database.
	StoreInCookie bool
}

// AccountLinkingConfig configures how a sign-in with a new provider finds an existing
// user.
type AccountLinkingConfig struct {
	Disabled bool
	// DisableImplicit links only on request of a signed-in user.
	DisableImplicit bool
	// AllowUnverifiedLocalEmail links to a user whose own address is not
	// verified. That allows whoever registered the address first to keep
	// access to the account.
	AllowUnverifiedLocalEmail bool
	// TrustedProviders may link even if they do not confirm the address.
	TrustedProviders     []string
	TrustedProvidersFunc func(ctx context.Context) ([]string, error)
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
	// "reset-password". The key "" is the default for all others, which else are
	// stored as [secret.Plain]. Identifiers are looked up, so [secret.Hashed] and
	// [secret.HashedBy] are possible, but no encryption.
	Identifiers map[string]secret.Storage
	// StoreInDatabase also writes them to the database when SecondaryStorage
	// is set.
	StoreInDatabase bool
}

// RateLimitConfig configures request limits per client and path.
type RateLimitConfig struct {
	// Enabled is On by default unless Advanced.Development is set.
	Enabled Switch
	Window  time.Duration // default 10 seconds
	Max     int           // default 100, negative for no limit
	// Rules override the limits of paths, as in "/sign-in/*". A path without
	// wildcards takes precedence and a longer pattern over a shorter one.
	Rules   map[string]RateLimitRule
	Storage RateLimitStorage
	Table   db.TableOptions
	// Limiter replaces the built-in storage.
	Limiter Limiter
}

// RateLimitStorage is where counters live.
type RateLimitStorage uint8

const (
	// RateLimitDefault uses SecondaryStorage if there is one, else memory.
	RateLimitDefault RateLimitStorage = iota
	RateLimitMemory
	RateLimitDatabase
	RateLimitSecondary
)

// RateLimitRule is a limit for some paths. Zero values keep the limit that would
// apply without the rule.
type RateLimitRule struct {
	Window time.Duration
	// Max is the number of requests in a window. A negative one exempts the paths.
	Max int
	// Func decides per request, starting from the rule that would apply. Its
	// result is used like a rule.
	Func func(ctx context.Context, current RateLimitRule) (RateLimitRule, error)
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
	// Page shows the built-in error page also in production, where the user
	// otherwise ends on the home page.
	Page *ErrorPageConfig
}

// ErrorPageConfig changes the built-in error page.
type ErrorPageConfig struct {
	// Style is CSS that is added to the style sheet of the page. The colors and
	// sizes are variables of :root, such as --primary, --background and
	// --text-6xl.
	Style string
}

// AdvancedConfig holds settings most applications never need.
type AdvancedConfig struct {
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
	// OriginCheckExempt has the same effect for some paths, such as
	// "/sign-in/social" or "/webhooks/**".
	OriginCheckExempt []string

	// IDs selects how primary keys are generated.
	IDs db.IDs
	// SnakeCase and PluralTables change the default names in the database.
	SnakeCase    bool
	PluralTables bool
	// DefaultFindLimit caps lists without a limit, 100 by default. A negative one
	// is no limit.
	DefaultFindLimit int
	// DisableSchemaCheck does not compare the database with the configuration
	// before the first request. Without the check a missing column shows as an
	// error of the database.
	DisableSchemaCheck bool

	// IgnoreTrailingSlash serves "/ok/" like "/ok".
	IgnoreTrailingSlash bool
	// MaxBodyBytes limits request bodies, 10 MiB by default. A negative one is no
	// limit.
	MaxBodyBytes int64
	// RunInBackground does not let responses wait for work such as sending mail.
	// It runs in goroutines that [Auth.Close] waits for, so call that before the
	// program ends.
	RunInBackground bool
}

// CookieConfig configures cookies.
type CookieConfig struct {
	// Prefix defaults to "better-auth".
	Prefix string
	// Secure adds the Secure attribute and the __Secure- prefix. By default that
	// follows the scheme of the base URL.
	Secure Switch
	// CrossSubDomain shares cookies with subdomains of Domain, which defaults
	// to the host of the base URL.
	CrossSubDomain bool
	Domain         string
	// Customize may change any cookie. The key is its name without prefix, such
	// as "session_token".
	Customize func(key string, c *cookie.Cookie)
}
