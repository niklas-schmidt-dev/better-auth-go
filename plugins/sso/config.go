package sso

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/saml"
)

// Config configures the plugin. The zero value lets every user register up to
// ten providers.
type Config struct {
	// Providers are configured in code. They take precedence over those in the
	// database, and nobody can change them through the API.
	Providers []ConfiguredProvider

	// MaxProviders is how many providers a user may register, 10 by default. With a
	// negative value there is no limit. MaxProvidersFunc decides per user instead,
	// where 0 forbids it.
	MaxProviders     int
	MaxProvidersFunc func(ctx context.Context, u *betterauth.User) (int, error)
	// DisableRegistration forbids it for everybody.
	DisableRegistration bool

	// RedirectURI is one callback URL for all OpenID Connect providers, instead
	// of one for each: a URL or a path below the base path. The endpoint is
	// "/sso/callback"; a URL has to lead there.
	RedirectURI string
	// DisableImplicitSignUp only creates users if the sign-in asks for it with
	// RequestSignUp. That only counts for OpenID Connect: a SAML provider then
	// signs in existing users and creates none.
	DisableImplicitSignUp bool
	// UpdateUserInfo overwrites existing users with the profile at every sign-in.
	// It is the default for new registrations, which can also ask for it
	// themselves.
	UpdateUserInfo bool
	// TrustEmailVerified believes a provider that it has verified an address, and
	// so lets it sign in to existing users with that address. Whoever can register
	// a provider can then take over any account. Prefer DomainVerification.
	TrustEmailVerified bool

	// ResolvePrivateKey returns the key of a provider that authenticates this
	// client with private_key_jwt, for example one of jose.ParsePEM. Keys are never
	// stored in the database.
	ResolvePrivateKey func(ctx context.Context, req PrivateKeyRequest) (*jose.Key, error)

	// ResolveUser decides which user an identity belongs to, instead of the
	// address. It runs at every sign-in, in the transaction that stores the
	// session; use its context for queries. It needs a database with transactions
	// and sessions in it.
	ResolveUser func(ctx context.Context, id Identity) (Resolution, error)
	// GuardMutation may refuse the update or deletion of a provider by returning
	// an error, which is not shown to the client. It runs in the transaction of the
	// change, before anything is written.
	GuardMutation func(ctx context.Context, m Mutation) error

	// ProvisionUser runs after a new user has signed in, and with
	// ProvisionOnEverySignIn after every sign-in. An error fails the sign-in.
	ProvisionUser          func(ctx context.Context, p Provisioning) error
	ProvisionOnEverySignIn bool
	// Organizations adds users to the organization of their provider. It needs the
	// organization plugin.
	Organizations OrganizationProvisioning

	DomainVerification DomainVerification
	SAML               SAMLOptions

	// Table renames the table ssoProvider and its columns or adds some. Additional
	// columns are part of the input and output of the management endpoints.
	Table db.TableOptions

	// LookupHost resolves the host of an endpoint before a request, to refuse
	// internal addresses. The default is net.DefaultResolver.
	//
	// How much that can do depends on the transport of betterauth.Config.HTTPClient:
	//   - By default, and with a *http.Transport without a dialer, no lookup is
	//     needed, since the address is checked when the connection is made.
	//   - With a dialer the name is looked up first, and the address the dialer has
	//     connected to is checked as well, before anything is sent.
	//   - With a proxy, or any other http.RoundTripper, such as one that adds
	//     tracing, the lookup is the only check. A name that leads to another address
	//     a moment later is not noticed.
	//
	// A name that cannot be looked up is refused in the last case, except with a
	// proxy, which may know more names than this server. If users can register
	// providers, prefer a *http.Transport, or keep internal hosts out of reach with
	// the rules of the network or of the proxy.
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)
}

// ConfiguredProvider is a provider that is configured in code.
type ConfiguredProvider struct {
	ID string
	// Domain is the email domain of its users, or several separated by commas.
	Domain string
	// One of OIDC and SAML, or both.
	OIDC *OIDCConfig
	SAML *SAMLConfig
	// PrivateKey is for oauth.AuthPrivateKeyJWT.
	PrivateKey *jose.Key
}

// PrivateKeyRequest asks for the key that authenticates this client at a
// provider.
type PrivateKeyRequest struct {
	ProviderID string
	// KeyID is OIDCConfig.PrivateKeyID.
	KeyID  string
	Issuer string
}

// OrganizationProvisioning configures how users become members.
type OrganizationProvisioning struct {
	Disabled bool
	// Role is that of new members, "member" by default. RoleFunc decides per user
	// instead.
	Role     string
	RoleFunc func(ctx context.Context, p Provisioning) (string, error)
}

// Provisioning describes a sign-in to callbacks.
type Provisioning struct {
	User *betterauth.User
	// UserInfo is what the provider says about the user, under the names of the
	// mapping: id, email, name, emailVerified, image and the extra fields. For
	// RoleFunc and SAML it has the attributes of the assertion. It is empty for a
	// user who has signed in with another method and is added because of the
	// address.
	UserInfo map[string]any
	// Tokens are those of an OpenID Connect provider, else nil.
	Tokens   *oauth.Tokens
	Provider *Provider
}

// DomainVerification makes sure that a provider belongs to the owner of its
// domain. Users can only sign in with a provider whose domain is verified, and
// such a provider is trusted to link its accounts to users with an address in
// the domain.
type DomainVerification struct {
	Enabled bool
	// TokenPrefix is part of the name of the DNS record,
	// "_<prefix>-<provider id>.<domain>". The default is "better-auth-token".
	TokenPrefix string
	// LookupTXT replaces net.DefaultResolver.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
}

// SAMLOptions apply to all SAML providers.
type SAMLOptions struct {
	// AllowIDPInitiated accepts responses that answer no request of this server.
	// An attacker can use that to sign a victim in to an account of his own.
	AllowIDPInitiated bool
	// DisableRequestValidation does not check which request a response answers. It
	// implies AllowIDPInitiated and also accepts responses to unknown or used
	// requests, and those of another provider.
	DisableRequestValidation bool
	// RequestExpiresIn is how long the user has to sign in at the provider, 5
	// minutes by default.
	RequestExpiresIn time.Duration
	// Leeway is the tolerance for the times in an assertion, 5 minutes by default. A
	// negative value turns it off.
	Leeway time.Duration
	// RequireTimestamps refuses assertions that do not say when they are valid.
	RequireTimestamps bool
	Algorithms        AlgorithmPolicy

	// MaxResponseSize bounds the encoded response, 256 KiB by default, and
	// MaxMetadataSize the metadata in a registration, 100 KiB by default. A negative
	// value leaves only the limit of the server for request bodies.
	MaxResponseSize int
	MaxMetadataSize int

	// IDPInitiatedCallbackURL is where users go after a sign-in that the provider
	// started, if the provider has no such URL itself: a URL with a trusted origin
	// or a path.
	IDPInitiatedCallbackURL string

	// SingleLogout ends sessions here when they end at the provider, and the other
	// way around.
	SingleLogout bool
	// LogoutRequestExpiresIn is how long the answer to a logout request may take, 5
	// minutes by default.
	LogoutRequestExpiresIn time.Duration
	// RequireSignedLogoutRequests and RequireSignedLogoutResponses refuse messages
	// without a valid signature. Without them anybody who knows the name of a user
	// can end the session. The server logs a warning if SingleLogout is on without
	// the first one.
	RequireSignedLogoutRequests  bool
	RequireSignedLogoutResponses bool
}

// Deprecation says what happens to a deprecated algorithm.
type Deprecation = saml.Deprecation

// The default is WarnDeprecated.
const (
	WarnDeprecated   = saml.Warn
	RejectDeprecated = saml.Reject
	AllowDeprecated  = saml.Allow
)

// AlgorithmPolicy restricts the algorithms of SAML messages and configurations.
// A list replaces the default rules for its kind. Encryption with RSA 1.5 or
// Triple DES is refused in any case.
type AlgorithmPolicy struct {
	// Deprecated is about signatures and digests with SHA-1.
	Deprecated     Deprecation
	Signature      []Algorithm
	Digest         []Algorithm
	KeyEncryption  []Algorithm
	DataEncryption []Algorithm
}

// Algorithm is the URI of an algorithm in SAML messages.
type Algorithm string

// Algorithms for AlgorithmPolicy and SAMLConfig.
const (
	SignatureRSASHA1     Algorithm = saml.RSASHA1
	SignatureRSASHA256   Algorithm = saml.RSASHA256
	SignatureRSASHA384   Algorithm = saml.RSASHA384
	SignatureRSASHA512   Algorithm = saml.RSASHA512
	SignatureRSAPSS256   Algorithm = saml.RSAPSS256
	SignatureECDSASHA256 Algorithm = saml.ECDSASHA256
	SignatureECDSASHA384 Algorithm = saml.ECDSASHA384
	SignatureECDSASHA512 Algorithm = saml.ECDSASHA512

	DigestSHA1   Algorithm = saml.SHA1
	DigestSHA256 Algorithm = saml.SHA256
	DigestSHA384 Algorithm = saml.SHA384
	DigestSHA512 Algorithm = saml.SHA512

	KeyEncryptionRSAOAEP       Algorithm = saml.RSAOAEP
	KeyEncryptionRSAOAEPSHA256 Algorithm = saml.RSAOAEPSHA256

	DataEncryptionAES128CBC Algorithm = saml.AES128CBC
	DataEncryptionAES192CBC Algorithm = saml.AES192CBC
	DataEncryptionAES256CBC Algorithm = saml.AES256CBC
	DataEncryptionAES128GCM Algorithm = saml.AES128GCM
	DataEncryptionAES192GCM Algorithm = saml.AES192GCM
	DataEncryptionAES256GCM Algorithm = saml.AES256GCM
)

const (
	defaultMaxProviders    = 10
	defaultTokenPrefix     = "better-auth-token"
	defaultMaxResponseSize = 256 << 10
	defaultMaxMetadataSize = 100 << 10
	defaultMessageTTL      = 5 * time.Minute
	defaultLeeway          = 5 * time.Minute
	// domainTokenTTL is how long there is time to publish a DNS record.
	domainTokenTTL = 7 * 24 * time.Hour
)

func (c *Config) applyDefaults() {
	limit := func(n *int, def int) {
		if *n = cmp.Or(*n, def); *n < 0 {
			*n = math.MaxInt
		}
	}
	limit(&c.MaxProviders, defaultMaxProviders)
	limit(&c.SAML.MaxResponseSize, defaultMaxResponseSize)
	limit(&c.SAML.MaxMetadataSize, defaultMaxMetadataSize)
	c.SAML.RequestExpiresIn = cmp.Or(c.SAML.RequestExpiresIn, defaultMessageTTL)
	c.SAML.LogoutRequestExpiresIn = cmp.Or(c.SAML.LogoutRequestExpiresIn, defaultMessageTTL)
	c.SAML.Leeway = max(cmp.Or(c.SAML.Leeway, defaultLeeway), 0)
	if c.DomainVerification.TokenPrefix == "" {
		c.DomainVerification.TokenPrefix = defaultTokenPrefix
	}
	if c.Organizations.Role == "" {
		c.Organizations.Role = "member"
	}
	c.RedirectURI = strings.TrimSpace(c.RedirectURI)
	c.Providers = slices.Clone(c.Providers)
}

// check finds settings that cannot work.
func (c *Config) check() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	seen := map[string]bool{}
	for i := range c.Providers {
		p := &c.Providers[i]
		switch {
		case p.ID == "":
			fail("Providers[%d] has no ID", i)
		case seen[p.ID]:
			fail("two Providers have the ID %q", p.ID)
		case p.OIDC == nil && p.SAML == nil:
			fail("provider %q has neither OIDC nor SAML", p.ID)
		}
		seen[p.ID] = true
	}
	for name, d := range map[string]time.Duration{
		"SAML.RequestExpiresIn": c.SAML.RequestExpiresIn, "SAML.LogoutRequestExpiresIn": c.SAML.LogoutRequestExpiresIn,
	} {
		if d < 0 {
			fail("%s must not be negative", name)
		}
	}
	if strings.HasPrefix(c.DomainVerification.TokenPrefix, "_") {
		fail("DomainVerification.TokenPrefix must not start with an underscore, which is added")
	}
	for _, col := range c.Table.Extra {
		switch {
		case slices.Contains(ownColumns, col.Name):
			fail("additional column %q conflicts with a built-in one", col.Name)
		case slices.Contains(resultMembers, col.Name):
			fail("additional column %q conflicts with a member of the output", col.Name)
		}
		for _, own := range ownColumns {
			if col.DBName != "" && col.DBName == c.columnName(own) {
				fail("additional column %q has the database name of the built-in column %q", col.Name, own)
			}
		}
	}
	return errors.Join(errs...)
}

func (c *Config) columnName(name string) string {
	if physical := c.Table.Columns[name]; physical != "" {
		return physical
	}
	return name
}

var (
	ownColumns    = []string{"id", "issuer", "oidcConfig", "samlConfig", "userId", "providerId", "organizationId", "domain", "domainVerified"}
	resultMembers = []string{"type", "spMetadataUrl", "redirectURI", "domainVerificationToken"}
)

func (c *Config) policy() saml.Policy {
	a := &c.SAML.Algorithms
	return saml.Policy{
		Deprecated: a.Deprecated, Signature: names(a.Signature), Digest: names(a.Digest), KeyEncryption: names(a.KeyEncryption),
		DataEncryption: names(a.DataEncryption),
	}
}

// names returns nil only for nil, since an empty list allows nothing.
func names(list []Algorithm) []string {
	if list == nil {
		return nil
	}
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = string(a)
	}
	return out
}

// redirectURI returns the callback URL of an OpenID Connect provider.
func (c *Config) redirectURI(baseURL, providerID string) string {
	switch {
	case c.RedirectURI == "":
		return baseURL + "/sso/callback/" + providerID
	case isURL(c.RedirectURI):
		return c.RedirectURI
	}
	return baseURL + "/" + strings.TrimPrefix(c.RedirectURI, "/")
}

func isURL(s string) bool {
	_, err := netx.ParseURL(s)
	return err == nil
}

// configured returns the provider with the id that is configured in code.
func (c *Config) configured(id string) *ConfiguredProvider {
	i := slices.IndexFunc(c.Providers, func(p ConfiguredProvider) bool { return p.ID == id })
	if i < 0 {
		return nil
	}
	return &c.Providers[i]
}
