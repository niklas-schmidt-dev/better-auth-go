package sso

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/saml"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// StoredConfig is a provider configuration exactly as it is stored.
type StoredConfig[T any] struct{ text *string }

// MarshalJSON implements json.Marshaler.
func (c StoredConfig[T]) MarshalJSON() ([]byte, error) {
	if c.text == nil || *c.text == "" {
		return []byte("null"), nil
	}
	return []byte(*c.text), nil
}

// UnmarshalJSON implements json.Unmarshaler.
func (c *StoredConfig[T]) UnmarshalJSON(b []byte) error {
	if c.text = nil; string(b) != "null" {
		c.text = new(string(jsontext.Value(b)))
	}
	return nil
}

// JSONSchema implements bind.Schemaer.
func (StoredConfig[T]) JSONSchema() *bind.Schema { return bind.SchemaOf(reflect.TypeFor[*T]()) }

// RegisteredProvider is a new provider with its whole configuration, including
// the secrets.
type RegisteredProvider struct {
	ID             string                   `json:"id"`
	ProviderID     string                   `json:"providerId"`
	Issuer         string                   `json:"issuer"`
	Domain         string                   `json:"domain"`
	UserID         string                   `json:"userId"`
	OrganizationID *string                  `json:"organizationId"`
	OIDCConfig     StoredConfig[OIDCConfig] `json:"oidcConfig"`
	SAMLConfig     StoredConfig[SAMLConfig] `json:"samlConfig"`
	// RedirectURI is the callback URL to register with an OpenID Connect provider.
	RedirectURI string `json:"redirectURI"`
	// DomainVerified and DomainVerificationToken are only set with
	// Config.DomainVerification. The token goes into the DNS record.
	DomainVerified          *bool     `json:"domainVerified,omitzero"`
	DomainVerificationToken string    `json:"domainVerificationToken,omitzero"`
	Extra                   db.Values `json:",embed"`
}

// ProviderInfo is a provider without its secrets.
type ProviderInfo struct {
	ProviderID string `json:"providerId"`
	// Type is ProtocolSAML for a provider with both.
	Type           Protocol  `json:"type"`
	Issuer         string    `json:"issuer"`
	Domain         string    `json:"domain"`
	OrganizationID *string   `json:"organizationId"`
	DomainVerified bool      `json:"domainVerified"`
	OIDC           *OIDCInfo `json:"oidcConfig,omitzero"`
	SAML           *SAMLInfo `json:"samlConfig,omitzero"`
	// MetadataURL is where a SAML provider finds the metadata of this server.
	MetadataURL string    `json:"spMetadataUrl"`
	Extra       db.Values `json:",embed"`
}

// OIDCInfo is an OIDCConfig without secrets.
type OIDCInfo struct {
	DiscoveryURL      *string                  `json:"discoveryEndpoint,omitzero"`
	ClientIDLastFour  string                   `json:"clientIdLastFour"`
	PKCE              *bool                    `json:"pkce,omitzero"`
	AuthorizationURL  *string                  `json:"authorizationEndpoint,omitzero"`
	TokenURL          *string                  `json:"tokenEndpoint,omitzero"`
	UserInfoURL       *string                  `json:"userInfoEndpoint,omitzero"`
	KeysURL           *string                  `json:"jwksEndpoint,omitzero"`
	Scopes            []string                 `json:"scopes,omitzero"`
	TokenEndpointAuth *oauth.AuthMethod        `json:"tokenEndpointAuthentication,omitzero"`
	AssertionAudience *oauth.AssertionAudience `json:"clientAssertionAudience,omitzero"`
}

// SAMLInfo is a SAMLConfig without secrets.
type SAMLInfo struct {
	EntryPoint              *string    `json:"entryPoint,omitzero"`
	CallbackURL             *string    `json:"callbackUrl,omitzero"`
	IDPInitiatedCallbackURL *string    `json:"idpInitiatedCallbackUrl,omitzero"`
	Audience                *string    `json:"audience,omitzero"`
	WantAssertionsSigned    *bool      `json:"wantAssertionsSigned,omitzero"`
	AuthnRequestsSigned     *bool      `json:"authnRequestsSigned,omitzero"`
	IdentifierFormat        *string    `json:"identifierFormat,omitzero"`
	SignatureAlgorithm      *Algorithm `json:"signatureAlgorithm,omitzero"`
	DigestAlgorithm         *Algorithm `json:"digestAlgorithm,omitzero"`
	// Certificates is missing if they are in the metadata of the identity provider.
	Certificates []CertificateInfo `json:"certificate,omitzero"`
}

// CertificateInfo describes a certificate, or says that it cannot be read.
type CertificateInfo struct {
	FingerprintSHA256  string `json:"fingerprintSha256,omitzero"`
	NotBefore          string `json:"notBefore,omitzero"`
	NotAfter           string `json:"notAfter,omitzero"`
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm,omitzero"`
	Error              string `json:"error,omitzero"`
}

// ProviderList holds the providers that the user may manage.
type ProviderList struct {
	Providers []ProviderInfo `json:"providers"`
}

func certificateInfo(pem string) CertificateInfo {
	body, ok := strings.CutPrefix(strings.TrimSpace(pem), "-----BEGIN CERTIFICATE-----")
	if ok {
		body, _, _ = strings.Cut(body, "-----END")
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
	if err != nil {
		return CertificateInfo{Error: "Failed to parse certificate"}
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return CertificateInfo{Error: "Failed to parse certificate"}
	}
	sum := sha256.Sum256(cert.Raw)
	hex := strings.Split(fmt.Sprintf("% X", sum[:]), " ")
	info := CertificateInfo{
		FingerprintSHA256: strings.Join(hex, ":"), NotBefore: opensslTime(cert.NotBefore), NotAfter: opensslTime(cert.NotAfter),
		PublicKeyAlgorithm: "UNKNOWN",
	}
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey:
		info.PublicKeyAlgorithm = "RSA"
	case *ecdsa.PublicKey:
		info.PublicKeyAlgorithm = "EC"
	case ed25519.PublicKey:
		info.PublicKeyAlgorithm = "ED25519"
	}
	return info
}

func opensslTime(t time.Time) string { return t.UTC().Format("Jan _2 15:04:05 2006 GMT") }

// info returns what the owner may see of a provider. A stored configuration that
// cannot be read is left out, so that it can still be found and deleted.
func (p *Plugin) info(r *betterauth.Request, provider *Provider) ProviderInfo {
	out := ProviderInfo{
		ProviderID: provider.ProviderID, Type: ProtocolOIDC, Issuer: provider.Issuer, Domain: provider.Domain,
		DomainVerified: provider.DomainVerified(), Extra: p.visible(provider),
		MetadataURL: r.BaseURL() + "/sso/saml2/sp/metadata?providerId=" + netx.EscapeComponent(provider.ProviderID),
	}
	if id := provider.OrganizationID; id != nil && *id != "" {
		out.OrganizationID = id
	}
	if raw, err := rawConfig(provider.OIDCConfig); err == nil && raw != nil {
		c, err := provider.OIDC()
		if err != nil {
			c = &OIDCConfig{}
		}
		masked := "****"
		if n := len(c.ClientID); n > 4 {
			masked += c.ClientID[n-4:]
		}
		out.OIDC = &OIDCInfo{
			DiscoveryURL: memberOf[string](raw, "discoveryEndpoint"), ClientIDLastFour: masked, PKCE: memberOf[bool](raw, "pkce"),
			AuthorizationURL: memberOf[string](raw, "authorizationEndpoint"), TokenURL: memberOf[string](raw, "tokenEndpoint"),
			UserInfoURL: memberOf[string](raw, "userInfoEndpoint"), KeysURL: memberOf[string](raw, "jwksEndpoint"),
			Scopes: c.Scopes, TokenEndpointAuth: memberOf[oauth.AuthMethod](raw, "tokenEndpointAuthentication"),
			AssertionAudience: memberOf[oauth.AssertionAudience](raw, "clientAssertionAudience"),
		}
	}
	if raw, err := rawConfig(provider.SAMLConfig); err == nil && raw != nil {
		out.Type = ProtocolSAML
		out.SAML = &SAMLInfo{
			EntryPoint: memberOf[string](raw, "entryPoint"), CallbackURL: memberOf[string](raw, "callbackUrl"),
			IDPInitiatedCallbackURL: memberOf[string](raw, "idpInitiatedCallbackUrl"), Audience: memberOf[string](raw, "audience"),
			WantAssertionsSigned: memberOf[bool](raw, "wantAssertionsSigned"), AuthnRequestsSigned: memberOf[bool](raw, "authnRequestsSigned"),
			IdentifierFormat: memberOf[string](raw, "identifierFormat"), SignatureAlgorithm: memberOf[Algorithm](raw, "signatureAlgorithm"),
			DigestAlgorithm: memberOf[Algorithm](raw, "digestAlgorithm"),
		}
		if c, err := provider.SAML(); err == nil {
			for _, pem := range c.certificates() {
				out.SAML.Certificates = append(out.SAML.Certificates, certificateInfo(pem))
			}
		}
	}
	return out
}

// memberOf returns a member of a JSON object if it has the type.
func memberOf[T ~string | ~bool](m map[string]any, name string) *T {
	v := reflect.ValueOf(m[name])
	if t := reflect.TypeFor[T](); v.IsValid() && v.Kind() == t.Kind() {
		return new(v.Convert(t).Interface().(T))
	}
	return nil
}

// visible returns the additional columns that are not hidden.
func (p *Plugin) visible(provider *Provider) db.Values {
	out := db.Values{}
	for _, c := range p.config.Table.Extra {
		if v, ok := provider.Extra[c.Name]; ok && !c.Hidden {
			out[c.Name] = v
		}
	}
	return out
}

// managed returns the provider if the user of the request may manage it: the user
// who registered it or, if it belongs to an organization, its owners and admins.
func (p *Plugin) managed(ctx context.Context, r *betterauth.Request, providerID string) (*Provider, error) {
	provider, err := p.byID(ctx, providerID)
	if err != nil {
		return nil, err
	}
	if provider == nil {
		return nil, errProviderNotFound
	}
	user := r.Session().User.ID
	allowed := provider.UserID == user
	if id := provider.OrganizationID; id != nil && *id != "" && p.organizations {
		m, err := p.membership(ctx, *id, user)
		if err != nil {
			return nil, err
		}
		allowed = m != nil && m.manages()
	}
	if !allowed {
		return nil, betterauth.StatusError(http.StatusForbidden, "You don't have access to this provider")
	}
	return provider, nil
}

var errProviderNotFound = betterauth.StatusError(http.StatusNotFound, "Provider not found")

func (p *Plugin) getProvider(ctx context.Context, r *betterauth.Request, in *ProviderQuery) (ProviderInfo, error) {
	provider, err := p.managed(ctx, r, in.ProviderID)
	if err != nil {
		return ProviderInfo{}, err
	}
	return p.info(r, provider), nil
}

func (p *Plugin) listProviders(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (ProviderList, error) {
	user := r.Session().User.ID
	own, err := p.Auth().DB().Find[Provider](ctx, db.Eq("userId", user), db.NoLimit())
	if err != nil {
		return ProviderList{}, err
	}
	hasOrganization := func(p Provider) bool { return p.OrganizationID != nil && *p.OrganizationID != "" }
	list := slices.DeleteFunc(slices.Clone(own), hasOrganization)
	if p.organizations {
		ids, err := p.managedOrganizations(ctx, user)
		if err != nil {
			return ProviderList{}, err
		}
		if len(ids) > 0 {
			theirs, err := p.Auth().DB().Find[Provider](ctx, db.In("organizationId", ids), db.NoLimit())
			if err != nil {
				return ProviderList{}, err
			}
			list = append(list, theirs...)
		}
	} else {
		list = append(list, slices.DeleteFunc(own, func(p Provider) bool { return !hasOrganization(p) })...)
	}
	out := ProviderList{Providers: make([]ProviderInfo, 0, len(list))}
	for i := range list {
		out.Providers = append(out.Providers, p.info(r, &list[i]))
	}
	return out, nil
}

// checkMetadataSize bounds the documents of a registration.
func (p *Plugin) checkMetadataSize(idp, sp *string) error {
	limit := p.config.SAML.MaxMetadataSize
	for _, d := range []struct {
		kind string
		text *string
	}{{"IdP", idp}, {"SP", sp}} {
		if d.text != nil && len(*d.text) > limit {
			return badRequest(fmt.Sprintf("%s metadata exceeds maximum allowed size (%d bytes)", d.kind, limit))
		}
	}
	return nil
}

func (in *SAMLIDPInput) metadata() *string {
	if in.Document != nil {
		return &in.Document.Metadata
	}
	return nil
}

func (in *SAMLSPInput) metadata() *string {
	if in == nil {
		return nil
	}
	return in.Metadata
}

// builtInAccounts are provider ids of accounts that other plugins create.
var builtInAccounts = []string{"credential", "email-otp", "magic-link", "phone-number", "anonymous", "siwe"}

// reserved reports whether accounts with the id could belong to something else
// than an SSO provider. Whoever registered one with it could sign in to them, or
// remove them with the provider.
func (p *Plugin) reserved(ctx context.Context, r *betterauth.Request, id string) (bool, error) {
	linking := &p.Auth().Config().Account.Linking
	taken := slices.Concat(builtInAccounts, p.Auth().ProviderIDs(), linking.TrustedProviders)
	for i := range p.config.Providers {
		taken = append(taken, p.config.Providers[i].ID)
	}
	if linking.TrustedProvidersFunc != nil {
		trusted, err := linking.TrustedProvidersFunc(ctx)
		if err != nil {
			return false, err
		}
		taken = append(taken, trusted...)
	}
	id = lookalike(id)
	return slices.ContainsFunc(taken, func(other string) bool { return lookalike(other) == id }), nil
}

// lookalike returns the same for ids that a database may take for equal. Common
// collations ignore case, accents, width, invisible characters and spaces at the
// end.
func lookalike(id string) string {
	id = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.M, unicode.C) {
			return -1
		}
		return unicode.ToLower(r)
	}, norm.NFKD.String(id))
	return strings.TrimSpace(id)
}

func (p *Plugin) mayRegister(ctx context.Context, u *betterauth.User) error {
	limit := p.config.MaxProviders
	if p.config.MaxProvidersFunc != nil {
		var err error
		if limit, err = p.config.MaxProvidersFunc(ctx, u); err != nil {
			return err
		}
	}
	if limit == 0 || p.config.DisableRegistration {
		return betterauth.StatusError(http.StatusForbidden, "SSO provider registration is disabled")
	}
	n, err := p.Auth().DB().Count[Provider](ctx, db.Eq("userId", u.ID))
	if err != nil {
		return err
	}
	if limit >= 0 && n >= limit {
		return betterauth.StatusError(http.StatusForbidden, "You have reached the maximum number of SSO providers")
	}
	return nil
}

// checkReadOnly refuses input for columns that only the application sets. The
// binding leaves it out, but whoever sends it should learn that it has no effect.
func (p *Plugin) checkReadOnly(r *betterauth.Request) error {
	body := r.Body()
	for _, c := range p.config.Table.Extra {
		if _, given := body[c.Name]; given && c.ReadOnly {
			return badRequest(c.Name + " is not allowed to be set")
		}
	}
	return nil
}

func (p *Plugin) registerProvider(ctx context.Context, r *betterauth.Request, in *RegisterInput) (RegisteredProvider, error) {
	user := &r.Session().User
	if err := p.mayRegister(ctx, user); err != nil {
		return RegisteredProvider{}, err
	}
	if err := p.checkReadOnly(r); err != nil {
		return RegisteredProvider{}, err
	}
	extra, err := db.ParseCreate(p.config.Table.Extra, in.Extra)
	if err != nil {
		return RegisteredProvider{}, betterauth.InputError(err)
	}
	if in.SAML != nil {
		if err := p.checkMetadataSize(in.SAML.IDP.metadata(), in.SAML.SP.metadata()); err != nil {
			return RegisteredProvider{}, err
		}
	}
	provider := &Provider{ProviderID: in.ProviderID, Issuer: in.Issuer, Domain: in.Domain, UserID: user.ID, Extra: extra}
	if in.OrganizationID != "" {
		m, err := p.membership(ctx, in.OrganizationID, user.ID)
		switch {
		case err != nil:
			return RegisteredProvider{}, err
		case m == nil:
			return RegisteredProvider{}, badRequest("You are not a member of the organization")
		case !m.manages():
			return RegisteredProvider{}, betterauth.StatusError(http.StatusForbidden, "You must be an organization owner or admin to register SSO providers")
		}
		provider.OrganizationID = &in.OrganizationID
	}
	if reserved, err := p.reserved(ctx, r, in.ProviderID); err != nil {
		return RegisteredProvider{}, err
	} else if reserved {
		p.Auth().Logger().WarnContext(ctx, "registration of an SSO provider with a reserved id refused", "provider", in.ProviderID)
		return RegisteredProvider{}, betterauth.StatusError(http.StatusUnprocessableEntity, "This providerId is reserved and cannot be used for an SSO provider")
	}
	if existing, err := p.stored(ctx, db.Eq("providerId", in.ProviderID)); err != nil {
		return RegisteredProvider{}, err
	} else if existing != nil {
		return RegisteredProvider{}, errProviderExists
	}
	if in.OIDC != nil {
		if provider.OIDCConfig, err = p.registeredOIDC(ctx, r, in); err != nil {
			return RegisteredProvider{}, err
		}
	}
	if in.SAML != nil {
		if provider.SAMLConfig, err = p.registeredSAML(in); err != nil {
			return RegisteredProvider{}, err
		}
	}
	token, err := p.insert(ctx, provider)
	if err != nil {
		return RegisteredProvider{}, err
	}

	out := RegisteredProvider{
		ID: provider.ID, ProviderID: provider.ProviderID, Issuer: provider.Issuer, Domain: provider.Domain,
		UserID: provider.UserID, OrganizationID: provider.OrganizationID,
		OIDCConfig: StoredConfig[OIDCConfig]{provider.OIDCConfig}, SAMLConfig: StoredConfig[SAMLConfig]{provider.SAMLConfig},
		RedirectURI: p.config.redirectURI(r.BaseURL(), provider.ProviderID), Extra: p.visible(provider),
	}
	if p.config.DomainVerification.Enabled {
		out.DomainVerified, out.DomainVerificationToken = new(false), token
	}
	return out, nil
}

var errProviderExists = betterauth.StatusError(http.StatusUnprocessableEntity, "SSO provider with this providerId already exists")

// members returns the JSON object of a value.
func members(v any) (map[string]any, error) {
	b, err := jsonx.Marshal(v)
	if err != nil {
		return nil, err
	}
	decoded, err := jsonx.Decode(b)
	if err != nil {
		return nil, err
	}
	m, _ := decoded.(map[string]any)
	return m, nil
}

func encodeMembers(m map[string]any) (*string, error) {
	b, err := jsonx.Marshal(m)
	if err != nil {
		return nil, err
	}
	return new(string(b)), nil
}

func deref[S ~string](s *S) S {
	if s == nil {
		return ""
	}
	return *s
}

// endpoints returns the settings that discovery and the checks work on.
func (s *OIDCSettings) endpoints() *OIDCConfig {
	return &OIDCConfig{
		DiscoveryURL: deref(s.DiscoveryURL), TokenEndpointAuth: deref(s.TokenEndpointAuth), Endpoints: oauth.Endpoints{
			AuthorizationURL: deref(s.AuthorizationURL), TokenURL: deref(s.TokenURL), UserInfoURL: deref(s.UserInfoURL), KeysURL: deref(s.KeysURL),
		},
	}
}

// registeredOIDC checks an OpenID Connect provider, discovers what is missing and
// returns the configuration to store.
func (p *Plugin) registeredOIDC(ctx context.Context, r *betterauth.Request, in *RegisterInput) (*string, error) {
	c := in.OIDC.endpoints()
	if err := c.checkEndpoints(r.TrustsTarget); err != nil {
		return nil, discoveryResponse(err)
	}
	m, err := members(in.OIDC)
	if err != nil {
		return nil, err
	}
	if in.OIDC.SkipDiscovery != nil && *in.OIDC.SkipDiscovery {
		c.TokenEndpointAuth = cmp.Or(c.TokenEndpointAuth, oauth.AuthBasic)
		c.DiscoveryURL = cmp.Or(c.DiscoveryURL, in.Issuer+"/.well-known/openid-configuration")
	} else if c, err = p.discover(ctx, in.Issuer, c, r.TrustsTarget); err != nil {
		return nil, discoveryResponse(err)
	}
	delete(m, "skipDiscovery")
	m["issuer"], m["overrideUserInfo"] = in.Issuer, in.UpdateUserInfo || p.config.UpdateUserInfo
	for name, value := range map[string]string{
		"discoveryEndpoint": c.DiscoveryURL, "authorizationEndpoint": c.AuthorizationURL, "tokenEndpoint": c.TokenURL,
		"userInfoEndpoint": c.UserInfoURL, "jwksEndpoint": c.KeysURL, "tokenEndpointAuthentication": string(c.TokenEndpointAuth),
	} {
		if value != "" {
			m[name] = value
		}
	}
	if err := p.checkClientAuth(in.ProviderID, c.TokenEndpointAuth, deref(in.OIDC.ClientSecret)); err != nil {
		return nil, err
	}
	return encodeMembers(m)
}

// checkClientAuth makes sure that there is something to authenticate with.
func (p *Plugin) checkClientAuth(providerID string, method oauth.AuthMethod, secret string) error {
	if method != oauth.AuthPrivateKeyJWT {
		if secret == "" {
			return badRequest("clientSecret is required when using client_secret_basic or client_secret_post authentication")
		}
		return nil
	}
	if configured := p.config.configured(providerID); p.config.ResolvePrivateKey == nil && (configured == nil || configured.PrivateKey == nil) {
		return badRequest("private_key_jwt authentication requires either a resolvePrivateKey callback or a privateKey in defaultSSO")
	}
	return nil
}

// registeredSAML checks a SAML provider and returns the configuration to store.
func (p *Plugin) registeredSAML(in *RegisterInput) (*string, error) {
	policy := p.config.policy()
	if err := policy.CheckConfig(string(deref(in.SAML.SignatureAlgorithm)), string(deref(in.SAML.DigestAlgorithm)), p.Auth().Logger()); err != nil {
		return nil, samlError(err)
	}
	m, err := members(in.SAML)
	if err != nil {
		return nil, err
	}
	m["issuer"] = in.Issuer
	text, err := encodeMembers(m)
	if err != nil {
		return nil, err
	}
	c, err := parseConfig[SAMLConfig](text)
	if err != nil {
		return nil, err
	}
	return text, c.check()
}

// check makes sure that responses can be verified.
func (c *SAMLConfig) check() error {
	if c.IDP.Metadata == "" && c.certificates() == nil {
		return ErrCertificateMissing
	}
	if err := c.checkAuthority(); err != nil {
		return err
	}
	return c.checkSPMetadata()
}

// insert stores a new provider and, with domain verification, a token for it.
// Both are stored or none, also on a database without transactions: a provider
// that is left behind would make another attempt fail as a duplicate.
func (p *Plugin) insert(ctx context.Context, provider *Provider) (token string, err error) {
	verify := p.config.DomainVerification.Enabled
	identifier, vetoed := p.verificationName(provider.ProviderID), false
	if verify {
		if provider.Extra == nil {
			provider.Extra = db.Values{}
		}
		provider.Extra[verifiedColumn] = false
	}
	inserted := false
	err = p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		inserted, vetoed, token = false, false, ""
		if err := p.Auth().DB().Insert(ctx, provider); err != nil {
			return err
		}
		inserted = true
		if !verify {
			return nil
		}
		token = secret.RandomString(24)
		err := p.Auth().Verifications.Create(ctx, &betterauth.Verification{Identifier: identifier, Value: token, ExpiresAt: time.Now().Add(domainTokenTTL)})
		if errors.Is(err, betterauth.ErrCancelWrite) {
			vetoed = true
			return errVerificationCanceled
		}
		return err
	})
	if err == nil {
		return token, nil
	}
	if inserted {
		// The transaction may have committed and only a hook after it failed. Then
		// the token of this call is stored, and both stay.
		ctx := context.WithoutCancel(ctx)
		keep := false
		if token != "" && !vetoed {
			v, lookupErr := p.Auth().Verifications.Get(ctx, identifier)
			keep = lookupErr == nil && v.Value == token
		}
		if !keep {
			if _, undoErr := p.Auth().DB().Delete[Provider](ctx, db.Eq("id", provider.ID)); undoErr != nil {
				err = errors.Join(err, undoErr)
			}
		}
	}
	if errors.Is(err, db.ErrUnique) {
		return "", errProviderExists
	}
	return "", err
}

// Mutation is a change to a stored provider, for Config.GuardMutation. It says
// nothing about the new configuration, which may contain secrets.
type Mutation struct {
	// Delete is false for an update.
	Delete bool
	// ChangesAuthentication is set if an update affects who can sign in: the
	// identity provider, its keys, or how its answers are verified.
	ChangesAuthentication bool

	ID             string
	ProviderID     string
	OrganizationID *string
	// Reference identifies the current state of the provider.
	Reference Reference
}

// guard asks the application. The transaction holds the lock on the provider.
func (p *Plugin) guard(ctx context.Context, provider *Provider, m Mutation) error {
	if p.config.GuardMutation == nil {
		return nil
	}
	ref, err := p.reference(provider)
	if err != nil {
		return err
	}
	m.ID, m.ProviderID, m.OrganizationID, m.Reference = provider.ID, provider.ProviderID, provider.OrganizationID, *ref
	if p.config.GuardMutation(ctx, m) != nil {
		// The error may contain details that are no business of the log.
		p.Auth().Logger().ErrorContext(ctx, "SSO provider mutation guard rejected the mutation")
		return ErrMutationRejected
	}
	return nil
}

// change runs f on a provider the user may manage, in a transaction and with a
// lock that keeps sign-ins with the provider waiting.
func (p *Plugin) change(ctx context.Context, r *betterauth.Request, providerID string, f func(ctx context.Context, provider *Provider) error) error {
	seen, err := p.managed(ctx, r, providerID)
	if err != nil {
		return err
	}
	return p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		if p.config.GuardMutation != nil && !db.CanRollBack(ctx) {
			return ErrMutationNeedsTransaction
		}
		provider, err := p.lock(ctx, seen.ID, providerID)
		if err != nil {
			return err
		}
		if provider == nil {
			return errProviderNotFound
		}
		return f(ctx, provider)
	})
}

// deleteAccounts removes the accounts of a provider, each by its own id: the
// database may take the id of the provider for that of others as well, in MySQL
// "cređential" for the "credential" of all passwords.
func (p *Plugin) deleteAccounts(ctx context.Context, providerID string) error {
	var ids []string
	for account, err := range p.Auth().DB().All[betterauth.Account](ctx, db.Eq("providerId", providerID)) {
		if err != nil {
			return err
		}
		if account.ProviderID == providerID {
			ids = append(ids, account.ID)
		}
	}
	for chunk := range slices.Chunk(ids, 500) { // older versions of SQLite bind 999 values
		if _, err := p.Auth().DB().Delete[betterauth.Account](ctx, db.In("id", chunk)); err != nil {
			return err
		}
	}
	return nil
}

func (p *Plugin) deleteProvider(ctx context.Context, r *betterauth.Request, in *ProviderInput) (betterauth.SuccessResult, error) {
	err := p.change(ctx, r, in.ProviderID, func(ctx context.Context, provider *Provider) error {
		if err := p.guard(ctx, provider, Mutation{Delete: true}); err != nil {
			return err
		}
		// Another provider could take the id and with it the accounts.
		if err := p.deleteAccounts(ctx, provider.ProviderID); err != nil {
			return err
		}
		_, err := p.Auth().DB().Delete[Provider](ctx, db.Eq("id", provider.ID))
		return err
	})
	if err != nil {
		return betterauth.SuccessResult{}, err
	}
	return betterauth.SuccessResult{Success: true}, nil
}

func (p *Plugin) updateProvider(ctx context.Context, r *betterauth.Request, in *UpdateInput) (ProviderInfo, error) {
	if err := p.checkReadOnly(r); err != nil {
		return ProviderInfo{}, err
	}
	extra, err := db.ParseUpdate(p.config.Table.Extra, in.Extra)
	if err != nil {
		return ProviderInfo{}, betterauth.InputError(err)
	}
	if deref(in.Issuer) == "" && deref(in.Domain) == "" && in.SAML == nil && in.OIDC == nil && len(extra) == 0 {
		return ProviderInfo{}, badRequest("No fields provided for update")
	}
	var updated *Provider
	err = p.change(ctx, r, in.ProviderID, func(ctx context.Context, provider *Provider) error {
		set := db.Patch(maps.Clone(extra))
		if set == nil {
			set = db.Patch{}
		}
		identity := in.Issuer != nil && *in.Issuer != provider.Issuer
		trust := false
		if in.Issuer != nil {
			set["issuer"] = *in.Issuer
		}
		if in.Domain != nil {
			if set["domain"] = *in.Domain; *in.Domain != provider.Domain && p.config.DomainVerification.Enabled {
				set[verifiedColumn] = false
			}
		}
		if in.SAML != nil {
			text, changes, err := p.updatedSAML(provider, in)
			if err != nil {
				return err
			}
			identity, trust = identity || changes.identity, changes.certificates
			set["samlConfig"] = text
		}
		if in.OIDC != nil {
			text, changed, err := p.updatedOIDC(r, provider, in)
			if err != nil {
				return err
			}
			identity = identity || changed
			set["oidcConfig"] = text
		}
		if err := p.guard(ctx, provider, Mutation{ChangesAuthentication: identity || trust}); err != nil {
			return err
		}
		if identity {
			// Accounts are linked to the id of the provider. With another identity
			// provider behind it, its users would get the accounts of these.
			linked, err := p.Auth().DB().Count[betterauth.Account](ctx, db.Eq("providerId", in.ProviderID))
			if err != nil {
				return err
			}
			if linked > 0 {
				return betterauth.StatusError(http.StatusConflict, "Cannot change SSO provider identity fields while linked accounts exist")
			}
		}
		var err error
		updated, err = p.Auth().DB().Update[Provider](ctx, set, db.Eq("id", provider.ID))
		return err
	})
	if err != nil {
		return ProviderInfo{}, err
	}
	return p.info(r, updated), nil
}

func notConfigured(kind string) error {
	return badRequest(fmt.Sprintf("Cannot update %s config for a provider that doesn't have %s configured", kind, kind))
}

// updatedOIDC returns the merged configuration, and whether users are now
// authenticated by somebody else.
func (p *Plugin) updatedOIDC(r *betterauth.Request, provider *Provider, in *UpdateInput) (text string, identity bool, err error) {
	if err := in.OIDC.endpoints().checkEndpoints(r.TrustsTarget); err != nil {
		return "", false, discoveryResponse(err)
	}
	current, err := rawConfig(provider.OIDCConfig)
	if err != nil || current == nil {
		return "", false, notConfigured("OIDC")
	}
	changes, err := members(in.OIDC)
	if err != nil {
		return "", false, err
	}
	merged := maps.Clone(current)
	maps.Copy(merged, changes)
	merged["issuer"] = cmp.Or(deref(in.Issuer), stringOf(current, "issuer"), provider.Issuer)
	if err := p.checkClientAuth(in.ProviderID, oauth.AuthMethod(stringOf(merged, "tokenEndpointAuthentication")), stringOf(merged, "clientSecret")); err != nil {
		return "", false, err
	}
	for _, name := range []string{"authorizationEndpoint", "clientId", "discoveryEndpoint", "jwksEndpoint", "tokenEndpoint", "userInfoEndpoint"} {
		identity = identity || !reflect.DeepEqual(current[name], merged[name])
	}
	encoded, err := encodeMembers(merged)
	return deref(encoded), identity, err
}

// samlChanges says what an update of a SAML configuration affects.
type samlChanges struct {
	// identity is who authenticates users and for whom.
	identity bool
	// certificates are who can sign. They change when the identity provider renews
	// its key, which does not affect linked accounts.
	certificates bool
}

func (p *Plugin) updatedSAML(provider *Provider, in *UpdateInput) (string, samlChanges, error) {
	none := samlChanges{}
	var idpMetadata *string
	if in.SAML.IDP != nil {
		idpMetadata = in.SAML.IDP.Metadata
	}
	if err := p.checkMetadataSize(idpMetadata, in.SAML.SP.metadata()); err != nil {
		return "", none, err
	}
	policy := p.config.policy()
	if err := policy.CheckConfig(string(deref(in.SAML.SignatureAlgorithm)), string(deref(in.SAML.DigestAlgorithm)), p.Auth().Logger()); err != nil {
		return "", none, samlError(err)
	}
	current, err := rawConfig(provider.SAMLConfig)
	if err != nil || current == nil {
		return "", none, notConfigured("SAML")
	}
	changes, err := members(in.SAML)
	if err != nil {
		return "", none, err
	}
	merged := maps.Clone(current)
	for name, v := range changes {
		switch name {
		case "idpMetadata", "spMetadata":
			// What an update does not mention stays.
			nested, _ := current[name].(map[string]any)
			if nested = maps.Clone(nested); nested == nil {
				nested = map[string]any{}
			}
			update, _ := v.(map[string]any)
			maps.Copy(nested, update)
			merged[name] = nested
		default:
			if merged[name] = v; v == nil {
				delete(merged, name)
			}
		}
	}
	merged["issuer"] = cmp.Or(deref(in.Issuer), stringOf(current, "issuer"), provider.Issuer)
	encoded, err := encodeMembers(merged)
	if err != nil {
		return "", none, err
	}
	before, err := provider.SAML()
	if err != nil {
		return "", none, err
	}
	after, err := parseConfig[SAMLConfig](encoded)
	if err != nil {
		return "", none, err
	}
	if err := after.check(); err != nil {
		return "", none, err
	}
	diff, err := compareSAML(before, after)
	return *encoded, diff, err
}

// boundary is what decides which users a configuration signs in.
type boundary struct {
	IDP, SignOnRedirect, SignOnPost string
	SP, NameIDFormat, Audience      string
	Consumers                       []string
	SignedAssertions                bool
}

func (c *SAMLConfig) boundary(idp *saml.IdentityProvider) (*boundary, error) {
	b := &boundary{
		IDP: idp.EntityID, SignOnRedirect: idp.SignOnURL(BindingRedirect), SignOnPost: idp.SignOnURL(BindingPost),
		SP: cmp.Or(c.SP.EntityID, c.Issuer), NameIDFormat: c.IdentifierFormat, Audience: c.Audience, SignedAssertions: c.WantAssertionsSigned,
	}
	if c.SP.Metadata == "" {
		return b, nil
	}
	m, err := saml.ParseServiceProvider(c.SP.Metadata)
	if err != nil {
		return nil, err
	}
	b.SP, b.Consumers, b.SignedAssertions = m.EntityID, m.ConsumerURLs, m.WantAssertionsSigned
	if len(m.NameIDFormats) > 0 {
		b.NameIDFormat = m.NameIDFormats[0]
	}
	return b, nil
}

func compareSAML(before, after *SAMLConfig) (samlChanges, error) {
	next, err := after.identityProvider()
	if err != nil {
		return samlChanges{}, badRequest("Invalid SAML identity provider configuration").Because(err)
	}
	previous, err := before.identityProvider()
	if err != nil {
		// Nobody can have signed in with it.
		return samlChanges{true, true}, nil
	}
	a, errA := before.boundary(previous)
	b, errB := after.boundary(next)
	if errA != nil || errB != nil {
		return samlChanges{true, true}, nil
	}
	certificates := func(idp *saml.IdentityProvider) []string {
		return slices.Sorted(slices.Values(idp.SigningCertificates()))
	}
	return samlChanges{
		identity:     !reflect.DeepEqual(a, b),
		certificates: !slices.Equal(certificates(previous), certificates(next)),
	}, nil
}
