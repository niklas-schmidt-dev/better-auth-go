package sso

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/saml"
)

// Provider is an identity provider, as it is stored or, without an ID, as it is
// configured in code.
type Provider struct {
	ID         string `db:"id"`
	ProviderID string `db:"providerId,unique"`
	Issuer     string `db:"issuer"`
	// OIDCConfig and SAMLConfig are JSON and contain secrets. See [Provider.OIDC]
	// and [Provider.SAML].
	OIDCConfig *string `db:"oidcConfig"`
	SAMLConfig *string `db:"samlConfig"`
	// UserID is the user who registered it.
	UserID         string  `db:"userId,ref=user.id,optional"`
	OrganizationID *string `db:"organizationId"`
	// Domain is the email domain of its users, or several separated by commas.
	Domain string `db:"domain"`
	// Extra holds additional columns, and domainVerified, which only exists with
	// DomainVerification.
	Extra db.Values `db:",extra"`
}

// TableKey implements db.Model.
func (Provider) TableKey() string { return "ssoProvider" }

const verifiedColumn = "domainVerified"

// DomainVerified reports whether the domain is verified, see
// [DomainVerification].
func (p *Provider) DomainVerified() bool {
	verified, _ := p.Extra[verifiedColumn].(bool)
	return verified
}

// OIDC returns the OpenID Connect configuration, or nil if there is none.
func (p *Provider) OIDC() (*OIDCConfig, error) { return parseConfig[OIDCConfig](p.OIDCConfig) }

// SAML returns the SAML configuration, or nil if there is none.
func (p *Provider) SAML() (*SAMLConfig, error) { return parseConfig[SAMLConfig](p.SAMLConfig) }

// LogValue implements slog.LogValuer, without the secrets.
func (p *Provider) LogValue() slog.Value { return slog.StringValue(p.ProviderID) }

func parseConfig[T any](text *string) (*T, error) {
	if text == nil || *text == "" {
		return nil, nil
	}
	c := new(T)
	if err := jsonx.Unmarshal([]byte(*text), &c); err != nil {
		// The error of the decoder could quote a secret.
		return nil, errors.New("sso: stored provider configuration is not valid")
	}
	return c, nil
}

// OIDCConfig is the OpenID Connect side of a provider.
type OIDCConfig struct {
	Issuer string
	// DisablePKCE does not send a code challenge, for providers that refuse it.
	DisablePKCE  bool
	ClientID     string
	ClientSecret string
	// DiscoveryURL is where endpoints come from that are not set here. The default
	// is below the issuer.
	DiscoveryURL string
	// Endpoints has the URLs of the provider. EndSessionURL and
	// PushedAuthorizationURL have no effect.
	oauth.Endpoints
	// TokenEndpointAuth is oauth.AuthBasic (the default), oauth.AuthPost or
	// oauth.AuthPrivateKeyJWT.
	TokenEndpointAuth oauth.AuthMethod
	// PrivateKeyID and PrivateKeyAlgorithm replace the id and the algorithm of the
	// key for oauth.AuthPrivateKeyJWT.
	PrivateKeyID        string
	PrivateKeyAlgorithm jose.Algorithm
	// AssertionAudience is whom the assertions of oauth.AuthPrivateKeyJWT are for,
	// oauth.AudienceTokenEndpoint by default.
	AssertionAudience oauth.AssertionAudience
	// Scopes default to openid, email, profile and offline_access.
	Scopes  []string
	Mapping *OIDCMapping
	// UpdateUserInfo overwrites existing users with the profile at every sign-in.
	UpdateUserInfo bool
	// AllowIDPInitiated starts a new flow when the provider sends a user back that
	// this server did not send there.
	AllowIDPInitiated bool
	// Extra holds members this version does not know.
	Extra map[string]any
}

// oidcJSON is the stored form of an OIDCConfig.
type oidcJSON struct {
	Issuer                string                  `json:"issuer,omitzero"`
	ClientID              string                  `json:"clientId"`
	ClientSecret          string                  `json:"clientSecret,omitzero"`
	DiscoveryEndpoint     string                  `json:"discoveryEndpoint,omitzero"`
	AuthorizationEndpoint string                  `json:"authorizationEndpoint,omitzero"`
	TokenEndpoint         string                  `json:"tokenEndpoint,omitzero"`
	UserInfoEndpoint      string                  `json:"userInfoEndpoint,omitzero"`
	JWKSEndpoint          string                  `json:"jwksEndpoint,omitzero"`
	TokenEndpointAuth     oauth.AuthMethod        `json:"tokenEndpointAuthentication,omitzero"`
	PrivateKeyID          string                  `json:"privateKeyId,omitzero"`
	PrivateKeyAlgorithm   jose.Algorithm          `json:"privateKeyAlgorithm,omitzero"`
	AssertionAudience     oauth.AssertionAudience `json:"clientAssertionAudience,omitzero"`
	Scopes                []string                `json:"scopes,omitzero"`
	Mapping               *OIDCMapping            `json:"mapping,omitzero"`
	OverrideUserInfo      bool                    `json:"overrideUserInfo,omitzero"`
	AllowIDPInitiated     bool                    `json:"allowIdpInitiated,omitzero"`
	Extra                 map[string]any          `json:",embed"`
	PKCE                  bool                    `json:"pkce"`
}

// MarshalJSON implements json.Marshaler.
func (c OIDCConfig) MarshalJSON() ([]byte, error) {
	return jsonx.Marshal(oidcJSON{
		Issuer: c.Issuer, ClientID: c.ClientID, ClientSecret: c.ClientSecret, DiscoveryEndpoint: c.DiscoveryURL,
		AuthorizationEndpoint: c.AuthorizationURL, TokenEndpoint: c.TokenURL, UserInfoEndpoint: c.UserInfoURL, JWKSEndpoint: c.KeysURL,
		TokenEndpointAuth: c.TokenEndpointAuth, PrivateKeyID: c.PrivateKeyID, PrivateKeyAlgorithm: c.PrivateKeyAlgorithm,
		AssertionAudience: c.AssertionAudience,
		Scopes:            c.Scopes, Mapping: c.Mapping, OverrideUserInfo: c.UpdateUserInfo, AllowIDPInitiated: c.AllowIDPInitiated,
		Extra: c.Extra, PKCE: !c.DisablePKCE,
	})
}

// UnmarshalJSON implements json.Unmarshaler.
func (c *OIDCConfig) UnmarshalJSON(b []byte) error {
	var v oidcJSON
	err := jsonx.Unmarshal(b, &v)
	*c = OIDCConfig{
		Issuer: v.Issuer, DisablePKCE: !v.PKCE, ClientID: v.ClientID, ClientSecret: v.ClientSecret, DiscoveryURL: v.DiscoveryEndpoint,
		Endpoints: oauth.Endpoints{
			AuthorizationURL: v.AuthorizationEndpoint, TokenURL: v.TokenEndpoint, UserInfoURL: v.UserInfoEndpoint, KeysURL: v.JWKSEndpoint,
		},
		TokenEndpointAuth: v.TokenEndpointAuth, PrivateKeyID: v.PrivateKeyID, PrivateKeyAlgorithm: v.PrivateKeyAlgorithm,
		AssertionAudience: v.AssertionAudience,
		Scopes:            v.Scopes, Mapping: v.Mapping, UpdateUserInfo: v.OverrideUserInfo, AllowIDPInitiated: v.AllowIDPInitiated, Extra: v.Extra,
	}
	return err
}

// JSONSchema implements bind.Schemaer.
func (OIDCConfig) JSONSchema() *bind.Schema { return bind.SchemaOf(reflect.TypeFor[oidcJSON]()) }

// OIDCMapping names the claims to read. The defaults are email, email_verified,
// name and picture.
type OIDCMapping struct {
	Email         string `json:"email,omitzero"`
	EmailVerified string `json:"emailVerified,omitzero"`
	Name          string `json:"name,omitzero"`
	Image         string `json:"image,omitzero"`
	// ExtraFields maps names in Provisioning.UserInfo and additional user columns
	// to claims.
	ExtraFields FieldNames `json:"extraFields,omitzero"`
}

// FieldNames maps names here to names at the provider.
type FieldNames map[string]string

// UnmarshalJSON implements json.Unmarshaler. Values that are no text are
// accepted by the TypeScript server and converted here.
func (f *FieldNames) UnmarshalJSON(b []byte) error {
	var values map[string]any
	if err := jsonx.Unmarshal(b, &values); err != nil {
		return err
	}
	*f = make(FieldNames, len(values))
	for name, v := range values {
		(*f)[name] = js.String(v)
	}
	return nil
}

// SAMLConfig is the SAML side of a provider.
type SAMLConfig struct {
	// Issuer is the entity id of this server, unless SP.EntityID is set.
	Issuer string `json:"issuer,omitzero"`
	// EntryPoint is the sign-on URL of the identity provider with the redirect
	// binding, unless IDP says otherwise.
	EntryPoint string `json:"entryPoint,omitzero"`
	// Certificates verify signatures, unless IDP has its own.
	Certificates Certificates `json:"cert,omitzero"`
	// Audience has to be named in an assertion in addition to the entity id.
	Audience string `json:"audience,omitzero"`
	// CallbackURL is where users go if nothing else says where, and
	// IDPInitiatedCallbackURL where they go after a sign-in that the identity
	// provider started. Neither is the URL that receives responses.
	CallbackURL             string `json:"callbackUrl,omitzero"`
	IDPInitiatedCallbackURL string `json:"idpInitiatedCallbackUrl,omitzero"`

	IDP SAMLIdentityProvider `json:"idpMetadata"`
	SP  SAMLServiceProvider  `json:"spMetadata,omitzero"`

	// WantAssertionsSigned demands a signature on the assertion itself. A signed
	// response is not enough then.
	WantAssertionsSigned bool `json:"wantAssertionsSigned,omitzero"`
	// AuthnRequestsSigned signs requests with PrivateKey or SP.PrivateKey.
	AuthnRequestsSigned bool      `json:"authnRequestsSigned,omitzero"`
	SignatureAlgorithm  Algorithm `json:"signatureAlgorithm,omitzero"`
	DigestAlgorithm     Algorithm `json:"digestAlgorithm,omitzero"`
	// IdentifierFormat is the NameID format to ask for.
	IdentifierFormat string       `json:"identifierFormat,omitzero"`
	PrivateKey       string       `json:"privateKey,omitzero"`
	Mapping          *SAMLMapping `json:"mapping,omitzero"`
	// Extra holds members this version does not know.
	Extra map[string]any `json:",embed"`
}

// SAMLIdentityProvider describes the identity provider, either with its metadata
// document or with an entity id and the other fields.
type SAMLIdentityProvider struct {
	Metadata     string        `json:"metadata,omitzero"`
	EntityID     string        `json:"entityID,omitzero"`
	Certificates Certificates  `json:"cert,omitzero"`
	SignOn       []SAMLService `json:"singleSignOnService,omitzero"`
	Logout       []SAMLService `json:"singleLogoutService,omitzero"`
	// AssertionsEncrypted demands encrypted assertions. SP.DecryptionKey opens
	// them.
	AssertionsEncrypted bool `json:"isAssertionEncrypted,omitzero"`
	// Extra holds members that this server has no use for, such as the private
	// keys of the identity provider.
	Extra map[string]any `json:",embed"`
}

// SAMLServiceProvider describes this server to the identity provider.
type SAMLServiceProvider struct {
	// Metadata replaces the generated document.
	Metadata             string `json:"metadata,omitzero"`
	EntityID             string `json:"entityID,omitzero"`
	PrivateKey           string `json:"privateKey,omitzero"`
	PrivateKeyPassphrase string `json:"privateKeyPass,omitzero"`
	DecryptionKey        string `json:"encPrivateKey,omitzero"`
	DecryptionPassphrase string `json:"encPrivateKeyPass,omitzero"`
	// Extra holds members this version does not know.
	Extra map[string]any `json:",embed"`
}

// SAMLService is an endpoint of an identity provider.
type SAMLService struct {
	Binding  string `json:"Binding"`
	Location string `json:"Location" check:"url"`
}

// Bindings for SAMLService.
const (
	BindingRedirect = saml.BindingRedirect
	BindingPost     = saml.BindingPost
)

// SAMLMapping names the attributes to read. The defaults are email, givenName,
// surname and displayName. The name falls back to the address.
type SAMLMapping struct {
	// Email is where the address is. If there is none, it is the NameID, but only
	// with the format for addresses: others name a user without saying how. Without
	// a mapping, the attributes that many providers use come after that.
	Email         string `json:"email,omitzero"`
	EmailVerified string `json:"emailVerified,omitzero"`
	Name          string `json:"name,omitzero"`
	FirstName     string `json:"firstName,omitzero"`
	LastName      string `json:"lastName,omitzero"`
	// ExtraFields maps names in Provisioning.UserInfo and additional user columns
	// to attributes.
	ExtraFields FieldNames `json:"extraFields,omitzero"`
}

// Certificates are one or more certificates in PEM or as bare base64. Several
// allow to change them without an interruption. In JSON a single one is a string.
type Certificates []string

// MarshalJSON implements json.Marshaler.
func (c Certificates) MarshalJSON() ([]byte, error) {
	if len(c) == 1 {
		return jsonx.Marshal(c[0])
	}
	return jsonx.Marshal([]string(c))
}

// UnmarshalJSON implements json.Unmarshaler.
func (c *Certificates) UnmarshalJSON(b []byte) error {
	var one string
	if jsonx.Unmarshal(b, &one) == nil {
		*c = Certificates{one}
		return nil
	}
	return jsonx.Unmarshal(b, (*[]string)(c))
}

// certificates returns those that verify signatures, or nil if they are in the
// metadata.
func (c *SAMLConfig) certificates() Certificates {
	if c.IDP.Certificates != nil {
		return c.IDP.Certificates
	}
	return c.Certificates
}

// IdentityProviderEntityID returns the entity id of the identity provider, which
// is the issuer in Identity.Account.
func (c *SAMLConfig) IdentityProviderEntityID() (string, error) {
	idp, err := c.identityProvider()
	if err != nil {
		return "", err
	}
	return idp.EntityID, nil
}

// RequiresSignedAssertions reports whether an assertion needs a signature of its
// own, which SP.Metadata can demand as well.
func (c *SAMLConfig) RequiresSignedAssertions() (bool, error) {
	if c.SP.Metadata == "" {
		return c.WantAssertionsSigned, nil
	}
	m, err := saml.ParseServiceProvider(c.SP.Metadata)
	if err == nil && len(m.ConsumerURLs) == 0 {
		err = errors.New("no AssertionConsumerService with the POST binding")
	}
	if err != nil {
		return false, ErrInvalidSPMetadata.Because(err)
	}
	return m.WantAssertionsSigned, nil
}

func (c *SAMLConfig) identityProvider() (*saml.IdentityProvider, error) {
	if err := c.checkAuthority(); err != nil {
		return nil, err
	}
	var idp *saml.IdentityProvider
	var err error
	if c.IDP.Metadata != "" {
		idp, err = saml.ParseIdentityProvider(c.IDP.Metadata)
	} else {
		services := func(in []SAMLService) (out []saml.Service) {
			for _, s := range in {
				out = append(out, saml.Service(s))
			}
			return out
		}
		signOn := services(c.IDP.SignOn)
		if c.IDP.SignOn == nil {
			signOn = []saml.Service{{Binding: BindingRedirect, Location: c.EntryPoint}}
		}
		idp, err = saml.NewIdentityProvider(saml.IdentityProviderConfig{
			EntityID: c.IDP.EntityID, SignOn: signOn, Logout: services(c.IDP.Logout),
			Certificates: c.certificates(), WantsSignedRequests: c.AuthnRequestsSigned,
		})
	}
	if err != nil {
		return nil, err
	}
	idp.EncryptedAssertions = c.IDP.AssertionsEncrypted
	return idp, nil
}

// provider returns the configured provider as if it had been stored.
func (p *Plugin) fromConfig(c *ConfiguredProvider, issuer string) (*Provider, error) {
	out := &Provider{ProviderID: c.ID, Issuer: issuer, UserID: "default", Domain: c.Domain}
	if p.config.DomainVerification.Enabled {
		out.Extra = db.Values{verifiedColumn: true}
	}
	set := func(field **string, config any) error {
		b, err := jsonx.Marshal(config)
		if err != nil {
			return err
		}
		*field = new(string(b))
		return nil
	}
	if c.OIDC != nil {
		if err := set(&out.OIDCConfig, c.OIDC); err != nil {
			return nil, err
		}
	}
	if c.SAML != nil {
		if err := set(&out.SAMLConfig, c.SAML); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Protocol is how a provider authenticates users.
type Protocol string

const (
	ProtocolOIDC Protocol = "oidc"
	ProtocolSAML Protocol = "saml"
)

// find returns the provider with the id, or nil. One that is configured in code
// hides one in the database.
func (p *Plugin) find(ctx context.Context, id string, use Protocol) (*Provider, error) {
	if c := p.config.configured(id); c != nil {
		issuer := ""
		switch {
		case use == ProtocolOIDC && c.OIDC != nil:
			issuer = c.OIDC.Issuer
		case use == ProtocolSAML && c.SAML != nil:
			issuer = c.SAML.Issuer
		}
		return p.fromConfig(c, issuer)
	}
	return p.byID(ctx, id)
}

// byID returns the provider of the database with exactly this id, or nil. Many
// collations also match other ids, "gøøgle" for "google". Its owner could
// otherwise act for accounts of the id in the request.
func (p *Plugin) byID(ctx context.Context, id string) (*Provider, error) {
	provider, err := p.stored(ctx, db.Eq("providerId", id))
	if provider != nil && provider.ProviderID != id {
		return nil, nil
	}
	return provider, err
}

// stored returns the first matching provider of the database, or nil.
func (p *Plugin) stored(ctx context.Context, where ...db.Query) (*Provider, error) {
	provider, err := p.Auth().DB().First[Provider](ctx, where...)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sso: load provider: %w", err)
	}
	return provider, nil
}
