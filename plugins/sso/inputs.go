package sso

import (
	"errors"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

// RegisterInput describes a provider and how it speaks OpenID Connect or SAML.
type RegisterInput struct {
	ProviderID string `json:"providerId" doc:"The ID of the provider. This is used to identify the provider during login and callback"`
	Issuer     string `json:"issuer" check:"url" doc:"The issuer URL of the provider"`
	// Domain is the email domain of its users, or several separated by commas.
	Domain string     `json:"domain" doc:"The domain(s) of the provider. For enterprise multi-domain SSO where a single IdP serves multiple email domains, use comma-separated values (e.g., 'company.com,subsidiary.com,acquired-company.com')"`
	OIDC   *OIDCInput `json:"oidcConfig"`
	SAML   *SAMLInput `json:"samlConfig"`
	// OrganizationID hands the provider to an organization, whose owners and admins
	// manage it from then on.
	OrganizationID string `json:"organizationId" check:"optional" doc:"If organization plugin is enabled, the organization id to link the provider to"`
	// UpdateUserInfo overwrites existing users with the profile at every sign-in.
	UpdateUserInfo bool `json:"overrideUserInfo" default:"false" doc:"Override user info with the provider info. Defaults to false"`
	// Extra holds values for the additional columns of Config.Table.
	Extra map[string]any `json:",embed"`
}

// OIDCInput describes an OpenID Connect provider. Endpoints that are missing are
// discovered.
type OIDCInput struct {
	ClientID string `json:"clientId" doc:"The client ID"`
	OIDCSettings
}

// OIDCSettings are the members that a registration and an update have in common.
type OIDCSettings struct {
	ClientSecret     *string `json:"clientSecret,omitzero" doc:"The client secret. Required for client_secret_basic/client_secret_post. Optional for private_key_jwt."`
	AuthorizationURL *string `json:"authorizationEndpoint,omitzero" check:"url" doc:"The authorization endpoint"`
	TokenURL         *string `json:"tokenEndpoint,omitzero" check:"url" doc:"The token endpoint"`
	UserInfoURL      *string `json:"userInfoEndpoint,omitzero" check:"url" doc:"The user info endpoint"`
	// TokenEndpointAuth is oauth.AuthBasic, oauth.AuthPost or
	// oauth.AuthPrivateKeyJWT.
	TokenEndpointAuth   *oauth.AuthMethod `json:"tokenEndpointAuthentication,omitzero" check:"oneof=client_secret_post client_secret_basic private_key_jwt"`
	PrivateKeyID        *string           `json:"privateKeyId,omitzero"`
	PrivateKeyAlgorithm *jose.Algorithm   `json:"privateKeyAlgorithm,omitzero"`
	// AssertionAudience is oauth.AudienceTokenEndpoint (the default) or
	// oauth.AudienceIssuer, for oauth.AuthPrivateKeyJWT.
	AssertionAudience *oauth.AssertionAudience `json:"clientAssertionAudience,omitzero" check:"oneof=issuer token_endpoint"`
	KeysURL           *string                  `json:"jwksEndpoint,omitzero" check:"url" doc:"The JWKS endpoint"`
	DiscoveryURL      *string                  `json:"discoveryEndpoint,omitzero" check:"url"`
	// SkipDiscovery takes the endpoints as they are given.
	SkipDiscovery *bool    `json:"skipDiscovery,omitzero" doc:"Skip OIDC discovery during registration. When true, you must provide authorizationEndpoint, tokenEndpoint, and jwksEndpoint manually."`
	Scopes        []string `json:"scopes,omitzero" check:"optional" doc:"The scopes to request. Defaults to ['openid', 'email', 'profile', 'offline_access']"`
	// PKCE is on unless it points to false. An update without it turns it on.
	PKCE           *bool             `json:"pkce,omitzero" default:"true" doc:"Whether to use PKCE for the authorization flow"`
	UpdateUserInfo *bool             `json:"overrideUserInfo,omitzero"`
	Mapping        *OIDCMappingInput `json:"mapping,omitzero"`
}

// OIDCMappingInput is an OIDCMapping. It has no member for the subject, which
// cannot be mapped.
type OIDCMappingInput struct {
	_             struct{}       `check:"strict"`
	Email         *string        `json:"email,omitzero" doc:"Field mapping for email (defaults to 'email')"`
	EmailVerified *string        `json:"emailVerified,omitzero" doc:"Field mapping for email verification (defaults to 'email_verified')"`
	Name          *string        `json:"name,omitzero" doc:"Field mapping for name (defaults to 'name')"`
	Image         *string        `json:"image,omitzero" doc:"Field mapping for image (defaults to 'picture')"`
	ExtraFields   map[string]any `json:"extraFields,omitzero" check:"optional"`
}

// SAMLInput describes a SAML provider.
type SAMLInput struct {
	EntryPoint              string             `json:"entryPoint" check:"url" doc:"The IdP SSO URL (entry point)"`
	Certificates            *CertificatesInput `json:"cert,omitzero" doc:"IdP signing certificate(s). Pass a single PEM string or an array for rolling rotation. Omit when idpMetadata.metadata XML carries the certs. When both this and idpMetadata.cert are set, idpMetadata.cert wins."`
	Audience                *string            `json:"audience,omitzero"`
	CallbackURL             *string            `json:"callbackUrl,omitzero" check:"regex='^[^#]*$'" msg.regex:"callbackUrl must not contain a fragment"`
	IDPInitiatedCallbackURL *RedirectTarget    `json:"idpInitiatedCallbackUrl,omitzero"`
	IDP                     SAMLIDPInput       `json:"idpMetadata" msg:"idpMetadata.entityID is required when IdP metadata XML is not provided"`
	SP                      *SAMLSPInput       `json:"spMetadata,omitzero"`
	SAMLSettings
}

// SAMLSettings are the members that a registration and an update have in common.
type SAMLSettings struct {
	WantAssertionsSigned *bool             `json:"wantAssertionsSigned,omitzero"`
	AuthnRequestsSigned  *bool             `json:"authnRequestsSigned,omitzero"`
	SignatureAlgorithm   *Algorithm        `json:"signatureAlgorithm,omitzero"`
	DigestAlgorithm      *Algorithm        `json:"digestAlgorithm,omitzero"`
	IdentifierFormat     *string           `json:"identifierFormat,omitzero"`
	PrivateKey           *string           `json:"privateKey,omitzero"`
	Mapping              *SAMLMappingInput `json:"mapping,omitzero"`
}

// SAMLSPInput is a SAMLServiceProvider.
type SAMLSPInput struct {
	Metadata             *string `json:"metadata,omitzero"`
	EntityID             *string `json:"entityID,omitzero"`
	Binding              *string `json:"binding,omitzero"`
	PrivateKey           *string `json:"privateKey,omitzero"`
	PrivateKeyPassphrase *string `json:"privateKeyPass,omitzero"`
	AssertionsEncrypted  *bool   `json:"isAssertionEncrypted,omitzero"`
	DecryptionKey        *string `json:"encPrivateKey,omitzero"`
	DecryptionPassphrase *string `json:"encPrivateKeyPass,omitzero"`
}

// SAMLMappingInput is a SAMLMapping. It has no member for the NameID, which
// cannot be mapped.
type SAMLMappingInput struct {
	_             struct{}       `check:"strict"`
	Email         *string        `json:"email,omitzero" doc:"Field mapping for email (defaults to 'email')"`
	EmailVerified *string        `json:"emailVerified,omitzero" doc:"Field mapping for email verification"`
	Name          *string        `json:"name,omitzero" doc:"Field mapping for name (defaults to 'displayName')"`
	FirstName     *string        `json:"firstName,omitzero" doc:"Field mapping for first name (defaults to 'givenName')"`
	LastName      *string        `json:"lastName,omitzero" doc:"Field mapping for last name (defaults to 'surname')"`
	ExtraFields   map[string]any `json:"extraFields,omitzero" check:"optional"`
}

// SAMLIDPInput is a SAMLIdentityProvider: either with metadata or with an entity
// id.
type SAMLIDPInput struct {
	_        struct{} `check:"union" msg:"idpMetadata.entityID is required when IdP metadata XML is not provided"`
	Document *SAMLIDPDocument
	Manual   *SAMLIDPManual
}

// SAMLIDPSettings are the members of both forms.
type SAMLIDPSettings struct {
	Certificates         *CertificatesInput `json:"cert,omitzero" doc:"IdP signing certificate(s). Pass a single PEM string or an array for rolling rotation. Takes precedence over the top-level cert."`
	PrivateKey           *string            `json:"privateKey,omitzero"`
	PrivateKeyPassphrase *string            `json:"privateKeyPass,omitzero"`
	AssertionsEncrypted  *bool              `json:"isAssertionEncrypted,omitzero"`
	EncryptionKey        *string            `json:"encPrivateKey,omitzero"`
	EncryptionPassphrase *string            `json:"encPrivateKeyPass,omitzero"`
	SignOn               []SAMLService      `json:"singleSignOnService,omitzero" check:"optional" doc:"Single Sign-On service configuration"`
	Logout               []SAMLService      `json:"singleLogoutService,omitzero" check:"optional"`
}

// SAMLIDPDocument has the metadata of the identity provider.
type SAMLIDPDocument struct {
	SAMLIDPSettings
	Metadata string  `json:"metadata" check:"min=1"`
	EntityID *string `json:"entityID,omitzero"`
}

// SAMLIDPManual describes an identity provider without metadata.
type SAMLIDPManual struct {
	SAMLIDPSettings
	Metadata any    `json:"metadata,omitzero" check:"never,optional"`
	EntityID string `json:"entityID" check:"min=1"`
}

// MarshalJSON implements json.Marshaler.
func (in SAMLIDPInput) MarshalJSON() ([]byte, error) {
	if in.Document != nil {
		return jsonx.Marshal(in.Document)
	}
	return jsonx.Marshal(in.Manual)
}

// CertificatesInput is one certificate or a list.
type CertificatesInput struct {
	_    struct{} `check:"union"`
	One  *string
	List *[]string `check:"nonempty"`
}

// MarshalJSON implements json.Marshaler.
func (in CertificatesInput) MarshalJSON() ([]byte, error) {
	if in.One != nil {
		return jsonx.Marshal(in.One)
	}
	return jsonx.Marshal(in.List)
}

// RedirectTarget is a URL or a path on this server. Whether the user may be sent
// there is checked when it is used.
type RedirectTarget string

// Validate implements bind.Validator.
func (t RedirectTarget) Validate() error {
	if _, err := netx.ParseURL(string(t)); err == nil || netx.IsSafePath(string(t)) {
		return nil
	}
	return errors.New("Expected an absolute URL or a relative path starting with /") //nolint:staticcheck // reaches clients
}

// UpdateInput changes a provider. What is missing stays as it
// is, except that a mapping replaces the whole previous one.
type UpdateInput struct {
	Issuer     *string        `json:"issuer" check:"url"`
	Domain     *string        `json:"domain"`
	OIDC       *OIDCUpdate    `json:"oidcConfig"`
	SAML       *SAMLUpdate    `json:"samlConfig"`
	ProviderID string         `json:"providerId"`
	Extra      map[string]any `json:",embed"`
}

// OIDCUpdate changes an OIDCConfig.
type OIDCUpdate struct {
	ClientID *string `json:"clientId,omitzero" doc:"The client ID"`
	OIDCSettings
}

// SAMLUpdate changes a SAMLConfig.
type SAMLUpdate struct {
	EntryPoint   *string            `json:"entryPoint,omitzero" check:"url" doc:"The IdP SSO URL (entry point)"`
	Certificates *CertificatesInput `json:"cert,omitzero"`
	Audience     *string            `json:"audience,omitzero"`
	CallbackURL  *string            `json:"callbackUrl,omitzero" check:"regex='^[^#]*$'" msg.regex:"callbackUrl must not contain a fragment"`
	// IDPInitiatedCallbackURL is removed by null.
	IDPInitiatedCallbackURL opt.Value[RedirectTarget] `json:"idpInitiatedCallbackUrl,omitzero"`
	SP                      *SAMLSPInput              `json:"spMetadata,omitzero"`
	SAMLSettings
	IDP *SAMLIDPUpdate `json:"idpMetadata,omitzero"`
}

// SAMLIDPUpdate changes a SAMLIdentityProvider.
type SAMLIDPUpdate struct {
	SAMLIDPSettings
	Metadata *string `json:"metadata,omitzero" check:"min=1"`
	EntityID *string `json:"entityID,omitzero" check:"min=1"`
}

// ProviderInput names a provider in the body.
type ProviderInput struct {
	ProviderID string `json:"providerId"`
}

// ProviderQuery names a provider in the query.
type ProviderQuery struct {
	ProviderID string `query:"providerId"`
}

// SignInInput starts a sign-in. One of Email, OrganizationSlug,
// ProviderID and Domain selects the provider.
type SignInInput struct {
	Email            string `json:"email" check:"optional" doc:"The email address to sign in with. Used to resolve the provider via the email domain; optional if providerId, domain, or organizationSlug is provided."`
	OrganizationSlug string `json:"organizationSlug" check:"optional" doc:"The slug of the organization to sign in with."`
	ProviderID       string `json:"providerId" check:"optional" doc:"The ID of the provider to sign in with. Can be provided instead of email."`
	Domain           string `json:"domain" check:"optional" doc:"The email domain of the provider. Can be provided instead of email."`
	// CallbackURL, ErrorCallbackURL and NewUserCallbackURL are where the user goes
	// after the sign-in, after a failure and after signing up.
	CallbackURL        string `json:"callbackURL" doc:"The URL to redirect to after successful sign-in."`
	ErrorCallbackURL   string `json:"errorCallbackURL" check:"optional" doc:"The URL to redirect to if the sign-in flow fails."`
	NewUserCallbackURL string `json:"newUserCallbackURL" check:"optional" doc:"The URL to redirect to after sign-in if the user is newly registered."`
	// Scopes replace the configured ones.
	Scopes           []string                       `json:"scopes" check:"optional" doc:"Scopes to request from the provider."`
	LoginHint        string                         `json:"loginHint" check:"optional" doc:"Login hint to send to the identity provider (e.g., email or identifier). If supported, sent as 'login_hint'."`
	AdditionalParams betterauth.AuthorizationParams `json:"additionalParams" check:"optional" doc:"Extra query parameters to append to the OIDC provider authorization URL. RFC 6749 reserved keys (state, client_id, redirect_uri, response_type, code_challenge, code_challenge_method, scope) are rejected. Not supported for SAML providers."`
	// RequestSignUp allows new users with Config.DisableImplicitSignUp, unless the
	// provider uses SAML.
	RequestSignUp bool `json:"requestSignUp" check:"optional" doc:"Explicitly request sign-up. Useful when disableImplicitSignUp is true for this provider."`
	// ProviderType is for a provider that has both protocols.
	ProviderType Protocol `json:"providerType" check:"oneof=oidc saml,optional" doc:"The provider protocol to sign in with."`
}

// SignInResult says where to send the user.
type SignInResult struct {
	URL      string `json:"url"`
	Redirect bool   `json:"redirect"`
}

// CallbackInput is what an OpenID Connect provider sends back.
type CallbackInput struct {
	Code             string `query:"code" check:"optional"`
	State            string `query:"state" check:"optional"`
	Error            string `query:"error" check:"optional"`
	ErrorDescription string `query:"error_description" check:"optional"`
}

// ProviderCallbackInput is a CallbackInput at the URL of one provider.
type ProviderCallbackInput struct {
	ProviderID string `path:"providerId"`
	CallbackInput
}

// ACSInput is a SAML response, or the visit of a browser after one.
type ACSInput struct {
	_            struct{} `check:"optional"`
	ProviderID   string   `path:"providerId"`
	SAMLResponse string   `json:"SAMLResponse"`
	RelayState   string   `json:"RelayState" query:"RelayState" check:"optional"`
}

// SLOInput is a logout message in a form or, with the redirect binding, in the
// URL.
type SLOInput struct {
	_            struct{} `check:"optional"`
	ProviderID   string   `path:"providerId"`
	SAMLRequest  string   `json:"SAMLRequest" query:"SAMLRequest" check:"optional"`
	SAMLResponse string   `json:"SAMLResponse" query:"SAMLResponse" check:"optional"`
	RelayState   string   `json:"RelayState" query:"RelayState" check:"optional"`
	// SigAlg and Signature are those of the redirect binding.
	SigAlg    string `json:"SigAlg" query:"SigAlg" check:"optional"`
	Signature string `json:"Signature" query:"Signature" check:"optional"`
}

// LogoutInput starts a sign-out at the identity provider of the session.
type LogoutInput struct {
	ProviderID string `path:"providerId"`
	// CallbackURL is where the user goes after the identity provider has ended its
	// session as well.
	CallbackURL string `json:"callbackURL" check:"optional"`
}
