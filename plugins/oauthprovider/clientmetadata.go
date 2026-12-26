package oauthprovider

import (
	"encoding/json/jsontext"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// ClientMetadata is what a client says about itself (RFC 7591 §2). nil means
// that a member is not given.
type ClientMetadata struct {
	RedirectURIs           []string `json:"redirect_uris,omitzero" check:"min=1,optional" each:"redirecturi" doc:"List of allowed redirect uris"`
	Scope                  *string  `json:"scope,omitzero" doc:"Space-separated scopes allowed by the client"`
	Name                   *string  `json:"client_name,omitzero" doc:"Name of the OAuth2 application"`
	URI                    *string  `json:"client_uri,omitzero" doc:"URI of the OAuth2 application"`
	LogoURI                *string  `json:"logo_uri,omitzero" doc:"Icon URI for the application"`
	Contacts               []string `json:"contacts,omitzero" check:"min=1,optional" each:"min=1" doc:"List representing ways to contact people responsible for this client, typically email addresses"`
	TermsURI               *string  `json:"tos_uri,omitzero" doc:"Client's terms of service uri"`
	PolicyURI              *string  `json:"policy_uri,omitzero" doc:"Client's policy uri"`
	SoftwareID             *string  `json:"software_id,omitzero" doc:"Unique identifier assigned by the developer to help in the dynamic registration process"`
	SoftwareVersion        *string  `json:"software_version,omitzero" doc:"Version identifier for the software_id"`
	SoftwareStatement      *string  `json:"software_statement,omitzero" doc:"JWT containing metadata values about the client software as claims"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitzero" check:"min=1,optional" each:"redirecturi" doc:"List of allowed logout redirect uris"`
	// BackchannelLogoutURI receives a signed logout token when a session ends.
	BackchannelLogoutURI             *string          `json:"backchannel_logout_uri,omitzero" check:"safeurl"`
	BackchannelLogoutSessionRequired *bool            `json:"backchannel_logout_session_required,omitzero"`
	ApplicationType                  *ApplicationType `json:"application_type,omitzero" check:"oneof=web native" doc:"OIDC application type used to classify redirect URI policy"`
	GrantTypes                       []string         `json:"grant_types,omitzero" check:"min=1,optional" each:"trim,min=1" doc:"Grant types the client may use at the token endpoint"`
	ResponseTypes                    []string         `json:"response_types,omitzero" check:"optional" each:"oneof=code" doc:"Response types the client may use at the authorization endpoint"`
}

// ClientAuthMetadata says how a client authenticates. It is fixed when the client
// is created.
type ClientAuthMetadata struct {
	AuthMethod *string     `json:"token_endpoint_auth_method,omitzero" check:"trim,min=1" doc:"Requested authentication method for the token endpoint"`
	Keys       *ClientKeys `json:"jwks,omitzero"`
	KeysURI    *string     `json:"jwks_uri,omitzero"`
	DPoPBound  *bool       `json:"dpop_bound_access_tokens,omitzero"`
}

// ClientKeys is a JWK set with public keys.
type ClientKeys struct {
	Keys []map[string]any `json:"keys" check:"min=1"`
}

func (k *ClientKeys) check() error {
	keys := make([]any, len(k.Keys))
	for i, key := range k.Keys {
		keys[i] = key
	}
	if err := CheckClientKeys(map[string]any{"keys": keys}); err != nil {
		return badRequest(codeInvalidMetadata, err.Error())
	}
	return nil
}

func (k *ClientKeys) encode() (string, error) {
	b, err := jsonx.Marshal(k)
	return string(b), err
}

// RegisterInput is a registration request of RFC 7591. Anybody can send one, so it has
// no members for what only the operator decides.
type RegisterInput struct {
	ClientMetadata
	ClientAuthMetadata
	SubjectType *string `json:"subject_type,omitzero" check:"oneof=public pairwise"`
	// Resources asks for tokens for these resources (RFC 8707).
	Resources   []ResourceURI `json:"resources,omitzero" check:"optional" each:"type=string"`
	SkipConsent any           `json:"skip_consent,omitzero" check:"never" msg.never:"skip_consent cannot be set during dynamic client registration"`
}

// Validate implements bind.Validator.
func (in *RegisterInput) Validate() error {
	if in.Name != nil && js.TrimSpace(*in.Name) == "" {
		return invalidField("client_name", "client_name cannot be empty")
	}
	return nil
}

// CreateClientInput describes a client that will belong to the signed-in user or to the
// reference of the session.
type CreateClientInput struct {
	ClientMetadata
	ClientAuthMetadata
}

// ClientSettings are settings that only the operator can choose.
type ClientSettings struct {
	// MachineScopes are the scopes for the client_credentials grant.
	MachineScopes    []string `json:"client_credentials_scopes,omitzero" check:"optional" each:"trim,min=1" doc:"Server-authorized scope ceiling for client_credentials tokens"`
	SecretExpiresAt  any      `json:"client_secret_expires_at,omitzero" check:"type=string|number,optional" msg.type:"Invalid input"`
	SkipConsent      *bool    `json:"skip_consent,omitzero"`
	EnableEndSession *bool    `json:"enable_end_session,omitzero"`
	// Metadata is free-form and returned with the client.
	Metadata map[string]any `json:"metadata,omitzero" check:"optional" doc:"Additional metadata for the application"`
}

// AdminCreateClientInput describes a client with the settings that only the operator
// chooses. It can only be created from Go.
type AdminCreateClientInput struct {
	ClientMetadata
	ClientAuthMetadata
	ClientSettings
	Resources   []ResourceURI `json:"resources,omitzero" check:"optional" each:"type=string" doc:"Final server-owned resources linked to the client"`
	RequirePKCE *bool         `json:"require_pkce,omitzero" doc:"Whether the client requires PKCE"`
	SubjectType *string       `json:"subject_type,omitzero" check:"oneof=public pairwise"`
}

// UpdateClientInput changes a client. What Update leaves out stays as it is.
type UpdateClientInput struct {
	ClientID string         `json:"client_id"`
	Update   ClientMetadata `json:"update"`
}

// AdminUpdateClientInput changes a client together with the settings of the operator,
// which is only possible from Go.
type AdminUpdateClientInput struct {
	ClientID string            `json:"client_id"`
	Update   AdminClientUpdate `json:"update"`
}

// AdminClientUpdate holds the members to change.
type AdminClientUpdate struct {
	ClientMetadata
	ClientSettings
	Disabled  *bool `json:"disabled,omitzero"`
	DPoPBound *bool `json:"dpop_bound_access_tokens,omitzero"`
}

// ClientDocument is a document in which a client publishes its metadata, for
// client discovery.
type ClientDocument struct {
	ClientID string `json:"client_id"`
	ClientMetadata
	ClientAuthMetadata
	SubjectType     *string       `json:"subject_type,omitzero" check:"oneof=public pairwise"`
	Resources       []ResourceURI `json:"resources,omitzero" check:"optional" each:"type=string"`
	Secret          *string       `json:"client_secret,omitzero"`
	SecretExpiresAt *int64        `json:"client_secret_expires_at,omitzero" check:"nonnegative"`
	IssuedAt        *int64        `json:"client_id_issued_at,omitzero" check:"nonnegative"`
	// Extra holds members this package does not know.
	Extra map[string]any `json:",embed"`
}

// Validate implements bind.Validator.
func (d *ClientDocument) Validate() error {
	if js.TrimSpace(d.ClientID) == "" {
		return invalidField("client_id", "client_id cannot be empty")
	}
	if d.Name != nil && js.TrimSpace(*d.Name) == "" {
		return invalidField("client_name", "client_name cannot be empty")
	}
	return nil
}

// IsServerField reports whether a member of a client document has a meaning only
// the server may give it, such as "skip_consent".
func IsServerField(name string) bool { return serverFields[name] }

var serverFields = set(
	"disabled", "client_secret", "client_secret_expires_at", "client_id_issued_at", "skip_consent", "enable_end_session",
	"require_pkce", "reference_id", "user_id", "resources", "clientSecret", "clientDiscoveryId", "skipConsent",
	"enableEndSession", "requirePKCE", "referenceId", "userId", "clientId", "applicationType", "tokenEndpointAuthMethod",
	"redirectUris", "postLogoutRedirectUris", "grantTypes", "responseTypes", "scopes", "expiresAt", "createdAt",
	"updatedAt", "softwareId", "softwareVersion", "softwareStatement", "backchannelLogoutUri",
	"backchannelLogoutSessionRequired", "jwksUri", "dpopBoundAccessTokens", "subjectType",
)

func set(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, name := range names {
		m[name] = true
	}
	return m
}

// reservedMetadata are names that free-form metadata must not use: it is returned
// next to the other members and must not contradict them.
var reservedMetadata = func() map[string]bool {
	m := set(
		"client_id", "client_secret", "client_secret_expires_at", "user_id", "client_id_issued_at", "disabled", "skip_consent",
		"enable_end_session", "require_pkce", "subject_type", "reference_id", "public", "type", "resources",
		"client_credentials_scopes", "expiresAt",
	)
	for _, t := range []reflect.Type{reflect.TypeFor[ClientMetadata](), reflect.TypeFor[ClientAuthMetadata]()} {
		for f := range t.Fields() {
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			m[name] = true
		}
	}
	for f := range reflect.TypeFor[Client]().Fields() {
		if name, _, _ := strings.Cut(f.Tag.Get("db"), ","); name != "" && name != "id" {
			m[name] = true
		}
	}
	return m
}()

func withoutReservedMetadata(m map[string]any) Object {
	var out Object
	for name, v := range m {
		if reservedMetadata[name] {
			continue
		}
		if out == nil {
			out = Object{}
		}
		out[name] = v
	}
	return out
}

// ClientInfo is a client as the API returns it (RFC 7591 §3.2.1).
type ClientInfo struct {
	ClientID string `json:"client_id" doc:"Unique identifier for the client"`
	// Secret is only returned when it is created.
	Secret          string  `json:"client_secret,omitzero" doc:"Secret key for the client"`
	SecretExpiresAt *int64  `json:"client_secret_expires_at,omitzero" doc:"Time the client secret will expire. If 0, the client secret will never expire."`
	Scope           *string `json:"scope,omitzero" doc:"Space-separated scopes allowed by the client"`
	UserID          *string `json:"user_id,omitzero" doc:"ID of the user who registered the client, null if registered anonymously"`
	IssuedAt        *int64  `json:"client_id_issued_at,omitzero" doc:"Creation timestamp of this client"`

	Name      *string  `json:"client_name,omitzero"`
	URI       *string  `json:"client_uri,omitzero"`
	LogoURI   *string  `json:"logo_uri,omitzero"`
	Contacts  []string `json:"contacts,omitzero"`
	TermsURI  *string  `json:"tos_uri,omitzero"`
	PolicyURI *string  `json:"policy_uri,omitzero"`

	Keys              jsontext.Value `json:"jwks,omitzero"`
	KeysURI           *string        `json:"jwks_uri,omitzero"`
	SoftwareID        *string        `json:"software_id,omitzero"`
	SoftwareVersion   *string        `json:"software_version,omitzero"`
	SoftwareStatement *string        `json:"software_statement,omitzero"`

	RedirectURIs                     []string         `json:"redirect_uris"`
	PostLogoutRedirectURIs           []string         `json:"post_logout_redirect_uris,omitzero"`
	BackchannelLogoutURI             *string          `json:"backchannel_logout_uri,omitzero"`
	BackchannelLogoutSessionRequired *bool            `json:"backchannel_logout_session_required,omitzero"`
	AuthMethod                       *string          `json:"token_endpoint_auth_method,omitzero"`
	GrantTypes                       []string         `json:"grant_types,omitzero"`
	ResponseTypes                    []string         `json:"response_types,omitzero"`
	ApplicationType                  *ApplicationType `json:"application_type,omitzero"`

	Disabled         *bool   `json:"disabled,omitzero" doc:"Whether the client is disabled"`
	SkipConsent      *bool   `json:"skip_consent,omitzero"`
	EnableEndSession *bool   `json:"enable_end_session,omitzero"`
	RequirePKCE      *bool   `json:"require_pkce,omitzero" doc:"Whether the client requires PKCE"`
	DPoPBound        *bool   `json:"dpop_bound_access_tokens,omitzero"`
	SubjectType      *string `json:"subject_type,omitzero"`
	ReferenceID      *string `json:"reference_id,omitzero"`

	// Resources are linked to the client. They are returned when it is created.
	Resources []string `json:"resources,omitzero"`
	// MachineScopes are only returned by the operations for administrators.
	MachineScopes []string `json:"client_credentials_scopes,omitzero"`
	// Metadata are the free-form members.
	Metadata map[string]any `json:",embed"`
}

// info returns the public form of a client, without its secret.
func (c *Client) info() ClientInfo {
	unix := func(t *time.Time) *int64 {
		if t == nil {
			return nil
		}
		n := (t.UnixMilli() + 500) / 1000
		return &n
	}
	i := ClientInfo{
		ClientID: c.ClientID, UserID: c.UserID, IssuedAt: unix(c.CreatedAt), Name: c.Name, URI: c.URI, LogoURI: c.Icon,
		Contacts: c.Contacts, TermsURI: c.Terms, PolicyURI: c.Policy, KeysURI: c.KeysURI, SoftwareID: c.SoftwareID,
		SoftwareVersion: c.SoftwareVersion, SoftwareStatement: c.SoftwareStatement, RedirectURIs: c.RedirectURIs,
		PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, BackchannelLogoutURI: c.BackchannelLogoutURI,
		BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired, AuthMethod: c.AuthMethod, GrantTypes: c.GrantTypes,
		ResponseTypes: c.ResponseTypes, ApplicationType: c.ApplicationType, Disabled: c.Disabled, SkipConsent: c.SkipConsent,
		EnableEndSession: c.EnableEndSession, RequirePKCE: c.RequirePKCE, DPoPBound: c.DPoPBound, SubjectType: c.SubjectType,
		ReferenceID: c.ReferenceID, Metadata: withoutReservedMetadata(c.Metadata),
	}
	// Pages show them to users. Rows may be older than the check.
	for name, link := range map[string]**string{"client_uri": &i.URI, "logo_uri": &i.LogoURI, "tos_uri": &i.TermsURI, "policy_uri": &i.PolicyURI} {
		if !safeLink(name, text(*link)) {
			*link = nil
		}
	}
	if c.Scopes != nil {
		scope := strings.Join(c.Scopes, " ")
		i.Scope = &scope
	}
	if text(c.Keys) != "" {
		i.Keys = jsontext.Value(*c.Keys)
	}
	if text(c.Secret) != "" {
		i.SecretExpiresAt = new(int64)
	}
	return i
}

// adminInfo is info with the scopes for the client_credentials grant.
func (c *Client) adminInfo() ClientInfo {
	i := c.info()
	i.MachineScopes = append([]string{}, c.MachineScopes...)
	return i
}

// clientSpec unites the metadata of all ways to create or change a client.
type clientSpec struct {
	ClientMetadata
	ClientAuthMetadata
	clientID         string
	subjectType      *string
	skipConsent      *bool
	enableEndSession *bool
	requirePKCE      *bool
	disabled         *bool
	metadata         map[string]any
}

// spec returns the metadata of a stored client, to check it together with
// changes.
func (c *Client) spec() (*clientSpec, error) {
	s := &clientSpec{
		ClientMetadata: ClientMetadata{
			RedirectURIs: c.RedirectURIs, PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, BackchannelLogoutURI: c.BackchannelLogoutURI,
			ApplicationType: c.ApplicationType, GrantTypes: c.GrantTypes, ResponseTypes: c.ResponseTypes,
		},
		ClientAuthMetadata: ClientAuthMetadata{AuthMethod: c.AuthMethod, KeysURI: c.KeysURI, DPoPBound: c.DPoPBound},
		clientID:           c.ClientID, subjectType: c.SubjectType, requirePKCE: c.RequirePKCE,
	}
	if c.Scopes != nil {
		scope := strings.Join(c.Scopes, " ")
		s.Scope = &scope
	}
	if text(c.Keys) != "" {
		s.Keys = &ClientKeys{}
		if err := jsonx.Unmarshal([]byte(*c.Keys), s.Keys); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// apply replaces members that are given.
func (s *clientSpec) apply(m *ClientMetadata) {
	dst, src := reflect.ValueOf(&s.ClientMetadata).Elem(), reflect.ValueOf(m).Elem()
	for i := range src.NumField() {
		if !src.Field(i).IsZero() {
			dst.Field(i).Set(src.Field(i))
		}
	}
}

func (s *clientSpec) complete(applicationType ApplicationType) error {
	if s.GrantTypes == nil {
		s.GrantTypes = []string{oauth.GrantAuthorizationCode}
	}
	if len(s.GrantTypes) == 0 {
		return badRequest(codeInvalidMetadata, "grant_types must contain at least one grant type")
	}
	if s.AuthMethod == nil {
		method := authBasic
		s.AuthMethod = &method
	}
	if s.ApplicationType == nil && applicationType != "" {
		s.ApplicationType = &applicationType
	}
	if s.ResponseTypes == nil && slices.Contains(s.GrantTypes, oauth.GrantAuthorizationCode) {
		s.ResponseTypes = []string{"code"}
	}
	return nil
}
