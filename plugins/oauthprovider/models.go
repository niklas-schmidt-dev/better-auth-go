package oauthprovider

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Strings is a list column. nil is NULL, and null in JSON.
type Strings []string

// MarshalJSONTo implements json.MarshalerTo.
func (s Strings) MarshalJSONTo(enc *jsontext.Encoder) error {
	if s == nil {
		return enc.WriteToken(jsontext.Null)
	}
	return json.MarshalEncode(enc, []string(s))
}

// Object is a column with free-form JSON. nil is NULL, and null in JSON.
type Object map[string]any

// MarshalJSONTo implements json.MarshalerTo.
func (o Object) MarshalJSONTo(enc *jsontext.Encoder) error {
	if o == nil {
		return enc.WriteToken(jsontext.Null)
	}
	return json.MarshalEncode(enc, map[string]any(o))
}

// UnmarshalJSONFrom implements json.UnmarshalerFrom. Old rows hold the object as
// a JSON string.
func (o *Object) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	raw, err := dec.ReadValue()
	if err != nil {
		return err
	}
	tree, err := jsonx.Decode(raw)
	if err != nil {
		return err
	}
	if text, ok := tree.(string); ok {
		if text == "" {
			*o = nil
			return nil
		}
		if tree, err = jsonx.Decode([]byte(text)); err != nil {
			return err
		}
	}
	switch v := tree.(type) {
	case nil:
		*o = nil
	case map[string]any:
		*o = v
	default:
		return errors.New("oauthprovider: metadata is not a JSON object")
	}
	return nil
}

// Client is a registered application, a row of oauthClient.
type Client struct {
	ID       string `db:"id" json:"id"`
	ClientID string `db:"clientId,unique" json:"clientId"`
	// Secret is stored as Config.ClientSecretStorage says. It is nil for clients without one.
	Secret *string `db:"clientSecret" json:"-"`
	// SecretExpiresAt ends the validity of the secret. nil means never.
	SecretExpiresAt *time.Time `db:"expiresAt" json:"expiresAt"`
	// DiscoveryID names the [ClientDiscovery] that owns the client.
	DiscoveryID *string `db:"clientDiscoveryId" json:"clientDiscoveryId"`
	Disabled    *bool   `db:"disabled,default=false" json:"disabled"`
	// SkipConsent is for applications of the operator.
	SkipConsent *bool `db:"skipConsent" json:"skipConsent"`
	// EnableEndSession lets the client sign users out.
	EnableEndSession *bool `db:"enableEndSession" json:"enableEndSession"`
	// SubjectType is "public" or "pairwise".
	SubjectType *string `db:"subjectType" json:"subjectType"`
	// Sector is what pairwise subjects are derived from, set when the client is
	// created. nil follows the first redirect URI.
	Sector *string `db:"sectorIdentifier" json:"sectorIdentifier"`
	// Scopes are those the client may request. nil allows all.
	Scopes Strings `db:"scopes,null" json:"scopes"`
	// MachineScopes are those it may use without a user. Without any it cannot
	// use the client_credentials grant.
	MachineScopes Strings `db:"clientCredentialsScopes,null" json:"clientCredentialsScopes"`

	UserID    *string    `db:"userId,index,ref=user.id" json:"userId"`
	CreatedAt *time.Time `db:"createdAt" json:"createdAt"`
	UpdatedAt *time.Time `db:"updatedAt" json:"updatedAt"`

	Name     *string `db:"name" json:"name"`
	URI      *string `db:"uri" json:"uri"`
	Icon     *string `db:"icon" json:"icon"`
	Contacts Strings `db:"contacts,null" json:"contacts"`
	Terms    *string `db:"tos" json:"tos"`
	Policy   *string `db:"policy" json:"policy"`

	SoftwareID        *string `db:"softwareId" json:"softwareId"`
	SoftwareVersion   *string `db:"softwareVersion" json:"softwareVersion"`
	SoftwareStatement *string `db:"softwareStatement" json:"softwareStatement"`

	RedirectURIs           []string `db:"redirectUris" json:"redirectUris"`
	PostLogoutRedirectURIs Strings  `db:"postLogoutRedirectUris,null" json:"postLogoutRedirectUris"`
	// BackchannelLogoutURI receives a logout token when a session ends.
	BackchannelLogoutURI             *string `db:"backchannelLogoutUri" json:"backchannelLogoutUri"`
	BackchannelLogoutSessionRequired *bool   `db:"backchannelLogoutSessionRequired" json:"backchannelLogoutSessionRequired"`
	// FrontchannelLogoutURI is loaded in a frame of the logout page.
	FrontchannelLogoutURI *string `db:"frontchannelLogoutUri" json:"frontchannelLogoutUri"`
	// FrontchannelLogoutSessionRequired asks for the session in that URL, which is
	// always there.
	FrontchannelLogoutSessionRequired *bool `db:"frontchannelLogoutSessionRequired" json:"frontchannelLogoutSessionRequired"`

	// AuthMethod is the token_endpoint_auth_method. Only "none" makes a public
	// client.
	AuthMethod      *string          `db:"tokenEndpointAuthMethod" json:"tokenEndpointAuthMethod"`
	ApplicationType *ApplicationType `db:"applicationType" json:"applicationType"`
	// Keys is a JWK set as JSON. KeysURI is where the client publishes its keys
	// instead.
	Keys          *string `db:"jwks" json:"jwks"`
	KeysURI       *string `db:"jwksUri" json:"jwksUri"`
	GrantTypes    Strings `db:"grantTypes,null" json:"grantTypes"`
	ResponseTypes Strings `db:"responseTypes,null" json:"responseTypes"`
	// RequirePKCE defaults to true. Some requests need PKCE in any case.
	RequirePKCE *bool `db:"requirePKCE" json:"requirePKCE"`
	// RequirePushedRequests refuses authorization requests of the client that were
	// not pushed (RFC 9126 §6).
	RequirePushedRequests *bool `db:"requirePushedAuthorizationRequests,default=false" json:"requirePushedAuthorizationRequests"`
	// DPoPBound clients always get tokens bound to a key.
	DPoPBound *bool `db:"dpopBoundAccessTokens,default=false" json:"dpopBoundAccessTokens"`
	// IDTokenAlgorithm signs the ID tokens and logout tokens of the client.
	IDTokenAlgorithm *jose.Algorithm `db:"idTokenSignedResponseAlg" json:"idTokenSignedResponseAlg"`

	// ReferenceID is an owner that is no user, such as an organization.
	ReferenceID *string `db:"referenceId" json:"referenceId"`
	Metadata    Object  `db:"metadata,json,null" json:"metadata"`

	Extra db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Client) TableKey() string { return "oauthClient" }

func is(b *bool) bool { return b != nil && *b }

func text[S ~string](s *S) S {
	if s == nil {
		return ""
	}
	return *s
}

// Public reports whether the client cannot keep a secret.
func (c *Client) Public() bool { return text(c.AuthMethod) == authNone }

// Allows reports whether the client may use a grant type. Without registered
// ones that is only authorization_code, which includes refresh_token.
func (c *Client) Allows(grantType string) bool {
	grants := c.GrantTypes
	if len(grants) == 0 {
		grants = Strings{oauth.GrantAuthorizationCode}
	}
	if grantType == oauth.GrantRefreshToken && slices.Contains(grants, oauth.GrantAuthorizationCode) {
		return true
	}
	return slices.Contains(grants, grantType)
}

// clone returns a copy that shares no mutable data with c.
func (c *Client) clone() *Client {
	d := *c
	d.Scopes, d.MachineScopes = slices.Clone(c.Scopes), slices.Clone(c.MachineScopes)
	d.RedirectURIs, d.PostLogoutRedirectURIs = slices.Clone(c.RedirectURIs), slices.Clone(c.PostLogoutRedirectURIs)
	d.GrantTypes, d.ResponseTypes, d.Contacts = slices.Clone(c.GrantTypes), slices.Clone(c.ResponseTypes), slices.Clone(c.Contacts)
	return &d
}

// Resource is an API that tokens are issued for, a row of oauthResource. A
// policy that is nil follows the configuration.
type Resource struct {
	ID string `db:"id" json:"id"`
	// Identifier is the resource parameter of requests and the aud claim of
	// tokens.
	Identifier string `db:"identifier,unique" json:"identifier"`
	Name       string `db:"name" json:"name"`
	// AccessTokenExpiresIn and RefreshTokenExpiresIn are in seconds.
	AccessTokenExpiresIn  *int64          `db:"accessTokenTtl" json:"accessTokenTtl"`
	RefreshTokenExpiresIn *int64          `db:"refreshTokenTtl" json:"refreshTokenTtl"`
	Algorithm             *jose.Algorithm `db:"signingAlgorithm" json:"signingAlgorithm"`
	KeyID                 *string         `db:"signingKeyId" json:"signingKeyId"`
	// AccessTokenFormat is that of tokens for this resource.
	AccessTokenFormat *TokenFormat `db:"accessTokenFormat" json:"accessTokenFormat"`
	// AllowedScopes limits the scopes of tokens for this resource. An empty list
	// allows all, like nil.
	AllowedScopes Strings `db:"allowedScopes,null" json:"allowedScopes"`
	// Claims are added to access tokens.
	Claims       Object `db:"customClaims,json,null" json:"customClaims"`
	DPoPRequired *bool  `db:"dpopBoundAccessTokensRequired,default=false" json:"dpopBoundAccessTokensRequired"`
	// Disabled stops new tokens. Those already issued stay valid; deleting the
	// resource invalidates them.
	Disabled  *bool      `db:"disabled,default=false" json:"disabled"`
	CreatedAt *time.Time `db:"createdAt" json:"createdAt"`
	UpdatedAt *time.Time `db:"updatedAt" json:"updatedAt"`
	// PolicyVersion tells later versions how to read the row.
	PolicyVersion *int64    `db:"policyVersion,default=1" json:"policyVersion"`
	Metadata      Object    `db:"metadata,json,null" json:"metadata"`
	Extra         db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Resource) TableKey() string { return "oauthResource" }

// ClientResource allows a client to request a resource.
type ClientResource struct {
	ID         string     `db:"id" json:"id"`
	ClientID   string     `db:"clientId,index,ref=oauthClient.clientId" json:"clientId"`
	ResourceID string     `db:"resourceId,index,ref=oauthResource.identifier" json:"resourceId"`
	Metadata   Object     `db:"metadata,json,null" json:"metadata"`
	CreatedAt  *time.Time `db:"createdAt" json:"createdAt"`
	Extra      db.Values  `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (ClientResource) TableKey() string { return "oauthClientResource" }

// TokenFormat is the form of an access token.
type TokenFormat string

const (
	// FormatJWT is a token that an API can check with the published keys.
	FormatJWT TokenFormat = "jwt"
	// FormatOpaque is a token that means something to this server only. An API asks
	// the introspection endpoint about it.
	FormatOpaque TokenFormat = "opaque"
)

// valid accepts "", which follows the configuration.
func (f TokenFormat) valid() bool { return f == "" || f == FormatJWT || f == FormatOpaque }

// Actor is somebody who acts for the user of a token (RFC 8693 §4.1).
type Actor struct {
	// Subject is a user id or, for ActorService, a client id.
	Subject string    `json:"sub"`
	Kind    ActorKind `json:"sub_profile,omitzero"`
	// Actor is the one before, if the token was passed on more than once.
	Actor *Actor `json:"act,omitzero"`
	// Extra holds further claims.
	Extra map[string]any `json:",embed"`
}

func (a *Actor) clone() *Actor {
	if a == nil {
		return nil
	}
	c := *a
	c.Actor, c.Extra = a.Actor.clone(), maps.Clone(a.Extra)
	return &c
}

// ActorKind says what the subject of an [Actor] is. Any other value counts as
// ActorUser.
type ActorKind string

const (
	ActorUser    ActorKind = "user"
	ActorService ActorKind = "service"
)

// Detail is one of the authorization details of a grant (RFC 9396 §2).
type Detail struct {
	Type       string   `json:"type"`
	Locations  []string `json:"locations,omitzero"`
	Actions    []string `json:"actions,omitzero"`
	DataTypes  []string `json:"datatypes,omitzero"`
	Identifier string   `json:"identifier,omitzero"`
	Privileges []string `json:"privileges,omitzero"`
	// Extra holds the members that belong to the type.
	Extra map[string]any `json:",embed"`
}

func (d Detail) clone() Detail {
	d.Locations, d.Actions, d.DataTypes = slices.Clone(d.Locations), slices.Clone(d.Actions), slices.Clone(d.DataTypes)
	d.Privileges, d.Extra = slices.Clone(d.Privileges), maps.Clone(d.Extra)
	return d
}

// Confirmation binds a token to a key its holder has to prove possession of
// (RFC 7800). One member is set.
type Confirmation struct {
	// Thumbprint is that of a DPoP key.
	Thumbprint string `json:"jkt,omitzero"`
	// Certificate is the SHA-256 thumbprint of a TLS client certificate.
	Certificate string `json:"x5t#S256,omitzero"`
}

// tokenType is the scheme a token with the confirmation is presented with. A
// certificate is proven by the TLS connection and changes nothing.
func (c *Confirmation) tokenType() string {
	if c != nil && c.Thumbprint != "" {
		return oauth.SchemeDPoP
	}
	return oauth.SchemeBearer
}

// check refuses a confirmation of an extension that is not exactly one of the two. With
// both, the proof of one would drop the other.
func (c *Confirmation) check(source string) error {
	if c == nil || (c.Thumbprint == "") != (c.Certificate == "") {
		return nil
	}
	return serverError("invalid confirmation in " + source + ": it must have exactly one of jkt or x5t#S256")
}

func (c *Confirmation) thumbprint() string {
	if c == nil {
		return ""
	}
	return c.Thumbprint
}

// RefreshToken is a row of oauthRefreshToken.
type RefreshToken struct {
	ID string `db:"id" json:"id"`
	// Token is hashed, see Config.HashToken.
	Token    string `db:"token,unique" json:"-"`
	ClientID string `db:"clientId,index,ref=oauthClient.clientId" json:"clientId"`
	// SessionID is NULL once the session is gone.
	SessionID   *string `db:"sessionId,index,ref=session.id,ondelete=setnull" json:"sessionId"`
	UserID      string  `db:"userId,index,ref=user.id" json:"userId"`
	ReferenceID *string `db:"referenceId" json:"referenceId"`
	// CodeID is the stored form of the authorization code the grant began with.
	CodeID *string `db:"authorizationCodeId,index" json:"-"`
	// GrantID names the grant the token belongs to. It stays the same when the token
	// is rotated. Tokens of older versions have none until then.
	GrantID       *string    `db:"grantId" json:"grantId"`
	Resources     Strings    `db:"resources,null" json:"resources"`
	UserInfo      Strings    `db:"requestedUserInfoClaims,null" json:"requestedUserInfoClaims"`
	ExpiresAt     time.Time  `db:"expiresAt,optional" json:"expiresAt"`
	CreatedAt     time.Time  `db:"createdAt,optional" json:"createdAt"`
	RevokedAt     *time.Time `db:"revoked" json:"revoked"`
	RotatedAt     *time.Time `db:"rotatedAt" json:"rotatedAt"`
	Replay        *string    `db:"rotationReplayResponse" json:"-"`
	ReplayExpires *time.Time `db:"rotationReplayExpiresAt" json:"rotationReplayExpiresAt"`
	// AuthTime is when the user signed in.
	AuthTime *time.Time `db:"authTime" json:"authTime"`
	// ACR and AMR say how the user signed in, see AuthContext.
	ACR          *string       `db:"acr" json:"acr"`
	AMR          Strings       `db:"amr,null" json:"amr"`
	Confirmation *Confirmation `db:"confirmation,json" json:"confirmation"`
	Scopes       []string      `db:"scopes" json:"scopes"`
	Extra        db.Values     `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (RefreshToken) TableKey() string { return "oauthRefreshToken" }

func (t *RefreshToken) thumbprint() string {
	if t == nil {
		return ""
	}
	return t.Confirmation.thumbprint()
}

// sessionBound reports whether a grant with the scopes, derived from this token,
// ends with the session of the user. Without offline_access it does (OIDC
// Back-Channel Logout 1.0 §2.7). A token from an authorization code always had a
// session, also if the column is empty now.
func (t *RefreshToken) sessionBound(scopes []string) bool {
	return !slices.Contains(scopes, scopeOffline) && (text(t.SessionID) != "" || text(t.CodeID) != "")
}

// replayable reports whether a rotated token may still be answered with the
// response of its rotation.
func (t *RefreshToken) replayable() bool {
	return t.RotatedAt != nil && t.ReplayExpires != nil && !t.ReplayExpires.Before(time.Now())
}

// AccessToken is an opaque access token, a row of oauthAccessToken. JWT access
// tokens are not stored.
type AccessToken struct {
	ID string `db:"id" json:"id"`
	// Token is hashed, see Config.HashToken.
	Token       string  `db:"token,unique,optional" json:"-"`
	ClientID    string  `db:"clientId,index,ref=oauthClient.clientId" json:"clientId"`
	SessionID   *string `db:"sessionId,index,ref=session.id,ondelete=setnull" json:"sessionId"`
	UserID      *string `db:"userId,index,ref=user.id" json:"userId"`
	ReferenceID *string `db:"referenceId" json:"referenceId"`
	CodeID      *string `db:"authorizationCodeId,index" json:"-"`
	Resources   Strings `db:"resources,null" json:"resources"`
	UserInfo    Strings `db:"requestedUserInfoClaims,null" json:"requestedUserInfoClaims"`
	RefreshID   *string `db:"refreshId,index,ref=oauthRefreshToken.id" json:"refreshId"`
	// GrantID is that of the refresh token which was issued with this one.
	GrantID      *string       `db:"grantId,index" json:"grantId"`
	ExpiresAt    time.Time     `db:"expiresAt,optional" json:"expiresAt"`
	CreatedAt    time.Time     `db:"createdAt,optional" json:"createdAt"`
	RevokedAt    *time.Time    `db:"revoked" json:"revoked"`
	Confirmation *Confirmation `db:"confirmation,json" json:"confirmation"`
	Actor        *Actor        `db:"act,json" json:"act"`
	// Claims are Issue.AccessTokenClaims, for the introspection.
	Claims Object    `db:"accessTokenClaims,json,null" json:"accessTokenClaims"`
	Scopes []string  `db:"scopes" json:"scopes"`
	Extra  db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (AccessToken) TableKey() string { return "oauthAccessToken" }

// Consent records what a user has granted to a client, a row of oauthConsent.
type Consent struct {
	ID       string  `db:"id" json:"id"`
	ClientID string  `db:"clientId,index,ref=oauthClient.clientId" json:"clientId"`
	UserID   *string `db:"userId,index,ref=user.id" json:"userId"`
	// ReferenceID separates consents, see PostLogin.Reference.
	ReferenceID *string `db:"referenceId" json:"referenceId"`
	Resources   Strings `db:"resources,null" json:"resources"`
	// UserInfo are claims that were requested by name.
	UserInfo  Strings   `db:"requestedUserInfoClaims,null" json:"requestedUserInfoClaims"`
	Scopes    []string  `db:"scopes" json:"scopes"`
	CreatedAt time.Time `db:"createdAt,optional" json:"createdAt"`
	UpdatedAt time.Time `db:"updatedAt,optional" json:"updatedAt"`
	Extra     db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Consent) TableKey() string { return "oauthConsent" }

// usedAssertion guards a client assertion against replay: its id is derived from
// that of the assertion, so that a second insert fails.
type usedAssertion struct {
	ID        string    `db:"id"`
	ExpiresAt time.Time `db:"expiresAt"`
	Extra     db.Values `db:",extra"`
}

func (usedAssertion) TableKey() string { return "oauthClientAssertion" }

func tables() []*db.Table {
	client := db.TableOf[Client]()
	// Upstream declares an empty list as the default.
	machine := client.Column("clientCredentialsScopes")
	machine.Default, machine.DefaultConst = func() any { return []string{} }, true
	link := db.TableOf[ClientResource]()
	link.Indexes = append(link.Indexes, db.Index{Columns: []string{"clientId", "resourceId"}, Unique: true})
	return []*db.Table{
		client, db.TableOf[Resource](), link, db.TableOf[RefreshToken](), db.TableOf[AccessToken](),
		db.TableOf[Consent](), db.TableOf[usedAssertion](),
	}
}

// splitScopes splits a scope parameter at single spaces, as stored grants were.
func splitScopes(s string) []string { return strings.Split(s, " ") }

// unique returns the values without repetitions. Requests hold long lists.
func unique[S ~[]E, E comparable](list S) S {
	var out S
	seen := make(map[E]bool, len(list))
	for _, v := range list {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func containsAll(have, want []string) bool {
	return !slices.ContainsFunc(want, func(s string) bool { return !slices.Contains(have, s) })
}

func ptr[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}

// seconds returns the current time without fractions, as stored in rows and
// claims.
func seconds() time.Time { return time.Now().UTC().Truncate(time.Second) }
