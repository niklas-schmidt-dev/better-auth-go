package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Extension adds protocols to the provider. A plugin registers one with
// [Plugin.Extend]; everything in it is optional.
//
// Grants, client authentication and client discovery must be disjoint between
// extensions. Metadata and claims only add: they never replace what the provider
// says itself, and the first of two extensions with the same name wins.
type Extension struct {
	// Name is for messages, usually the id of the plugin.
	Name string
	// Grants handle further grant types of the token endpoint. The keys are
	// absolute URIs.
	Grants map[string]GrantHandler
	// ClientAuth adds methods of client authentication that work with
	// assertions, by the name of the token_endpoint_auth_method.
	ClientAuth map[string]ClientAuthenticator
	// Metadata returns members to add to a discovery document.
	Metadata func(ctx context.Context, in MetadataInput) (map[string]any, error)
	// AccessTokenClaims, IDTokenClaims and UserInfoClaims return claims to add.
	// Access token claims of opaque tokens are computed again whenever the token
	// is introspected, without GrantType and SessionID, and must not depend on
	// them.
	AccessTokenClaims func(ctx context.Context, in ClaimsInput) (map[string]any, error)
	IDTokenClaims     func(ctx context.Context, in ClaimsInput) (map[string]any, error)
	UserInfoClaims    func(ctx context.Context, in UserInfoInput) (map[string]any, error)
	// BeforeAuthorization, BeforeIssue and ResponseFields are like those of
	// [Config] and run before them. A member that Config.ResponseFields returns
	// replaces one of the extension.
	BeforeAuthorization func(ctx context.Context, a AuthorizationAttempt) (login bool, err error)
	BeforeIssue         func(ctx context.Context, in Issuance) error
	ResponseFields      func(ctx context.Context, in Issuance) (map[string]any, error)
	// Approvals are other requests than authorization requests that users approve
	// on the pages of the provider, by the parameter of /oauth2/authorize that has
	// the id of one.
	Approvals map[string]*ApprovalHandler
	// ClientMetadata defines further members of the metadata of clients.
	ClientMetadata *ClientMetadataExtension
	// Discoveries find clients that nobody has registered.
	Discoveries []*ClientDiscovery
}

// ApprovalHandler gives users something to approve, such as the code of a device.
// They sign in, choose an account and consent as for an authorization request.
type ApprovalHandler struct {
	// Load returns the request with an id. An [Error] is for the page of the user.
	Load func(ctx context.Context, in ApprovalInput) (*ApprovalRequest, error)
	// Deny records that the user has refused, and returns where to go next.
	Deny func(ctx context.Context, id, userID string) (redirect string, err error)
	// ErrorPage returns the page that shows why a request cannot be approved. It gets
	// error and error_description. The default is that of the provider.
	ErrorPage func(ctx context.Context, id string) string
}

// ApprovalInput names a request that a browser has come with.
type ApprovalInput struct {
	ID string
	// Session is nil if the user has signed out since the first visit.
	Session *betterauth.SessionUser
	// Signed is the query the provider has signed for its pages, nil at the first
	// visit.
	Signed netx.Query
}

// ApprovalRequest is a request that waits for a user.
type ApprovalRequest struct {
	// Query is signed for the pages. It has the id, and client_id, scope, resource,
	// prompt and max_age with their meaning in an authorization request.
	Query  netx.Query
	Client *Client
	// RequireConsent shows the consent page in any case. The request is approved only
	// by the answer of that page.
	RequireConsent bool
	// Approve records the approval and returns where to go next. The session is
	// still active.
	Approve func(ctx context.Context, a Approval) (redirect string, err error)
}

// Approval is the decision of a user for a request.
type Approval struct {
	// Query is that of the request, with the scopes the user has granted.
	Query       netx.Query
	UserID      string
	SessionID   string
	ReferenceID string
	AuthTime    time.Time
	AuthContext AuthContext
}

// ClientMetadataExtension defines members that clients may register. They are
// stored in Client.Metadata.
type ClientMetadataExtension struct {
	Fields []string
	// Check refuses a client whose metadata is wrong, with an [Error] of the code
	// invalid_client_metadata. It runs whenever a client is created or changed.
	Check func(ctx context.Context, in ClientMetadataInput) error
}

// ClientMetadataInput is a client that is about to be stored.
type ClientMetadataInput struct {
	// Client is what the client says about itself, with the defaults filled in.
	Client *ClientDocument
	// Metadata is Client.Metadata as it will be.
	Metadata map[string]any
}

// GrantHandler implements a grant type. It authenticates the client, checks the
// grant and issues tokens, all with the methods of g.
type GrantHandler func(ctx context.Context, g *Grant) (TokenResponse, error)

// ClientAuthenticator verifies assertions of a client.
type ClientAuthenticator struct {
	// AssertionTypes are the values of client_assertion_type it handles, absolute
	// URIs. The default is the name of the method.
	AssertionTypes []string
	// Authenticate returns which client has made the assertion. It is responsible
	// for the whole verification: after checking the signature it has to call
	// [Plugin.ConsumeAssertion], which checks audience and lifetime and refuses
	// replays.
	Authenticate func(ctx context.Context, a Assertion) (*AssertedClient, error)
}

// Assertion is a client assertion that has not been verified.
type Assertion struct {
	Token string
	Type  string
	// ClientID is the client_id parameter, if there was one.
	ClientID string
	// Audiences are those the assertion may be made for. Pass them on to
	// [Plugin.ConsumeAssertion].
	Audiences []string
}

// AssertedClient is the result of a verified assertion.
type AssertedClient struct {
	ClientID string
	// Confirmation binds tokens to a key whose possession the client has proven.
	Confirmation *Confirmation
}

// MetadataInput describes a discovery document.
type MetadataInput struct {
	// OpenID distinguishes openid-configuration from oauth-authorization-server.
	OpenID bool
	// Document is what the provider says itself. It must not be changed.
	Document map[string]any
}

// ClaimsInput describes a token claims are added to.
type ClaimsInput struct {
	Client *Client
	// User is nil for tokens without a user.
	User      *betterauth.User
	Scopes    []string
	Resources []string
	// GrantType and SessionID are empty when claims are computed for the
	// introspection of an opaque token.
	GrantType   string
	SessionID   string
	ReferenceID string
	// GrantID names the grant, see RefreshToken.GrantID. It is empty if there is
	// neither a code nor a refresh token.
	GrantID string
}

// UserInfoInput describes a UserInfo response.
type UserInfoInput struct {
	Client *Client
	User   *betterauth.User
	Scopes []string
	// Token holds the claims of the access token.
	Token Introspection
	// Requested are claims that were asked for by name.
	Requested []string
	// GrantID is that of the access token. A JWT has one only with
	// Config.RevocableJWTs.
	GrantID string
}

// Issuance describes tokens that are about to be issued. It must not be changed.
type Issuance struct {
	GrantType string
	Client    *Client
	// User is nil for tokens without a user.
	User *betterauth.User
	// Scopes and Resources are those of the access token.
	Scopes      []string
	Resources   []string
	ReferenceID string
	SessionID   string
	// GrantID is that of ClaimsInput.
	GrantID     string
	AuthTime    time.Time
	AuthContext AuthContext
	// Actor and Details are those of [Issue].
	Actor        *Actor
	Details      []Detail
	Confirmation *Confirmation
	// Code is set for the grant authorization_code.
	Code *CodeGrant
	// Request is Issue.Request.
	Request any
}

// ClientDiscovery finds clients by an id that says where to learn about them,
// such as the URL of a metadata document. [Plugin.RegisterDiscovered] stores
// them.
type ClientDiscovery struct {
	// ID is stored with the clients it has found and must not change.
	ID string
	// Matches reports whether a client id is of this kind. It is called often.
	Matches func(clientID string) bool
	// Resolve returns the client. existing is the stored one, if this discovery
	// has found it before. Without a client the next discovery is asked, but a
	// client that is stored is not used without its discovery.
	Resolve func(ctx context.Context, clientID string, existing *Client) (*Client, error)
	// Transport fetches the keys at the jwks_uri of a client. Clients choose that
	// URL, so it must not connect to private addresses. Without it such clients
	// cannot use private_key_jwt.
	Transport http.RoundTripper
	// AllowKeysURI accepts a jwks_uri whose origin is neither trusted nor that of
	// the client id. Without it they are refused.
	AllowKeysURI func(ctx context.Context, k ClientKeysURI) (bool, error)
	// KeysStaleIfError is how long after they were fetched keys remain usable
	// while their server has temporary problems, at most one day. The minimum is
	// ten minutes.
	KeysStaleIfError time.Duration
	// Metadata is added to the discovery documents.
	Metadata map[string]any
}

// ClientKeysURI is a client with the URL of its keys.
type ClientKeysURI struct {
	ClientID string
	URI      string
}

const maxStaleIfError = 24 * time.Hour

func (d *ClientDiscovery) staleIfError() time.Duration {
	if d == nil {
		return 0
	}
	return min(max(d.KeysStaleIfError, 0), maxStaleIfError)
}

const (
	authNone          = string(oauth.AuthNone)
	authBasic         = string(oauth.AuthBasic)
	authPost          = string(oauth.AuthPost)
	authPrivateKeyJWT = string(oauth.AuthPrivateKeyJWT)
)

var confidentialMethods = []string{authBasic, authPost, authPrivateKeyJWT}

// Extend adds an extension. Companion plugins call it in a function given to
// Registry.OnInit, after they have found the provider.
func (p *Plugin) Extend(e *Extension) error {
	if slices.Contains(p.extensions, e) {
		return nil
	}
	all := append(slices.Clip(p.extensions), e)
	if err := checkExtensions(all); err != nil {
		return err
	}
	p.extensions = all
	return nil
}

// extensionName describes an extension in messages: by its name, or by its position and
// one thing it registers.
func extensionName(all []*Extension, e *Extension) string {
	if strings.TrimSpace(e.Name) != "" {
		return fmt.Sprintf("extension %q", e.Name)
	}
	position := fmt.Sprintf("unnamed extension #%d", slices.Index(all, e)+1)
	switch {
	case len(e.Discoveries) > 0:
		return fmt.Sprintf("%s (client discovery %q)", position, e.Discoveries[0].ID)
	case len(e.Grants) > 0:
		return fmt.Sprintf("%s (grant type %q)", position, slices.Min(slices.Collect(maps.Keys(e.Grants))))
	case len(e.ClientAuth) > 0:
		return fmt.Sprintf("%s (token_endpoint_auth_method %q)", position, slices.Min(slices.Collect(maps.Keys(e.ClientAuth))))
	case len(e.Approvals) > 0:
		return fmt.Sprintf("%s (approval parameter %q)", position, slices.Min(slices.Collect(maps.Keys(e.Approvals))))
	}
	return position
}

func checkExtensions(all []*Extension) error {
	owners := map[[2]string]*Extension{}
	var e *Extension
	claim := func(kind, value string) error {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("oauthprovider: %s has an empty %s", extensionName(all, e), kind)
		}
		key := [2]string{kind, value}
		switch owner := owners[key]; owner {
		case nil:
			owners[key] = e
			return nil
		case e:
			return fmt.Errorf("oauthprovider: %s registers the %s %q more than once", extensionName(all, e), kind, value)
		default:
			return fmt.Errorf("oauthprovider: %s and %s both register the %s %q", extensionName(all, owner), extensionName(all, e), kind, value)
		}
	}
	absolute := func(kind, value string) error {
		if err := claim(kind, value); err != nil {
			return err
		}
		if _, err := netx.ParseURL(value); err != nil {
			return fmt.Errorf("oauthprovider: the %s %q must be an absolute URI", kind, value)
		}
		return nil
	}
	for _, e = range all {
		for _, grant := range slices.Sorted(maps.Keys(e.Grants)) {
			if err := absolute("grant type", grant); err != nil {
				return err
			}
		}
		for _, method := range slices.Sorted(maps.Keys(e.ClientAuth)) {
			if err := claim("token_endpoint_auth_method", method); err != nil {
				return err
			}
			if method == authNone || slices.Contains(confidentialMethods, method) {
				return fmt.Errorf("oauthprovider: the token_endpoint_auth_method %q is built in", method)
			}
			a := e.ClientAuth[method]
			if a.Authenticate == nil {
				return fmt.Errorf("oauthprovider: the token_endpoint_auth_method %q has no Authenticate function", method)
			}
			if a.AssertionTypes != nil && len(a.AssertionTypes) == 0 {
				return fmt.Errorf("oauthprovider: the token_endpoint_auth_method %q has no client_assertion_type", method)
			}
			for _, kind := range a.types(method) {
				if err := absolute("client_assertion_type", kind); err != nil {
					return err
				}
				if kind == oauth.ClientAssertionType {
					return fmt.Errorf("oauthprovider: the client_assertion_type %q is built in", kind)
				}
			}
		}
		if err := checkApprovals(e); err != nil {
			return err
		}
		for parameter := range e.Approvals {
			if err := claim("approval parameter", parameter); err != nil {
				return err
			}
		}
		if m := e.ClientMetadata; m != nil {
			for _, field := range m.Fields {
				if strings.TrimSpace(field) == "" || reservedMetadata[field] {
					return fmt.Errorf("oauthprovider: an extension cannot define the client metadata %q", field)
				}
			}
		}
		for _, d := range e.Discoveries {
			if d.Matches == nil || d.Resolve == nil {
				return errors.New("oauthprovider: a ClientDiscovery needs Matches and Resolve")
			}
			if err := claim("client discovery id", d.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a ClientAuthenticator) types(method string) []string {
	if a.AssertionTypes == nil {
		return []string{method}
	}
	return a.AssertionTypes
}

// grantTypes returns all supported grant types.
func (p *Plugin) grantTypes() []string {
	list := slices.Clone(p.config.GrantTypes)
	for _, e := range p.extensions {
		list = append(list, slices.Sorted(maps.Keys(e.Grants))...)
	}
	return unique(list)
}

func (p *Plugin) grantHandler(grantType string) GrantHandler {
	for _, e := range p.extensions {
		if h := e.Grants[grantType]; h != nil {
			return h
		}
	}
	return nil
}

// authMethods returns the methods for clients that can keep a secret.
func (p *Plugin) authMethods() []string {
	list := slices.Clone(confidentialMethods)
	for _, e := range p.extensions {
		list = append(list, slices.Sorted(maps.Keys(e.ClientAuth))...)
	}
	return unique(list)
}

func (p *Plugin) extendedAuthMethod(method string) bool {
	return slices.ContainsFunc(p.extensions, func(e *Extension) bool { _, ok := e.ClientAuth[method]; return ok })
}

func (p *Plugin) authenticator(assertionType string) (method string, a ClientAuthenticator, ok bool) {
	for _, e := range p.extensions {
		for method, a := range e.ClientAuth {
			if slices.Contains(a.types(method), assertionType) {
				return method, a, true
			}
		}
	}
	return "", ClientAuthenticator{}, false
}

func (p *Plugin) discoveries() []*ClientDiscovery {
	var list []*ClientDiscovery
	for _, e := range p.extensions {
		list = append(list, e.Discoveries...)
	}
	return list
}

func (p *Plugin) discovery(id string) *ClientDiscovery {
	if id == "" {
		return nil
	}
	for _, d := range p.discoveries() {
		if d.ID == id {
			return d
		}
	}
	return nil
}

// extensionClaims collects what the extensions contribute. pick returns nil for
// one without such claims.
func (p *Plugin) extensionClaims(ctx context.Context, call func(e *Extension) (map[string]any, error)) (map[string]any, error) {
	claims := map[string]any{}
	for _, e := range p.extensions {
		more, err := call(e)
		if err != nil {
			return nil, err
		}
		for _, name := range slices.Sorted(maps.Keys(more)) {
			if _, taken := claims[name]; taken {
				p.Auth().Logger().WarnContext(ctx, "two OAuth provider extensions contribute the same claim and the first one wins", "claim", name)
				continue
			}
			claims[name] = more[name]
		}
	}
	return claims, nil
}
