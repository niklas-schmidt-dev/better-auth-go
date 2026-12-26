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
	// Discoveries find clients that nobody has registered.
	Discoveries []*ClientDiscovery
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
	// Audience is the URL of the endpoint. The assertion must be made for it.
	Audience string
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
}

// ResponseInput describes a token response.
type ResponseInput struct {
	GrantType string
	Client    *Client
	// User is nil for tokens without a user.
	User   *betterauth.User
	Scopes []string
	// Code is set for the grant authorization_code.
	Code *CodeGrant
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

func checkExtensions(all []*Extension) error {
	seen := map[[2]string]bool{}
	claim := func(kind, value string) error {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("oauthprovider: extension with an empty %s", kind)
		}
		if seen[[2]string{kind, value}] {
			return fmt.Errorf("oauthprovider: two extensions register the %s %q", kind, value)
		}
		seen[[2]string{kind, value}] = true
		return nil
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
	for _, e := range all {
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
