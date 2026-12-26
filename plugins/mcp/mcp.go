// Package mcp lets MCP clients sign users in, and protects MCP servers with the
// tokens they get. It is the OAuth provider with the settings that the
// authorization specification of the Model Context Protocol asks for:
//
//	server := mcp.New(mcp.Config{
//		Resource: "https://api.example.com/mcp",
//		Provider: oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"},
//	})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{jwt.New(jwt.Config{}), server, cimd.New(cimd.Config{Profile: cimd.ProfileMCP})},
//		...
//	})
//	protected, err := server.Protect(handler) // any http.Handler that speaks MCP
//
//	mux.Handle("/api/auth/", auth)
//	mux.Handle("/.well-known/", auth) // discovery documents
//	mux.Handle("/mcp", protected)
//
// A client without a token is told where to get one. It finds the documents of
// the MCP server and of this authorization server, sends the user here, and comes
// back with a token that is valid for the MCP server only. In the handler
// oauth.AccessTokenFrom says who that user is.
//
// Clients have to be known. Package cimd accepts those that identify themselves
// with the URL of a metadata document, which is the way the specification
// prefers. Provider.Registration opens dynamic registration for older ones.
//
// The transport of the protocol is not part of this package.
package mcp

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const defaultReuseInterval = 30 * time.Second

// Config configures the plugin.
type Config struct {
	// Resource is the URL of the MCP server, as clients know it. Tokens are bound
	// to it. It needs HTTPS except on loopback hosts, and must not have a query or
	// a fragment.
	Resource string
	// Provider configures the authorization server. Resource is added to its
	// Resources, unless they have it with settings of its own, and is given to all
	// new clients.
	//
	// Clients often lose an answer and repeat the request, so ReuseInterval is 30
	// seconds by default. A negative one turns that off.
	Provider oauthprovider.Config
}

// Plugin is the OAuth provider for an MCP server. It replaces the oauthprovider
// plugin, whose methods and endpoints it has. Create it with [New].
type Plugin struct {
	*oauthprovider.Plugin

	resource     string
	metadataPath string // of the resource; the document is also at the root
	started      bool
	err          error
}

// New returns the plugin. Mistakes in the configuration are reported by
// betterauth.New.
func New(c Config) *Plugin {
	p := &Plugin{resource: c.Resource}
	u, err := parseResource(c.Resource)
	if p.err = err; err == nil {
		p.metadataPath = pathMetadata + strings.TrimSuffix(u.Path, "/")
	}
	o := c.Provider
	o.ReuseInterval = cmp.Or(o.ReuseInterval, defaultReuseInterval)
	if !slices.ContainsFunc(o.Resources, func(r oauthprovider.ResourceConfig) bool { return r.Identifier == c.Resource }) {
		o.Resources = append(slices.Clip(o.Resources), oauthprovider.ResourceConfig{Identifier: c.Resource})
	}
	if !slices.Contains(o.Registration.Resources, c.Resource) {
		o.Registration.Resources = append(slices.Clip(o.Registration.Resources), c.Resource)
	}
	p.Plugin = oauthprovider.New(o)
	return p
}

// Unwrap returns the provider, so that betterauth.Auth.Plugin finds it as well.
func (p *Plugin) Unwrap() betterauth.Plugin { return p.Plugin }

// Resource returns Config.Resource, the audience of tokens for the MCP server.
func (p *Plugin) Resource() string { return p.resource }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.err != nil {
		return p.err
	}
	if err := p.Plugin.Register(reg); err != nil {
		return err
	}
	reg.Wrap(p.serveMetadata) // after the provider, whose documents have other paths
	reg.OnInit(func(context.Context) error { p.started = true; return nil })
	return nil
}

func parseResource(resource string) (*netx.URL, error) {
	u, err := netx.ParseURL(resource)
	switch {
	case err != nil:
		return nil, errors.New("the MCP resource must be an absolute URL")
	case u.Username != "" || u.Password != "":
		return nil, errors.New("the MCP resource must not contain credentials")
	case strings.ContainsAny(resource, "?#"):
		return nil, errors.New("the MCP resource must not contain a query or a fragment")
	case u.Scheme != "https" && (u.Scheme != "http" || !netx.IsLoopbackHost(u.Hostname)):
		return nil, errors.New("the MCP resource must use HTTPS, except on localhost and loopback addresses")
	}
	return u, nil
}

const pathMetadata = "/.well-known/oauth-protected-resource"

// Scopes for the authorization server. An MCP server has no use for them, so it
// does not list them.
var identityScopes = []string{"openid", "profile", "email", "phone", "address", "offline_access"}

// ProtectedResource returns the document that tells clients which authorization
// server the MCP server accepts tokens from (RFC 9728). It is served at
// /.well-known/oauth-protected-resource, with and without the path of the MCP
// server behind it.
func (p *Plugin) ProtectedResource(ctx context.Context) (*oauthprovider.ResourceMetadata, error) {
	c := p.Config()
	m := oauthprovider.ResourceMetadata{Resource: p.resource, BearerMethods: []string{"header"}}
	if r, ok := betterauth.RequestFrom(ctx); ok {
		m.AuthorizationServers = []string{p.Issuer(r)}
	}
	scopes := c.Advertised.Scopes
	if scopes == nil {
		scopes = c.Scopes
	}
	for _, s := range scopes {
		if !slices.Contains(identityScopes, s) {
			m.Scopes = append(m.Scopes, s)
		}
	}
	for _, r := range c.Resources {
		m.DPoPRequired = m.DPoPRequired || r.Identifier == p.resource && r.DPoPRequired
	}
	return p.ResourceMetadata(ctx, m)
}

func (p *Plugin) serveMetadata(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		path := req.URL.EscapedPath()
		if p.Auth().Config().Advanced.IgnoreTrailingSlash {
			path = strings.TrimRight(path, "/")
		}
		if path != pathMetadata && path != p.metadataPath {
			next.ServeHTTP(w, req)
			return
		}
		res, err := oauthprovider.MetadataResponse(req.Method, func() (any, error) { return p.ProtectedResource(req.Context()) })
		if err != nil {
			p.Auth().ServeError(w, req, err)
			return
		}
		res.ServeHTTP(w, req)
	})
}

// Protect lets only requests with an access token for the MCP server reach next,
// which finds it with oauth.AccessTokenFrom. The token needs all the scopes.
// Everything else is answered with a JSON-RPC error and a challenge that starts
// the authorization in the client.
//
// Call it after betterauth.New. [Plugin.AccessTokenVerifier] has more settings.
func (p *Plugin) Protect(next http.Handler, scopes ...string) (http.Handler, error) {
	v, err := p.AccessTokenVerifier(oauth.AccessTokenConfig{Scopes: scopes})
	if err != nil {
		return nil, err
	}
	return v.RequireToken(next), nil
}

// AccessTokenVerifier returns what [Plugin.Protect] uses. The audience is
// Config.Resource by default, and everything else that is left out is described
// at the method of the provider.
//
// Each token is looked up in the records of the provider. Opaque tokens work, and one
// that was revoked, or whose session or client is gone, fails at once. With c.Keys, and
// on a server without a static base URL, only the signature counts. The Subject of a
// token is the one that its client knows, see oauthprovider.Plugin.Subject.
//
// A handler that finds out that the request needs another scope, for example for
// one of its tools, answers with
//
//	verifier.WriteError(w, r, oauth.InsufficientScope("", "tools:admin"))
//
// and the client asks the user for it.
func (p *Plugin) AccessTokenVerifier(c oauth.AccessTokenConfig) (*oauth.AccessTokenVerifier, error) {
	if p.err != nil {
		return nil, p.err
	}
	if !p.started {
		return nil, errors.New("mcp: betterauth.New has to be called first")
	}
	if len(c.Expect.Audiences) == 0 {
		c.Expect.Audiences = []string{p.resource}
	}
	if err := complete(&c); err != nil {
		return nil, err
	}
	if c.Keys == nil && c.Introspection == nil && c.Introspect == nil && p.Issuer(nil) != "" {
		c.Introspect = p.Introspect
	}
	return p.Plugin.AccessTokenVerifier(c)
}

// NewAccessTokenVerifier returns a verifier for an MCP server that runs apart
// from the authorization server. It is an oauth.NewAccessTokenVerifier with the
// error format of the protocol. The audience is the URL of the MCP server, which
// has to publish an oauthprovider.ResourceMetadata at
// oauthprovider.ResourceMetadataURL.
//
//	verifier, err := mcp.NewAccessTokenVerifier(oauth.AccessTokenConfig{
//		Keys: jose.NewRemoteKeySet("https://auth.example.com/api/auth/jwks", jose.RemoteOptions{}),
//		Expect: jose.Expect{
//			Issuers:   []string{"https://auth.example.com/api/auth"},
//			Audiences: []string{"https://api.example.com/mcp"},
//			Type:      "at+jwt",
//		},
//	})
//	mux.Handle("/mcp", verifier.RequireToken(handler))
//
// Set Expect.Type as above if the server also issues other tokens with the same
// keys, such as the session tokens of the jwt plugin.
func NewAccessTokenVerifier(c oauth.AccessTokenConfig) (*oauth.AccessTokenVerifier, error) {
	if err := complete(&c); err != nil {
		return nil, err
	}
	return oauth.NewAccessTokenVerifier(c)
}

func complete(c *oauth.AccessTokenConfig) error {
	if len(c.Expect.Audiences) != 1 {
		return errors.New("mcp: the audience has to be one MCP resource")
	}
	resource := c.Expect.Audiences[0]
	if _, err := parseResource(resource); err != nil {
		return err
	}
	if c.ResourceMetadata == nil {
		at, err := oauthprovider.ResourceMetadataURL(resource)
		if err != nil {
			return err
		}
		c.ResourceMetadata = []string{at}
	}
	if c.ErrorBody == nil {
		c.ErrorBody = errorBody
	}
	return nil
}

// Codes of JSON-RPC errors.
const (
	codeServerError   = -32000 // the first one that servers may use as they like
	codeInternalError = -32603
)

type rpcError struct {
	Version string `json:"jsonrpc"`
	Error   struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	// ID is null, since the body of a refused request is not read.
	ID *string `json:"id"`
}

func errorBody(status int, message string) any {
	e := rpcError{Version: "2.0"}
	e.Error.Code, e.Error.Message = codeServerError, message
	if status >= http.StatusInternalServerError {
		e.Error.Code = codeInternalError
	}
	return e
}
