package betterauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Plugin extends a server. A plugin value belongs to one Auth.
//
//	type Plugin struct{ auth *betterauth.Auth }
//
//	func (p *Plugin) ID() string { return "audit" }
//
//	func (p *Plugin) Register(reg *betterauth.Registry) error {
//		p.auth = reg.Auth()
//		reg.Tables(db.TableOf[Entry]())
//		reg.After(betterauth.Always, p.record)
//		return nil
//	}
type Plugin interface {
	// ID is unique among the plugins of a server and equals the id of the
	// TypeScript plugin with the same function.
	ID() string
	// Register adds the plugin's parts. It runs once during New, before the
	// database is opened; see [Registry.OnInit] for work that needs it.
	Register(reg *Registry) error
}

// Lookup returns the plugin with the given type.
//
//	if p, ok := betterauth.Lookup[*jwt.Plugin](auth); ok { ... }
func Lookup[P Plugin](a *Auth) (P, bool) {
	for _, p := range a.plugins {
		if t, ok := p.(P); ok {
			return t, true
		}
	}
	var none P
	return none, false
}

// Registry collects what a plugin adds to a server.
type Registry struct {
	auth   *Auth
	plugin string
}

// Auth returns the server. Until OnInit functions run it has no database and
// its services must not be used.
func (reg *Registry) Auth() *Auth { return reg.auth }

// Config returns the server's own copy of the configuration. A plugin may fill
// in values the application left empty.
func (reg *Registry) Config() *Config { return &reg.auth.config }

// Endpoints adds endpoints. One with the name of an existing endpoint replaces
// it.
func (reg *Registry) Endpoints(endpoints ...AnyEndpoint) {
	for _, e := range endpoints {
		if err := e.attach(reg.auth, reg.plugin); err != nil {
			reg.auth.fail(fmt.Errorf("plugin %s: endpoint %s: %w", reg.plugin, e.spec().Name, err))
			continue
		}
		reg.auth.addEndpoint(e)
	}
}

// Tables adds tables, or columns and indexes to tables with the same key. To
// extend a core table pass a db.Table with its key and only the new columns.
func (reg *Registry) Tables(tables ...*db.Table) {
	reg.auth.tables = append(reg.auth.tables, tables...)
}

// TableOptions applies the names and additional columns an application has chosen
// for a table of the plugin.
func (reg *Registry) TableOptions(key string, o db.TableOptions) {
	if reg.auth.tableOptions == nil {
		reg.auth.tableOptions = map[string]db.TableOptions{}
	}
	reg.auth.tableOptions[key] = o
}

// Before runs h before matching endpoints. It sees the undecoded body. Hooks of
// the configuration run first, then those of plugins in their order.
func (reg *Registry) Before(match Matcher, h HookFunc) {
	reg.auth.before = append(reg.auth.before, hook{"plugin:" + reg.plugin, match, h})
}

// After runs h after matching endpoints, also when they failed.
func (reg *Registry) After(match Matcher, h HookFunc) {
	reg.auth.after = append(reg.auth.after, hook{"plugin:" + reg.plugin, match, h})
}

// Middleware runs m for HTTP requests to paths that match the pattern, before
// all hooks and in the order of registration. The pattern may contain the
// wildcards of netx.Glob.
func (reg *Registry) Middleware(pattern string, m Middleware) {
	reg.auth.middleware = append(reg.auth.middleware, pathMiddleware{reg.plugin, pattern, netx.ParseGlob(pattern), m})
}

// Interceptor sees an HTTP request before it is routed. It may return another
// request, or a response to answer right away. Both may be nil. Its context leads
// to a [Request] with the base URL and the path; see [RequestFrom]. The body of
// the request is not read yet: an interceptor that reads it has to return a
// request with an equal one.
type Interceptor func(ctx context.Context, r *http.Request) (*http.Request, *Response, error)

// OnRequest adds an interceptor for requests.
func (reg *Registry) OnRequest(f Interceptor) {
	reg.auth.onRequest = append(reg.auth.onRequest, requestFunc{reg.plugin, f})
}

// OnResponse adds a function that may change every HTTP response, except those of
// disabled paths, rate limits and interceptors.
func (reg *Registry) OnResponse(f func(ctx context.Context, r *http.Request, res *Response) error) {
	reg.auth.onResponse = append(reg.auth.onResponse, responseFunc{reg.plugin, f})
}

// RateLimit limits the paths for which match returns true.
func (reg *Registry) RateLimit(match func(path string) bool, window time.Duration, limit int) {
	reg.auth.limits = append(reg.auth.limits, pathLimit{match, RateLimitRule{Window: window, Max: limit}})
}

// DatabaseHooks adds hooks around writes to the core tables.
func (reg *Registry) DatabaseHooks(h DatabaseHooks) {
	reg.auth.dbHooks = append(reg.auth.dbHooks, sourcedHooks{"plugin:" + reg.plugin, h})
}

// Providers adds identity providers for social sign-in. They take precedence
// over earlier ones with the same id.
func (reg *Registry) Providers(providers ...oauth.Provider) {
	earlier := reg.auth.providers
	reg.auth.providers = nil
	reg.auth.addProviders(providers...)
	reg.auth.providers = append(reg.auth.providers, earlier...)
}

// TrustedOrigins adds origins that may call the server.
func (reg *Registry) TrustedOrigins(f func(ctx context.Context, r *http.Request) ([]string, error)) {
	reg.auth.originFuncs = append(reg.auth.originFuncs, f)
}

// WrapHasher decorates password hashing, for example to check new passwords.
func (reg *Registry) WrapHasher(wrap func(PasswordHasher) PasswordHasher) {
	reg.auth.hasher = wrap(reg.auth.hasher)
}

// CookieCacheSigner replaces how sessions cached with CacheJWT are signed.
func (reg *Registry) CookieCacheSigner(s CookieCacheSigner) { reg.auth.cacheSigner = s }

// CookieCacheSigner signs and verifies cached sessions.
type CookieCacheSigner interface {
	Sign(ctx context.Context, p *CachedSession, ttl time.Duration) (string, error)
	// Verify returns nil without an error for a token that is not valid.
	Verify(ctx context.Context, token string) (*CachedSession, error)
}

// Errors declares the plugin's error codes, for documentation and the check
// against upstream.
func (reg *Registry) Errors(errs ...*Error) {
	reg.auth.errorCodes[reg.plugin] = append(reg.auth.errorCodes[reg.plugin], errs...)
}

// OnInit runs f at the end of New, when the database is open. Functions run in
// the order of the plugins.
func (reg *Registry) OnInit(f func(ctx context.Context) error) {
	reg.auth.onInit = append(reg.auth.onInit, f)
}

// OnClose runs f in Close.
func (reg *Registry) OnClose(f func(ctx context.Context) error) {
	reg.auth.onClose = append(reg.auth.onClose, f)
}

type hook struct {
	source string // "user" or "plugin:<id>"
	match  Matcher
	run    HookFunc
}

type pathMiddleware struct {
	plugin  string
	pattern string
	glob    *netx.Glob
	run     Middleware
}

type requestFunc struct {
	plugin string
	run    Interceptor
}

type responseFunc struct {
	plugin string
	run    func(ctx context.Context, r *http.Request, res *Response) error
}

type pathLimit struct {
	match func(string) bool
	rule  RateLimitRule
}

var (
	errAttached = errors.New("endpoint already belongs to another server; create one plugin value per server")
	errDetached = errors.New("betterauth: endpoint is not registered with a server")
)
