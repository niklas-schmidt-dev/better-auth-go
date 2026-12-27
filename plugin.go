package betterauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Plugin extends a server. This one has an endpoint and a hook:
//
//	type Plugin struct {
//		betterauth.Base
//		API API
//	}
//
//	type API struct {
//		List *betterauth.Endpoint[ListInput, ListResult]
//	}
//
//	func New() *Plugin {
//		p := &Plugin{}
//		p.API.List = betterauth.NewEndpoint(betterauth.Spec{...}, p.list)
//		return p
//	}
//
//	func (*Plugin) ID() string { return "audit" }
//
//	func (p *Plugin) Register(reg *betterauth.Registry) error {
//		reg.Tables(db.TableOf[Entry]())
//		reg.Endpoints(&p.API)
//		reg.After(betterauth.Always, p.record)
//		return nil
//	}
//
// Its New copies the configuration, fills in defaults and builds the endpoints.
// Register checks the configuration and connects the parts with the server. See
// docs/writing-plugins.md.
type Plugin interface {
	// ID is unique among the plugins of a server and equals the id of the
	// TypeScript plugin with the same function.
	ID() string
	// Register adds the plugin's parts. It runs once during [New], before the
	// database is opened; see [Registry.OnInit] for work that needs it.
	Register(reg *Registry) error
}

// Base gives a plugin access to its server. Plugins embed it. A plugin value with
// a Base belongs to one server, and [New] refuses to register it with a second
// one.
type Base struct{ auth *Auth }

// Auth returns the server. It is nil until [New] registers the plugin.
func (b *Base) Auth() *Auth { return b.auth }

func (b *Base) attach(a *Auth) error {
	if b.auth != nil && b.auth != a {
		return errors.New("the plugin value already belongs to another server; create one per server")
	}
	b.auth = a
	return nil
}

// Plugin returns the plugin with the given type.
//
//	if tokens, ok := auth.Plugin[*jwt.Plugin](); ok { ... }
//
// The type may be an interface. Of several plugins the first one counts. A plugin
// that contains another one, and has a method Unwrap() Plugin that returns it,
// stands for both. A plugin that needs another one during Register asks [Registry.Plugin].
func (a *Auth) Plugin[P Plugin]() (P, bool) { return pluginOf[P](a.plugins) }

func pluginOf[P Plugin](list []Plugin) (P, bool) {
	for _, p := range list {
		for p != nil {
			if t, ok := p.(P); ok {
				return t, true
			}
			w, ok := p.(interface{ Unwrap() Plugin })
			if !ok {
				break
			}
			p = w.Unwrap()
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

// Plugin returns the configured plugin with the given type, like [Auth.Plugin]. One
// that comes later in the configuration is not registered yet, so its Auth is nil
// until OnInit functions run.
func (reg *Registry) Plugin[P Plugin]() (P, bool) { return pluginOf[P](reg.auth.config.Plugins) }

// Endpoints adds the endpoints in the fields of the struct that api points to,
// usually the API of the plugin. A field that is nil stands for an endpoint that
// the configuration turns off. An endpoint with the name of an existing one
// replaces it.
func (reg *Registry) Endpoints(api any) {
	v := reflect.ValueOf(api)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		reg.auth.fail(fmt.Errorf("plugin %s: Endpoints needs a pointer to a struct, not a %T", reg.plugin, api))
		return
	}
	reg.Endpoint(endpointsOf(v.Elem())...)
}

// Endpoint adds endpoints that are not the fields of a struct.
func (reg *Registry) Endpoint(endpoints ...AnyEndpoint) {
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

// After runs h after matching endpoints, also when they failed. Hooks of the
// configuration run first, then those added with Gate, then those of plugins in
// their order, and at last one added with AfterAll.
func (reg *Registry) After(match Matcher, h HookFunc) {
	reg.auth.after = append(reg.auth.after, hook{"plugin:" + reg.plugin, match, h})
}

// Gate is After for a hook that decides whether a sign-in is complete. It runs
// before the after hooks of all plugins, whatever their order, so that none of them
// reacts to a session that the gate takes back with [Request.SuspendSession]. They
// find the user with [Request.PendingUser].
func (reg *Registry) Gate(match Matcher, h HookFunc) {
	reg.auth.gates = append(reg.auth.gates, hook{"plugin:" + reg.plugin, match, h})
}

// AfterAll is After for a hook that needs to know how the request ends, for example
// to hand the new session over to another application. match is asked when all after
// hooks are done. It is an error if two such hooks match a request, since only one
// can come last.
func (reg *Registry) AfterAll(match Matcher, h HookFunc) {
	reg.auth.afterAll = append(reg.auth.afterAll, hook{"plugin:" + reg.plugin, match, h})
}

// Middleware runs m for matching HTTP requests, before all hooks and in the order
// of registration. Request.Path is that of the request, such as
// "/callback/google".
func (reg *Registry) Middleware(match Matcher, m Middleware) {
	reg.auth.middleware = append(reg.auth.middleware, pathMiddleware{reg.plugin, match, m})
}

// Wrap adds net/http middleware around everything below the base path, whether an
// endpoint exists or not. The middleware of the first plugin is the outermost. It
// runs after the checks for disabled paths and rate limits, whose answers it does
// not see. [RequestFrom] returns the state of the request with the base URL and
// the path.
//
// It may answer itself, for which there are [Auth.ServeError] and
// [Response.ServeHTTP], change the request it passes on, or change the response
// with a ResponseWriter of its own. The request it passes on has to keep the
// context, and a body that was read has to be replaced.
//
//	reg.Wrap(func(next http.Handler) http.Handler {
//		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
//			w.Header().Set("X-Frame-Options", "DENY")
//			next.ServeHTTP(w, req)
//		})
//	})
func (reg *Registry) Wrap(middleware func(next http.Handler) http.Handler) {
	reg.auth.wrappers = append(reg.auth.wrappers, wrapper{reg.plugin, middleware})
}

// RateLimit limits matching HTTP requests per client and path. Of several rules
// for a request the first one counts, and RateLimit.Rules of the configuration
// changes it. Request.Path is that of the request, such as "/callback/google".
func (reg *Registry) RateLimit(match Matcher, rule RateLimitRule) {
	reg.auth.limits = append(reg.auth.limits, pathLimit{match, rule})
}

// DatabaseHooks adds hooks around writes to the core tables.
func (reg *Registry) DatabaseHooks(h DatabaseHooks) {
	reg.auth.dbHooks = append(reg.auth.dbHooks, sourcedHooks{"plugin:" + reg.plugin, h})
}

// OnClaim runs f when [Users.ClaimEmail] hands a user over to whoever has proved
// to own the address. The one who registered the user may be somebody else, so f
// removes what would let them in again, such as keys and other credentials, and
// what would keep the owner out, such as a second factor. Accounts and sessions are
// gone at that time.
//
// u.Set holds the changes to the user and may be extended. An error stops the
// claim. It can be repeated, so f must not mind that a part is done.
func (reg *Registry) OnClaim(f func(ctx context.Context, u *Update[User]) error) {
	reg.auth.onClaim = append(reg.auth.onClaim, f)
}

// OnPasswordReset runs f when a user has got a new password without the old one, see
// [Auth.ResetPassword]. The password is stored by then, and the sessions are gone if
// EmailPassword.RevokeSessionsOnReset is set. A plugin that has given out other
// credentials for the user, such as tokens, revokes them here.
//
// An error fails the request, but the password stays changed. The functions of other
// plugins run in any case, and the first error counts.
func (reg *Registry) OnPasswordReset(f func(ctx context.Context, userID string) error) {
	reg.auth.onPasswordReset = append(reg.auth.onPasswordReset, f)
}

// CheckUsers adds a check for users who act with a credential that starts no
// session, see [Users.Check]. A plugin that refuses users when they sign in, such
// as admin with banned ones, refuses them here as well.
func (reg *Registry) CheckUsers(f func(ctx context.Context, u *User) error) {
	reg.auth.checkUser = append(reg.auth.checkUser, f)
}

// SessionLifetime announces that the plugin creates sessions that live for d. It
// is needed if that is longer than SessionConfig.ExpiresIn, since secondary
// storage remembers for that long which sessions were revoked.
func (reg *Registry) SessionLifetime(d time.Duration) {
	reg.auth.longestSession = max(reg.auth.longestSession, d)
}

// Providers adds identity providers for social sign-in. They take precedence
// over earlier ones with the same id.
func (reg *Registry) Providers(providers ...oauth.Provider) {
	earlier := reg.auth.providers
	reg.auth.providers = nil
	reg.auth.addProviders(providers...)
	reg.auth.providers = append(reg.auth.providers, earlier...)
}

// TrustedOrigins adds origins that may call the server, like
// Config.TrustedOriginsFunc.
func (reg *Registry) TrustedOrigins(f func(ctx context.Context) ([]string, error)) {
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

// OnClose runs f once in Close, after all background work.
func (reg *Registry) OnClose(f func(ctx context.Context) error) {
	reg.auth.onClose = append(reg.auth.onClose, f)
}

type hook struct {
	source string // "user" or "plugin:<id>"
	match  Matcher
	run    HookFunc
}

type pathMiddleware struct {
	plugin string
	match  Matcher
	run    Middleware
}

type wrapper struct {
	plugin string
	wrap   func(next http.Handler) http.Handler
}

type pathLimit struct {
	match Matcher
	rule  RateLimitRule
}

var (
	errAttached = errors.New("endpoint already belongs to another server; create one plugin value per server")
	errDetached = errors.New("betterauth: the endpoint is not part of a server, or its configuration turns it off")
)
