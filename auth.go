package betterauth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/keylock"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// UpstreamVersion is the Better Auth release this version is compatible with.
const UpstreamVersion = "1.8.0-beta.13"

// Auth is a server. It implements http.Handler, is immutable after New and safe
// for concurrent use.
type Auth struct {
	// API holds the core endpoints for calls from Go.
	API *API

	Users         *Users
	Accounts      *Accounts
	Sessions      *Sessions
	Verifications *Verifications

	config    Config
	log       *slog.Logger
	keys      *secret.Keyring
	hasher    PasswordHasher
	conn      *db.Conn
	schema    db.Schema
	allTables db.Schema // also those that secondary storage replaces
	// Columns without a struct field, also of tables that are not in schema.
	sessionColumns, verificationColumns []*db.Column
	check                               *db.SchemaCheck
	kv                                  db.KV
	client, publicClient                *http.Client
	cookies                             cookie.Scheme

	// hasDatabase is false if users and accounts only live in memory, and
	// stateful is false if sessions do too, so that cookies are authoritative.
	hasDatabase, stateful bool
	// identities serializes sign-ins of the same external account, so that two
	// at once do not store it twice.
	identities keylock.Lock
	refreshes  singleflight.Group

	sessionSealer *jose.Sealer
	accountSealer *jose.Sealer
	cacheKey      *jose.Key // signs CacheJWT without a cacheSigner
	cacheSigner   CookieCacheSigner

	sessionCookies *sessionCookies
	jsonColumns    bool // a cached session may contain free-form JSON

	base          netx.BaseURL
	staticBaseURL string
	origins       netx.Origins // the same for all requests
	originFuncs   []originFunc // for origins that depend on the request

	plugins   []Plugin
	providers []oauth.Provider
	tables    []*db.Table
	// tableOptions are those of plugin tables, by key.
	tableOptions map[string]db.TableOptions

	disabled, exempt pathSet // DisabledPaths and OriginCheckExempt

	before, after []hook
	// gates come before the after hooks of plugins, and one of afterAll behind them.
	gates, afterAll []hook
	middleware      []pathMiddleware
	wrappers        []wrapper
	handler         http.Handler // the wrappers around the endpoints, or nil without any
	limits          []pathLimit
	limiter         *rateLimiter
	dbHooks         []sourcedHooks
	errorCodes      map[string][]*Error
	// longestSession is what plugins have told with Registry.SessionLifetime.
	longestSession time.Duration
	onInit         []func(context.Context) error
	onClaim        []func(context.Context, *Update[User]) error
	// onPasswordReset holds the functions of Registry.OnPasswordReset.
	onPasswordReset []func(context.Context, string) error
	checkUser       []func(context.Context, *User) error
	onClose         []func(context.Context) error

	endpoints map[string]AnyEndpoint // by name
	order     []string               // names in the order of registration
	routes    routes

	setupErrs []error

	background struct {
		mu      sync.Mutex
		closing bool // no more goroutines
		running sync.WaitGroup
	}
	closing  sync.Once
	closed   chan struct{} // closed when everything is released
	closeErr error
}

// New builds a server from cfg. It resolves the schema, connects to the
// database and initializes plugins, but does not change the database; see
// [Auth.PlanMigration].
func New(ctx context.Context, cfg Config) (*Auth, error) {
	a := &Auth{config: cfg, errorCodes: map[string][]*Error{}, endpoints: map[string]AnyEndpoint{}, closed: make(chan struct{})}
	a.config.Plugins = slices.Clone(cfg.Plugins)
	if err := a.setup(ctx); err != nil {
		// The database may be open and plugins may have started work already.
		return nil, errors.Join(fmt.Errorf("betterauth: %w", err), a.Close(context.WithoutCancel(ctx)))
	}
	return a, nil
}

func (a *Auth) setup(ctx context.Context) error {
	c := &a.config
	c.applyDefaults()
	a.log = c.Logger
	a.client = c.HTTPClient
	a.publicClient = a.newPublicClient()

	a.hasDatabase, a.stateful = c.Database != nil, !c.stateless()
	if a.stateful {
		if c.Session.CookieCache.Refresh == On {
			a.log.Warn("Session.CookieCache.Refresh only applies to a server without a database and is ignored")
		}
		c.Session.CookieCache.Refresh = Off
	}
	if c.Database == nil {
		c.Account.StoreInCookie = true
		c.Database = memory.New()
	}

	keys, warnings, err := secret.Source{
		Versions: c.Secrets, Secret: c.Secret, Getenv: os.Getenv, AllowDefault: c.Advanced.Development,
	}.Keyring()
	if err != nil {
		return err
	}
	for _, w := range warnings {
		a.log.Warn(w)
	}
	a.keys = keys
	a.sessionSealer = jose.NewSealer(keys, sessionSealSalt)
	a.accountSealer = jose.NewSealer(keys, "better-auth-account")
	a.cacheKey = jose.SecretKey(keys)

	if err := a.setupBaseURL(); err != nil {
		return err
	}
	if err := a.setupCookies(); err != nil {
		return err
	}
	a.sessionCookies = a.newSessionCookies(a.cookies)
	if a.hasher = c.EmailPassword.Hasher; a.hasher == nil {
		a.hasher = secret.NewHasher(secret.HasherOptions{})
	}
	a.addProviders(c.Social...)

	a.errorCodes[""] = coreErrors()
	a.API = newAPI(a)
	for _, e := range endpointsOf(reflect.ValueOf(a.API).Elem()) {
		if err := e.attach(a, ""); err != nil {
			return fmt.Errorf("endpoint %s: %w", e.spec().Name, err)
		}
		a.addEndpoint(e)
	}

	if c.Hooks.Before != nil {
		a.before = append(a.before, hook{"user", Always, c.Hooks.Before})
	}
	if c.Hooks.After != nil {
		a.gates = append(a.gates, hook{"user", Always, c.Hooks.After}) // the first of all
	}
	for _, p := range c.Plugins {
		if p == nil {
			return errors.New("a plugin is nil")
		}
		id := p.ID()
		if slices.ContainsFunc(a.plugins, func(o Plugin) bool { return o.ID() == id }) {
			return fmt.Errorf("plugin %q is registered twice", id)
		}
		if b, ok := p.(interface{ attach(a *Auth) error }); ok {
			if err := b.attach(a); err != nil {
				return fmt.Errorf("plugin %s: %w", id, err)
			}
		}
		a.plugins = append(a.plugins, p)
		if err := p.Register(&Registry{auth: a, plugin: id}); err != nil {
			return fmt.Errorf("plugin %s: %w", id, err)
		}
	}
	a.after = append(a.gates, a.after...)
	a.dbHooks = append(a.dbHooks, sourcedHooks{"user", c.DatabaseHooks})
	if err := errors.Join(append(a.setupErrs, c.check())...); err != nil {
		return err
	}
	if c.SecondaryStorage != nil { // which a plugin may have supplied
		a.kv = db.RedactKV(c.SecondaryStorage)
	}
	a.setupOrigins(os.Getenv("BETTER_AUTH_TRUSTED_ORIGINS"))
	a.disabled = newPathSet(c.DisabledPaths)

	if err := a.setupDatabase(ctx); err != nil {
		return err
	}
	a.Users, a.Accounts, a.Sessions, a.Verifications = newUsers(a), newAccounts(a), newSessions(a), newVerifications(a)
	if err := a.setupLimiter(); err != nil {
		return err
	}
	a.warnConflicts()
	a.routes = newRoutes(a.orderedEndpoints())
	a.setupHandler()
	for _, f := range a.onInit {
		if err := f(ctx); err != nil {
			return err
		}
	}
	return nil
}

// stateless reports whether sessions only live in cookies.
func (c *Config) stateless() bool { return c.Database == nil && c.SecondaryStorage == nil }

func (c *Config) applyDefaults() {
	def := func(d *time.Duration, v time.Duration) { *d = cmp.Or(*d, v) }
	if c.AppName == "" {
		c.AppName = "Better Auth"
	}
	c.BasePath = "/" + strings.Trim(cmp.Or(c.BasePath, "/api/auth"), "/")
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if env := os.Getenv("BETTER_AUTH_ENV"); env == "development" || env == "test" {
		c.Advanced.Development = true
	}
	c.EmailPassword.MinPasswordLength = cmp.Or(c.EmailPassword.MinPasswordLength, 8)
	c.EmailPassword.MaxPasswordLength = cmp.Or(c.EmailPassword.MaxPasswordLength, 128)
	def(&c.EmailPassword.ResetTokenExpiresIn, time.Hour)
	def(&c.EmailVerification.ExpiresIn, time.Hour)
	def(&c.User.DeleteUser.TokenExpiresIn, 24*time.Hour)
	def(&c.Session.ExpiresIn, 7*24*time.Hour)
	def(&c.Session.UpdateAge, 24*time.Hour)
	def(&c.Session.FreshAge, 24*time.Hour)
	cache := &c.Session.CookieCache
	if c.stateless() {
		cache.Enabled, cache.Refresh = true, SwitchOf(cache.Refresh.Or(true))
		cache.Strategy = cmp.Or(cache.Strategy, CacheJWE)
		def(&cache.ExpiresIn, c.Session.ExpiresIn)
		c.Account.StoreStateInCookie = true
	}
	cache.Strategy = cmp.Or(cache.Strategy, CacheCompact)
	def(&cache.ExpiresIn, 5*time.Minute)
	def(&cache.RefreshAge, (cache.ExpiresIn / 5).Truncate(time.Second))
	def(&c.RateLimit.Window, 10*time.Second)
	c.RateLimit.Max = cmp.Or(c.RateLimit.Max, 100)
	c.Advanced.MaxBodyBytes = cmp.Or(c.Advanced.MaxBodyBytes, 10<<20)
}

// check finds settings that contradict each other or cannot work.
func (c *Config) check() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	for name, paths := range map[string][]string{"DisabledPaths": c.DisabledPaths, "Advanced.OriginCheckExempt": c.Advanced.OriginCheckExempt} {
		if err := checkPaths(paths...); err != nil {
			fail("%s: %w", name, err)
		}
	}
	for name, d := range map[string]time.Duration{
		"EmailPassword.ResetTokenExpiresIn": c.EmailPassword.ResetTokenExpiresIn, "EmailVerification.ExpiresIn": c.EmailVerification.ExpiresIn,
		"User.DeleteUser.TokenExpiresIn": c.User.DeleteUser.TokenExpiresIn, "Session.ExpiresIn": c.Session.ExpiresIn,
		"Session.CookieCache.ExpiresIn": c.Session.CookieCache.ExpiresIn, "RateLimit.Window": c.RateLimit.Window,
	} {
		if d < 0 {
			fail("%s must not be negative", name)
		}
	}
	if longest := c.EmailPassword.MaxPasswordLength; longest >= 0 && c.EmailPassword.MinPasswordLength > longest {
		fail("EmailPassword.MinPasswordLength is greater than MaxPasswordLength")
	}
	for prefix, storage := range c.Verification.Identifiers {
		if storage != nil && !secret.Searchable(storage) {
			fail("Verification.Identifiers[%q]: identifiers are looked up, so use secret.Plain, secret.Hashed or secret.HashedBy", prefix)
		}
	}
	if c.OnError.URL != "" {
		if _, err := netx.ParseURL(c.OnError.URL); err != nil && !strings.HasPrefix(c.OnError.URL, "/") {
			fail("OnError.URL %q must be a URL or a path", c.OnError.URL)
		}
	}
	return errors.Join(errs...)
}

func (a *Auth) setupBaseURL() error {
	c := &a.config
	a.base = netx.BaseURL{URL: c.BaseURL, Path: c.BasePath, TrustProxyHeaders: c.Advanced.TrustProxyHeaders}
	if d := c.DynamicBaseURL; d != nil {
		if len(d.AllowedHosts) == 0 {
			return errors.New("DynamicBaseURL.AllowedHosts must not be empty")
		}
		if !slices.Contains([]Protocol{"", HTTP, HTTPS, HTTPOrHTTPS}, d.Protocol) {
			return fmt.Errorf("DynamicBaseURL.Protocol %q must be HTTP, HTTPS or HTTPOrHTTPS", d.Protocol)
		}
		a.base.URL, a.base.AllowedHosts, a.base.Scheme, a.base.Fallback = "", d.AllowedHosts, string(d.Protocol), d.Fallback
		a.base.Compile()
		if d.Fallback != "" {
			_, err := a.base.Static()
			return err
		}
		return nil
	}
	if a.base.URL == "" {
		a.base.URL = netx.BaseURLFromEnv(os.Getenv)
	}
	if a.base.URL == "" {
		a.log.Warn("no base URL is configured, so links and redirects follow the Host header of each request; set BaseURL or DynamicBaseURL")
		return nil
	}
	u, err := a.base.Static()
	if err != nil {
		return err
	}
	a.staticBaseURL = u
	return nil
}

func (a *Auth) setupCookies() error {
	cc := &a.config.Advanced.Cookies
	secure := !a.config.Advanced.Development
	switch {
	case cc.Secure != Auto:
		secure = cc.Secure == On
	case a.base.Scheme == "https":
		secure = true
	case a.base.Scheme == "http":
		secure = false
	case a.staticBaseURL != "":
		secure = strings.HasPrefix(a.staticBaseURL, "https://")
	}
	a.cookies = cookie.Scheme{Prefix: cc.Prefix, Secure: secure, Customize: cc.Customize}
	if cc.CrossSubDomain {
		a.cookies.Domain = cc.Domain
		if a.cookies.Domain == "" && a.staticBaseURL != "" {
			u, err := netx.ParseURL(a.staticBaseURL)
			if err != nil {
				return err
			}
			a.cookies.Domain = u.Hostname
		}
		if a.cookies.Domain == "" && a.config.DynamicBaseURL == nil {
			return errors.New("Advanced.Cookies.CrossSubDomain needs a Domain or BaseURL")
		}
	}
	return nil
}

func (a *Auth) setupDatabase(ctx context.Context) error {
	c := &a.config
	tableOptions := map[string]db.TableOptions{
		"user": c.User.Table, "session": c.Session.Table, "account": c.Account.Table,
		"verification": c.Verification.Table, "rateLimit": c.RateLimit.Table,
	}
	maps.Copy(tableOptions, a.tableOptions)
	schema, err := db.ResolveSchema(db.SchemaOptions{
		IDs: c.Advanced.IDs, SnakeCase: c.Advanced.SnakeCase, Plural: c.Advanced.PluralTables, Tables: tableOptions,
	}, append(coreTables(c), a.tables...)...)
	if err != nil {
		return err
	}
	a.sessionColumns = extraColumns[Session](schema.Table("session"))
	a.verificationColumns = extraColumns[Verification](schema.Table("verification"))
	a.allTables = schema
	if c.SecondaryStorage != nil {
		schema = slices.DeleteFunc(slices.Clone(schema), func(t *db.Table) bool {
			return t.Key == "session" && !c.Session.StoreInDatabase || t.Key == "verification" && !c.Verification.StoreInDatabase
		})
	}
	a.schema = schema
	a.jsonColumns = slices.ContainsFunc(slices.Concat(a.sessionColumns, extraColumns[User](schema.Table("user"))), func(c *db.Column) bool { return c.Kind == db.KindJSON })
	driver, err := c.Database.Open(ctx, db.OpenOptions{Schema: schema, IDs: c.Advanced.IDs, Logger: a.log})
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	if closer, ok := driver.(io.Closer); ok { // stops its background work
		a.onClose = append(a.onClose, func(context.Context) error { return closer.Close() })
	}
	limit := c.Advanced.DefaultFindLimit
	if limit < 0 {
		limit = math.MaxInt32
	}
	opts := db.ConnOptions{IDs: c.Advanced.IDs, DefaultLimit: limit, Logger: a.log}
	if a.config.Trace != nil {
		opts.Trace = a.traceStatement
	}
	if a.conn, err = db.NewConn(driver, schema, opts); err != nil {
		return err
	}
	if driver.Name() == "memory" && c.Advanced.IDs.Database() {
		return errors.New("Advanced.IDs is db.DatabaseIDs, but a memory database generates no ids")
	}
	if checker, ok := driver.(db.SchemaChecker); ok && !c.Advanced.DisableSchemaCheck {
		a.check = db.NewSchemaCheck(checker)
	} else if !ok {
		a.log.DebugContext(ctx, "the database cannot be compared with the schema", "database", driver.Name())
	}
	return nil
}

// coreTables returns the tables the configuration may need.
func coreTables(c *Config) []*db.Table {
	ordered := func(t *db.Table, order int) *db.Table { t.Order = order; return t }
	accounts := db.TableOf[Account]()
	accounts.Indexes = []db.Index{{Columns: []string{"accountId"}, Advisory: true}} // every social sign-in looks for one
	tables := []*db.Table{
		ordered(db.TableOf[User](), 1), ordered(db.TableOf[Session](), 2),
		ordered(accounts, 3), ordered(db.TableOf[Verification](), 4),
	}
	if c.RateLimit.Storage == RateLimitDatabase {
		tables = append(tables, db.TableOf[rateLimitRow]())
	}
	return tables
}

func (a *Auth) addProviders(providers ...oauth.Provider) {
	for _, p := range providers {
		if p == nil {
			continue // left out by a condition
		}
		if _, exists := a.Provider(p.ID()); exists {
			a.log.Warn("a provider id is used twice and the first one wins", "provider", p.ID())
		}
		if u, ok := p.(oauth.HTTPClientUser); ok {
			u.UseHTTPClient(a.client)
		}
		if v, ok := p.(oauth.Validator); ok {
			if err := v.Validate(); err != nil {
				a.log.Warn("social provider is not configured completely", "provider", p.ID(), "error", err)
			}
		}
		a.providers = append(a.providers, p)
	}
}

func (a *Auth) fail(err error) { a.setupErrs = append(a.setupErrs, err) }

func (a *Auth) addEndpoint(e AnyEndpoint) {
	name := e.spec().Name
	if prev, ok := a.endpoints[name]; ok && !fits(prev.spec(), e.spec()) {
		a.log.Warn("plugin replaces an endpoint with a different route", "endpoint", name, "plugin", e.owner(), "previous", prev.owner())
	}
	if a.endpoints[name] == nil {
		a.order = append(a.order, name)
	}
	a.endpoints[name] = e
}

// orderedEndpoints returns the endpoints of the core and then those of the
// plugins. A replaced one keeps its place.
func (a *Auth) orderedEndpoints() []AnyEndpoint {
	out := make([]AnyEndpoint, 0, len(a.order))
	for _, name := range a.order {
		out = append(out, a.endpoints[name])
	}
	return out
}

// Close waits for background work, then releases what plugins hold and stops the
// work of the database adapter. It does not close the database pool the
// application passed in. If ctx ends first, Close returns and the rest happens
// when the work is done; another call waits for that. Everything is released
// once, however often Close is called.
func (a *Auth) Close(ctx context.Context) error {
	a.closing.Do(func() {
		a.background.mu.Lock()
		a.background.closing = true
		a.background.mu.Unlock()
		ctx := context.WithoutCancel(ctx)
		go func() {
			defer close(a.closed)
			a.background.running.Wait()
			var errs []error
			for _, f := range a.onClose {
				if p := group.Catch(func() { errs = append(errs, f(ctx)) }); p != nil {
					errs = append(errs, p)
				}
			}
			if a.publicClient != nil {
				a.publicClient.CloseIdleConnections()
			}
			a.closeErr = errors.Join(errs...)
		}()
	})
	select {
	case <-a.closed:
		return a.closeErr
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// Background runs work such as sending mail. By default it runs right away and
// the response waits for it; with Advanced.RunInBackground it runs in a
// goroutine that Close waits for. Errors are logged, since the operation that
// caused the work has succeeded, and so is a panic in the goroutine. Work that
// starts after Close runs right away.
func (a *Auth) Background(ctx context.Context, name string, f func(ctx context.Context) error) {
	run := func(ctx context.Context) {
		if err := f(ctx); err != nil {
			a.log.ErrorContext(ctx, "background task failed", "task", name, "error", err)
		}
	}
	if !a.config.Advanced.RunInBackground || !a.goBackground(func() {
		ctx := db.WithoutTx(context.WithoutCancel(ctx))
		if p := group.Catch(func() { run(ctx) }); p != nil {
			a.log.ErrorContext(ctx, "background task failed", "task", name, "error", p)
		}
	}) {
		run(ctx)
	}
}

// goBackground runs f in a goroutine, unless Close waits for them already.
func (a *Auth) goBackground(f func()) bool {
	a.background.mu.Lock()
	defer a.background.mu.Unlock()
	if a.background.closing {
		return false
	}
	a.background.running.Go(f)
	return true
}

// Config returns the configuration with defaults filled in. It must not be
// changed.
func (a *Auth) Config() *Config { return &a.config }

// BaseURL returns the public URL including the base path, or "" if it depends on
// the request; see [Request.BaseURL].
func (a *Auth) BaseURL() string { return a.staticBaseURL }

// DB returns the database connection, for models of plugins and applications.
func (a *Auth) DB() *db.Conn { return a.conn }

// Schema returns the resolved schema. It must not be changed.
func (a *Auth) Schema() db.Schema { return a.schema }

// Stateless reports whether sessions only live in cookies, because there is
// neither a database nor secondary storage.
func (a *Auth) Stateless() bool { return !a.stateful }

// Tables returns the schema with the tables of sessions and verifications, also if
// they are only in secondary storage and Schema lacks them.
func (a *Auth) Tables() db.Schema { return a.allTables }

// KV returns the secondary storage, or nil.
func (a *Auth) KV() db.KV { return a.kv }

// Keys returns the server secrets.
func (a *Auth) Keys() *secret.Keyring { return a.keys }

// Hasher returns the password hasher.
func (a *Auth) Hasher() PasswordHasher { return a.hasher }

// Logger returns the logger.
func (a *Auth) Logger() *slog.Logger { return a.log }

// HTTPClient returns the client for outgoing requests.
func (a *Auth) HTTPClient() *http.Client { return a.client }

// PublicClient returns the client for requests to URLs that somebody else has
// chosen, such as those of registered OAuth clients. It is [Auth.HTTPClient] with
// a [netx.PublicTransport], so it refuses hosts that only this server may reach.
// Names below Config.TrustedOrigins may have an internal address; origins that
// belong to one request do not count. It does not follow redirects.
func (a *Auth) PublicClient() *http.Client { return a.publicClient }

func (a *Auth) newPublicClient() *http.Client {
	c := *a.client
	c.Transport = &netx.PublicTransport{
		Base: c.Transport, Lookup: a.config.LookupHost,
		Trusts: func(u *url.URL) bool { return a.origins.Trusts(u.String()) },
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// NewCookie returns a cookie with the server's prefix and attributes. A maxAge
// of 0 makes it a browser-session cookie.
func (a *Auth) NewCookie(key string, maxAge time.Duration) cookie.Cookie {
	return a.cookies.New(key, maxAge)
}

// Provider returns the social provider with the id.
func (a *Auth) Provider(id string) (oauth.Provider, bool) {
	i := slices.IndexFunc(a.providers, func(p oauth.Provider) bool {
		if p.ID() != id {
			return false
		}
		waiting, ok := p.(oauth.Availability)
		return !ok || waiting.Available()
	})
	if i < 0 {
		return nil, false
	}
	return a.providers[i], true
}

// Providers returns the providers that users can sign in with now, in order. Of
// several with one id only the first one counts, see Provider.
func (a *Auth) Providers() []oauth.Provider {
	list := make([]oauth.Provider, 0, len(a.providers))
	for _, p := range a.providers {
		if waiting, ok := p.(oauth.Availability); ok && !waiting.Available() {
			continue
		}
		if !slices.ContainsFunc(list, func(o oauth.Provider) bool { return o.ID() == p.ID() }) {
			list = append(list, p)
		}
	}
	return list
}

// Endpoints returns all endpoints, sorted by name.
func (a *Auth) Endpoints() []AnyEndpoint {
	out := make([]AnyEndpoint, 0, len(a.endpoints))
	for _, e := range a.endpoints {
		out = append(out, e)
	}
	slices.SortFunc(out, func(x, y AnyEndpoint) int { return cmp.Compare(x.spec().Name, y.spec().Name) })
	return out
}

// Endpoint returns the endpoint with an operation name, such as "signInEmail".
func (a *Auth) Endpoint(name string) (AnyEndpoint, bool) {
	e, ok := a.endpoints[name]
	return e, ok
}

// ErrorCodes returns the error codes of a plugin, or those of the core for "".
func (a *Auth) ErrorCodes(plugin string) []*Error { return a.errorCodes[plugin] }

// PublicUser removes hidden columns from u.
func (a *Auth) PublicUser(u *User) *PublicUser {
	if u == nil {
		return nil
	}
	p := &PublicUser{*u}
	p.Extra = visible(a.Users.columns, u.Extra)
	return p
}

// PublicSession removes hidden columns from s.
func (a *Auth) PublicSession(s *Session) *PublicSession {
	if s == nil {
		return nil
	}
	p := &PublicSession{*s}
	p.Extra = visible(a.sessionColumns, s.Extra)
	return p
}

// PublicSessionUser removes hidden columns from s, for endpoints that answer like
// [API.GetSession].
func (a *Auth) PublicSessionUser(s *SessionUser) GetSessionResult {
	return GetSessionResult{Session: a.PublicSession(&s.Session), User: a.PublicUser(&s.User)}
}

func visible(columns []*db.Column, v db.Values) db.Values {
	if !slices.ContainsFunc(columns, func(c *db.Column) bool { return c.Hidden }) {
		return v
	}
	return db.Visible(columns, v)
}

// PlanMigration compares the database with the schema of the configuration.
// Apply the result in a deployment step or, for small setups, at startup.
func (a *Auth) PlanMigration(ctx context.Context) (*db.Migration, error) {
	m, ok := a.conn.Driver().(db.Migrator)
	if !ok {
		return nil, fmt.Errorf("betterauth: %s databases have no migrations", a.conn.Driver().Name())
	}
	plan, err := m.PlanMigration(ctx)
	if err != nil || a.check == nil {
		return plan, err
	}
	apply := plan.Apply
	plan.Apply = func(ctx context.Context) error {
		defer a.check.Invalidate()
		return apply(ctx)
	}
	return plan, nil
}
