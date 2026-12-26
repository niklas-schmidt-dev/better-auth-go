package betterauth_test

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func TestBaseURL(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ url, path, want string }{
		{"http://localhost:5147", "", "http://localhost:5147/api/auth"},
		{"http://localhost:5147", "/base-path", "http://localhost:5147/base-path"},
		{"http://localhost:5147", "base-path/", "http://localhost:5147/base-path"},
		{"http://localhost:5147", "/api/v1/auth-service", "http://localhost:5147/api/v1/auth-service"},
		{"http://localhost:5147/", "/", "http://localhost:5147"},
		{"http://localhost:5147////", "", "http://localhost:5147/api/auth"},
		{"https://example.com/path/to/auth", "/ignored", "https://example.com/path/to/auth"},
		{"https://example.com:8443", "", "https://example.com:8443/api/auth"},
	} {
		srv := pipeNoUser.New(t, func(c *betterauth.Config) { c.BaseURL, c.BasePath = tc.url, tc.path })
		if got := srv.Auth.BaseURL(); got != tc.want {
			t.Errorf("%s %s: %q, want %q", tc.url, tc.path, got, tc.want)
		}
		r := betterauthtest.NewClient(srv.Auth, tc.want, nil).Get(t, "/ok")
		if r.Status != 200 {
			t.Errorf("%s: %d", tc.want, r.Status)
		}
	}
	// Only the origin of a base URL with a path is trusted, not its text.
	srv := originServer(t, func(c *betterauth.Config) { c.BaseURL = "http://localhost:3000/some/path?query=value" })
	betterauthtest.NewClient(srv.Auth, "http://localhost:3000/some/path", nil).
		Post(t, "/act", nil, originHeaders("Cookie", "a=b", "Origin", "http://localhost:3000")).Want(t, 200)
}

func TestSetupErrors(t *testing.T) {
	t.Parallel()
	failing := errors.New("cannot register")
	for want, configure := range map[string]func(*betterauth.Config){
		"must start with http":           func(c *betterauth.Config) { c.BaseURL = "localhost:3000" },
		"ftp://example.com":              func(c *betterauth.Config) { c.BaseURL = "ftp://example.com" },
		"AllowedHosts must not be empty": func(c *betterauth.Config) { c.DynamicBaseURL = &betterauth.DynamicBaseURLConfig{} },
		`Protocol "gopher"`: func(c *betterauth.Config) {
			c.DynamicBaseURL = &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"a.com"}, Protocol: "gopher"}
		},
		"nonsense": func(c *betterauth.Config) {
			c.DynamicBaseURL = &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"a.com"}, Fallback: "nonsense"}
		},
		`"sign-up/email" must start with`: func(c *betterauth.Config) { c.DisabledPaths = []string{"sign-up/email"} },
		`"/x/" must start with`:           func(c *betterauth.Config) { c.Advanced.OriginCheckExempt = []string{"/x/"} },
		"Session.ExpiresIn must not be":   func(c *betterauth.Config) { c.Session.ExpiresIn = -time.Hour },
		"greater than MaxPasswordLength":  func(c *betterauth.Config) { c.EmailPassword.MinPasswordLength = 200 },
		"identifiers are looked up": func(c *betterauth.Config) {
			c.Verification.Identifiers = map[string]secret.Storage{"": secret.Encrypted}
		},
		"needs a Domain or BaseURL":          func(c *betterauth.Config) { c.BaseURL, c.Advanced.Cookies.CrossSubDomain = "", true },
		"OnError.URL":                        func(c *betterauth.Config) { c.OnError.URL = "error page" },
		"a memory database generates no ids": func(c *betterauth.Config) { c.Database, c.Advanced.IDs = memory.New(), db.DatabaseIDs },
		"a plugin is nil":                    func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{nil} },
		`plugin "twice" is registered twice`: func(c *betterauth.Config) {
			c.Plugins = []betterauth.Plugin{&pipePlugin{id: "twice"}, &pipePlugin{id: "twice"}}
		},
		"plugin broken: cannot register": func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{&brokenPlugin{failing}} },
		"BETTER_AUTH_SECRET":             func(c *betterauth.Config) { c.Secret = "" },
		"init failed": func(c *betterauth.Config) {
			c.Plugins = []betterauth.Plugin{&pipePlugin{"init", func(reg *betterauth.Registry) {
				reg.OnInit(func(context.Context) error { return errors.New("init failed") })
			}}}
		},
	} {
		if err := setupError(t, configure); err == nil || !strings.Contains(err.Error(), want) || !strings.HasPrefix(err.Error(), "betterauth: ") {
			t.Errorf("%s: %v", want, err)
		}
	}
	// Several problems are reported at once.
	err := setupError(t, func(c *betterauth.Config) { c.DisabledPaths, c.RateLimit.Window = []string{"x"}, -1 })
	if err == nil || !strings.Contains(err.Error(), "DisabledPaths") || !strings.Contains(err.Error(), "RateLimit.Window") {
		t.Error(err)
	}
}

type brokenPlugin struct{ err error }

func (*brokenPlugin) ID() string                                { return "broken" }
func (p *brokenPlugin) Register(reg *betterauth.Registry) error { return p.err }

func TestSetupWarnings(t *testing.T) {
	t.Parallel()
	for want, configure := range map[string]func(*betterauth.Config){
		"no base URL is configured": func(c *betterauth.Config) { c.BaseURL = "" },
		"CookieCache.Refresh only":  func(c *betterauth.Config) { c.Database, c.Session.CookieCache.Refresh = memory.New(), betterauth.On },
		"only applies to a server without a database": func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.CookieCache.Refresh = db.NewMemoryKV(), betterauth.On
		},
		"trusted origin has a path": func(c *betterauth.Config) { c.TrustedOrigins = []string{"https://a.com/"} },
		"provider=github": func(c *betterauth.Config) {
			c.Social = []oauth.Provider{nil, social.GitHub(social.Config{ClientID: "x"}), social.GitHub(social.Config{ClientID: "y"})}
		},
		"at least 32 characters":       func(c *betterauth.Config) { c.Secret = "short" },
		"DisableOriginCheck turns off": func(c *betterauth.Config) { c.Advanced.DisableOriginCheck = true },
	} {
		var log pipeLog
		if err := setupError(t, func(c *betterauth.Config) { configure(c); c.Logger = log.logger() }); err != nil {
			t.Errorf("%s: %v", want, err)
		} else if got := log.String(); !strings.Contains(got, want) || !strings.Contains(got, "level=WARN") {
			t.Errorf("%s: %s", want, got)
		}
	}
	// A complete configuration is quiet.
	var log pipeLog
	pipeNoUser.New(t, func(c *betterauth.Config) { c.Logger = log.logger() })
	if got := log.String(); strings.Contains(got, "level=WARN") || strings.Contains(got, "level=ERROR") {
		t.Error(got)
	}
	secure := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.Database, c.Session.CookieCache.Refresh = db.Opener(memory.New()), betterauth.On
	})
	if secure.Config().Session.CookieCache.Refresh != betterauth.Off {
		t.Error("the setting is not ignored")
	}
}

func TestEnvironment(t *testing.T) {
	t.Setenv("BETTER_AUTH_URL", "https://env.example.com")
	t.Setenv("BETTER_AUTH_SECRET", "environment-secret-0123456789-abcdefghijkl")
	bare := func(configure ...func(*betterauth.Config)) *betterauthtest.Instance {
		return pipeNoUser.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) { c.BaseURL, c.Secret = "", "" }}, configure...)...)
	}
	srv := bare()
	if got := srv.Auth.BaseURL(); got != "https://env.example.com/api/auth" {
		t.Errorf("base URL %q", got)
	}
	if signed := cookie.Sign(srv.Keys(), "x"); signed == cookie.Sign(pipeNoUser.New(t).Keys(), "x") {
		t.Error("the secret of the environment is not used")
	}
	if got := bare(func(c *betterauth.Config) { c.BaseURL = betterauthtest.BaseURL }).Auth.BaseURL(); got != "http://localhost:3000/api/auth" {
		t.Errorf("the configuration must win, got %q", got)
	}
	if got := bare(func(c *betterauth.Config) {
		c.DynamicBaseURL = &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"a.com"}}
	}).Auth.BaseURL(); got != "" {
		t.Errorf("base URL %q", got)
	}

	t.Setenv("BETTER_AUTH_ENV", "production")
	if srv := bare(); srv.Config().Advanced.Development {
		t.Error("production is no development")
	}
	for _, env := range []string{"development", "test"} {
		t.Setenv("BETTER_AUTH_ENV", env)
		if srv := bare(); !srv.Config().Advanced.Development {
			t.Errorf("%s is not recognized", env)
		}
	}
	t.Setenv("BETTER_AUTH_SECRET", "")
	bare() // the well-known secret is good enough for development
}

func TestDefaults(t *testing.T) {
	t.Parallel()
	c := pipeNoUser.New(t).Config()
	if c.AppName != "Better Auth" || c.BasePath != "/api/auth" || c.EmailPassword.MinPasswordLength != 8 || c.EmailPassword.MaxPasswordLength != 128 {
		t.Errorf("%q %q %+v", c.AppName, c.BasePath, c.EmailPassword)
	}
	s := c.Session
	if s.ExpiresIn != 7*24*time.Hour || s.UpdateAge != 24*time.Hour || s.FreshAge != 24*time.Hour || s.CookieCache.Enabled || s.CookieCache.Refresh != betterauth.Off || s.CookieCache.ExpiresIn != 5*time.Minute || s.CookieCache.RefreshAge != time.Minute {
		t.Errorf("%+v", s)
	}
	if c.Account.StoreInCookie || c.Account.StoreStateInCookie {
		t.Errorf("%+v", c.Account)
	}

	stateless := func(c *betterauth.Config) { c.Database = nil }
	c = pipeNoUser.New(t, stateless).Config()
	cache := c.Session.CookieCache
	if !cache.Enabled || cache.Strategy != betterauth.CacheJWE || cache.Refresh != betterauth.On || cache.ExpiresIn != 7*24*time.Hour || cache.RefreshAge != 7*24*time.Hour/5 || !c.Account.StoreInCookie || !c.Account.StoreStateInCookie {
		t.Errorf("%+v %+v", cache, c.Account)
	}
	c = pipeNoUser.New(t, stateless, func(c *betterauth.Config) {
		c.Session.ExpiresIn, c.Session.UpdateAge, c.Session.CookieCache.RefreshAge = 2*time.Hour, time.Hour, 5*time.Minute
	}).Config()
	if c.Session.ExpiresIn != 2*time.Hour || c.Session.UpdateAge != time.Hour || c.Session.CookieCache.ExpiresIn != 2*time.Hour || c.Session.CookieCache.RefreshAge != 5*time.Minute {
		t.Errorf("%+v", c.Session.CookieCache)
	}
	// Secondary storage holds sessions but no accounts.
	c = pipeNoUser.New(t, stateless, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }).Config()
	if c.Session.CookieCache.Enabled || !c.Account.StoreInCookie || c.Account.StoreStateInCookie {
		t.Errorf("%+v %+v", c.Session.CookieCache, c.Account)
	}

	custom := betterauth.Config{AppName: "Shop", Session: betterauth.SessionConfig{FreshAge: -1, UpdateAge: -1, CookieCache: betterauth.CookieCacheConfig{ExpiresIn: 100 * time.Second}}}
	custom.EmailPassword.MinPasswordLength = 4
	c = pipeNoUser.New(t, func(c *betterauth.Config) {
		c.AppName, c.Session, c.EmailPassword = custom.AppName, custom.Session, custom.EmailPassword
	}).Config()
	if c.AppName != "Shop" || c.EmailPassword.MinPasswordLength != 4 || c.Session.FreshAge != -1 || c.Session.UpdateAge != -1 || c.Session.CookieCache.RefreshAge != 20*time.Second {
		t.Errorf("%+v", c.Session)
	}
}

func TestPluginSetup(t *testing.T) {
	t.Parallel()
	var order []string
	var srv *betterauth.Auth
	plugin := func(id string, register func(reg *betterauth.Registry)) betterauth.Plugin {
		return &pipePlugin{id, func(reg *betterauth.Registry) {
			order = append(order, "register "+id)
			srv = reg.Auth()
			reg.OnInit(func(ctx context.Context) error {
				order = append(order, "init "+id)
				_, err := srv.DB().Count[betterauth.User](ctx)
				return err
			})
			reg.OnClose(func(context.Context) error { order = append(order, "close "+id); return nil })
			if register != nil {
				register(reg)
			}
		}}
	}
	quota := betterauth.NewError("QUOTA", "Quota exceeded")
	cfg := betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Logger: new(pipeLog).logger(), EmailPassword: betterauth.EmailPasswordConfig{MaxPasswordLength: 50}}
	kv := db.NewMemoryKV()
	cfg.Plugins = []betterauth.Plugin{
		plugin("a", func(reg *betterauth.Registry) {
			reg.Errors(quota)
			c := reg.Config()
			if c.EmailPassword.OnPasswordReset == nil {
				c.EmailPassword.OnPasswordReset = func(context.Context, *betterauth.User) error { return nil }
			}
			c.SecondaryStorage = kv
			reg.Providers(social.GitHub(social.Config{ClientID: "x", ClientSecret: "y"}), nil)
		}),
		plugin("b", func(reg *betterauth.Registry) {
			if reg.Config().EmailPassword.OnPasswordReset == nil {
				t.Error("a later plugin does not see what an earlier one has set")
			}
			reg.WrapHasher(func(h betterauth.PasswordHasher) betterauth.PasswordHasher { return prefixHasher{h} })
		}),
	}
	a, err := betterauth.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"register a", "register b", "init a", "init b"}; !slices.Equal(order, want) {
		t.Errorf("order %q", order)
	}
	if cfg.EmailPassword.OnPasswordReset != nil || cfg.SecondaryStorage != nil {
		t.Error("a plugin changed the configuration of the application")
	}
	if a.Config().EmailPassword.MaxPasswordLength != 50 || a.KV() == nil {
		t.Error("configuration is lost")
	}
	if hash, err := a.Hasher().Hash(t.Context(), "x"); err != nil || !strings.HasPrefix(hash, "wrapped:") {
		t.Error(hash, err)
	}
	if got := a.ErrorCodes("a"); len(got) != 1 || got[0] != quota || a.ErrorCodes("b") != nil {
		t.Error(got)
	}
	if p, ok := a.Provider("github"); !ok || p.Name() != "GitHub" {
		t.Error(p, ok)
	}
	if _, ok := a.Provider("google"); ok {
		t.Error("unknown provider")
	}
	if p, ok := a.Plugin[*pipePlugin](); !ok || p.ID() != "a" {
		t.Error(p, ok)
	}
	if _, ok := a.Plugin[*brokenPlugin](); ok {
		t.Error("a plugin that is not there was found")
	}
	order = nil
	if err := a.Close(t.Context()); err != nil || !slices.Equal(order, []string{"close a", "close b"}) {
		t.Error(order, err)
	}
}

type prefixHasher struct{ betterauth.PasswordHasher }

func (h prefixHasher) Hash(ctx context.Context, password string) (string, error) {
	hash, err := h.PasswordHasher.Hash(ctx, password)
	return "wrapped:" + hash, err
}

func TestDynamicBaseURL(t *testing.T) {
	t.Parallel()
	tell := func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			r.Respond(r.BaseURL())
			return nil
		}
	}
	hosts := func(d betterauth.DynamicBaseURLConfig, trust bool) *betterauthtest.Instance {
		return pipeNoUser.New(t, tell, func(c *betterauth.Config) {
			c.BaseURL, c.DynamicBaseURL, c.Advanced.TrustProxyHeaders = "", &d, trust
		})
	}
	allowed := []string{"myapp.com", "*.vercel.app", "preview-*.myapp.com", "localhost:*"}
	proxied := hosts(betterauth.DynamicBaseURLConfig{AllowedHosts: allowed}, true)
	direct := hosts(betterauth.DynamicBaseURLConfig{AllowedHosts: allowed}, false)
	fallback := hosts(betterauth.DynamicBaseURLConfig{AllowedHosts: allowed, Protocol: "https", Fallback: "https://main.example.com"}, true)
	inferred := pipeNoUser.New(t, tell, func(c *betterauth.Config) { c.BaseURL = "" })
	inferredProxied := pipeNoUser.New(t, tell, func(c *betterauth.Config) { c.BaseURL, c.Advanced.TrustProxyHeaders = "", true })

	for _, tc := range []struct {
		name                   string
		srv                    *betterauthtest.Instance
		host, forwarded, proto string
		want                   string // empty for a refused host
	}{
		{"forwarded host", proxied, "localhost:3000", "my-app-abc-team.vercel.app", "https", "https://my-app-abc-team.vercel.app/api/auth"},
		{"wildcard in the middle", proxied, "localhost:3000", "preview-x.myapp.com", "https", "https://preview-x.myapp.com/api/auth"},
		{"forwarded host that is not allowed", proxied, "localhost:3000", "evil.com", "https", ""},
		{"malformed forwarded host", proxied, "localhost:3000", "../../etc/passwd", "http", "http://localhost:3000/api/auth"},
		{"forwarded headers without trust", direct, "localhost:3000", "myapp.com", "https", "http://localhost:3000/api/auth"},
		{"host that is not allowed", direct, "evil.com", "", "", ""},
		{"fixed protocol", fallback, "localhost:3000", "myapp.com", "http", "https://myapp.com/api/auth"},
		{"fallback", fallback, "evil.com", "evil.com", "http", "https://main.example.com/api/auth"},

		{"inferred", inferred, "app.example", "evil.com", "https", "http://app.example/api/auth"},
		{"inferred behind a proxy", inferredProxied, "localhost:3000", "app.example", "https", "https://app.example/api/auth"},
		{"proxy sends no protocol", inferredProxied, "localhost:3000", "evil.com", "", "http://localhost:3000/api/auth"},
		{"proxy sends no host", inferredProxied, "localhost:3000", "", "https", "http://localhost:3000/api/auth"},
		{"proxy sends nonsense", inferredProxied, "localhost:3000", "evil.com", "javascript", "http://localhost:3000/api/auth"},
	} {
		c := betterauthtest.NewClient(tc.srv.Auth, "http://localhost:3000/api/auth", nil)
		r := c.Get(t, "/ok", betterauthtest.WithHeader("Host", tc.host), betterauthtest.WithHeader("X-Forwarded-Host", tc.forwarded), betterauthtest.WithHeader("X-Forwarded-Proto", tc.proto))
		if tc.want == "" {
			r.Want(t, 500)
		} else if string(r.Body) != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, r.Body, tc.want)
		}
	}
}

func TestDynamicBaseURLOfCalls(t *testing.T) {
	t.Parallel()
	var hosts betterauthtest.Recorder[string]
	var base string
	open := func(d *betterauth.DynamicBaseURLConfig, trust bool) func(h http.Header) (string, error) {
		srv := pipeNoUser.New(t, func(c *betterauth.Config) {
			if d != nil {
				c.BaseURL, c.DynamicBaseURL = "", d
			}
			c.Advanced.TrustProxyHeaders = trust
			c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error { base = r.BaseURL(); return nil }
			c.TrustedOriginsFunc = func(ctx context.Context) ([]string, error) {
				r, _ := betterauth.RequestFrom(ctx)
				host, _, _ := strings.Cut(strings.TrimPrefix(r.BaseURL(), "https://"), "/")
				return nil, hosts.Record(ctx, host+r.Header.Get("X-Tenant"))
			}
		})
		return func(h http.Header) (string, error) {
			base = ""
			_, err := srv.API.OK.Call(t.Context(), betterauth.None{}, betterauth.WithHeader(h))
			return base, err
		}
	}
	const example = "example.com"
	forwarded := http.Header{"Host": {example}, "X-Forwarded-Host": {"proxy.example.com"}, "X-Forwarded-Proto": {"http"}}
	plain := &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{example, "proxy.example.com", "localhost:3000"}}
	for _, tc := range []struct {
		name   string
		config *betterauth.DynamicBaseURLConfig
		trust  bool
		header http.Header
		want   string // empty for an error
	}{
		{"static", nil, false, http.Header{"Host": {"other.example.com"}}, "http://localhost:3000/api/auth"},
		{"host header", plain, false, http.Header{"Host": {example}}, "https://example.com/api/auth"},
		{"loopback", plain, false, http.Header{"Host": {"localhost:3000"}}, "http://localhost:3000/api/auth"},
		{"untrusted proxy", plain, false, forwarded, "https://example.com/api/auth"},
		{"trusted proxy", plain, true, forwarded, "http://proxy.example.com/api/auth"},
		{"other host", plain, false, http.Header{"Host": {"evil.com"}}, ""},
		{"no host", plain, false, http.Header{"X-Tenant": {"a"}}, ""},
		{"no header", plain, false, nil, ""},
		{"fallback", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{example}, Fallback: "https://default.example.com"}, false, nil, "https://default.example.com/api/auth"},
	} {
		got, err := open(tc.config, tc.trust)(tc.header)
		var public *betterauth.Error
		if tc.want == "" && (!errors.As(err, &public) || public.Status != 500 || !strings.Contains(err.Error(), "resolve")) || tc.want != "" && err != nil || got != tc.want {
			t.Errorf("%s: %q %v, want %q", tc.name, got, err, tc.want)
		}
	}
	hosts.Reset()
	if _, err := open(plain, false)(http.Header{"Host": {example}, "X-Tenant": {"!"}}); err != nil || !slices.Equal(hosts.All(), []string{"example.com!"}) {
		t.Error("the function for trusted origins got", hosts.All(), err)
	}
}

// AllowedHosts are trusted origins, whichever of them a request is for.
func TestDynamicBaseURLOrigins(t *testing.T) {
	t.Parallel()
	check := func(protocol betterauth.Protocol, want map[string]bool) {
		srv := originServer(t, func(c *betterauth.Config) {
			c.BaseURL, c.TrustedOrigins = "", nil
			c.DynamicBaseURL = &betterauth.DynamicBaseURLConfig{
				AllowedHosts: []string{"myapp.com", "*.vercel.app", "localhost:3000", "http://plain.example.com"}, Protocol: protocol, Fallback: "https://fallback.example.com/x",
			}
		})
		c := betterauthtest.NewClient(srv.Auth, "https://myapp.com/api/auth", nil)
		for origin, trusted := range want {
			status := map[bool]int{true: 200, false: 403}[trusted]
			if r := c.Post(t, "/act", nil, originHeaders("Cookie", "a=b", "Origin", origin)); r.Status != status {
				t.Errorf("protocol %q, %s: %d", protocol, origin, r.Status)
			}
		}
	}
	always := map[string]bool{
		"https://fallback.example.com": true, "http://plain.example.com": true, "https://plain.example.com": false, "http://localhost:3000": true, "https://evil.com": false,
	}
	with := func(more map[string]bool) map[string]bool { m := maps.Clone(always); maps.Copy(m, more); return m }
	check("", with(map[string]bool{"https://myapp.com": true, "http://myapp.com": false, "https://x.vercel.app": true, "https://localhost:3000": true}))
	check(betterauth.HTTPS, with(map[string]bool{"https://myapp.com": true, "http://myapp.com": false, "http://x.vercel.app": false}))
	check(betterauth.HTTPOrHTTPS, with(map[string]bool{"https://myapp.com": true, "http://myapp.com": true, "http://x.vercel.app": true}))
	check(betterauth.HTTP, with(map[string]bool{"http://myapp.com": true, "https://myapp.com": false}))
}

func TestDynamicCookieDomain(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"auth.example1.com", "auth.example2.com"}, Protocol: "https"}
		c.Advanced.Cookies.CrossSubDomain = true
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error { return r.SetCookie(r.NewCookie("x", time.Hour)) }
	})
	for _, host := range []string{"auth.example1.com", "auth.example2.com"} {
		r := srv.Client().Get(t, "/ok", betterauthtest.WithHeader("Host", host)).Want(t, 200)
		if c := r.Cookies(); len(c) != 1 || c[0].Domain != host || !c[0].Secure {
			t.Errorf("%s: %+v", host, c)
		}
	}
}

// The middleware for the application itself finds and renews the same cookies as
// the endpoints, also when their name and domain depend on the request.
func TestDynamicBaseURLOfMiddleware(t *testing.T) {
	t.Parallel()
	const host = "auth.example.com"
	for _, protocol := range []betterauth.Protocol{betterauth.HTTPS, betterauth.HTTPOrHTTPS} {
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{host, "*.example.org"}, Protocol: protocol}
			c.Advanced.Cookies.CrossSubDomain = true
			c.Session.UpdateAge = time.Hour
			c.TrustedOriginsFunc = func(ctx context.Context) ([]string, error) {
				if r, ok := betterauth.RequestFrom(ctx); ok && r.BaseURL() == "https://"+host+"/api/auth" {
					return []string{"https://app.example.net"}, nil
				}
				return nil, nil
			}
		})
		browser := betterauthtest.NewClient(srv.Auth, "https://"+host+"/api/auth", nil)
		browser.SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)
		if _, err := srv.DB().UpdateAll[betterauth.Session](t.Context(), db.Patch{"expiresAt": time.Now().Add(48 * time.Hour)}, db.Ne("id", "")); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "https://"+host+"/app", nil)
		req.Header.Set("Cookie", browser.Header().Get("Cookie"))
		w := httptest.NewRecorder()
		srv.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(w, req)
		renewed := w.Result().Cookies()
		if w.Code != http.StatusNoContent || len(renewed) == 0 {
			t.Errorf("protocol %q: status %d, cookies %v", protocol, w.Code, renewed)
		}
		for _, c := range renewed {
			if c.Domain != host || !c.Secure || !strings.HasPrefix(c.Name, "__Secure-") {
				t.Errorf("protocol %q: cookie %v", protocol, c)
			}
		}

		for origin, status := range map[string]int{"https://app.example.net": http.StatusNoContent, "https://evil.example": http.StatusForbidden} {
			req := httptest.NewRequest(http.MethodOptions, "https://"+host+"/api/auth/ok", nil)
			req.Header.Set("Origin", origin)
			req.Header.Set("Access-Control-Request-Method", http.MethodGet)
			w := httptest.NewRecorder()
			srv.CORS(srv.Auth).ServeHTTP(w, req)
			if w.Code != status {
				t.Errorf("protocol %q: a preflight request from %s is answered with %d", protocol, origin, w.Code)
			}
		}
	}
}

// checkedDatabase is a memory database with a schema check.
type checkedDatabase struct {
	check func(ctx context.Context) ([]db.SchemaFinding, error)
}

func (d *checkedDatabase) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	driver, err := memory.New().Open(ctx, opts)
	return &checkedDriver{driver, d}, err
}

type checkedDriver struct {
	db.Driver
	d *checkedDatabase
}

func (d *checkedDriver) CheckSchema(ctx context.Context) ([]db.SchemaFinding, error) {
	return d.d.check(ctx)
}

func TestSchemaCheck(t *testing.T) {
	t.Parallel()
	drift := []db.SchemaFinding{{}}
	open := func(t *testing.T, check func(context.Context) ([]db.SchemaFinding, error), configure ...func(*betterauth.Config)) *betterauthtest.Instance {
		return pipeNoUser.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) { c.Database = &checkedDatabase{check} }}, configure...)...)
	}
	mismatch := func(err error) bool { _, ok := errors.AsType[*db.SchemaMismatchError](err); return ok }

	t.Run("mismatch", func(t *testing.T) {
		t.Parallel()
		var checks atomic.Int64
		var seen betterauthtest.Recorder[error]
		srv := open(t, func(context.Context) ([]db.SchemaFinding, error) { checks.Add(1); return drift, nil }, func(c *betterauth.Config) {
			c.OnError.Handle = func(ctx context.Context, err error) { _ = seen.Record(ctx, err) }
		}, pipeWith(func(reg *betterauth.Registry) {
			reg.Wrap(func(http.Handler) http.Handler {
				return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a plugin handled the request") })
			})
		}))
		if checks.Load() != 0 {
			t.Error("the database is checked before the first request")
		}
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { srv.Client().Get(t, "/ok").Want(t, 500) })
			wg.Go(func() {
				if _, err := srv.API.OK.Call(t.Context(), betterauth.None{}); !mismatch(err) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if checks.Load() != 1 || seen.Len() != 8 || !mismatch(seen.Last(t)) {
			t.Error(checks.Load(), seen.All())
		}
		// Tools for migrations still work with the server.
		if srv.DB().Driver().Name() != "memory" || len(srv.Schema()) == 0 {
			t.Error("the schema is out of reach")
		}
	})
	t.Run("connection failure", func(t *testing.T) {
		t.Parallel()
		refused := errors.New("connection refused")
		checks := 0
		srv := open(t, func(context.Context) ([]db.SchemaFinding, error) {
			if checks++; checks == 1 {
				return nil, refused
			}
			return nil, nil
		})
		if _, err := srv.API.OK.Call(t.Context(), betterauth.None{}); !errors.Is(err, refused) {
			t.Error(err)
		}
		for range 3 {
			if _, err := srv.API.OK.Call(t.Context(), betterauth.None{}); err != nil {
				t.Error(err)
			}
		}
		if checks != 2 {
			t.Errorf("%d checks", checks)
		}
	})
	t.Run("skipped", func(t *testing.T) {
		t.Parallel()
		srv := open(t, func(context.Context) ([]db.SchemaFinding, error) { return drift, nil }, func(c *betterauth.Config) { c.Advanced.DisableSchemaCheck = true })
		srv.Client().Get(t, "/ok").Want(t, 200)
		// Tools can still ask for it.
		if found, err := srv.DB().Driver().(db.SchemaChecker).CheckSchema(t.Context()); len(found) != 1 || err != nil {
			t.Error(found, err)
		}
	})
	t.Run("database of a plugin", func(t *testing.T) {
		t.Parallel()
		srv := open(t, func(context.Context) ([]db.SchemaFinding, error) {
			t.Error("the replaced database is checked")
			return nil, nil
		},
			pipeWith(func(reg *betterauth.Registry) {
				reg.Config().Database = &checkedDatabase{func(context.Context) ([]db.SchemaFinding, error) { return drift, nil }}
			}))
		if _, err := srv.API.OK.Call(t.Context(), betterauth.None{}); !mismatch(err) {
			t.Error(err)
		}
	})
	t.Run("migration", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.Options{Database: "sqlite", DisableMigration: true}.New(t)
		srv.Client().Get(t, "/ok").Want(t, 500)
		srv.Migrate(t)
		srv.Client().Get(t, "/ok").Want(t, 200)
	})
	t.Run("not supported", func(t *testing.T) {
		t.Parallel()
		var log pipeLog
		srv := pipeNoUser.New(t, func(c *betterauth.Config) { c.Logger = log.logger() })
		if _, err := srv.PlanMigration(t.Context()); err == nil || !strings.Contains(err.Error(), "no migrations") {
			t.Error(err)
		}
		srv.Client().Get(t, "/ok").Want(t, 200)
		if !strings.Contains(log.String(), "level=DEBUG msg=\"the database cannot be compared") {
			t.Error(log.String())
		}
	})
}

func TestCoreTables(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		configure func(*betterauth.Config)
		want      []string
	}{
		"database":          {nil, []string{"user", "session", "account", "verification"}},
		"secondary storage": {func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }, []string{"user", "account"}},
		"both": {func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase, c.Verification.StoreInDatabase = db.NewMemoryKV(), true, true
		}, []string{"user", "session", "account", "verification"}},
		"rate limits": {func(c *betterauth.Config) { c.RateLimit.Storage = betterauth.RateLimitDatabase }, []string{"user", "session", "account", "verification", "rateLimit"}},
	} {
		srv := betterauthtest.Options{Database: "sqlite", DisableTestUser: true}.New(t, tc.configure)
		var got []string
		for _, table := range srv.Schema() {
			got = append(got, table.Key)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// Every server writes to its own logger, also for requests at the same time.
func TestLogger(t *testing.T) {
	t.Parallel()
	var first, second pipeLog
	quiet := slog.New(slog.NewTextHandler(&second, &slog.HandlerOptions{Level: slog.LevelError}))
	open := func(l *slog.Logger) *betterauthtest.Instance {
		return pipeNoUser.New(t, func(c *betterauth.Config) {
			c.Logger = l
			c.Hooks.Before = func(ctx context.Context, r *betterauth.Request) error {
				r.Auth().Logger().WarnContext(ctx, "from "+r.HTTP.Header.Get("X-Server"))
				return nil
			}
		})
	}
	a, b := open(first.logger()), open(quiet)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { a.Client().Get(t, "/ok", betterauthtest.WithHeader("X-Server", "a")) })
		wg.Go(func() { b.Client().Get(t, "/ok", betterauthtest.WithHeader("X-Server", "b")) })
	}
	wg.Wait()
	if got := first.String(); strings.Count(got, "from a") != 4 || strings.Contains(got, "from b") || second.String() != "" {
		t.Error(got, second.String())
	}
}

func TestBackground(t *testing.T) {
	t.Parallel()
	failed := errors.New("smtp is down")
	t.Run("inline", func(t *testing.T) {
		t.Parallel()
		var log pipeLog
		srv := pipeNoUser.New(t, func(c *betterauth.Config) { c.Logger = log.logger() })
		done := false
		srv.Background(t.Context(), "mail", func(context.Context) error { done = true; return failed })
		if !done || !strings.Contains(log.String(), "smtp is down") || !strings.Contains(log.String(), "task=mail") {
			t.Error(done, log.String())
		}
	})
	t.Run("goroutine", func(t *testing.T) {
		t.Parallel()
		srv := pipeNoUser.New(t, func(c *betterauth.Config) { c.Advanced.RunInBackground = true })
		ctx, cancel := context.WithCancel(t.Context())
		release, done := make(chan struct{}), false
		srv.Background(ctx, "mail", func(ctx context.Context) error {
			<-release
			done = ctx.Err() == nil
			return nil
		})
		cancel() // the request ends first
		if err := srv.Close(ctx); !errors.Is(err, context.Canceled) {
			t.Error("Close did not wait", err)
		}
		close(release)
		if err := srv.Close(t.Context()); err != nil || !done {
			t.Error(err, done)
		}
	})
}

type basePlugin struct {
	betterauth.Base
	API struct {
		Hello *betterauth.Endpoint[betterauth.None, string]
		Off   *betterauth.Endpoint[betterauth.None, string]
	}
	endpoints any
}

func (*basePlugin) ID() string { return "base" }

func (p *basePlugin) Register(reg *betterauth.Registry) error {
	if p.Auth() != reg.Auth() {
		return errors.New("Register runs before the plugin knows its server")
	}
	if p.endpoints == nil {
		p.endpoints = &p.API
	}
	reg.Endpoints(p.endpoints)
	return nil
}

func TestPluginBase(t *testing.T) {
	t.Parallel()
	p := &basePlugin{}
	p.API.Hello = betterauth.NewEndpoint(betterauth.Spec{Name: "hello", Methods: []string{"GET"}, Path: "/hello"},
		func(context.Context, *betterauth.Request, *betterauth.None) (string, error) { return "hi", nil })
	if _, err := p.API.Hello.Call(t.Context(), betterauth.None{}); err == nil {
		t.Error("an endpoint without a server works")
	}
	with := func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) }
	srv := pipeNoUser.New(t, with)
	if out, err := p.API.Hello.Call(t.Context(), betterauth.None{}); out != "hi" || err != nil {
		t.Error(out, err)
	}
	// A field that is nil stands for an endpoint that is turned off.
	if _, err := p.API.Off.Call(t.Context(), betterauth.None{}); err == nil || !strings.Contains(err.Error(), "turns it off") {
		t.Error(err)
	}
	if found, ok := srv.Plugin[*basePlugin](); !ok || found != p || p.Auth() != srv.Auth {
		t.Error("the plugin is not found or has another server")
	}
	// The second server must not take the plugin away from the first one.
	if err := setupError(t, with); err == nil || !strings.Contains(err.Error(), "belongs to another server") {
		t.Error(err)
	}
	if p.Auth() != srv.Auth {
		t.Error("the plugin has changed its server")
	}
	for _, wrong := range []any{p.API, []betterauth.AnyEndpoint{p.API.Hello}, new(int)} {
		if err := setupError(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{&basePlugin{endpoints: wrong}} }); err == nil || !strings.Contains(err.Error(), "pointer to a struct") {
			t.Errorf("%T: %v", wrong, err)
		}
	}
}

// earlyPlugin asks for a plugin that is configured after it.
type earlyPlugin struct{ found bool }

func (*earlyPlugin) ID() string { return "early" }

func (p *earlyPlugin) Register(reg *betterauth.Registry) error {
	_, inAuth := reg.Auth().Plugin[*basePlugin]()
	_, configured := reg.Plugin[*basePlugin]()
	p.found = !inAuth && configured
	return nil
}

func TestRegistryPlugin(t *testing.T) {
	t.Parallel()
	early := &earlyPlugin{}
	pipeNoUser.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, early, &basePlugin{}) })
	if !early.found {
		t.Error("Registry.Plugin does not find a plugin that comes later")
	}
}

// closingDatabase counts the drivers that are open.
type closingDatabase struct {
	db.Opener
	open atomic.Int64
}

type closingDriver struct {
	db.Driver
	open *atomic.Int64
}

func (d *closingDriver) Close() error { d.open.Add(-1); return nil }

func (d *closingDatabase) Open(ctx context.Context, o db.OpenOptions) (db.Driver, error) {
	driver, err := d.Opener.Open(ctx, o)
	d.open.Add(1)
	return &closingDriver{driver, &d.open}, err
}

func TestNewClosesAfterFailure(t *testing.T) {
	t.Parallel()
	database := &closingDatabase{Opener: memory.New()}
	closed := false
	broken := errors.New("broken")
	err := setupError(t, func(c *betterauth.Config) { c.Database = database }, pipeWith(func(reg *betterauth.Registry) {
		reg.OnClose(func(context.Context) error { closed = true; return nil })
		reg.OnInit(func(context.Context) error {
			if database.open.Load() != 1 {
				t.Error("the database is not open")
			}
			return broken
		})
	}))
	if !errors.Is(err, broken) || database.open.Load() != 0 || !closed {
		t.Errorf("%v, %d drivers are open, closed the plugin: %t", err, database.open.Load(), closed)
	}
}
