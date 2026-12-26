package betterauth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// cacheSignerPlugin signs cached sessions like the jwt plugin does.
type cacheSignerPlugin struct{ key *jose.Key }

func newCacheSigner(t testing.TB) *cacheSignerPlugin {
	key, err := jose.GenerateKey(jose.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	return &cacheSignerPlugin{key.WithID("kid-1")}
}

func (*cacheSignerPlugin) ID() string { return "cache-signer" }

func (p *cacheSignerPlugin) Register(reg *betterauth.Registry) error {
	reg.CookieCacheSigner(p)
	return nil
}

func (p *cacheSignerPlugin) Sign(_ context.Context, s *betterauth.CachedSession, ttl time.Duration) (string, error) {
	return p.sign(s, ttl, betterauth.SessionCacheTokenType, betterauth.SessionCacheAudience, s.Session.Token)
}

func (p *cacheSignerPlugin) sign(s *betterauth.CachedSession, ttl time.Duration, typ, audience, sid string) (string, error) {
	raw, err := jsonx.Marshal(s)
	if err != nil {
		return "", err
	}
	var claims map[string]any
	if err := jsonx.Unmarshal(raw, &claims); err != nil {
		return "", err
	}
	claims["iss"], claims["aud"], claims["sub"], claims["sid"] = "https://auth.test", audience, s.User.ID, sid
	claims["iat"], claims["exp"] = time.Now().Unix(), time.Now().Add(ttl).Unix()
	return jose.Sign(p.key, jose.Header{Type: typ}, claims)
}

func (p *cacheSignerPlugin) Verify(ctx context.Context, token string) (*betterauth.CachedSession, error) {
	s, err := betterauth.VerifySessionToken(ctx, token, p.key, jose.Expect{Type: betterauth.SessionCacheTokenType, Audiences: []string{betterauth.SessionCacheAudience}})
	if err != nil {
		return nil, nil
	}
	return s, nil
}

type cacheMode struct {
	name     string
	strategy betterauth.CacheStrategy
	signer   bool
}

var cacheModes = []cacheMode{
	{"compact", betterauth.CacheCompact, false}, {"jwt", betterauth.CacheJWT, false},
	{"jwe", betterauth.CacheJWE, false}, {"signer", betterauth.CacheJWT, true},
}

// cacheServer counts the statements that read sessions.
type cacheServer struct {
	*betterauthtest.Instance
	reads atomic.Int32
	logs  lockedBuffer
	key   *jose.Key
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func (m cacheMode) server(t testing.TB, configure ...func(*betterauth.Config)) *cacheServer {
	t.Helper()
	s := &cacheServer{}
	s.Instance = betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: m.strategy}
		c.Logger = slog.New(slog.NewTextHandler(&s.logs, nil))
		c.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
			if op.Attribute(betterauth.AttrDBOperation) == "findOne" && op.Attribute(betterauth.AttrDBCollection) == "session" {
				s.reads.Add(1)
			}
			return ctx, func(betterauth.Outcome) {}
		}
		if m.signer {
			p := newCacheSigner(t)
			s.key = p.key
			c.Plugins = append(c.Plugins, p)
		}
	}}, configure...)...)
	return s
}

// reader returns the reader another service would use.
func (m cacheMode) reader(t testing.TB, s *cacheServer, configure ...func(*betterauth.SessionReaderConfig)) *betterauth.SessionReader {
	t.Helper()
	c := betterauth.SessionReaderConfig{Strategy: m.strategy}
	if m.signer {
		c.Keys = s.key
	} else {
		c.Secret = betterauthtest.Secret
	}
	for _, f := range configure {
		f(&c)
	}
	return newReader(t, c)
}

func newReader(t testing.TB, c betterauth.SessionReaderConfig) *betterauth.SessionReader {
	t.Helper()
	r, err := betterauth.NewSessionReader(c)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func forCacheModes(t *testing.T, f func(t *testing.T, m cacheMode)) {
	for _, m := range cacheModes {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			f(t, m)
		})
	}
}

func requestOf(t testing.TB, c *betterauthtest.Client) *http.Request {
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.Header = c.Header()
	return req
}

func hiddenColumns(c *betterauth.Config) {
	c.Session.Table.Extra = []*db.Column{
		{Name: "sensitiveData", Kind: db.KindString, Hidden: true, Default: func() any { return "sensitive-session" }},
		{Name: "role", Kind: db.KindString, Default: func() any { return "reader" }},
		{Name: "preferences", Kind: db.KindJSON, Nullable: true, Default: func() any { return map[string]any{"10": "a", "9": "b", "x": 1.5, "z": []any{}, "<&>": "\u2028"} }},
		{Name: "seenAt", Kind: db.KindTime, Nullable: true, Default: func() any { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }},
		{Name: "level", Kind: db.KindInt, Nullable: true, Default: func() any { return int64(7) }},
	}
	c.User.Table.Extra = []*db.Column{
		{Name: "taxNumber", Kind: db.KindString, Hidden: true, Default: func() any { return "sensitive-user" }},
		{Name: "plan", Kind: db.KindString, Default: func() any { return "free" }},
	}
}

func TestCookieCache(t *testing.T) {
	t.Parallel()
	forCacheModes(t, func(t *testing.T, m cacheMode) {
		t.Run("answers without the store", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := m.server(t, hiddenColumns)
				browser := srv.SignIn(t)
				srv.reads.Store(0)
				var wg sync.WaitGroup
				for range 5 {
					wg.Go(func() {
						if s := currentSession(t, browser, ""); s == nil || s.User["email"] != betterauthtest.TestUser().Email {
							t.Errorf("session %+v", s)
						}
					})
				}
				wg.Wait()
				r := browser.Get(t, "/get-session")
				got := r.Decode[*sessionReply](t)
				if n := srv.reads.Load(); n != 0 || len(r.Cookies()) != 0 {
					t.Errorf("%d reads, cookies %v", n, r.Cookies())
				}
				if strings.Contains(string(r.Body), "sensitive") || strings.Contains(string(r.Body), "taxNumber") {
					t.Errorf("hidden columns in %s", r.Body)
				}
				if got.Session["role"] != "reader" || got.User["plan"] != "free" || got.Session["seenAt"] != "2026-01-02T03:04:05.000Z" {
					t.Errorf("additional columns: %s", r.Body)
				}
				// The cached copy has the types of the stored session.
				cached, err := srv.CachedSession(requestOf(t, browser))
				if err != nil || cached.Session.Extra["level"] != int64(7) {
					t.Fatalf("cached %+v, %v", cached, err)
				}
				if at, ok := cached.Session.Extra["seenAt"].(time.Time); !ok || at.Year() != 2026 {
					t.Errorf("time column %T", cached.Session.Extra["seenAt"])
				}
				stored := browser.Get(t, "/get-session?disableCookieCache=true").Want(t, http.StatusOK)
				if string(stored.Body) != string(r.Body) {
					t.Errorf("cached\n\t%s\nstored\n\t%s", r.Body, stored.Body)
				}
				if srv.reads.Load() != 1 {
					t.Errorf("%d reads for one bypassed cache", srv.reads.Load())
				}
				time.Sleep(5*time.Minute + time.Second)
				srv.reads.Store(0)
				for range 3 {
					if currentSession(t, browser, "") == nil {
						t.Fatal("no session after the cache has expired")
					}
				}
				if n := srv.reads.Load(); n != 1 {
					t.Errorf("%d reads after the cache has expired, want 1", n)
				}
			})
		})
		t.Run("forgeries", func(t *testing.T) {
			srv := m.server(t)
			browser, other := srv.SignIn(t), srv.Client()
			other.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@test.com", Password: "password1234"}).Want(t, http.StatusOK)
			value := browser.Cookie(dataCookie)
			swap := func(s string, i int) string {
				c := byte('A')
				if s[i] == 'A' {
					c = 'B'
				}
				return s[:i] + string(c) + s[i+1:]
			}
			wrongKey := m.server(t, func(c *betterauth.Config) { c.Secret = strings.Repeat("another-secret-", 4) })
			for name, forged := range map[string]string{
				"garbage": "garbage", "truncated": value[:len(value)-5], "extended": value + "x", "changed": swap(value, len(value)/2),
				"another key": wrongKey.SignIn(t).Cookie(dataCookie), "another session": other.Cookie(dataCookie),
			} {
				c := browser.Clone()
				c.SetCookie(dataCookie, forged)
				// The cached session of somebody else is genuine by itself.
				if s, err := m.reader(t, srv).Read(requestOf(t, c)); err != nil || (s != nil) != (name == "another session") {
					t.Errorf("%s: the reader returned %+v, %v", name, s, err)
				}
				srv.reads.Store(0)
				r := c.Get(t, "/get-session").Want(t, http.StatusOK)
				if got := r.Decode[*sessionReply](t); got == nil || got.User["email"] != betterauthtest.TestUser().Email || srv.reads.Load() != 1 {
					t.Errorf("%s: %s after %d reads", name, r.Body, srv.reads.Load())
				}
				if set, ok := r.Cookie(dataCookie); !ok || set.MaxAge != 5*time.Minute {
					t.Errorf("%s: the cookie was not replaced: %+v", name, set)
				}
			}
			alone := browser.Clone()
			alone.SetCookie(tokenCookie, "")
			if currentSession(t, alone, "") != nil {
				t.Error("the cache is enough without a session token")
			}
		})
		t.Run("large sessions", func(t *testing.T) {
			srv := m.server(t)
			browser := srv.Client()
			image := "https://example.com/" + strings.Repeat("Ä", 3000)
			browser.Post(t, "/sign-up/email", map[string]any{"name": "large", "image": image, "email": "large@test.com", "password": "password1234"}).Want(t, http.StatusOK)
			if browser.Cookie(dataCookie+".0") == "" || browser.Cookie(dataCookie+".1") == "" || browser.Cookie(dataCookie) != "" {
				t.Fatalf("cookies %v", browser.CookieNames())
			}
			srv.reads.Store(0)
			if s := currentSession(t, browser, ""); s == nil || s.User["image"] != image || srv.reads.Load() != 0 {
				t.Errorf("not read from the chunks, %d reads", srv.reads.Load())
			}
			if s, err := m.reader(t, srv).Read(requestOf(t, browser)); err != nil || s == nil || s.User.Image == nil || *s.User.Image != image {
				t.Errorf("reader: %v, %v", s != nil, err)
			}
			browser.Post(t, "/update-user", map[string]any{"image": nil}).Want(t, http.StatusOK)
			if browser.Cookie(dataCookie+".0") != "" || browser.Cookie(dataCookie) == "" {
				t.Errorf("chunks are left: %v", browser.CookieNames())
			}
			browser.Post(t, "/update-user", map[string]any{"image": image}).Want(t, http.StatusOK)
			if browser.Cookie(dataCookie) != "" {
				t.Errorf("the single cookie is left: %v", browser.CookieNames())
			}
			browser.Post(t, "/sign-out", nil).Want(t, http.StatusOK)
			if names := browser.CookieNames(); len(names) != 0 {
				t.Errorf("after signing out: %v", names)
			}
		})
		t.Run("too large", func(t *testing.T) {
			srv := m.server(t, func(c *betterauth.Config) { c.Advanced.Cookies.Prefix = strings.Repeat("p", 4100) })
			r := srv.Client().SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)
			for _, c := range r.Cookies() {
				if strings.Contains(c.Name, "session_data") {
					t.Errorf("cookie %s was set", c.Name[len(c.Name)-20:])
				}
			}
			if !strings.Contains(srv.logs.String(), "too large even after splitting") {
				t.Error("no warning")
			}
		})
		t.Run("revoked sessions", func(t *testing.T) {
			srv := m.server(t, updateSessionColumns)
			acting, browser := srv.SignIn(t), srv.SignIn(t)
			acting.Post(t, "/revoke-other-sessions", nil).Want(t, http.StatusOK)
			if currentSession(t, browser, "") == nil {
				t.Error("the cache did not answer")
			}
			for _, path := range []string{"/change-password", "/change-password?disableCookieCache="} {
				body := map[string]any{"currentPassword": betterauthtest.TestUser().Password, "newPassword": "new-password-1234"}
				browser.Clone().Post(t, path, body).Want(t, http.StatusUnauthorized)
			}
			r := browser.Clone().Post(t, "/update-session", map[string]any{"theme": "dark"}).WantError(t, http.StatusUnauthorized, betterauth.ErrFailedToGetSession)
			if c, ok := r.Cookie(tokenCookie); !ok || c.MaxAge > 0 {
				t.Errorf("cookie %+v", c)
			}
			r = browser.Clone().Post(t, "/update-user", map[string]any{"name": "New Name"}).Want(t, http.StatusUnauthorized)
			if c, ok := r.Cookie(dataCookie); !ok || c.MaxAge > 0 {
				t.Errorf("cookie %+v", c)
			}
			if currentSession(t, browser, "?disableCookieCache=true") != nil || currentSession(t, browser, "") != nil {
				t.Error("the store was not believed")
			}
			for _, path := range []string{"/revoke-session", "/revoke-sessions"} {
				own := srv.SignIn(t)
				own.Post(t, path, map[string]any{"token": currentSession(t, own, "").token()}).Want(t, http.StatusOK)
				if currentSession(t, own, "") != nil || own.Cookie(dataCookie) != "" {
					t.Errorf("%s left the cached session", path)
				}
			}
		})
		t.Run("not remembered", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := m.server(t)
				browser := srv.Client()
				r := browser.Post(t, "/sign-in/email", map[string]any{"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password, "rememberMe": false})
				if c, ok := r.Want(t, http.StatusOK).Cookie(dataCookie); !ok || c.MaxAge != 0 {
					t.Errorf("cookie %+v", c)
				}
				if s, err := m.reader(t, srv).Read(requestOf(t, browser)); err != nil || s == nil {
					t.Errorf("reader: %v, %v", s, err)
				}
				time.Sleep(6 * time.Minute)
				if s, err := m.reader(t, srv).Read(requestOf(t, browser)); err != nil || s != nil {
					t.Errorf("reader after the window: %v, %v", s, err)
				}
				if currentSession(t, browser, "") == nil {
					t.Error("the session is gone with its cache")
				}
			})
		})
	})
}

func TestCookieCacheVersion(t *testing.T) {
	t.Parallel()
	forCacheModes(t, func(t *testing.T, m cacheMode) {
		version := "v1"
		perUser := errors.New("no version")
		for name, configure := range map[string]func(*betterauth.CookieCacheConfig){
			"string": func(c *betterauth.CookieCacheConfig) { c.Version = "v1" },
			"function": func(c *betterauth.CookieCacheConfig) {
				c.VersionFunc = func(_ context.Context, s *betterauth.SessionUser) (string, error) {
					if s.User.Email == "broken@test.com" {
						return "", perUser
					}
					return version + s.User.ID, nil
				}
			},
		} {
			version = "v1"
			srv := m.server(t, func(c *betterauth.Config) { configure(&c.Session.CookieCache) })
			browser := srv.SignIn(t)
			srv.reads.Store(0)
			if currentSession(t, browser, "") == nil || srv.reads.Load() != 0 {
				t.Errorf("%s: %d reads with the same version", name, srv.reads.Load())
			}
			if name == "function" {
				version = "v2"
				if currentSession(t, browser, "") == nil || srv.reads.Load() != 1 {
					t.Errorf("%d reads after the version has changed", srv.reads.Load())
				}
				continue
			}
			for want, ok := range map[string]bool{"": true, "v1": true, "v2": false} {
				reader := m.reader(t, srv, func(c *betterauth.SessionReaderConfig) { c.Version = want })
				if s, err := reader.Read(requestOf(t, browser)); err != nil || (s != nil) != ok {
					t.Errorf("reader with version %q: %v, %v", want, s != nil, err)
				}
			}
			reader := m.reader(t, srv, func(c *betterauth.SessionReaderConfig) {
				c.VersionFunc = func(context.Context, *betterauth.SessionUser) (string, error) { return "", perUser }
			})
			if _, err := reader.Read(requestOf(t, browser)); !errors.Is(err, perUser) {
				t.Errorf("reader: %v", err)
			}
		}
	})
	t.Run("changed configuration", func(t *testing.T) {
		t.Parallel()
		with := func(version string) *cacheServer {
			return cacheModes[2].server(t, func(c *betterauth.Config) { c.Session.CookieCache.Version = version })
		}
		cookies := betterauthtest.WithHeader("Cookie", with("1").SignIn(t).Header().Get("Cookie"))
		// Neither server has the session in its database.
		if r := with("1").Client().Get(t, "/get-session", cookies); string(r.Body) == "null" {
			t.Error("the same version was refused")
		}
		if r := with("2").Client().Get(t, "/get-session", cookies); string(r.Body) != "null" {
			t.Errorf("another version was accepted: %s", r.Body)
		}
	})
	t.Run("default", func(t *testing.T) {
		t.Parallel()
		srv := cacheModes[0].server(t)
		s, err := srv.CachedSession(requestOf(t, srv.SignIn(t)))
		if err != nil || s.Version != "1" {
			t.Errorf("version %+v, %v", s, err)
		}
	})
}

// Without a database the cookie is the session.
func TestStatelessSessions(t *testing.T) {
	t.Parallel()
	stateless := func(c *betterauth.Config) {
		c.Database = nil
		c.Session.ExpiresIn = time.Hour
		c.Session.CookieCache = betterauth.CookieCacheConfig{ExpiresIn: 5 * time.Minute, RefreshAge: time.Minute}
	}
	t.Run("renewed before the cache expires", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := betterauthtest.New(t, stateless)
			browser := srv.SignIn(t)
			first := currentSession(t, browser, "")
			if err := srv.Sessions.Delete(t.Context(), first.token()); err != nil { // another instance never had it
				t.Fatal(err)
			}
			time.Sleep(3 * time.Minute)
			if r := browser.Get(t, "/get-session"); len(r.Cookies()) != 0 || string(r.Body) == "null" {
				t.Errorf("too early: %s, cookies %v", r.Body, r.Cookies())
			}
			time.Sleep(time.Minute + time.Second)
			old := browser.Cookie(dataCookie)
			r := browser.Get(t, "/get-session").Want(t, http.StatusOK)
			token, _ := r.Cookie(tokenCookie)
			if token.MaxAge != time.Hour || browser.Cookie(dataCookie) == old {
				t.Errorf("not renewed: %+v", token)
			}
			if got := r.Decode[*sessionReply](t); got.Session["expiresAt"] != first.Session["expiresAt"] || got.token() != first.token() || got.Session["createdAt"] != first.Session["createdAt"] {
				t.Errorf("the session itself changed: %+v", got)
			}
			// It never outlives the session.
			for range 20 {
				time.Sleep(270 * time.Second)
				_ = browser.Get(t, "/get-session")
			}
			if currentSession(t, browser, "") != nil {
				t.Error("the session is older than its lifetime")
			}
		})
	})
	t.Run("not renewed", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := betterauthtest.New(t, stateless, func(c *betterauth.Config) { c.Session.CookieCache.Refresh = betterauth.Off })
			browser := srv.SignIn(t)
			if err := srv.Sessions.Delete(t.Context(), currentSession(t, browser, "").token()); err != nil { // another instance never had it
				t.Fatal(err)
			}
			time.Sleep(4*time.Minute + 59*time.Second)
			if r := browser.Get(t, "/get-session"); len(r.Cookies()) != 0 || string(r.Body) == "null" {
				t.Errorf("shortly before the end: %s, cookies %v", r.Body, r.Cookies())
			}
			time.Sleep(2 * time.Second)
			if currentSession(t, browser, "") != nil {
				t.Error("the session is older than MaxAge")
			}
		})
	})
	t.Run("not remembered", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := betterauthtest.New(t, stateless)
			browser := srv.Client()
			browser.Post(t, "/sign-in/email", map[string]any{"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password, "rememberMe": false}).Want(t, http.StatusOK)
			time.Sleep(4*time.Minute + 30*time.Second)
			r := browser.Get(t, "/get-session")
			if c, ok := r.Cookie(tokenCookie); !ok || c.MaxAge != 0 {
				t.Errorf("token %+v", c)
			}
		})
	})
	t.Run("defaults", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Database = nil })
		c := srv.Config().Session.CookieCache
		if !c.Enabled || c.Refresh != betterauth.On || c.Strategy != betterauth.CacheJWE || c.ExpiresIn != 7*24*time.Hour || c.RefreshAge != c.ExpiresIn/5 {
			t.Errorf("cache %+v", c)
		}
		if c, _ := srv.Client().SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password).Cookie(dataCookie); c.MaxAge != 7*24*time.Hour || strings.Count(c.Value, ".") != 4 {
			t.Errorf("cookie %+v", c)
		}
	})
	t.Run("sensitive endpoints and updates", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Database = nil }, updateSessionColumns)
		browser := srv.SignIn(t)
		if err := srv.Sessions.Delete(t.Context(), currentSession(t, browser, "").token()); err != nil {
			t.Fatal(err)
		}
		r := browser.Post(t, "/update-session", map[string]any{"theme": "dark"}).Want(t, http.StatusOK)
		if got := r.Decode[sessionReply](t).Session["theme"]; got != "dark" || currentSession(t, browser, "").Session["theme"] != "dark" {
			t.Errorf("reply %s", r.Body)
		}
		browser.Post(t, "/revoke-other-sessions", nil).Want(t, http.StatusOK)
	})
	t.Run("ignored with a database", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := cacheModes[2].server(t, func(c *betterauth.Config) {
				c.Session.CookieCache.Refresh, c.Session.CookieCache.RefreshAge = betterauth.On, time.Minute
			})
			if !strings.Contains(srv.logs.String(), "CookieCache.Refresh") || srv.Config().Session.CookieCache.Refresh != betterauth.Off {
				t.Error("the option was not turned off with a warning")
			}
			browser := srv.SignIn(t)
			time.Sleep(4*time.Minute + 30*time.Second)
			if r := browser.Get(t, "/get-session"); len(r.Cookies()) != 0 || string(r.Body) == "null" {
				t.Errorf("%s, cookies %v", r.Body, r.Cookies())
			}
		})
	})
}

// Cookies from a configuration that had the cache.
func TestCookieCacheTurnedOff(t *testing.T) {
	t.Parallel()
	names := []string{"custom.session", "custom.session.0", "custom.session.1"}
	configure := func(enabled bool) func(*betterauth.Config) {
		return func(c *betterauth.Config) {
			c.Session.CookieCache.Enabled = enabled
			c.Advanced.Cookies.Customize = func(key string, k *cookie.Cookie) {
				switch key {
				case "session_data":
					k.Name = "custom.session"
				case "session_token":
					k.Name = "custom.session_token"
				}
			}
		}
	}
	stale := "custom.session=retired; custom.session.0=stale; custom.session.1=chunks"
	for name, tc := range map[string]struct {
		enabled bool
		query   string
		maxAge  time.Duration
	}{"configuration": {false, "", -1}, "request": {true, "?disableCookieCache=true", 5 * time.Minute}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.New(t, configure(tc.enabled))
			browser := srv.SignIn(t)
			r := srv.Client().Get(t, "/get-session"+tc.query, betterauthtest.WithHeader("Cookie", "custom.session_token="+browser.Cookie("custom.session_token")+"; "+stale))
			if string(r.Body) == "null" {
				t.Error("signed out")
			}
			if c, ok := r.Cookie(names[0]); !ok || max(c.MaxAge, -1) != tc.maxAge && !(tc.maxAge < 0 && c.MaxAge <= 0) {
				t.Errorf("cookie %+v", c)
			}
			for _, name := range names[1:] {
				if c, ok := r.Cookie(name); !ok || c.MaxAge > 0 || c.Value != "" {
					t.Errorf("chunk %+v", c)
				}
			}
			if _, ok := r.Cookie("custom.session_token"); ok {
				t.Error("the token was set again")
			}
		})
	}
	for name, token := range map[string]string{"no token": "", "invalid token": "; custom.session_token=invalid"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := betterauthtest.New(t, configure(false)).Client().Get(t, "/get-session", betterauthtest.WithHeader("Cookie", stale+token))
			for _, name := range names {
				if c, ok := r.Cookie(name); !ok || c.MaxAge > 0 {
					t.Errorf("%s: %+v", name, c)
				}
			}
			if string(r.Body) != "null" {
				t.Errorf("body %s", r.Body)
			}
		})
	}
}

func TestSessionReader(t *testing.T) {
	t.Parallel()
	forCacheModes(t, func(t *testing.T, m cacheMode) {
		t.Run("reads", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := m.server(t, hiddenColumns, func(c *betterauth.Config) {
					c.BaseURL = "https://auth.test"
					c.Session.ExpiresIn = 10 * time.Minute
					c.Session.CookieCache.ExpiresIn = 20 * time.Minute
				})
				browser := srv.SignIn(t)
				req := requestOf(t, browser)
				if s, err := m.reader(t, srv).Read(req); s != nil || err != nil {
					t.Errorf("an insecure reader found a __Secure- cookie: %+v, %v", s, err)
				}
				reader := m.reader(t, srv, func(c *betterauth.SessionReaderConfig) { c.Secure = true })
				s, err := reader.Read(req)
				if err != nil || s == nil {
					t.Fatalf("session %+v, %v", s, err)
				}
				if s.User.Email != betterauthtest.TestUser().Email || s.Session.Extra["role"] != "reader" || s.Session.Extra["level"] != 7.0 {
					t.Errorf("session %+v", s)
				}
				for _, name := range []string{"sensitiveData", "taxNumber"} {
					if _, ok := s.Session.Extra[name]; ok || s.User.Extra[name] != nil {
						t.Errorf("%s is in the cookie", name)
					}
				}
				if until := time.Until(s.ExpiresAt); until > 20*time.Minute || until < 20*time.Minute-time.Second {
					t.Errorf("the copy expires in %v", until)
				}
				// The session ends before its copy.
				time.Sleep(10*time.Minute + time.Second)
				if s, err := reader.Read(req); s != nil || err != nil {
					t.Errorf("after the session: %+v, %v", s, err)
				}
				if s, err := srv.CachedSession(req); s != nil || err != nil {
					t.Errorf("server after the session: %+v, %v", s, err)
				}
			})
		})
		t.Run("cache window", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				srv := m.server(t)
				req := requestOf(t, srv.SignIn(t))
				time.Sleep(5*time.Minute + 16*time.Second) // with the leeway of tokens
				if s, err := m.reader(t, srv).Read(req); s != nil || err != nil {
					t.Errorf("after the window: %+v, %v", s, err)
				}
			})
		})
	})
	t.Run("nothing to read", func(t *testing.T) {
		t.Parallel()
		reader := newReader(t, betterauth.SessionReaderConfig{Secret: betterauthtest.Secret})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		for _, value := range []string{"", "other=1", dataCookie + "=", dataCookie + "=invalid"} {
			req.Header.Set("Cookie", value)
			if s, err := reader.Read(req); s != nil || err != nil {
				t.Errorf("%q: %+v, %v", value, s, err)
			}
		}
	})
	t.Run("mistakes", func(t *testing.T) {
		t.Parallel()
		for name, c := range map[string]betterauth.SessionReaderConfig{
			"no secret": {}, "no keys": {Strategy: betterauth.CacheJWT},
			"keys for another strategy": {Strategy: betterauth.CacheJWE, Keys: newCacheSigner(t).key},
		} {
			if _, err := betterauth.NewSessionReader(c); err == nil {
				t.Errorf("%s: no error", name)
			}
		}
	})
	t.Run("other tokens of the same key", func(t *testing.T) {
		t.Parallel()
		p := newCacheSigner(t)
		now := time.Now()
		s := &betterauth.CachedSession{
			Session:   betterauth.Session{ID: "s", Token: "token", UserID: "u", ExpiresAt: now.Add(time.Hour)},
			User:      betterauth.User{ID: "u", Email: "u@test.com"},
			UpdatedAt: now.UnixMilli(),
		}
		read := func(token string, c betterauth.SessionReaderConfig) bool {
			t.Helper()
			c.Strategy, c.Keys = betterauth.CacheJWT, cmpKeys(c.Keys, p.key)
			r := newReader(t, c)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header.Set("Cookie", dataCookie+"="+token)
			got, err := r.Read(req)
			if err != nil {
				t.Fatal(err)
			}
			return got != nil
		}
		good, err := p.Sign(t.Context(), s, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if !read(good, betterauth.SessionReaderConfig{}) || !read(good, betterauth.SessionReaderConfig{Issuer: "https://auth.test"}) {
			t.Error("a valid token was refused")
		}
		if read(good, betterauth.SessionReaderConfig{Issuer: "https://other.test"}) || read(good, betterauth.SessionReaderConfig{Audience: "other"}) {
			t.Error("issuer or audience is not checked")
		}
		if read(good, betterauth.SessionReaderConfig{Keys: newCacheSigner(t).key}) {
			t.Error("another key set verified the token")
		}
		for name, claims := range map[string][3]string{
			"an access token":        {"JWT", betterauth.SessionCacheAudience, "token"},
			"another audience":       {betterauth.SessionCacheTokenType, "https://api.test", "token"},
			"issued for another sid": {betterauth.SessionCacheTokenType, betterauth.SessionCacheAudience, "other"},
		} {
			token, err := p.sign(s, time.Minute, claims[0], claims[1], claims[2])
			if err != nil {
				t.Fatal(err)
			}
			if read(token, betterauth.SessionReaderConfig{}) {
				t.Errorf("%s was accepted", name)
			}
		}
	})
}

func cmpKeys(a, b jose.KeySource) jose.KeySource {
	if a != nil {
		return a
	}
	return b
}

// What was signed must equal what is read: a value that decodes to the same
// session but has another text is not accepted.
func TestCookieCacheTextIsSigned(t *testing.T) {
	t.Parallel()
	srv := cacheModes[0].server(t)
	browser := srv.SignIn(t)
	raw, err := base64.RawURLEncoding.DecodeString(browser.Cookie(dataCookie))
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"whitespace":       strings.Replace(string(raw), `"user":`, `"user": `, 1),
		"duplicate member": strings.Replace(string(raw), `"user":{`, `"user":{"name":"Mallory",`, 1),
		"escaped":          strings.Replace(string(raw), `"test user"`, `"\u0074est user"`, 1),
	} {
		if text == string(raw) {
			t.Fatalf("%s: the text did not change", name)
		}
		c := browser.Clone()
		c.SetCookie(dataCookie, base64.RawURLEncoding.EncodeToString([]byte(text)))
		if s, err := srv.CachedSession(requestOf(t, c)); s != nil || err != nil {
			t.Errorf("%s: %+v, %v", name, s, err)
		}
	}
}

func TestCookieCacheIncompletePayload(t *testing.T) {
	t.Parallel()
	srv := cacheModes[0].server(t)
	keys, err := secret.New(betterauthtest.Secret)
	if err != nil {
		t.Fatal(err)
	}
	browser := srv.SignIn(t)
	value, err := cookie.SealCompact(keys, map[string]any{"session": map[string]any{"token": "x"}, "updatedAt": 1}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	browser.SetCookie(dataCookie, value)
	if s := currentSession(t, browser, ""); s == nil || s.User["email"] != betterauthtest.TestUser().Email {
		t.Errorf("session %+v", s)
	}
	if !strings.Contains(srv.logs.String(), "incomplete") || strings.Contains(srv.logs.String(), value) {
		t.Errorf("logs %s", &srv.logs)
	}
}

func TestSessionToken(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		baseURL, prefix string
	}{"http": {"http://localhost:3000", ""}, "https": {"https://auth.test", ""}, "prefix": {"https://auth.test", "custom"}} {
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.BaseURL, c.Advanced.Cookies.Prefix = tc.baseURL, tc.prefix })
		req := requestOf(t, srv.SignIn(t))
		token := betterauth.SessionToken(req, tc.prefix)
		if value, _, ok := strings.Cut(token, "."); !ok || sessionGone(t, srv, value) {
			t.Errorf("%s: token %q", name, token)
		}
		if tc.prefix != "" && betterauth.SessionToken(req, "") != "" {
			t.Errorf("%s: found with the default prefix", name)
		}
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		configure func(*betterauth.Config)
		secure    bool
		domain    string
	}{
		"http":   {func(*betterauth.Config) {}, false, ""},
		"https":  {func(c *betterauth.Config) { c.BaseURL = "https://example.com" }, true, ""},
		"forced": {func(c *betterauth.Config) { c.Advanced.Cookies.Secure = betterauth.On }, true, ""},
		"prevented": {func(c *betterauth.Config) {
			c.BaseURL, c.Advanced.Cookies.Secure = "https://example.com", betterauth.Off
		}, false, ""},
		"no base URL": {func(c *betterauth.Config) { c.BaseURL = "" }, true, ""},
		"domain": {func(c *betterauth.Config) {
			c.Advanced.Cookies.CrossSubDomain, c.Advanced.Cookies.Domain = true, "example.com"
		}, false, "example.com"},
		"domain from URL": {func(c *betterauth.Config) {
			c.BaseURL, c.Advanced.Cookies.CrossSubDomain = "https://auth.example.com", true
		}, true, "auth.example.com"},
		"dynamic base URL": {func(c *betterauth.Config) {
			c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"a.example.com", "b.example.com"}, Protocol: "https"}
			c.Advanced.Cookies.CrossSubDomain = true
		}, true, "a.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.New(t, tc.configure, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
			auth := srv.Auth
			in := betterauth.SignInEmailInput{Email: betterauthtest.TestUser().Email, Password: betterauthtest.TestUser().Password}
			var header http.Header
			if _, err := auth.API.SignInEmail.Call(t.Context(), in, betterauth.WithHeader(http.Header{"Host": {hostOf(srv.BaseURL)}}), betterauth.WithResponseHeader(&header)); err != nil {
				t.Fatal(err)
			}
			prefix := ""
			if tc.secure {
				prefix = "__Secure-"
			}
			found := map[string]bool{}
			for _, line := range header["Set-Cookie"] {
				c := cookie.ParseSetCookie(line)[0]
				found[c.Name] = true
				if c.Secure != tc.secure || c.Domain != tc.domain || c.Path != "/" || !c.HTTPOnly || c.SameSite != http.SameSiteLaxMode {
					t.Errorf("cookie %+v", c)
				}
			}
			if !found[prefix+tokenCookie] || !found[prefix+dataCookie] {
				t.Errorf("cookies %v", found)
			}
		})
	}
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func TestSessionAccountCookie(t *testing.T) {
	t.Parallel()
	const name = "better-auth.account_data"
	access, refresh := "access-token", "refresh-token"
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Millisecond)
	var seen betterauthtest.Recorder[*betterauth.Account]
	plugin := func(c *betterauth.Config) {
		c.Session.CookieCache.Enabled = true
		c.Account.StoreInCookie = true
		c.Account.Table.Extra = []*db.Column{{Name: "tenant", Kind: db.KindString, Nullable: true}}
		c.Hooks.Before = func(ctx context.Context, r *betterauth.Request) error {
			return seen.Record(ctx, r.OAuth().AccountCookie())
		}
		c.Hooks.After = func(ctx context.Context, r *betterauth.Request) error {
			if owner := r.Header.Get("X-Link"); owner != "" {
				return r.OAuth().SetAccountCookie(&betterauth.Account{
					ID: "a1", ProviderID: "google", AccountID: "42", UserID: owner, AccessToken: &access, RefreshToken: &refresh, AccessTokenExpiresAt: &expires,
					Extra: db.Values{"tenant": "t1"},
				})
			}
			return nil
		}
	}
	srv := betterauthtest.New(t, plugin)
	browser := srv.SignIn(t)
	userID := currentSession(t, browser, "").User["id"].(string)

	r := browser.Get(t, "/get-session", betterauthtest.WithHeader("X-Link", userID))
	c, ok := r.Cookie(name)
	if !ok || c.MaxAge != 5*time.Minute || strings.Contains(c.Value, "access-token") || strings.Count(c.Value, ".") != 4 {
		t.Fatalf("cookie %+v", c)
	}
	currentSession(t, browser, "")
	got := seen.Last(t)
	if got == nil || *got.AccessToken != access || *got.RefreshToken != refresh || got.IDToken != nil || !got.AccessTokenExpiresAt.Equal(expires) || got.UserID != userID || got.AccountID != "42" {
		t.Fatalf("account %+v", got)
	}
	if len(got.Extra) != 1 || got.Extra["tenant"] != "t1" {
		t.Errorf("columns %v", got.Extra)
	}

	// It is renewed with the session cache.
	r = browser.Get(t, "/get-session?disableCookieCache=true")
	if again, ok := r.Cookie(name); !ok || again.MaxAge != 5*time.Minute || again.Value == c.Value {
		t.Errorf("not renewed: %+v", again)
	}

	// Another user signs in with the same browser.
	eve := browser.Clone()
	r = eve.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@test.com", Password: "password1234"}).Want(t, http.StatusOK)
	if c, ok := r.Cookie(name); !ok || c.MaxAge > 0 || c.Value != "" || eve.Cookie(name) != "" {
		t.Errorf("the account of another user is still there: %+v", c)
	}

	browser.Post(t, "/sign-out", nil).Want(t, http.StatusOK)
	if browser.Cookie(name) != "" {
		t.Error("signing out left the account cookie")
	}

	t.Run("fresh cookie of the response", func(t *testing.T) {
		// The response has set the cookie of the new user before it caches the
		// session, while the request still carries that of the old one.
		var fresh string
		srv := betterauthtest.New(t, plugin, func(c *betterauth.Config) {
			c.DatabaseHooks.Session.AfterCreate = func(ctx context.Context, s *betterauth.Session) error {
				r, ok := betterauth.RequestFrom(ctx)
				if !ok {
					return nil
				}
				fresh = s.UserID
				return r.OAuth().SetAccountCookie(&betterauth.Account{ID: "new", ProviderID: "google", AccountID: "43", UserID: s.UserID})
			}
		})
		browser := srv.SignIn(t)
		browser.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@test.com", Password: "password1234"}).Want(t, http.StatusOK)
		currentSession(t, browser, "")
		if got := seen.Last(t); got == nil || got.UserID != fresh {
			t.Errorf("account %+v, want that of %s", got, fresh)
		}
	})
	t.Run("without a database it is not bound", func(t *testing.T) {
		srv := betterauthtest.New(t, plugin, func(c *betterauth.Config) { c.Database, c.SecondaryStorage = nil, newSessionKV() })
		browser := srv.SignIn(t)
		browser.Get(t, "/get-session", betterauthtest.WithHeader("X-Link", "id-in-another-process"))
		if r := browser.Get(t, "/get-session?disableCookieCache=true"); browser.Cookie(name) == "" {
			t.Errorf("the cookie was removed: %v", r.Cookies())
		}
	})
	t.Run("off", func(t *testing.T) {
		srv := betterauthtest.New(t, plugin, func(c *betterauth.Config) { c.Account.StoreInCookie = false })
		browser := srv.SignIn(t)
		if r := browser.Get(t, "/get-session", betterauthtest.WithHeader("X-Link", "x")); browser.Cookie(name) != "" {
			t.Errorf("cookies %v", r.Cookies())
		}
	})
}
