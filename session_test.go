package betterauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

const (
	tokenCookie    = "better-auth.session_token"
	dataCookie     = "better-auth.session_data"
	rememberCookie = "better-auth.dont_remember"
)

type sessionReply struct {
	Session      map[string]any `json:"session"`
	User         map[string]any `json:"user"`
	NeedsRefresh *bool          `json:"needsRefresh"`
}

func (r *sessionReply) token() string { s, _ := r.Session["token"].(string); return s }

func (r *sessionReply) expires(t testing.TB) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, r.Session["expiresAt"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// currentSession returns nil if the user is not signed in.
func currentSession(t testing.TB, c *betterauthtest.Client, query string) *sessionReply {
	t.Helper()
	return c.Get(t, "/get-session"+query).Want(t, http.StatusOK).Decode[*sessionReply](t)
}

func shortSessions(c *betterauth.Config) {
	c.Session.UpdateAge, c.Session.ExpiresIn = time.Minute, 2*time.Minute
}

func TestGetSession(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "secretNote", Kind: db.KindString, Nullable: true, Hidden: true}}
		c.Session.Table.Extra = []*db.Column{{Name: "risk", Kind: db.KindString, Hidden: true, Default: func() any { return "low" }}}
	})
	t.Run("signed out", func(t *testing.T) {
		t.Parallel()
		r := srv.Client().Get(t, "/get-session").Want(t, http.StatusOK)
		if string(r.Body) != "null" || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Pragma") != "no-cache" || len(r.Cookies()) != 0 {
			t.Errorf("body %s, header %v", r.Body, r.Header)
		}
	})
	t.Run("signed in", func(t *testing.T) {
		t.Parallel()
		browser := srv.Client()
		in := browser.SignIn(t, betterauthtest.TestUser.Email, betterauthtest.TestUser.Password)
		if c, ok := in.Cookie(tokenCookie); !ok || c.MaxAge != 7*24*time.Hour || c.Path != "/" || c.SameSite != http.SameSiteLaxMode || !c.HTTPOnly || c.Secure {
			t.Errorf("cookie %+v", c)
		}
		r := browser.Get(t, "/get-session").Want(t, http.StatusOK)
		got := r.Decode[*sessionReply](t)
		for _, name := range []string{"id", "token", "userId", "expiresAt", "createdAt", "updatedAt", "ipAddress", "userAgent"} {
			if _, ok := got.Session[name]; !ok {
				t.Errorf("no session.%s in %s", name, r.Body)
			}
		}
		if got.User["email"] != betterauthtest.TestUser.Email || got.NeedsRefresh != nil || len(got.Session) != 8 {
			t.Errorf("reply %s", r.Body)
		}
		if strings.Contains(string(r.Body), "risk") || strings.Contains(string(r.Body), "secretNote") || strings.Contains(string(r.Body), "needsRefresh") {
			t.Errorf("reply %s", r.Body)
		}
		if r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("header %v", r.Header)
		}
	})
	t.Run("tampered cookie", func(t *testing.T) {
		t.Parallel()
		browser := srv.SignedIn(t)
		token := browser.Cookie(tokenCookie)
		first := "a"
		if token[0] == 'a' {
			first = "b"
		}
		for _, value := range []string{"", "x", token[:len(token)-5], first + token[1:], strings.Replace(token, ".", ".A", 1)} {
			forged := browser.Clone()
			forged.SetCookie(tokenCookie, value)
			if s := currentSession(t, forged, ""); s != nil {
				t.Errorf("%q was accepted", value)
			}
		}
	})
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		browser := srv.SignedIn(t)
		var header http.Header
		res, err := srv.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(browser.Header()), betterauth.WithResponseHeader(&header))
		if err != nil || res.User.Email != betterauthtest.TestUser.Email || header.Get("Cache-Control") != "no-store" {
			t.Errorf("%+v, %v, header %v", res, err, header)
		}
		if res, err := srv.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(http.Header{})); err != nil || res != nil {
			t.Errorf("signed out: %+v, %v", res, err)
		}
		if _, err := srv.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}); err == nil {
			t.Error("a call without headers was accepted")
		}
	})
	t.Run("method", func(t *testing.T) {
		t.Parallel()
		srv.SignedIn(t).Post(t, "/get-session", nil).WantError(t, http.StatusMethodNotAllowed, betterauth.ErrMethodNotAllowedDeferSessionRequired)
	})
}

func TestSessionRefresh(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		elapsed, lifetime time.Duration
		refreshed         bool
	}{
		"at once":      {0, 2 * time.Minute, false},
		"one too soon": {59 * time.Second, 2 * time.Minute, false},
		"due":          {time.Minute, 3 * time.Minute, true},
		"past due":     {61 * time.Second, 3*time.Minute + time.Second, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
				synctest.Test(t, func(t *testing.T) {
					srv, _ := store.server(t, shortSessions)
					browser := srv.SignedIn(t)
					start := time.Now()
					time.Sleep(tc.elapsed)
					r := browser.Get(t, "/get-session").Want(t, http.StatusOK)
					if got := r.Decode[*sessionReply](t).expires(t).Sub(start); got != tc.lifetime {
						t.Errorf("expires after %v, want %v", got, tc.lifetime)
					}
					if c, ok := r.Cookie(tokenCookie); ok != tc.refreshed || ok && c.MaxAge != 2*time.Minute {
						t.Errorf("cookie %+v, %v", c, ok)
					}
				})
			})
		})
	}
	t.Run("again and again", func(t *testing.T) {
		t.Parallel()
		forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
			synctest.Test(t, func(t *testing.T) {
				srv, _ := store.server(t, shortSessions)
				browser := srv.SignedIn(t)
				id := currentSession(t, browser, "").Session["id"]
				for _, wait := range []time.Duration{60, 80, 100} {
					time.Sleep(wait * time.Second)
					s := currentSession(t, browser, "")
					if s == nil || s.Session["id"] != id || time.Until(s.expires(t)) != 2*time.Minute {
						t.Fatalf("session %+v", s)
					}
				}
				time.Sleep(121 * time.Second)
				// The browser drops the cookie too, so bring it back.
				r := browser.Get(t, "/get-session", betterauthtest.WithHeader("Cookie", tokenCookie+"="+browser.Cookie(tokenCookie)))
				if string(r.Body) != "null" {
					t.Errorf("an expired session: %s", r.Body)
				}
			})
		})
	})
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
			synctest.Test(t, func(t *testing.T) {
				srv, _ := store.server(t, shortSessions)
				header := srv.SignedIn(t).Header().Get("Cookie")
				time.Sleep(121 * time.Second)
				r := srv.Client().Get(t, "/get-session", betterauthtest.WithHeader("Cookie", header)).Want(t, http.StatusOK)
				if c, ok := r.Cookie(tokenCookie); string(r.Body) != "null" || !ok || c.MaxAge > 0 || c.Value != "" {
					t.Errorf("body %s, cookie %+v", r.Body, c)
				}
				if !store.kv {
					if n, err := srv.DB().Count[betterauth.Session](t.Context(), db.Gte("expiresAt", time.Now().Add(-time.Hour))); err != nil || n != 1 {
						// The session of signing up is left, which nobody asked for.
						t.Errorf("%d rows, %v", n, err)
					}
				}
			})
		})
	})
	t.Run("every time", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Session.AlwaysUpdate = true })
			browser := srv.SignedIn(t)
			first := currentSession(t, browser, "").expires(t)
			time.Sleep(time.Second)
			if next := currentSession(t, browser, "").expires(t); next.Sub(first) != time.Second {
				t.Errorf("extended by %v", next.Sub(first))
			}
		})
	})
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			configure func(*betterauth.Config)
			query     string
		}{
			"configuration": {func(c *betterauth.Config) { c.Session.DisableRefresh = true }, ""},
			"query":         {func(*betterauth.Config) {}, "?disableRefresh=true"},
		} {
			synctest.Test(t, func(t *testing.T) {
				srv := betterauthtest.New(t, shortSessions, tc.configure)
				browser := srv.SignedIn(t)
				time.Sleep(90 * time.Second)
				r := browser.Get(t, "/get-session"+tc.query).Want(t, http.StatusOK)
				if left := time.Until(r.Decode[*sessionReply](t).expires(t)); left != 30*time.Second || len(r.Cookies()) != 0 {
					t.Errorf("%s: %v left, cookies %v", name, left, r.Cookies())
				}
			})
		}
	})
	t.Run("a hook sees the extended session", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var seen []bool
			srv := betterauthtest.New(t, shortSessions, func(c *betterauth.Config) {
				c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
					if r.Path == "/get-session" {
						seen = append(seen, r.NewSession() != nil)
					}
					return nil
				}
			})
			browser := srv.SignedIn(t)
			currentSession(t, browser, "")
			time.Sleep(time.Minute)
			currentSession(t, browser, "")
			if len(seen) != 2 || seen[0] || !seen[1] {
				t.Errorf("new session: %v", seen)
			}
		})
	})
}

func TestSessionRememberMe(t *testing.T) {
	t.Parallel()
	signIn := func(t *testing.T, c *betterauthtest.Client, remember any) *betterauthtest.Reply {
		body := map[string]any{"email": betterauthtest.TestUser.Email, "password": betterauthtest.TestUser.Password}
		if remember != nil {
			body["rememberMe"] = remember
		}
		return c.Post(t, "/sign-in/email", body).Want(t, http.StatusOK)
	}
	t.Run("not remembered", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := betterauthtest.New(t)
			browser := srv.Client()
			r := signIn(t, browser, false)
			token, _ := r.Cookie(tokenCookie)
			marker, ok := r.Cookie(rememberCookie)
			if token.MaxAge != 0 || !ok || marker.MaxAge != 0 || !strings.HasPrefix(marker.Value, "true.") {
				t.Errorf("token %+v, marker %+v", token, marker)
			}
			expires := currentSession(t, browser, "").expires(t)
			if time.Until(expires) != 24*time.Hour {
				t.Errorf("expires in %v", time.Until(expires))
			}
			time.Sleep(23 * time.Hour)
			if s := currentSession(t, browser, ""); s == nil || !s.expires(t).Equal(expires) {
				t.Errorf("session %+v", s)
			}
			time.Sleep(2 * time.Hour)
			if s := currentSession(t, browser, ""); s != nil {
				t.Errorf("after a day: %+v", s)
			}
		})
	})
	t.Run("a later choice replaces the marker", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := betterauthtest.New(t, shortSessions)
			browser := srv.Client()
			signIn(t, browser, false)
			r := signIn(t, browser, nil)
			token, _ := r.Cookie(tokenCookie)
			if marker, ok := r.Cookie(rememberCookie); !ok || marker.MaxAge > 0 || marker.Value != "" || token.MaxAge != 2*time.Minute {
				t.Errorf("token %+v, marker %+v", token, marker)
			}
			time.Sleep(61 * time.Second)
			if s := currentSession(t, browser, ""); time.Until(s.expires(t)) != 2*time.Minute {
				t.Errorf("not extended: %v left", time.Until(s.expires(t)))
			}
		})
	})
	t.Run("kept without a new choice", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		browser := srv.Client()
		marker, _ := signIn(t, browser, false).Cookie(rememberCookie)
		r := browser.Post(t, "/update-user", map[string]any{"name": "Updated"}).Want(t, http.StatusOK)
		token, ok := r.Cookie(tokenCookie)
		if again, _ := r.Cookie(rememberCookie); !ok || token.MaxAge != 0 || again.Value != marker.Value {
			t.Errorf("token %+v, marker %+v", token, again)
		}
	})
	t.Run("forged marker", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := betterauthtest.New(t, shortSessions)
			browser := srv.SignedIn(t)
			browser.SetCookie(rememberCookie, "true.forged")
			time.Sleep(61 * time.Second)
			if s := currentSession(t, browser, ""); time.Until(s.expires(t)) != 2*time.Minute {
				t.Error("an unsigned marker was believed")
			}
		})
	})
}

func TestSessionFreshness(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		configure func(*betterauth.Config)
		elapsed   time.Duration
		status    int
	}{
		"fresh":        {func(c *betterauth.Config) { c.Session.FreshAge = time.Minute }, 59 * time.Second, http.StatusOK},
		"at the limit": {func(c *betterauth.Config) { c.Session.FreshAge = time.Minute }, time.Minute, http.StatusForbidden},
		"default":      {func(*betterauth.Config) {}, 24 * time.Hour, http.StatusForbidden},
		"off":          {func(c *betterauth.Config) { c.Session.NoFreshAge = true }, 6 * 24 * time.Hour, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := betterauthtest.New(t, tc.configure)
				browser := srv.SignedIn(t)
				time.Sleep(tc.elapsed)
				// Using the session extends it but is no sign-in.
				if currentSession(t, browser, "") == nil {
					t.Fatal("no session")
				}
				r := browser.Get(t, "/list-sessions")
				if tc.status == http.StatusOK {
					r.Want(t, tc.status)
				} else {
					r.WantError(t, tc.status, betterauth.ErrSessionNotFresh)
				}
				if r.Header.Get("Cache-Control") != "" {
					t.Error("the headers of get-session leaked")
				}
			})
		})
	}
}

func TestSessionEndpoints(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		srv, _ := store.server(t)
		first, second, third := srv.SignedIn(t), srv.SignedIn(t), srv.SignedIn(t)
		stranger := srv.Client()
		stranger.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@test.com", Password: "password1234"}).Want(t, http.StatusOK)
		status := func(c *betterauthtest.Client, path string, body any) bool {
			t.Helper()
			return c.Post(t, path, body).Want(t, http.StatusOK).Decode[betterauth.StatusResult](t).Status
		}
		signedIn := func(c *betterauthtest.Client) bool { return currentSession(t, c, "") != nil }

		listed := first.Get(t, "/list-sessions").Want(t, http.StatusOK).Decode[[]map[string]any](t)
		if len(listed) != 4 { // with the one of signing up
			t.Errorf("%d sessions", len(listed))
		}
		target := map[string]any{"token": currentSession(t, second, "").token()}
		if !status(stranger, "/revoke-session", target) || !signedIn(second) {
			t.Error("a stranger revoked the session")
		}
		if !status(first, "/revoke-session", target) || signedIn(second) || !signedIn(first) {
			t.Error("revoke-session")
		}
		if !status(first, "/revoke-session", map[string]any{"token": "unknown"}) {
			t.Error("an unknown token")
		}
		first.Post(t, "/revoke-session", map[string]any{}).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
		if !status(first, "/revoke-other-sessions", nil) || signedIn(third) || !signedIn(first) || !signedIn(stranger) {
			t.Error("revoke-other-sessions")
		}
		r := first.Post(t, "/revoke-session", map[string]any{"token": currentSession(t, first, "").token()}).Want(t, http.StatusOK)
		if c, ok := r.Cookie(tokenCookie); !ok || c.MaxAge > 0 || signedIn(first) {
			t.Errorf("own session: cookie %+v", c)
		}
		again, other := srv.SignedIn(t), srv.SignedIn(t)
		r = again.Post(t, "/revoke-sessions", nil).Want(t, http.StatusOK)
		if c, ok := r.Cookie(tokenCookie); !ok || c.MaxAge > 0 || signedIn(again) || signedIn(other) || !signedIn(stranger) {
			t.Errorf("revoke-sessions: cookie %+v", c)
		}
		for path, method := range map[string]string{
			"/list-sessions": http.MethodGet, "/revoke-session": http.MethodPost, "/revoke-sessions": http.MethodPost,
			"/revoke-other-sessions": http.MethodPost, "/update-session": http.MethodPost,
		} {
			r := srv.Client().Do(t, method, path, map[string]any{"token": "x"}).Want(t, http.StatusUnauthorized)
			if r.Code() != "UNAUTHORIZED" || r.Message() != "Unauthorized" {
				t.Errorf("%s: %s", path, r.Body)
			}
		}
	})
}

func TestRevokeSessionThatStays(t *testing.T) {
	t.Parallel()
	t.Run("veto", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Session.BeforeDelete = func(context.Context, *betterauth.Session) error { return betterauth.ErrCancelWrite }
		})
		acting, target := srv.SignedIn(t), srv.SignedIn(t)
		r := acting.Post(t, "/revoke-session", map[string]any{"token": currentSession(t, target, "").token()}).Want(t, http.StatusOK)
		if r.Decode[betterauth.StatusResult](t).Status || currentSession(t, target, "") == nil {
			t.Errorf("reply %s", r.Body)
		}
	})
	t.Run("the store fails", func(t *testing.T) {
		t.Parallel()
		srv, kv := sessionStore{kv: true}.server(t)
		acting, target := srv.SignedIn(t), srv.SignedIn(t)
		token := currentSession(t, target, "").token()
		kv.failWhen(func(op, key string) error {
			if key == token {
				return errors.New("timeout")
			}
			return nil
		})
		acting.Post(t, "/revoke-session", map[string]any{"token": token}).Want(t, http.StatusInternalServerError)
		kv.failWhen(nil)
		if currentSession(t, target, "") == nil {
			t.Error("the session is gone")
		}
	})
	t.Run("all sessions", func(t *testing.T) {
		t.Parallel()
		forSessionStores(t, withKV, func(t *testing.T, store sessionStore) {
			srv, kv := store.server(t)
			browser := srv.SignedIn(t)
			kv.failWhen(func(op, _ string) error {
				if op == "set" || op == "delete" {
					return errors.New("read-only replica")
				}
				return nil
			})
			r := browser.Post(t, "/revoke-sessions", nil).Want(t, http.StatusInternalServerError)
			if r.Code() != "INTERNAL_SERVER_ERROR" || strings.Contains(string(r.Body), "replica") {
				t.Errorf("reply %s", r.Body)
			}
			if currentSession(t, browser, "?disableCookieCache=true") == nil {
				t.Error("the browser was signed out although the session is valid")
			}
		})
	})
}

// brokenSessions fails to read sessions while on.
type brokenSessions struct {
	db.Driver
	err error
}

func (d brokenSessions) Open(context.Context, db.OpenOptions) (db.Driver, error) { return d, nil }

func (d brokenSessions) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	if q.Table.Key == "session" {
		return nil, d.err
	}
	return d.Driver.Select(ctx, q)
}

func TestSessionStoreFailure(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	browser := srv.SignedIn(t)
	cause := errors.New("private store details")
	broken, err := betterauth.New(t.Context(), betterauth.Config{
		BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: brokenSessions{srv.DB().Driver(), cause},
		Logger: srv.Logger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = broken.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(browser.Header()))
	if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Status != http.StatusInternalServerError || !errors.Is(err, betterauth.ErrFailedToGetSession) || !errors.Is(err, cause) {
		t.Errorf("error %v", err)
	}
	request := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, betterauthtest.BaseURL+path, nil)
		req.Header = browser.Header()
		w := httptest.NewRecorder()
		broken.ServeHTTP(w, req)
		if strings.Contains(w.Body.String(), "private") {
			t.Errorf("%s leaks the cause: %s", path, w.Body)
		}
		return w
	}
	if w := request("/api/auth/get-session"); w.Code != http.StatusInternalServerError || w.Body.String() != `{"code":"FAILED_TO_GET_SESSION","message":"Failed to get session"}` || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("get-session: %d %s %v", w.Code, w.Body, w.Header())
	}
	if w := request("/api/auth/list-sessions"); w.Code != http.StatusUnauthorized || w.Header().Get("Set-Cookie") != "" {
		t.Errorf("list-sessions: %d %s", w.Code, w.Body)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.Header = browser.Header()
	if s, err := broken.Session(req); s != nil || !errors.Is(err, cause) {
		t.Errorf("Session: %+v, %v", s, err)
	}
	w := httptest.NewRecorder()
	broken.RequireSession(http.NotFoundHandler()).ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "private") {
		t.Errorf("RequireSession: %d %s", w.Code, w.Body)
	}
}

func TestSessionDeferredRefresh(t *testing.T) {
	t.Parallel()
	needs := func(t *testing.T, s *sessionReply) string {
		switch {
		case s == nil:
			return "signed out"
		case s.NeedsRefresh == nil:
			return "absent"
		case *s.NeedsRefresh:
			return "true"
		}
		return "false"
	}
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		synctest.Test(t, func(t *testing.T) {
			srv, _ := store.server(t, shortSessions, func(c *betterauth.Config) { c.Session.DeferRefresh = true })
			browser := srv.SignedIn(t)
			cookie := betterauthtest.WithHeader("Cookie", browser.Header().Get("Cookie"))
			if got := needs(t, currentSession(t, browser, "")); got != "false" {
				t.Errorf("at once: %s", got)
			}
			time.Sleep(time.Minute)
			for range 2 {
				s := currentSession(t, browser, "")
				if got := needs(t, s); got != "true" || time.Until(s.expires(t)) != time.Minute {
					t.Errorf("GET: %s, %v left", got, time.Until(s.expires(t)))
				}
			}
			s := browser.Post(t, "/get-session", nil).Want(t, http.StatusOK).Decode[*sessionReply](t)
			if got := needs(t, s); got != "absent" || time.Until(s.expires(t)) != 2*time.Minute {
				t.Errorf("POST: %s, %v left", got, time.Until(s.expires(t)))
			}
			if got := needs(t, currentSession(t, browser, "")); got != "false" {
				t.Errorf("after POST: %s", got)
			}
			if store.kv {
				return
			}
			time.Sleep(3 * time.Minute)
			rows := func() int {
				n, err := srv.DB().Count[betterauth.Session](t.Context())
				if err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := rows()
			r := srv.Client().Get(t, "/get-session", cookie).Want(t, http.StatusOK)
			if c, ok := r.Cookie(tokenCookie); string(r.Body) != "null" || !ok || c.MaxAge > 0 || rows() != before {
				t.Errorf("GET deleted a row or kept the cookie: %s, %+v", r.Body, c)
			}
			if r := srv.Client().Post(t, "/get-session", nil, cookie).Want(t, http.StatusOK); string(r.Body) != "null" || rows() != before-1 {
				t.Errorf("POST: %s, %d of %d rows", r.Body, rows(), before)
			}
		})
	})
	t.Run("refresh turned off", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.Session.DeferRefresh, c.Session.DisableRefresh, c.Session.AlwaysUpdate = true, true, true
		})
		if got := needs(t, currentSession(t, srv.SignedIn(t), "")); got != "false" {
			t.Error(got)
		}
	})
}

func updateSessionColumns(c *betterauth.Config) {
	c.Session.Table.Extra = []*db.Column{
		{Name: "theme", Kind: db.KindString, Default: func() any { return "light" }},
		{Name: "language", Kind: db.KindString, Nullable: true},
		{Name: "level", Kind: db.KindInt, Nullable: true},
		{Name: "internalNote", Kind: db.KindString, Nullable: true, ReadOnly: true},
		{Name: "risk", Kind: db.KindString, Nullable: true, Hidden: true},
	}
}

func TestUpdateSession(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		srv, _ := store.server(t, updateSessionColumns)
		browser := srv.SignedIn(t)
		before := currentSession(t, browser, "")
		if before.Session["theme"] != "light" {
			t.Errorf("default %v", before.Session)
		}
		r := browser.Post(t, "/update-session", map[string]any{"theme": "dark", "level": 3, "risk": "high", "token": "x", "unknown": 1}).Want(t, http.StatusOK)
		got := r.Decode[sessionReply](t).Session
		if got["theme"] != "dark" || got["level"] != 3.0 || got["token"] != before.token() || strings.Contains(string(r.Body), "risk") {
			t.Errorf("reply %s", r.Body)
		}
		if _, ok := r.Cookie(tokenCookie); !ok {
			t.Error("the cookies were not renewed")
		}
		after := currentSession(t, browser, "")
		if after.Session["theme"] != "dark" || after.Session["level"] != 3.0 || after.Session["expiresAt"] != before.Session["expiresAt"] {
			t.Errorf("session %v", after.Session)
		}
		stored, err := srv.Sessions.Get(t.Context(), before.token())
		if err != nil || stored.Session.Extra["risk"] != "high" {
			t.Errorf("stored %+v, %v", stored, err)
		}
		for name, tc := range map[string]struct {
			body          any
			code, message string
		}{
			"nothing":      {map[string]any{}, "", "No fields to update"},
			"core":         {map[string]any{"token": "x", "userId": "y", "expiresAt": "2030-01-01T00:00:00Z"}, "", "No fields to update"},
			"unknown":      {map[string]any{"unknown": 1}, "", "No fields to update"},
			"read-only":    {map[string]any{"internalNote": "x"}, "FIELD_NOT_ALLOWED", "internalNote is not allowed to be set"},
			"wrong type":   {map[string]any{"theme": 5}, "VALIDATION_ERROR", ""},
			"not nil":      {map[string]any{"theme": nil}, "MISSING_FIELD", "theme is required"},
			"not a record": {[]any{}, "VALIDATION_ERROR", "[body] Invalid input: expected record, received array"},
		} {
			r := browser.Post(t, "/update-session", tc.body).Want(t, http.StatusBadRequest)
			if r.Code() != tc.code || tc.message != "" && r.Message() != tc.message {
				t.Errorf("%s: %s", name, r.Body)
			}
		}
	})
}

// The application asks for sessions of its own requests.
func TestAuthSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := betterauthtest.New(t, shortSessions)
		browser := srv.SignedIn(t)
		cookies := browser.Header().Get("Cookie")
		request := func(cookies string) *http.Request {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/orders", nil)
			if cookies != "" {
				req.Header.Set("Cookie", cookies)
			}
			return req
		}
		serve := func(cookies string) (*httptest.ResponseRecorder, *betterauth.SessionUser) {
			var got *betterauth.SessionUser
			w := httptest.NewRecorder()
			srv.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got, _ = betterauth.SessionFrom(r.Context())
				w.WriteHeader(http.StatusTeapot)
			})).ServeHTTP(w, request(cookies))
			return w, got
		}
		if s, err := srv.Session(request("")); s != nil || err != nil {
			t.Errorf("signed out: %+v, %v", s, err)
		}
		if w, got := serve(""); w.Code != http.StatusUnauthorized || got != nil || w.Body.String() != `{"code":"UNAUTHORIZED","message":"Unauthorized"}` {
			t.Errorf("signed out: %d %s", w.Code, w.Body)
		}
		if _, ok := betterauth.SessionFrom(t.Context()); ok {
			t.Error("a session without the middleware")
		}

		time.Sleep(90 * time.Second)
		s, err := srv.Session(request(cookies))
		if err != nil || s.User.Email != betterauthtest.TestUser.Email || time.Until(s.Session.ExpiresAt) != 30*time.Second {
			t.Errorf("Session extended the session: %+v, %v", s, err)
		}
		w, got := serve(cookies)
		if w.Code != http.StatusTeapot || got == nil || time.Until(got.Session.ExpiresAt) != 2*time.Minute || !strings.HasPrefix(w.Header().Get("Set-Cookie"), tokenCookie+"=") {
			t.Errorf("RequireSession did not extend the session: %d %+v %v", w.Code, got, w.Header())
		}
		time.Sleep(3 * time.Minute)
		if s, err := srv.Session(request(cookies)); s != nil || err != nil {
			t.Errorf("expired: %+v, %v", s, err)
		}
		if w, _ := serve(cookies); w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("Set-Cookie"), "Max-Age=0") {
			t.Errorf("expired: %d %v", w.Code, w.Header())
		}
	})
}

// credentialPlugin accepts a session token in a header and a key that belongs to
// no stored session.
type credentialPlugin struct{ user *betterauth.User }

func (*credentialPlugin) ID() string { return "credentials" }

func (p *credentialPlugin) Register(reg *betterauth.Registry) error {
	auth := reg.Auth()
	reg.Before(betterauth.Always, func(ctx context.Context, r *betterauth.Request) error {
		if token := r.Header.Get("X-Session"); token != "" {
			r.SetRequestCookie(auth.NewCookie("session_token", 0).Name, token)
		}
		if key := r.Header.Get("X-Key"); key != "" {
			r.SetTransientSession(&betterauth.SessionUser{
				Session: betterauth.Session{ID: key, Token: key, UserID: p.user.ID, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)},
				User:    *p.user,
			})
		}
		return nil
	})
	return nil
}

func TestSessionFromOtherCredentials(t *testing.T) {
	t.Parallel()
	p := &credentialPlugin{}
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, p)
		c.Session.CookieCache.Enabled = true
	})
	p.user = sessionUser(t, srv, "key@test.com")
	token, _ := srv.Client().SignIn(t, betterauthtest.TestUser.Email, betterauthtest.TestUser.Password).Cookie(tokenCookie)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.Header.Set("X-Session", token.Value)
	if s, err := srv.Session(req); err != nil || s == nil || s.User.Email != betterauthtest.TestUser.Email {
		t.Errorf("header: %+v, %v", s, err)
	}
	if req.Header.Get("Cookie") != "" {
		t.Error("the request of the application was changed")
	}
	req.Header.Set("X-Key", "key-1")
	if s, err := srv.Session(req); err != nil || s == nil || s.User.Email != "key@test.com" {
		t.Errorf("key: %+v, %v", s, err)
	}

	// A session from a key lasts for the request only.
	r := srv.Client().Post(t, "/update-user", map[string]any{"name": "By Key"}, betterauthtest.WithHeader("X-Key", "key-1")).Want(t, http.StatusOK)
	if len(r.Cookies()) != 0 {
		t.Errorf("cookies %v", r.Cookies())
	}
}

func TestSessionRevokedDuringRefresh(t *testing.T) {
	t.Parallel()
	var srv *betterauthtest.Instance
	var revoke func()
	srv = betterauthtest.New(t, func(c *betterauth.Config) {
		c.Session.AlwaysUpdate = true
		c.DatabaseHooks.Session.BeforeUpdate = func(ctx context.Context, _ db.Patch) error {
			if revoke != nil {
				revoke()
			}
			return nil
		}
	})
	browser := srv.SignedIn(t)
	token := currentSession(t, browser, "").token()
	revoke = func() {
		if err := srv.Sessions.Delete(t.Context(), token); err != nil {
			t.Error(err)
		}
	}
	r := browser.Clone().Get(t, "/get-session").WantError(t, http.StatusUnauthorized, betterauth.ErrFailedToGetSession)
	if c, ok := r.Cookie(tokenCookie); !ok || c.MaxAge > 0 {
		t.Errorf("cookie %+v", c)
	}
	browser.Get(t, "/list-sessions").Want(t, http.StatusUnauthorized)
}

func TestSessionConcurrentRequests(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		srv, _ := store.server(t, func(c *betterauth.Config) { c.Session.AlwaysUpdate = true })
		acting := srv.SignedIn(t)
		for range 5 {
			browser := srv.SignedIn(t)
			token := currentSession(t, browser, "").token()
			var wg sync.WaitGroup
			for range 6 {
				wg.Go(func() {
					r := browser.Clone().Get(t, "/get-session")
					if r.Status != http.StatusOK && r.Status != http.StatusUnauthorized {
						t.Errorf("status %d: %s", r.Status, r.Body)
					}
				})
			}
			wg.Go(func() {
				acting.Clone().Post(t, "/revoke-session", map[string]any{"token": token}).Want(t, http.StatusOK)
			})
			wg.Wait()
			if !sessionGone(t, srv, token) {
				t.Fatal("a refresh revived the revoked session")
			}
		}
	})
}

// Resolving a session is on the path of every request of an application.
func TestSessionCost(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		cache bool
		want  int32
	}{"database": {false, 1}, "cookie cache": {true, 0}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var statements atomic.Int32
			srv := betterauthtest.New(t, func(c *betterauth.Config) {
				c.Session.CookieCache.Enabled = tc.cache
				c.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
					if op.Attributes[betterauth.AttrDBOperation] != nil {
						statements.Add(1)
					}
					return ctx, func(betterauth.Outcome) {}
				}
			})
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header = srv.SignedIn(t).Header()
			statements.Store(0)
			if s, err := srv.Session(req); s == nil || err != nil || statements.Load() != tc.want {
				t.Errorf("%+v, %v after %d statements, want %d", s, err, statements.Load(), tc.want)
			}
			req.Header.Set("Cookie", tokenCookie+"=forged.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
			statements.Store(0)
			if s, err := srv.Session(req); s != nil || err != nil || statements.Load() != 0 {
				t.Errorf("a forged cookie: %+v, %v after %d statements", s, err, statements.Load())
			}
		})
	}
}
