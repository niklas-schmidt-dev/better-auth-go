package customsession_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/customsession"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/multisession"
)

// session is the type of an application.
type session struct {
	User struct {
		FirstName string `json:"firstName"`
		LastName  string `json:"lastName"`
	} `json:"user"`
	Message string                    `json:"message"`
	Session *betterauth.PublicSession `json:"session"`
}

func build(_ context.Context, s *betterauth.GetSessionResult) (session, error) {
	out := session{Message: "Hello, World!", Session: s.Session}
	out.User.FirstName, out.User.LastName, _ = strings.Cut(s.User.Name, " ")
	return out, nil
}

func newServer(t *testing.T, c customsession.Config[session], configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *customsession.Plugin[session]) {
	t.Helper()
	if c.Build == nil {
		c.Build = build
	}
	p := customsession.New(c)
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) { cfg.Plugins = append(cfg.Plugins, p) }}, configure...)...), p
}

func TestGet(t *testing.T) {
	t.Parallel()
	srv, p := newServer(t, customsession.Config[session]{})
	c := srv.SignIn(t)
	r := c.Get(t, "/get-session").Want(t, 200)
	if got := r.Decode[session](t); got.Message != "Hello, World!" || got.User.FirstName != "test" || got.User.LastName != "user" || got.Session.UserID == "" {
		t.Errorf("session %s", r.Body)
	}
	c.Get(t, "/get-session?disableRefresh=true&disableCookieCache=true").Want(t, 200)
	if r := srv.Client().Get(t, "/get-session").Want(t, 200); string(r.Body) != "null" {
		t.Errorf("signed out: %s", r.Body)
	}

	// The value keeps its type in Go.
	s, err := p.API.Get.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(c.Header()))
	if err != nil || s.User.FirstName != "test" {
		t.Errorf("Get = %+v, %v", s, err)
	}
	if s, err := p.API.Get.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(srv.Client().Header())); s != nil || err != nil {
		t.Errorf("signed out: %+v, %v", s, err)
	}
	// The regular session is still there for the application.
	if s, err := srv.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(c.Header())); err != nil || s.User.Email != betterauthtest.TestUser().Email {
		t.Errorf("API.GetSession = %+v, %v", s, err)
	}
}

func TestHandlers(t *testing.T) {
	t.Parallel()
	refuse := errors.New("no database")
	var fail error
	srv, p := newServer(t, customsession.Config[session]{Build: func(ctx context.Context, s *betterauth.GetSessionResult) (session, error) {
		if fail != nil {
			return session{}, fail
		}
		return build(ctx, s)
	}}, func(c *betterauth.Config) { c.OnError.Handle = func(context.Context, error) {} })
	c := srv.SignIn(t)
	request := func(c *betterauthtest.Client) *http.Request {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/me", nil)
		req.Header = c.Header()
		return req
	}
	handler := p.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if s, ok := p.SessionFrom(req.Context()); ok {
			fmt.Fprint(w, s.User.FirstName)
		}
	}))
	serve := func(c *betterauthtest.Client) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, request(c))
		return w
	}
	if w := serve(c); w.Code != 200 || w.Body.String() != "test" {
		t.Errorf("status %d, %s", w.Code, w.Body)
	}
	if w := serve(srv.Client()); w.Code != 401 {
		t.Errorf("signed out: status %d", w.Code)
	}
	if s, err := p.Session(request(c)); err != nil || s.User.LastName != "user" {
		t.Errorf("Session = %+v, %v", s, err)
	}
	if s, err := p.Session(request(srv.Client())); s != nil || err != nil {
		t.Errorf("signed out: %+v, %v", s, err)
	}
	if s, ok := p.SessionFrom(t.Context()); ok || s != nil {
		t.Errorf("From = %+v without RequireSession", s)
	}
	fail = refuse
	if w := serve(c); w.Code != 500 || w.Body.Len() != 0 {
		t.Errorf("status %d, %s", w.Code, w.Body)
	}
	c.Get(t, "/get-session").Want(t, 500)
	fail = betterauth.NewError("NO_ROLE", "Ask for a role").WithStatus(403)
	if w := serve(c); w.Code != 403 || !strings.Contains(w.Body.String(), "NO_ROLE") {
		t.Errorf("status %d, %s", w.Code, w.Body)
	}
	if r := c.Get(t, "/get-session").Want(t, 403); r.Code() != "NO_ROLE" {
		t.Errorf("reply %s", r.Body)
	}
}

func TestResponseHeader(t *testing.T) {
	t.Parallel()
	t.Run("not cacheable", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, customsession.Config[session]{Build: func(ctx context.Context, s *betterauth.GetSessionResult) (session, error) {
			r, _ := betterauth.RequestFrom(ctx)
			r.ResponseHeader().Set("Cache-Control", "public, max-age=3600")
			r.ResponseHeader().Set("X-From-Build", "yes")
			return build(ctx, s)
		}})
		r := srv.SignIn(t).Get(t, "/get-session").Want(t, 200)
		if got := r.Header.Get("Cache-Control"); got != "no-store" || r.Header.Get("X-From-Build") != "yes" {
			t.Errorf("headers %v", r.Header)
		}
	})
	t.Run("cookies", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, customsession.Config[session]{}, func(c *betterauth.Config) {
			c.Session.ExpiresIn, c.Session.UpdateAge = 24*time.Hour, -1
			c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, ExpiresIn: 5 * time.Minute}
			c.Advanced.Cookies.Secure = betterauth.On
			c.Advanced.Cookies.Customize = func(_ string, k *cookie.Cookie) { k.Partitioned, k.SameSite = true, http.SameSiteNoneMode }
		})
		c := srv.SignIn(t)
		const token, data = "__Secure-better-auth.session_token", "__Secure-better-auth.session_data"
		before := c.Cookie(token)
		r := c.Get(t, "/get-session?disableCookieCache=true").Want(t, 200)
		if len(r.Header["Set-Cookie"]) != len(r.Cookies()) || len(r.Cookies()) < 2 {
			t.Errorf("cookies share a header: %q", r.Header["Set-Cookie"])
		}
		for name, age := range map[string]time.Duration{token: 24 * time.Hour, data: 5 * time.Minute} {
			k, ok := r.Cookie(name)
			if !ok || k.MaxAge != age || !k.Partitioned || k.SameSite != http.SameSiteNoneMode {
				t.Errorf("cookie %+v, want a lifetime of %v", k, age)
			}
		}
		if after := c.Cookie(token); after != before || strings.Contains(after, "%25") {
			t.Errorf("token %q, before %q", after, before)
		}
	})
	t.Run("revoked session", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, customsession.Config[session]{})
		c := srv.SignIn(t)
		if _, err := srv.DB().Delete[betterauth.Session](t.Context(), db.Everything()); err != nil {
			t.Fatal(err)
		}
		r := c.Get(t, "/get-session").Want(t, 200)
		if k, ok := r.Cookie("better-auth.session_token"); string(r.Body) != "null" || !ok || k.Value != "" || k.MaxAge >= 0 {
			t.Errorf("body %s, cookie %+v", r.Body, k)
		}
	})
}

func TestStoreFailure(t *testing.T) {
	t.Parallel()
	srv, p := newServer(t, customsession.Config[session]{}, func(c *betterauth.Config) { c.OnError.Handle = func(context.Context, error) {} })
	c := srv.SignIn(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := p.API.Get.Call(ctx, betterauth.GetSessionInput{}, betterauth.WithHeader(c.Header()))
	if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Status != 500 || !errors.Is(err, betterauth.ErrFailedToGetSession) {
		t.Errorf("error %v", err)
	}
	c.Get(t, "/get-session", func(r *http.Request) { *r = *r.WithContext(ctx) }).WantError(t, 500, betterauth.ErrFailedToGetSession)
}

func TestDeviceSessions(t *testing.T) {
	t.Parallel()
	for _, on := range []bool{true, false} {
		list := multisession.New(multisession.Config{})
		srv, _ := newServer(t, customsession.Config[session]{DeviceSessions: on}, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, list) })
		c := srv.SignIn(t)
		c.SignUp(t, betterauthtest.Credentials{Name: "Ada Lovelace", Email: "ada@example.com", Password: "password-1234"})
		r := c.Get(t, "/multi-session/list-device-sessions").Want(t, 200)
		sessions := r.Decode[[]session](t)
		if len(sessions) != 2 || (sessions[1].Message != "") != on || (sessions[1].User.FirstName == "Ada") != on {
			t.Errorf("list %s", r.Body)
		}
		own, err := list.API.List.Call(t.Context(), betterauth.None{}, betterauth.WithHeader(c.Header()))
		if replaced, ok := errors.AsType[*betterauth.ReplacedError](err); on {
			if !ok || len(replaced.Result.([]session)) != 2 {
				t.Errorf("list from Go %+v, %v", own, err)
			}
		} else if err != nil || len(own) != 2 {
			t.Errorf("list from Go %+v, %v", own, err)
		}
	}
}

// A type may leave out what it does not need, and be a map.
func TestOtherTypes(t *testing.T) {
	t.Parallel()
	p := customsession.New(customsession.Config[map[string]string]{Build: func(context.Context, *betterauth.GetSessionResult) (map[string]string, error) {
		return map[string]string{"role": "guest"}, nil
	}})
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) })
	if r := srv.SignIn(t).Get(t, "/get-session").Want(t, 200); string(r.Body) != `{"role":"guest"}` {
		t.Errorf("session %s", r.Body)
	}
}

func TestHiddenColumns(t *testing.T) {
	t.Parallel()
	var got *betterauth.GetSessionResult
	srv, p := newServer(t, customsession.Config[session]{Build: func(ctx context.Context, s *betterauth.GetSessionResult) (session, error) {
		got = s
		return build(ctx, s)
	}}, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "note", Kind: db.KindString, Hidden: true, Nullable: true, Default: func() any { return "secret" }}}
	})
	c := srv.SignIn(t)
	c.Get(t, "/get-session").Want(t, 200)
	if _, ok := got.User.Extra["note"]; ok {
		t.Error("the endpoint passes a hidden column on")
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	req.Header = c.Header()
	if _, err := p.Session(req); err != nil {
		t.Fatal(err)
	}
	if _, ok := got.User.Extra["note"]; ok {
		t.Error("Session passes a hidden column on")
	}
}

func TestInvalidConfig(t *testing.T) {
	t.Parallel()
	_, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{customsession.New(customsession.Config[session]{})}})
	if err == nil {
		t.Error("a plugin without Build was accepted")
	}
}
