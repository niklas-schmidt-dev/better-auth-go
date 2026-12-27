package multisession_test

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/multisession"
)

type object = map[string]any

var (
	ada   = betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password-1234"}
	bob   = betterauthtest.Credentials{Name: "Bob", Email: "bob@example.com", Password: "password-1234"}
	carol = betterauthtest.Credentials{Name: "Carol", Email: "carol@example.com", Password: "password-1234"}
)

func newServer(t *testing.T, c multisession.Config, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) {
		cfg.Plugins = append(cfg.Plugins, multisession.New(c))
	}}, configure...)...)
}

// signUp adds a user to the browser and returns the token of the session.
func signUp(t *testing.T, c *betterauthtest.Client, u betterauthtest.Credentials) string {
	t.Helper()
	return token(t, c.SignUp(t, u))
}

func token(t *testing.T, r *betterauthtest.Reply) string {
	t.Helper()
	k, _ := r.Cookie("better-auth.session_token")
	bare, _, _ := strings.Cut(k.Value, ".")
	if bare == "" {
		t.Fatalf("no session: %s", r.Body)
	}
	return bare
}

func cookieOf(token string) string {
	return "better-auth.session_token_multi-" + strings.ToLower(token)
}

func list(t *testing.T, c *betterauthtest.Client) []string {
	t.Helper()
	tokens := []string{}
	for _, s := range c.Get(t, "/multi-session/list-device-sessions").Want(t, 200).Decode[[]betterauth.GetSessionResult](t) {
		tokens = append(tokens, s.Session.Token)
	}
	return tokens
}

func active(t *testing.T, c *betterauthtest.Client) string {
	t.Helper()
	s := c.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.GetSessionResult](t)
	if s == nil {
		return ""
	}
	return s.Session.Token
}

func same(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func TestSwitch(t *testing.T) {
	t.Parallel()
	srv := newServer(t, multisession.Config{MaxSessions: 2})
	c := srv.Client()
	if got := list(t, c); len(got) != 0 {
		t.Errorf("sessions of a new browser: %v", got)
	}
	r := c.SignUp(t, ada)
	first := token(t, r)
	if k, ok := r.Cookie(cookieOf(first)); !ok || !strings.HasPrefix(k.Value, first+".") || k.MaxAge != 7*24*time.Hour || !k.HTTPOnly {
		t.Errorf("cookie %+v", k)
	}
	second := signUp(t, c, bob)
	if active(t, c) != second || !same(list(t, c), []string{first, second}) {
		t.Errorf("active %q, sessions %v", active(t, c), list(t, c))
	}

	set := func(token string) *betterauthtest.Reply {
		return c.Post(t, "/multi-session/set-active", object{"sessionToken": token})
	}
	if s := set(first).Want(t, 200).Decode[betterauth.GetSessionResult](t); s.User.Email != ada.Email || active(t, c) != first {
		t.Errorf("switched to %+v", s)
	}
	set("unknown").WantError(t, 401, multisession.ErrInvalidSessionToken)
	c.SetCookie("better-auth.session_token", "")
	if set(second).Want(t, 200); active(t, c) != second {
		t.Error("the session cookie is needed to switch")
	}

	// One more than allowed is active, but cannot be switched back to.
	third := signUp(t, c, carol)
	if active(t, c) != third || !same(list(t, c), []string{first, second}) || c.Cookie(cookieOf(third)) != "" {
		t.Errorf("active %q, sessions %v", active(t, c), list(t, c))
	}
	set(third).WantError(t, 401, multisession.ErrInvalidSessionToken)
}

func TestSignInAgain(t *testing.T) {
	t.Parallel()
	srv := newServer(t, multisession.Config{})
	c := srv.Client()
	first := signUp(t, c, ada)
	other := signUp(t, c, bob)
	r := c.SignIn(t, ada.Email, ada.Password)
	second := token(t, r)
	if k, _ := r.Cookie(cookieOf(first)); k.MaxAge >= 0 || k.Value != "" {
		t.Errorf("the old cookie is not deleted: %+v", k)
	}
	if !same(list(t, c), []string{other, second}) {
		t.Errorf("sessions %v", list(t, c))
	}
	if _, err := srv.Sessions.Get(t.Context(), first); err == nil {
		t.Error("the old session goes on")
	}
	// A new cookie of the active session is no sign-in.
	before := c.CookieNames()
	c.Post(t, "/update-user", object{"name": "Countess"}).Want(t, 200)
	if after := c.CookieNames(); !slices.Equal(before, after) {
		t.Errorf("cookies %v, before %v", after, before)
	}
}

// A session that has expired is replaced as well. The cookie of a temporary one
// outlives it.
func TestSignInAfterExpiry(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"database": func(*betterauth.Config) {},
		"cached": func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase = db.NewMemoryKV(), true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := newServer(t, multisession.Config{}, configure)
				c := srv.Client()
				signUp(t, c, ada)
				first := token(t, c.Post(t, "/sign-in/email", object{"email": ada.Email, "password": ada.Password, "rememberMe": false}))
				time.Sleep(25 * time.Hour)
				second := token(t, c.SignIn(t, ada.Email, ada.Password))
				if c.Cookie(cookieOf(first)) != "" || c.Cookie(cookieOf(second)) == "" {
					t.Errorf("cookies %v", c.CookieNames())
				}
				if _, err := srv.Sessions.Get(t.Context(), first); !errors.Is(err, db.ErrNotFound) {
					t.Errorf("the expired session is left: %v", err)
				}
			})
		})
	}
}

// The new session may have a cookie under another name already, here with the
// prefix the server had before.
func TestOwnSessionUnderAnotherName(t *testing.T) {
	t.Parallel()
	srv := newServer(t, multisession.Config{})
	c := srv.Client()
	first := signUp(t, c, ada)
	c.SetCookie("old.session_token_multi-x", c.Cookie(cookieOf(first)))
	c.SetCookie(cookieOf(first), "")
	r := c.Post(t, "/update-user", object{"name": "Countess"}).Want(t, 200) // renews the session cookie
	if k, ok := r.Cookie("old.session_token_multi-x"); !ok || k.MaxAge >= 0 {
		t.Errorf("the cookie with the other name is not deleted: %+v", k)
	}
	if c.Cookie(cookieOf(first)) == "" || active(t, c) != first || !same(list(t, c), []string{first}) {
		t.Errorf("active %q, cookies %v", active(t, c), c.CookieNames())
	}
}

// send makes a request with a Cookie header as it is.
func send(srv *betterauthtest.Instance, method, path, cookies, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, betterauthtest.BaseURL+"/api/auth"+path, strings.NewReader(body))
	req.Header.Set("Cookie", cookies)
	req.Header.Set("Origin", betterauthtest.BaseURL)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	return w
}

// TestCookiesOfOneName covers a header with several cookies of one name. The first
// one counts, as for every signed cookie.
func TestCookiesOfOneName(t *testing.T) {
	t.Parallel()
	srv := newServer(t, multisession.Config{})
	c := srv.Client()
	first := signUp(t, c, ada)
	value := c.Cookie(cookieOf(first))
	for cookies, want := range map[string]bool{
		"x_multi-1=" + value + "; x_multi-1=y.z":            true,
		"x_multi-1=y.z; x_multi-1=" + value:                 false,
		"x_multi-1=y.z; x_multi-2=" + value + "; a; =; b=c": true,
		`x_multi-1="` + value + `"`:                         true,
	} {
		w := send(srv, "GET", "/multi-session/list-device-sessions", cookies, "")
		if w.Code != 200 || strings.Contains(w.Body.String(), first) != want {
			t.Errorf("%s: status %d, %s", cookies, w.Code, w.Body)
		}
	}
}

// TestManyCookies makes sure that a request takes time in proportion to its size.
// For sixteen times the cookies, a search of the header for each of them would take
// more than a hundred times as long. Tests next to this one disturb the measurement,
// so it is repeated if it is not clear.
func TestManyCookies(t *testing.T) {
	const small, factor, limit, patience = 500, 16, 50, 5 * time.Second
	srv := newServer(t, multisession.Config{})
	c := srv.Client()
	first := signUp(t, c, ada)
	session, value := "better-auth.session_token="+c.Cookie("better-auth.session_token"), c.Cookie(cookieOf(first))
	for _, tt := range []struct{ name, method, path, value, body string }{
		{"without a signature", "GET", "/multi-session/list-device-sessions", "abcdefghijklmnopqrst.AAAA", ""},
		{"with one", "GET", "/multi-session/list-device-sessions", value, ""},
		{"new session", "POST", "/update-user", value, `{"name":"Ada"}`},
		{"sign-out", "POST", "/sign-out", value, "{}"},
	} {
		took := func(n int) time.Duration {
			var b strings.Builder
			b.WriteString(session)
			for i := range n {
				fmt.Fprintf(&b, "; a%d_multi-x=%s", i, tt.value)
			}
			fastest := time.Duration(math.MaxInt64)
			for range 3 {
				start := time.Now()
				if w := send(srv, tt.method, tt.path, b.String(), tt.body); w.Code != 200 {
					t.Fatalf("%s: status %d", tt.name, w.Code)
				}
				fastest = min(fastest, time.Since(start))
			}
			return fastest
		}
		for start := time.Now(); ; {
			a, b := took(small), took(small*factor)
			if b <= a*limit {
				t.Logf("%s: %v and %v", tt.name, a, b)
				break
			}
			if time.Since(start) > patience {
				t.Fatalf("%s: %v for %d cookies and %v for %d", tt.name, a, small, b, small*factor)
			}
		}
	}
}

// TestLookups counts the queries for sessions when a user signs in again.
func TestLookups(t *testing.T) {
	t.Parallel()
	var queries atomic.Int32
	srv := newServer(t, multisession.Config{MaxSessions: -1}, func(c *betterauth.Config) {
		c.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
			if op.Attribute(betterauth.AttrDBCollection) == "session" && strings.HasPrefix(fmt.Sprint(op.Attribute(betterauth.AttrDBOperation)), "find") {
				queries.Add(1)
			}
			return ctx, nil
		}
	})
	again := func(browser *betterauthtest.Client) (string, int32) {
		before := queries.Load()
		return token(t, browser.SignIn(t, ada.Email, ada.Password)), queries.Load() - before
	}
	signUp(t, srv.Client(), ada)
	_, without := again(srv.Client())
	c := srv.Client()
	first, others := token(t, c.SignIn(t, ada.Email, ada.Password)), []string{signUp(t, c, bob), signUp(t, c, carol)}
	c.SetCookie("x_multi-copy", c.Cookie(cookieOf(first)))
	second, with := again(c)
	if with != without+1 {
		t.Errorf("%d queries, and %d without other sessions", with, without)
	}
	if !same(list(t, c), append(others, second)) || c.Cookie("x_multi-copy") != "" {
		t.Errorf("cookies %v", c.CookieNames())
	}
}

func TestRevoke(t *testing.T) {
	t.Parallel()
	srv := newServer(t, multisession.Config{})
	c := srv.Client()
	first, second := signUp(t, c, ada), signUp(t, c, bob)
	revoke := func(token string) *betterauthtest.Reply {
		return c.Post(t, "/multi-session/revoke", object{"sessionToken": token})
	}
	stranger := srv.Client()
	foreign := signUp(t, stranger, carol)
	revoke(foreign).WantError(t, 401, multisession.ErrInvalidSessionToken)

	if r := revoke(second).Want(t, 200); string(r.Body) != `{"status":true}` || active(t, c) != first {
		t.Errorf("reply %s, active %q", r.Body, active(t, c))
	}
	third := token(t, c.SignIn(t, bob.Email, bob.Password))
	revoke(first).Want(t, 200)
	if active(t, c) != third || !same(list(t, c), []string{third}) {
		t.Errorf("active %q, sessions %v", active(t, c), list(t, c))
	}
	revoke(third).Want(t, 200)
	if active(t, c) != "" || len(c.CookieNames()) != 0 {
		t.Errorf("cookies %v", c.CookieNames())
	}
	revoke(third).Want(t, 401)
	if active(t, stranger) != foreign {
		t.Error("another browser was signed out")
	}
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	srv := newServer(t, multisession.Config{})
	c, victim := srv.Client(), srv.Client()
	mine := []string{signUp(t, c, ada), signUp(t, c, bob)}
	other := signUp(t, victim, carol)
	c.SetCookie(cookieOf(other), other+".fake-signature")
	before := c.Clone()
	c.Post(t, "/sign-out", object{}).Want(t, 200)
	if got := c.CookieNames(); !slices.Equal(got, []string{cookieOf(other)}) {
		t.Errorf("cookies left %v", got)
	}
	if got := list(t, before); len(got) != 0 {
		t.Errorf("sessions left %v", got)
	}
	for _, token := range mine {
		if _, err := srv.Sessions.Get(t.Context(), token); err == nil {
			t.Error("a session goes on")
		}
	}
	if active(t, victim) != other {
		t.Error("a forged cookie signed another user out")
	}
}

// The signature covers the value of a cookie and not its name. A valid cookie
// under the name of another session must only reach its own session.
func TestSwappedCookie(t *testing.T) {
	t.Parallel()
	srv := newServer(t, multisession.Config{})
	caller, other := srv.Client(), srv.Client()
	callerToken, otherToken := signUp(t, caller, ada), signUp(t, other, bob)
	caller.SetCookie(cookieOf(otherToken), caller.Cookie(cookieOf(callerToken)))
	if s := caller.Post(t, "/multi-session/set-active", object{"sessionToken": otherToken}).Want(t, 200).Decode[betterauth.GetSessionResult](t); s.User.Email != ada.Email {
		t.Errorf("switched to %s", s.User.Email)
	}
	caller.Post(t, "/multi-session/revoke", object{"sessionToken": otherToken}).Want(t, 200)
	if active(t, other) != otherToken {
		t.Error("the session of another user was revoked")
	}
}

func TestExpiredSession(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := newServer(t, multisession.Config{}, func(c *betterauth.Config) {
			c.Session.ExpiresIn = time.Hour
			c.Session.DisableRefresh = true
		})
		c := srv.Client()
		first := signUp(t, c, ada)
		value := c.Cookie(cookieOf(first))
		time.Sleep(30 * time.Minute)
		second := signUp(t, c, bob)
		time.Sleep(40 * time.Minute)
		c.SetCookie(cookieOf(first), value)
		if got := list(t, c); !same(got, []string{second}) {
			t.Errorf("sessions %v", got)
		}
		c.Post(t, "/multi-session/set-active", object{"sessionToken": first}).WantError(t, 401, multisession.ErrInvalidSessionToken)
		if c.Cookie(cookieOf(first)) != "" {
			t.Error("the cookie of the expired session is left")
		}
	})
}

// If secondary storage has lost sessions the database still knows them.
func TestLostCache(t *testing.T) {
	t.Parallel()
	start := func(t *testing.T) (*betterauthtest.Instance, *betterauthtest.Client, []string, func(tokens ...string)) {
		kv := db.NewMemoryKV()
		srv := newServer(t, multisession.Config{}, func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase = kv, true
		})
		c := srv.Client()
		tokens := []string{signUp(t, c, ada), signUp(t, c, bob)}
		return srv, c, tokens, func(lost ...string) {
			for _, token := range lost {
				if err := kv.Delete(context.Background(), token); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	t.Run("list", func(t *testing.T) {
		t.Parallel()
		_, c, tokens, lose := start(t)
		lose(tokens...)
		if got := list(t, c); !same(got, tokens) {
			t.Errorf("sessions %v, want %v", got, tokens)
		}
	})
	t.Run("revoke", func(t *testing.T) {
		t.Parallel()
		srv, c, tokens, lose := start(t)
		lose(tokens...)
		c.Post(t, "/multi-session/revoke", object{"sessionToken": tokens[1]}).Want(t, 200)
		if _, err := srv.Sessions.Get(t.Context(), tokens[1]); err == nil {
			t.Error("the revoked session goes on")
		}
		if got := active(t, c); got != tokens[0] {
			t.Errorf("active %q", got)
		}
	})
	t.Run("next session", func(t *testing.T) {
		t.Parallel()
		_, c, tokens, lose := start(t)
		third := signUp(t, c, carol)
		lose(tokens[0])
		// The jar sends cookies sorted by age, so the first one is tokens[0].
		c.Post(t, "/multi-session/revoke", object{"sessionToken": third}).Want(t, 200)
		if got := active(t, c); got != tokens[0] {
			t.Errorf("active %q, want %q", got, tokens[0])
		}
	})
}

func TestNoLimit(t *testing.T) {
	t.Parallel()
	c := newServer(t, multisession.Config{MaxSessions: -1}).Client()
	var tokens []string
	for _, name := range strings.Split("abcdefg", "") {
		tokens = append(tokens, signUp(t, c, betterauthtest.Credentials{Name: name, Email: name + "@example.com", Password: "password-1234"}))
	}
	if got := list(t, c); !same(got, tokens) {
		t.Errorf("%d sessions, want %d", len(got), len(tokens))
	}
}
