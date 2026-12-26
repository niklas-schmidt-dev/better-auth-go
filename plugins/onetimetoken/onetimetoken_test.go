package onetimetoken_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetimetoken"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

type object = map[string]any

func newServer(t *testing.T, c onetimetoken.Config, configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *onetimetoken.Plugin) {
	t.Helper()
	p := onetimetoken.New(c)
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) { cfg.Plugins = append(cfg.Plugins, p) }}, configure...)...), p
}

func generate(t *testing.T, c *betterauthtest.Client) string {
	t.Helper()
	token := c.Get(t, "/one-time-token/generate").Want(t, 200).Decode[onetimetoken.GenerateResult](t).Token
	if token == "" {
		t.Fatal("no token")
	}
	return token
}

func verify(t *testing.T, c *betterauthtest.Client, token string) *betterauthtest.Reply {
	t.Helper()
	return c.Post(t, "/one-time-token/verify", object{"token": token})
}

func refused(t *testing.T, r *betterauthtest.Reply, message string) {
	t.Helper()
	if r.Want(t, 400).Message() != message {
		t.Errorf("message %q, want %q", r.Message(), message)
	}
}

func TestToken(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, onetimetoken.Config{})
	c := srv.SignedIn(t)
	token := generate(t, c)
	if len(token) != 32 {
		t.Errorf("token %q", token)
	}
	other := srv.Client()
	res := verify(t, other, token).Want(t, 200).Decode[betterauth.GetSessionResult](t)
	if res.User.Email != betterauthtest.TestUser.Email || other.Cookie("better-auth.session_token") != c.Cookie("better-auth.session_token") {
		t.Errorf("result %+v", res)
	}
	if other.Get(t, "/get-session").Decode[*betterauth.GetSessionResult](t) == nil {
		t.Error("the other browser is not signed in")
	}
	refused(t, verify(t, srv.Client(), token), "Invalid token")
	refused(t, verify(t, srv.Client(), "unknown"), "Invalid token")
	srv.Client().Get(t, "/one-time-token/generate").Want(t, 401)

	orphan := generate(t, c)
	c.Post(t, "/sign-out", object{}).Want(t, 200)
	refused(t, verify(t, srv.Client(), orphan), "Session not found")
}

func TestExpiry(t *testing.T) {
	t.Parallel()
	t.Run("token", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv, _ := newServer(t, onetimetoken.Config{})
			c := srv.SignedIn(t)
			fresh, late := generate(t, c), generate(t, c)
			time.Sleep(3*time.Minute - time.Second)
			verify(t, srv.Client(), fresh).Want(t, 200)
			time.Sleep(2 * time.Second)
			refused(t, verify(t, srv.Client(), late), "Invalid token")
		})
	})
	t.Run("session", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv, _ := newServer(t, onetimetoken.Config{ExpiresIn: 10 * time.Minute}, func(c *betterauth.Config) {
				c.Session.ExpiresIn, c.Session.AlwaysUpdate = time.Minute, true
			})
			token := generate(t, srv.SignedIn(t))
			time.Sleep(2 * time.Minute)
			other := srv.Client()
			refused(t, verify(t, other, token), "Session expired")
			if s := other.Get(t, "/get-session").Decode[*betterauth.GetSessionResult](t); s != nil || len(other.CookieNames()) != 0 {
				t.Errorf("session %+v, cookies %v", s, other.CookieNames())
			}
		})
	})
}

func TestConcurrentVerify(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"database":  nil,
		"secondary": func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() },
		"both": func(c *betterauth.Config) {
			c.SecondaryStorage = db.NewMemoryKV()
			c.Verification.StoreInDatabase = true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, _ := newServer(t, onetimetoken.Config{}, configure)
			c := srv.SignedIn(t)
			for range 5 {
				token := generate(t, c)
				var accepted atomic.Int32
				var wg sync.WaitGroup
				for range 10 {
					wg.Go(func() {
						if r := verify(t, srv.Client(), token); r.Status == 200 {
							accepted.Add(1)
						} else {
							refused(t, r, "Invalid token")
						}
					})
				}
				wg.Wait()
				if n := accepted.Load(); n != 1 {
					t.Errorf("the token was accepted %d times", n)
				}
			}
		})
	}
}

func TestStorage(t *testing.T) {
	t.Parallel()
	fixed := func(context.Context, *betterauth.SessionUser) (string, error) { return "123456", nil }
	for _, tt := range []struct {
		name, stored string
		storage      onetimetoken.Storage
	}{
		{"plain", "123456", onetimetoken.Storage{}},
		{"hashed", secret.HashBase64URL("123456"), onetimetoken.Storage{Hashed: true}},
		{"custom", "123456hashed", onetimetoken.Storage{Hash: func(_ context.Context, s string) (string, error) { return s + "hashed", nil }}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := newServer(t, onetimetoken.Config{NewToken: fixed, Storage: tt.storage})
			if token := generate(t, srv.SignedIn(t)); token != "123456" {
				t.Errorf("token %q", token)
			}
			if _, err := srv.Verifications.Get(t.Context(), "one-time-token:"+tt.stored); err != nil {
				t.Errorf("not stored as %q: %v", tt.stored, err)
			}
			if res := verify(t, srv.Client(), "123456").Want(t, 200).Decode[betterauth.GetSessionResult](t); res.User.Email == "" {
				t.Errorf("result %+v", res)
			}
		})
	}
}

func TestServerOnly(t *testing.T) {
	t.Parallel()
	srv, p := newServer(t, onetimetoken.Config{ServerOnly: true})
	c := srv.SignedIn(t)
	refused(t, c.Get(t, "/one-time-token/generate"), "Client requests are disabled")
	srv.Client().Get(t, "/one-time-token/generate").Want(t, 401)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost:3000/share", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = c.Header()
	for name, opt := range map[string]betterauth.CallOption{"header": betterauth.WithHeader(c.Header()), "request": betterauth.WithRequest(req)} {
		res, err := p.Generate.Call(t.Context(), betterauth.None{}, opt)
		if err != nil || res.Token == "" {
			t.Errorf("%s: %+v, %v", name, res, err)
			continue
		}
		verify(t, srv.Client(), res.Token).Want(t, 200)
	}
}

func TestNoSessionCookie(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, onetimetoken.Config{NoSessionCookie: true})
	r := verify(t, srv.Client(), generate(t, srv.SignedIn(t))).Want(t, 200)
	if len(r.Cookies()) != 0 || r.Decode[betterauth.GetSessionResult](t).Session.Token == "" {
		t.Errorf("cookies %v, body %s", r.Cookies(), r.Body)
	}
}

func TestHeader(t *testing.T) {
	t.Parallel()
	person := betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password-1234"}
	t.Run("on", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, onetimetoken.Config{Header: true})
		for name, r := range map[string]*betterauthtest.Reply{
			"sign up": srv.Client().SignUp(t, person),
			"sign in": srv.Client().SignIn(t, person.Email, person.Password),
		} {
			token := r.Header.Get("set-ott")
			if len(token) != 32 || !strings.Contains(r.Header.Get("Access-Control-Expose-Headers"), "set-ott") {
				t.Errorf("%s: headers %v", name, r.Header)
			}
			verify(t, srv.Client(), token).Want(t, 200)
		}
		if h := srv.SignedIn(t).Get(t, "/get-session").Header.Get("set-ott"); h != "" {
			t.Errorf("a request without a new session got %q", h)
		}
	})
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, onetimetoken.Config{})
		if h := srv.Client().SignUp(t, person).Header.Get("set-ott"); h != "" {
			t.Errorf("header %q", h)
		}
	})
	t.Run("refused by a hook", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, onetimetoken.Config{Header: true}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return betterauth.ErrCancelWrite }
		})
		c := srv.Client()
		r := c.SignIn(t, betterauthtest.TestUser.Email, betterauthtest.TestUser.Password)
		if r.Header.Get("set-ott") != "" || c.Cookie("better-auth.session_token") == "" {
			t.Error("the sign-in has to succeed without a token")
		}
		c.Get(t, "/one-time-token/generate").WantError(t, 500, betterauth.ErrFailedToCreateVerification)
	})
}

// An application may answer without a token of its own.
func TestEmptyToken(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, onetimetoken.Config{NewToken: func(context.Context, *betterauth.SessionUser) (string, error) { return "", nil }})
	if r := srv.SignedIn(t).Get(t, "/one-time-token/generate").Want(t, 200); string(r.Body) != `{"token":""}` {
		t.Errorf("reply %s", r.Body)
	}
}

func TestInvalidConfig(t *testing.T) {
	t.Parallel()
	hash := func(context.Context, string) (string, error) { return "", errors.New("unused") }
	for _, c := range []onetimetoken.Config{{ExpiresIn: -1}, {Storage: onetimetoken.Storage{Hashed: true, Hash: hash}}} {
		if _, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{onetimetoken.New(c)}}); err == nil {
			t.Errorf("%+v was accepted", c)
		}
	}
}
