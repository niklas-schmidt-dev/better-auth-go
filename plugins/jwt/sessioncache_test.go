package jwt_test

import (
	"context"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
)

const cacheCookie = "better-auth.session_data"

func startCached(t *testing.T, c jwt.Config, maxAge time.Duration) (*jwt.Plugin, *betterauthtest.Instance) {
	t.Helper()
	c.SignSessionCache = true
	return start(t, c, func(cfg *betterauth.Config) {
		cfg.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: betterauth.CacheJWT, ExpiresIn: maxAge}
	})
}

func signedByKMS(context.Context, jwt.SignRequest) (string, error) { return "signed.by.kms", nil }

func current(t *testing.T, c *betterauthtest.Client) *betterauth.SessionUser {
	t.Helper()
	return c.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.SessionUser](t)
}

// A cached session only counts together with the token it belongs to.
func TestSessionCacheOfAnotherSession(t *testing.T) {
	t.Parallel()
	_, srv := startCached(t, jwt.Config{}, 0)
	first, second := srv.SignIn(t), srv.SignIn(t)
	want := current(t, second).Session.Token
	mixed := second.Clone()
	mixed.SetCookie(cacheCookie, first.Cookie(cacheCookie))
	if got := current(t, mixed).Session.Token; got != want || got == current(t, first).Session.Token {
		t.Errorf("session %s, want %s", got, want)
	}
}

// Tokens signed with the server secret come from the time before the setting, or
// from somebody who only knows the secret.
func TestSessionCacheSignedWithSecret(t *testing.T) {
	t.Parallel()
	_, srv := startCached(t, jwt.Config{}, 0)
	browser := srv.SignIn(t)
	token, err := jose.DecodeUnverified[map[string]any](browser.Cookie(cacheCookie))
	if err != nil {
		t.Fatal(err)
	}
	forged := maps.Clone(token.Claims)
	user := maps.Clone(forged["user"].(map[string]any))
	user["name"] = "Forged"
	forged["user"] = user
	for name, h := range map[string]jose.Header{"plain": {}, "same header": token.Header} {
		signed, err := jose.Sign(jose.SecretKey(srv.Keys()), h, forged)
		if err != nil {
			t.Fatal(err)
		}
		c := browser.Clone()
		c.SetCookie(cacheCookie, signed)
		r := c.Get(t, "/get-session").Want(t, 200)
		if got := r.Decode[betterauth.SessionUser](t); got.User.Name != betterauthtest.TestUser().Name {
			t.Errorf("%s: user %+v", name, got.User)
		}
		if replaced, _ := r.Cookie(cacheCookie); replaced.Value == signed || header(t, replaced.Value).Type != betterauth.SessionCacheTokenType {
			t.Errorf("%s: the cookie was not replaced", name)
		}
	}
}

func TestSessionCacheAcrossRotation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, srv := startCached(t, jwt.Config{Keys: jwt.Keys{RotationInterval: 10 * time.Minute, GracePeriod: time.Hour}}, 30*time.Minute)
		browser := srv.SignIn(t)
		old := browser.Cookie(cacheCookie)
		// Only the cookie can answer now.
		if _, err := srv.DB().Delete[betterauth.Session](t.Context(), db.Ne("id", "")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(11 * time.Minute)
		if next := sign(t, p, jwt.KeySelector{}); header(t, next).KeyID == header(t, old).KeyID {
			t.Fatal("the key was not rotated")
		}
		if current(t, browser) == nil {
			t.Error("a cached session of the previous key was refused")
		}
		verify(t, srv, "/jwks", old)
		time.Sleep(20 * time.Minute)
		if s := current(t, browser); s != nil {
			t.Errorf("an expired copy was used: %+v", s)
		}
	})
}

func TestSessionCacheConfiguration(t *testing.T) {
	t.Parallel()
	remote := only(jose.EdDSA)
	remote.RemoteURL = "https://keys.example.com/jwks"
	for name, test := range map[string]struct {
		config    jwt.Config
		maxAge    time.Duration
		err, warn string
	}{
		"signer": {config: jwt.Config{Keys: remote, Signer: signedByKMS}, err: "does not work with a Signer"},
		"cookie that outlives the key": {
			config: jwt.Config{Keys: jwt.Keys{GracePeriod: time.Minute}}, maxAge: time.Hour, warn: "longer than Keys.GracePeriod",
		},
		"defaults": {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var logs logBuffer
			c := test.config
			c.SignSessionCache = true
			a, err := betterauth.New(t.Context(), betterauth.Config{
				BaseURL: origin, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{jwt.New(c)}, Logger: slog.New(slog.NewTextHandler(&logs, nil)),
				Session: betterauth.SessionConfig{CookieCache: betterauth.CookieCacheConfig{Enabled: true, Strategy: betterauth.CacheJWT, ExpiresIn: test.maxAge}},
			})
			if a != nil {
				defer a.Close(t.Context())
			}
			if test.err == "" && err != nil || test.err != "" && (err == nil || !strings.Contains(err.Error(), test.err)) {
				t.Errorf("error %v, want %q", err, test.err)
			}
			if out := logs.take(); strings.Contains(out, "GracePeriod") != (test.warn != "") || !strings.Contains(out, test.warn) {
				t.Errorf("log %q", out)
			}
		})
	}
}
