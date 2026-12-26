package betterauth_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func oauthStateInCookie(c *betterauth.Config) { c.Account.StoreStateInCookie = true }

func TestOAuthState(t *testing.T) {
	t.Parallel()
	const page = "http://localhost:3000/api/auth/error"
	storages := map[string]func(*betterauth.Config){"database": nil, "cookie": oauthStateInCookie}
	for storage, configure := range storages {
		t.Run(storage, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.New(t, configure)
			begin := func(t *testing.T) (*betterauthtest.Client, string) {
				browser := srv.Client()
				return browser, oauthApprove(t, srv, oauthBegin(t, browser, "/sign-in/social", "google", map[string]any{"errorCallbackURL": "/failed?source=oauth#retry"}))
			}
			const failed = "/failed?source=oauth&error=state_mismatch#retry"

			t.Run("missing", func(t *testing.T) {
				t.Parallel()
				browser, _ := begin(t)
				oauthWant(t, browser.Open(t, "/callback/google?code=x"), page+"?error=state_not_found")
				oauthWant(t, browser.Open(t, "/callback/google?code=x&state="), page+"?error=state_not_found")
			})
			t.Run("unknown", func(t *testing.T) {
				t.Parallel()
				oauthWant(t, srv.Client().Open(t, "/callback/google?code=x&state=unknown"), page+"?error=state_mismatch")
			})
			t.Run("other browser", func(t *testing.T) {
				t.Parallel()
				browser, callback := begin(t)
				want := failed
				if storage == "cookie" {
					want = page + "?error=state_mismatch" // Nothing tells where the flow wanted errors.
				}
				oauthWant(t, srv.Client().Open(t, callback), want)
				oauthWant(t, browser.Open(t, callback), "/done")
			})
			t.Run("other flow of the same browser", func(t *testing.T) {
				t.Parallel()
				browser, first := begin(t)
				oauthApprove(t, srv, oauthBegin(t, browser, "/sign-in/social", "google", map[string]any{"errorCallbackURL": "/failed?source=oauth#retry"}))
				oauthWant(t, browser.Open(t, first), failed)
			})
			t.Run("callback of another provider", func(t *testing.T) {
				t.Parallel()
				browser, callback := begin(t)
				other := strings.Replace(callback, "/callback/google", "/callback/github", 1)
				if other == callback {
					t.Fatal(callback)
				}
				oauthWant(t, browser.Open(t, other), failed)
				oauthWant(t, browser.Open(t, callback), "/done")
			})
			t.Run("works once", func(t *testing.T) {
				t.Parallel()
				browser, callback := begin(t)
				replay := browser.Clone()
				oauthWant(t, browser.Open(t, callback), "/done")
				oauthWant(t, browser.Open(t, callback), page+"?error=state_mismatch")
				if storage == "database" {
					oauthWant(t, replay.Open(t, callback), page+"?error=state_mismatch")
				}
			})
			t.Run("cookie", func(t *testing.T) {
				t.Parallel()
				r := srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google"}).Want(t, http.StatusOK)
				name, lifetime := "better-auth.state", 5*time.Minute
				if storage == "cookie" {
					name, lifetime = "better-auth.oauth_state", 10*time.Minute
				}
				if c, ok := r.Cookie(name); !ok || c.MaxAge != lifetime || !c.HTTPOnly || c.SameSite != http.SameSiteLaxMode {
					t.Errorf("cookie %+v", c)
				}
				browser, callback := begin(t)
				if c, ok := browser.Open(t, callback).Cookie(name); !ok || c.MaxAge >= 0 {
					t.Errorf("not deleted: %+v", c)
				}
			})
		})
	}

	t.Run("damaged cookie", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, oauthStateInCookie)
		browser := srv.Client()
		browser.SetCookie("better-auth.oauth_state", "garbage")
		oauthWant(t, browser.Open(t, "/callback/google?code=x&state=y"), page+"?error=state_invalid")
	})
	t.Run("damaged row", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		v := &betterauth.Verification{Identifier: "auth-state:damaged", Value: `{"callbackURL":1}`, ExpiresAt: time.Now().Add(time.Hour)}
		if err := srv.Verifications.Create(t.Context(), v); err != nil {
			t.Fatal(err)
		}
		oauthWant(t, srv.Client().Open(t, "/callback/google?code=x&state=damaged"), page+"?error=internal_server_error")
	})
	t.Run("state for another flow in the row", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		v := &betterauth.Verification{
			Identifier: "auth-state:mine", ExpiresAt: time.Now().Add(time.Hour),
			Value: `{"callbackURL":"/done","codeVerifier":"v","errorURL":"/failed","expiresAt":4102444800000,"oauthState":"other"}`,
		}
		if err := srv.Verifications.Create(t.Context(), v); err != nil {
			t.Fatal(err)
		}
		oauthWant(t, srv.Client().Open(t, "/callback/google?code=x&state=mine"), "/failed?error=state_mismatch")
	})
	t.Run("configured error page", func(t *testing.T) {
		t.Parallel()
		for configured, want := range map[string]string{
			"https://example.com/error?foo=bar":            "https://example.com/error?foo=bar&error=state_not_found",
			"https://example.com/error?source=oauth#retry": "https://example.com/error?source=oauth&error=state_not_found#retry",
		} {
			srv := betterauthtest.New(t, func(c *betterauth.Config) { c.OnError.URL = configured })
			oauthWant(t, srv.Client().Open(t, "/callback/google?code=x"), want)
			start := oauthBegin(t, srv.Client(), "/sign-in/social", "google", map[string]any{"errorCallbackURL": ""})
			oauthWant(t, srv.Client().Open(t, oauthApprove(t, srv, start)), strings.Replace(want, "state_not_found", "state_mismatch", 1))
		}
	})
	t.Run("cookie check turned off", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Account.DisableStateCookieCheck = true })
		start := oauthBegin(t, srv.Client(), "/sign-in/social", "google", nil)
		oauthWant(t, srv.Client().Open(t, oauthApprove(t, srv, start)), "/done")
	})
	t.Run("cannot be stored", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return errors.New("verification write failed") }
		})
		r := srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "callbackURL": "/callback"}).Want(t, http.StatusInternalServerError)
		if string(r.Body) != `{"message":"Unable to create verification"}` {
			t.Errorf("body %s", r.Body)
		}
	})
}

func TestOAuthStateExpires(t *testing.T) {
	t.Parallel()
	for storage, configure := range map[string]func(*betterauth.Config){"database": nil, "cookie": oauthStateInCookie} {
		t.Run(storage, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var stored []time.Time
				srv := betterauthtest.New(t, configure, func(c *betterauth.Config) {
					c.Account.DisableStateCookieCheck = true
					c.DatabaseHooks.Verification.AfterCreate = func(_ context.Context, v *betterauth.Verification) error {
						stored = append(stored, v.ExpiresAt)
						return nil
					}
				})
				browser := srv.Client()
				inTime := oauthApprove(t, srv, oauthBegin(t, browser, "/sign-in/social", "google", nil))
				late := browser.Clone()
				if storage == "database" && (len(stored) != 1 || !stored[0].Equal(time.Now().Add(10*time.Minute))) {
					t.Errorf("expires at %v", stored)
				}
				time.Sleep(9 * time.Minute)
				oauthWant(t, browser.Open(t, inTime), "/done")

				start := oauthBegin(t, late, "/sign-in/social", "google", nil)
				sealed := late.Cookie("better-auth.oauth_state")
				callback := oauthApprove(t, srv, start)
				time.Sleep(10*time.Minute + time.Second)
				if sealed != "" {
					late.SetCookie("better-auth.oauth_state", sealed) // A browser that ignores Max-Age.
				}
				oauthWant(t, late.Open(t, callback), "/failed?error=state_mismatch")
			})
		})
	}
}

// TestOAuthStateConcurrent sends one callback many times at once.
func TestOAuthStateConcurrent(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	browser := srv.Client()
	callback := oauthApprove(t, srv, oauthBegin(t, browser, "/sign-in/social", "google", nil))
	var wg sync.WaitGroup
	var worked atomic.Int32
	for range 8 {
		wg.Go(func() {
			if browser.Clone().Open(t, callback).Location() == "/done" {
				worked.Add(1)
			}
		})
	}
	wg.Wait()
	if n := worked.Load(); n != 1 {
		t.Errorf("the state worked %d times", n)
	}
	if n := len(srv.Network.Requests("oauth2.googleapis.com")); n != 1 {
		t.Errorf("%d codes were exchanged", n)
	}
}

func TestOAuthStateFormat(t *testing.T) {
	t.Parallel()
	st := &betterauth.OAuthState{
		CallbackURL: "/dashboard", NewUserURL: "/welcome", ErrorURL: "/failed", RequestSignUp: true,
		Link:  &betterauth.OAuthLink{UserID: "u1", Email: "a@example.com", SealedSession: "sealed"},
		State: "s", CodeVerifier: "v", Nonce: "n", ExpiresAt: time.UnixMilli(1798248336123).UTC(),
		Provider: "github", ServerData: map[string]any{"sso": "x"}, ClientData: map[string]any{"invite": "abc"},
	}
	const stored = `{"invite":"abc","callbackURL":"/dashboard","codeVerifier":"v","errorURL":"/failed","newUserURL":"/welcome",` +
		`"link":{"userId":"u1","email":"a@example.com","encryptedSessionToken":"sealed"},"serverContext":{"sso":"x","oauthProvider":"github"},` +
		`"expiresAt":1798248336123,"requestSignUp":true,"idTokenNonce":"n","oauthState":"s"}`
	members := func(text string) (m map[string]any) {
		if err := json.Unmarshal([]byte(text), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	text, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(members(string(text)), members(stored)) {
		t.Errorf("encoded %s", text)
	}
	var got betterauth.OAuthState
	if err := json.Unmarshal([]byte(stored), &got); err != nil || !reflect.DeepEqual(&got, st) {
		t.Errorf("decoded %+v, %v", got, err)
	}
	// A state of the TypeScript server does not name the provider.
	if err := json.Unmarshal([]byte(`{"callbackURL":"/","codeVerifier":"v","expiresAt":1,"serverContext":{"a":1},"oauthProvider":"x"}`), &got); err != nil || got.Provider != "" || got.ServerData["a"] != 1.0 {
		t.Errorf("decoded %+v, %v", got, err)
	}
	// Serial ids are numbers in some databases.
	if err := json.Unmarshal([]byte(`{"callbackURL":"/","codeVerifier":"v","expiresAt":1,"link":{"userId":42,"email":"e"}}`), &got); err != nil || got.Link.UserID != "42" {
		t.Errorf("decoded %+v, %v", got.Link, err)
	}
	st = &betterauth.OAuthState{CallbackURL: "/", ClientData: map[string]any{"callbackURL": "/evil", "serverContext": map[string]any{"admin": true}, "ok": 1.0}}
	if text, err = json.Marshal(st); err != nil {
		t.Fatal(err)
	}
	if m := members(string(text)); m["callbackURL"] != "/" || m["serverContext"] != nil || m["ok"] != 1.0 {
		t.Errorf("client data replaced a member: %s", text)
	}
}

func TestOAuthStateData(t *testing.T) {
	t.Parallel()
	var states betterauthtest.Recorder[betterauth.OAuthState]
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
			if r.Path == "/sign-in/social" {
				r.OAuth().AddData("tenant", "acme")
				r.OAuth().AddData("step", 2)
			}
			return nil
		}
		c.Hooks.After = func(ctx context.Context, r *betterauth.Request) error {
			if st := r.OAuth().State(); st != nil {
				return states.Record(ctx, *st)
			}
			return nil
		}
	})
	browser := srv.Client()
	start := oauthBegin(t, browser, "/sign-in/social", "google", map[string]any{"errorCallbackURL": nil, "additionalData": map[string]any{
		"invitedBy": "user-123", "codeVerifier": "mine", "callbackURL": "mine", "errorURL": "mine", "newUserURL": "mine",
		"link": map[string]any{"email": "e", "userId": "u"}, "requestSignUp": true, "expiresAt": 5, "serverContext": map[string]any{"spoofed": true},
	}})
	if st := states.Last(t); st.State != start.query(t).Get("state") || st.CallbackURL != "/done" {
		t.Errorf("state of the sign-in %+v", st)
	}
	oauthWant(t, browser.Open(t, oauthApprove(t, srv, start)), "/done")
	st := states.Last(t)
	if want := map[string]any{"invitedBy": "user-123"}; !reflect.DeepEqual(st.ClientData, want) {
		t.Errorf("client data %v", st.ClientData)
	}
	if want := map[string]any{"tenant": "acme", "step": 2.0}; !reflect.DeepEqual(st.ServerData, want) {
		t.Errorf("server data %v", st.ServerData)
	}
	if st.CallbackURL != "/done" || st.NewUserURL != "" || st.Link != nil || st.RequestSignUp || len(st.CodeVerifier) != 128 ||
		st.ErrorURL != "http://localhost:3000/api/auth/error" || time.Until(st.ExpiresAt) < 9*time.Minute || st.State != start.query(t).Get("state") {
		t.Errorf("state %+v", st)
	}
}

// oauthPortal is a plugin that uses the building blocks for flows of its own.
type oauthPortal struct{}

func (oauthPortal) ID() string { return "portal" }

func (oauthPortal) Register(reg *betterauth.Registry) error {
	opts := betterauth.OAuthStateOptions{Cookie: "relay_state", DisableCookieCheck: true}
	type finish struct {
		State string `json:"state"`
	}
	reg.Endpoint(
		betterauth.NewEndpoint(betterauth.Spec{Name: "portalStart", Methods: []string{"POST"}, Path: "/portal/start"},
			func(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (string, error) {
				st := &betterauth.OAuthState{CallbackURL: "/portal", ErrorURL: "/portal-error"}
				err := r.OAuth().Save(ctx, st, opts)
				return st.State, err
			}),
		betterauth.NewEndpoint(betterauth.Spec{Name: "portalFinish", Methods: []string{"POST"}, Path: "/portal/finish"},
			func(ctx context.Context, r *betterauth.Request, in *finish) (betterauth.None, error) {
				st, err := r.OAuth().Load(ctx, in.State, opts)
				if err != nil {
					return betterauth.None{}, r.OAuth().RedirectError("", err)
				}
				id := betterauth.NewExternalIdentity("portal", &oauth.Profile{Subject: "p1", Email: "Portal@Example.com", EmailVerified: true, Name: "Portal"}, nil)
				return betterauth.None{}, r.OAuth().Complete(ctx, st, betterauth.ExternalSignIn{Identity: id})
			}),
	)
	return nil
}

func TestOAuthStateOfPlugin(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, oauthPortal{}) })
	start := srv.Client().Post(t, "/portal/start", nil).Want(t, http.StatusOK)
	if c, ok := start.Cookie("better-auth.relay_state"); !ok || c.Value == "" {
		t.Errorf("cookies %v", start.Cookies())
	}
	state := string(start.Body)
	other := srv.Client() // The identity provider posts from another site.
	oauthWant(t, other.Post(t, "/portal/finish", map[string]any{"state": state}), "/portal")
	if u := oauthUser(t, other); u.Email != "portal@example.com" || u.Name != "Portal" {
		t.Errorf("user %+v", u)
	}
	oauthWant(t, other.Post(t, "/portal/finish", map[string]any{"state": state}), "http://localhost:3000/api/auth/error?error=state_mismatch")
}

func TestOAuthErrors(t *testing.T) {
	t.Parallel()
	err := error(&betterauth.OAuthError{Code: betterauth.OAuthNotLinked, Description: "why", Err: db.ErrNotFound})
	if !errors.Is(err, &betterauth.OAuthError{Code: betterauth.OAuthNotLinked}) || errors.Is(err, &betterauth.OAuthError{Code: betterauth.OAuthNoCode}) || !errors.Is(err, db.ErrNotFound) {
		t.Error("errors do not match by code and cause")
	}
	for code, want := range map[betterauth.OAuthCode]string{
		betterauth.OAuthNotLinked: "account not linked", betterauth.OAuthSignUpDisabled: "signup disabled", betterauth.OAuthEmailNotVerified: "email_not_verified",
	} {
		if got := (&betterauth.OAuthError{Code: code}).Text(); got != want {
			t.Errorf("%s: text %q, want %q", code, got, want)
		}
	}
}

// TestOAuthStateSealed checks what is stored about a session that asks for a
// link.
func TestOAuthStateSealed(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	browser := srv.SignIn(t)
	start := oauthBegin(t, browser, "/link-social", "google", nil)
	v, err := srv.Verifications.Get(t.Context(), "auth-state:"+start.query(t).Get("state"))
	if err != nil {
		t.Fatal(err)
	}
	var st betterauth.OAuthState
	if err := json.Unmarshal([]byte(v.Value), &st); err != nil {
		t.Fatal(err)
	}
	token, _, _ := strings.Cut(mustUnescape(t, browser.Cookie("better-auth.session_token")), ".")
	if token == "" || strings.Contains(v.Value, token) || st.Link == nil {
		t.Fatalf("state %s", v.Value)
	}
	if _, err := srv.Keys().Decrypt(st.Link.SealedSession); err == nil {
		t.Error("the session token is sealed with the general key")
	}
	if got, err := srv.Keys().Derive(secret.PurposeOAuthLinkSessionToken).Decrypt(st.Link.SealedSession); err != nil || got != token {
		t.Errorf("sealed %q, %v", got, err)
	}
}

func mustUnescape(t *testing.T, s string) string {
	t.Helper()
	v, err := url.QueryUnescape(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// TestOAuthLogs fails flows in several ways and looks for secrets in the log.
func TestOAuthLogs(t *testing.T) {
	t.Parallel()
	var log oauthLog
	srv := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) { c.ClientSecret = "client-secret-value" }), func(c *betterauth.Config) {
		c.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	srv.Google.ClientSecret = "client-secret-value"
	browser := srv.SignIn(t)
	user := oauthUser(t, browser)
	var secrets []string
	for _, status := range []int{http.StatusOK, http.StatusBadGateway} {
		srv.Google.Handle("/token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"access_token":"secret-access","id_token":"secret.id.token","refresh_token":"secret-refresh"}`))
		}))
		callback := oauthApprove(t, srv, oauthBegin(t, browser, "/sign-in/social", "google", nil))
		u, err := url.Parse(callback)
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, u.Query().Get("code"), u.Query().Get("state"))
		srv.Client().Open(t, callback)
		browser.Open(t, callback)
		acc := accountOf(t, srv, user.ID, "google", http.StatusText(status), expired("secret-refresh-sent"))
		browser.Post(t, "/get-access-token", byID(acc))
	}
	browser.Post(t, "/sign-in/social", map[string]any{"provider": "google", "idToken": map[string]any{"token": "secret.posted.token", "nonce": "secret-nonce"}}).Want(t, http.StatusUnauthorized)
	if !log.contains("invalid_code") || !log.contains("Invalid id token") || !log.contains("Failed to parse state") {
		t.Fatalf("the flows did not fail as expected: %s", log.buf.String())
	}
	for _, s := range append(secrets, "client-secret-value", "secret-access", "secret-refresh", "secret.id.token", "secret.posted.token", "secret-nonce") {
		if s == "" || log.contains(s) {
			t.Errorf("%q is in the log", s)
		}
	}
}
