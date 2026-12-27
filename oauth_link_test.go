package betterauth_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func trustGoogle(c *betterauth.Config) { c.Account.Linking.TrustedProviders = []string{"google"} }

// TestImplicitLinking signs in with an address that belongs to a user.
func TestImplicitLinking(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		configure         func(*betterauth.Config)
		localVerified     bool
		providerVerified  bool
		linked            bool
		verifiedAfterward bool
	}{
		"both verified":                 {nil, true, true, true, true},
		"provider does not vouch":       {nil, true, false, false, true},
		"local address not proven":      {nil, false, true, false, false},
		"trusted, provider unverified":  {trustGoogle, true, false, true, true},
		"trusted, local not proven":     {trustGoogle, false, true, false, false},
		"trusted, nothing proven":       {trustGoogle, false, false, false, false},
		"linking disabled":              {func(c *betterauth.Config) { trustGoogle(c); c.Account.Linking.Disabled = true }, true, true, false, true},
		"implicit linking disabled":     {func(c *betterauth.Config) { trustGoogle(c); c.Account.Linking.DisableImplicit = true }, true, true, false, true},
		"unverified local address okay": {func(c *betterauth.Config) { c.Account.Linking.AllowUnverifiedLocalEmail = true }, false, true, true, true},
		"trusted per request": {func(c *betterauth.Config) {
			c.Account.Linking.TrustedProvidersFunc = func(ctx context.Context) ([]string, error) {
				if r, ok := betterauth.RequestFrom(ctx); !ok || r.HTTP == nil {
					return nil, errors.New("no request")
				}
				return []string{"google"}, nil
			}
		}, true, false, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.New(t, tt.configure)
			_, local := oauthLocalUser(t, srv, "local@example.com", tt.localVerified)
			// Addresses are compared without regard to case.
			srv.Google.SetUser(googleUser("g1", "Local@Example.COM", map[string]any{"email_verified": tt.providerVerified}))
			browser := srv.Client()
			want := "/failed?error=account_not_linked"
			if tt.linked {
				want = "/done"
			}
			r := oauthWant(t, oauthSignIn(t, srv, browser, "google", map[string]any{"newUserCallbackURL": "/welcome"}), want)
			if oauthSignedIn(r) != tt.linked || len(oauthAccounts(t, srv, local.ID, "google")) == 1 != tt.linked {
				t.Errorf("cookies %v, accounts %+v", r.Cookies(), oauthAccounts(t, srv, local.ID, "google"))
			}
			if tt.linked && oauthUser(t, browser).ID != local.ID {
				t.Error("signed in as somebody else")
			}
			if u := oauthStoredUser(t, srv, "local@example.com"); u.EmailVerified != tt.verifiedAfterward || u.Name != "Local User" {
				t.Errorf("user %+v", u)
			}

			token, err := srv.Google.IDToken(nil)
			if err != nil {
				t.Fatal(err)
			}
			r = srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "idToken": map[string]any{"token": token}})
			if tt.linked {
				r.Want(t, http.StatusOK)
			} else if r.Want(t, http.StatusUnauthorized); r.Code() != "OAUTH_LINK_ERROR" || r.Message() != "account not linked" {
				t.Errorf("id token: %s", r.Body)
			}
		})
	}
	t.Run("new users are not affected", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Account.Linking.Disabled, c.Account.Linking.DisableImplicit = true, true })
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
	})
	t.Run("later verification by the provider", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		srv.Google.SetUser(googleUser("g1", "later@example.com", map[string]any{"email_verified": false}))
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		if oauthStoredUser(t, srv, "later@example.com").EmailVerified {
			t.Error("verified too early")
		}
		srv.Google.SetUser(googleUser("g1", "another@example.com", nil))
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		if oauthStoredUser(t, srv, "later@example.com").EmailVerified {
			t.Error("verified by another address")
		}
		srv.Google.SetUser(googleUser("g1", "later@example.com", nil))
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		if !oauthStoredUser(t, srv, "later@example.com").EmailVerified {
			t.Error("not verified")
		}
	})
}

// oauthLog is a logger whose output a test can read.
type oauthLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *oauthLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *oauthLog) contains(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.buf.String(), s)
}

func TestSignInStoreFailures(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	fail := func(err error) func(context.Context, *betterauth.Account) error {
		return func(_ context.Context, a *betterauth.Account) error {
			if a.ProviderID == "google" {
				return err
			}
			return nil
		}
	}
	for name, tt := range map[string]struct {
		configure func(*betterauth.Config)
		existing  bool // there is a user to link to
		want      string
		logged    bool
	}{
		"link fails":      {func(c *betterauth.Config) { c.DatabaseHooks.Account.BeforeCreate = fail(boom) }, true, "/failed?error=unable_to_link_account", true},
		"link canceled":   {func(c *betterauth.Config) { c.DatabaseHooks.Account.BeforeCreate = fail(betterauth.ErrCancelWrite) }, true, "/failed?error=unable_to_link_account", false},
		"first account":   {func(c *betterauth.Config) { c.DatabaseHooks.Account.BeforeCreate = fail(boom) }, false, "/failed?error=unable_to_create_user", true},
		"required column": {func(c *betterauth.Config) { c.Account.Table.Extra = []*db.Column{{Name: "plan", Kind: db.KindString}} }, false, "/failed?error=unable_to_create_user", true},
		"user canceled": {func(c *betterauth.Config) {
			c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error { return cancelNewUser(u) }
		}, false, "/failed?error=unable_to_create_user", false},
		"refused by a hook": {func(c *betterauth.Config) {
			c.DatabaseHooks.Account.BeforeCreate = fail(&betterauth.Error{Status: 403, Code: "SEATS", Message: "No seats left"})
		}, false, "/failed?error=SEATS&error_description=No+seats+left", false},
		"session canceled": {func(c *betterauth.Config) {
			c.DatabaseHooks.Session.BeforeCreate = func(ctx context.Context, _ *betterauth.Session) error {
				if r, ok := betterauth.RequestFrom(ctx); ok && r.Path == "/callback/{id}" {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		}, false, "/failed?error=unable_to_create_session", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log oauthLog
			opts := betterauthtest.Options{DisableTestUser: true}
			srv := opts.New(t, tt.configure, func(c *betterauth.Config) { c.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
			if tt.existing {
				if err := srv.Users.Create(t.Context(), &betterauth.User{Name: "Local", Email: "google-user@example.com", EmailVerified: true}, betterauth.ProvisioningSource{Method: "test"}); err != nil {
					t.Fatal(err)
				}
			}
			r := oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), tt.want)
			if oauthSignedIn(r) {
				t.Error("signed in")
			}
			if u := oauthStoredUser(t, srv, "google-user@example.com"); (u != nil) != (tt.existing || name == "session canceled") {
				t.Errorf("user %+v", u)
			}
			if log.contains("level=ERROR") != tt.logged {
				t.Errorf("log: %s", log.buf.String())
			}
		})
	}
	t.Run("update canceled", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Account.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.Account]) error { return betterauth.ErrCancelWrite }
		})
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/failed?error=unable_to_update_account")
	})
}

func cancelNewUser(u *betterauth.User) error {
	if u.Email == "google-user@example.com" {
		return betterauth.ErrCancelWrite
	}
	return nil
}

// TestAccountOnTwoServers has two servers that store the same external account at
// the same time: the other one does everything between the lookup and the insert.
func TestAccountOnTwoServers(t *testing.T) {
	t.Parallel()
	const email = "both@example.com"
	idToken := func(t *testing.T, srv *betterauthtest.Instance) map[string]any {
		token, err := srv.Google.IDToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}
	}
	for name, act := range map[string]func(t *testing.T, google, srv *betterauthtest.Instance, browser *betterauthtest.Client){
		"sign-in": func(t *testing.T, google, srv *betterauthtest.Instance, _ *betterauthtest.Client) {
			browser := srv.Client()
			oauthWant(t, browser.Open(t, oauthApprove(t, google, oauthBegin(t, browser, "/sign-in/social", "google", nil))), "/done")
		},
		"link": func(t *testing.T, google, srv *betterauthtest.Instance, browser *betterauthtest.Client) {
			oauthWant(t, browser.Open(t, oauthApprove(t, google, oauthBegin(t, browser, "/link-social", "google", nil))), "/done")
		},
		"link with an ID token": func(t *testing.T, google, srv *betterauthtest.Instance, browser *betterauthtest.Client) {
			browser.Post(t, "/link-social", idToken(t, google)).Want(t, http.StatusOK)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var meanwhile func()
			shared := oauthSharedDB(t)
			share := func(c *betterauth.Config) { c.Database = shared }
			one := betterauthtest.New(t, share, func(c *betterauth.Config) {
				c.DatabaseHooks.Account.BeforeCreate = func(_ context.Context, acc *betterauth.Account) error {
					if f := meanwhile; f != nil && acc.ProviderID == "google" {
						meanwhile = nil
						f()
					}
					return nil
				}
			})
			two := betterauthtest.Options{DisableTestUser: true}.New(t, share, func(c *betterauth.Config) { c.HTTPClient = one.Network.Client() })
			browser, u := oauthLocalUser(t, one, email, true)
			one.Google.SetUser(googleUser("g", email, nil))
			other := two.Client()
			other.Post(t, "/sign-in/email", map[string]any{"email": email, "password": "password123"}).Want(t, http.StatusOK)
			ran := false
			meanwhile = func() { ran = true; act(t, one, two, other) }
			act(t, one, one, browser)
			if acc := oauthAccounts(t, one, u.ID, "google"); len(acc) != 1 || !ran {
				t.Errorf("accounts %+v", acc)
			}
			oauthWant(t, oauthSignIn(t, one, one.Client(), "google", nil), "/done")
		})
	}
}

// TestAccountMoved changes the identity of a stored account, which is what
// happens when a provider replaces its ids. The old identity can come back.
func TestAccountMoved(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	srv.Google.SetUser(googleUser("old", "first@example.com", nil))
	first := srv.Client()
	oauthWant(t, oauthSignIn(t, srv, first, "google", nil), "/done")
	acc := oauthAccounts(t, srv, oauthUser(t, first).ID, "google")
	if len(acc) != 1 {
		t.Fatalf("accounts %+v", acc)
	}
	if _, err := srv.Accounts.Update(t.Context(), acc[0].ID, db.Patch{"accountId": "new"}); err != nil {
		t.Fatal(err)
	}
	srv.Google.SetUser(googleUser("old", "second@example.com", nil))
	second := srv.Client()
	oauthWant(t, oauthSignIn(t, srv, second, "google", nil), "/done")
	if a, b := oauthUser(t, first), oauthUser(t, second); a.ID == b.ID {
		t.Error("both are the same user")
	}
}

// TestAccountIdentity has accounts whose owner is not clear.
func TestAccountIdentity(t *testing.T) {
	t.Parallel()
	idToken := func(t *testing.T, srv *betterauthtest.Instance) map[string]any {
		token, err := srv.Google.IDToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}
	}
	t.Run("orphaned", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.Options{Database: "memory"}.New(t)
		_, local := oauthLocalUser(t, srv, "orphaned@example.com", true)
		srv.Google.SetUser(googleUser("orphan", local.Email, nil))
		orphan := &betterauth.Account{ProviderID: "google", AccountID: "orphan", UserID: "missing-account-owner"}
		if err := srv.Accounts.Create(t.Context(), orphan); err != nil {
			t.Fatal(err)
		}
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/failed?error=unable_to_link_account")
		if acc := oauthAccounts(t, srv, local.ID, "google"); len(acc) != 0 {
			t.Errorf("accounts %+v", acc)
		}
	})
	t.Run("ambiguous", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		for _, email := range []string{"first@example.com", "second@example.com"} {
			_, u := oauthLocalUser(t, srv, email, true)
			if err := srv.Accounts.Create(t.Context(), &betterauth.Account{ProviderID: "google", AccountID: "shared", UserID: u.ID}); err != nil {
				t.Fatal(err)
			}
		}
		srv.Google.SetUser(googleUser("shared", "second@example.com", nil))
		r := srv.Client().Post(t, "/sign-in/social", idToken(t, srv))
		oauthWant(t, r, "http://localhost:3000/api/auth/error?error=internal_server_error")
		if oauthSignedIn(r) {
			t.Error("signed in")
		}
	})
	t.Run("same subject at another provider", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		srv.Google.SetUser(googleUser("583231", "a@example.com", nil))
		first := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, first, "google", nil), "/done")
		second, u := oauthLocalUser(t, srv, "github-user@example.com", false)
		oauthWant(t, oauthLink(t, srv, second, "github", nil), "/done")
		if acc := oauthAccounts(t, srv, u.ID, "github"); len(acc) != 1 || acc[0].AccountID != "583231" {
			t.Errorf("accounts %+v", acc)
		}
		if acc := oauthAccounts(t, srv, oauthUser(t, first).ID, "google"); len(acc) != 1 {
			t.Errorf("accounts of the other user %+v", acc)
		}
	})
}

func TestLinkSocial(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		configure func(*betterauth.Config)
		google    map[string]any
		code      string // of the redirect
		apiCode   string // for an ID token
	}{
		"same address":                {nil, googleUser("g", "TEST@test.com", nil), "", ""},
		"other address":               {nil, googleUser("g", "other@example.com", nil), "email_does_not_match", "LINKING_DIFFERENT_EMAILS_NOT_ALLOWED"},
		"other address allowed":       {func(c *betterauth.Config) { c.Account.Linking.AllowDifferentEmails = true }, googleUser("g", "other@example.com", nil), "", ""},
		"provider does not vouch":     {nil, googleUser("g", "test@test.com", map[string]any{"email_verified": false}), "unable_to_link_account", "LINKING_NOT_ALLOWED"},
		"trusted":                     {trustGoogle, googleUser("g", "test@test.com", map[string]any{"email_verified": false}), "", ""},
		"disabled":                    {func(c *betterauth.Config) { trustGoogle(c); c.Account.Linking.Disabled = true }, googleUser("g", "test@test.com", nil), "unable_to_link_account", "LINKING_NOT_ALLOWED"},
		"only implicit link disabled": {func(c *betterauth.Config) { c.Account.Linking.DisableImplicit = true }, googleUser("g", "test@test.com", nil), "", ""},
		"cannot be stored": {func(c *betterauth.Config) {
			c.DatabaseHooks.Account.BeforeCreate = func(_ context.Context, a *betterauth.Account) error {
				if a.ProviderID == "google" {
					return errors.New("boom")
				}
				return nil
			}
		}, googleUser("g", "test@test.com", nil), "status 500", "LINKING_FAILED"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, direct := range []bool{false, true} {
				srv := betterauthtest.New(t, tt.configure)
				srv.Google.SetUser(tt.google)
				browser := srv.SignIn(t)
				if direct {
					token, err := srv.Google.IDToken(nil)
					if err != nil {
						t.Fatal(err)
					}
					r := browser.Post(t, "/link-social", map[string]any{"provider": "google", "idToken": map[string]any{"token": token, "refreshToken": "native-refresh"}})
					if tt.apiCode == "" && string(r.Want(t, http.StatusOK).Body) != `{"url":"","status":true,"redirect":false}` || r.Code() != tt.apiCode {
						t.Errorf("reply %s", r.Body)
					}
				} else if r := oauthLink(t, srv, browser, "google", nil); tt.code == "status 500" {
					r.Want(t, http.StatusInternalServerError)
				} else if tt.code != "" {
					oauthWant(t, r, "/failed?error="+tt.code)
				} else if oauthWant(t, r, "/done"); oauthSignedIn(r) {
					t.Error("linking replaced the session")
				}
				acc := oauthAccounts(t, srv, oauthUser(t, browser).ID, "google")
				if linked := tt.apiCode == ""; (len(acc) == 1) != linked || linked && (acc[0].AccountID != "g" || acc[0].RefreshToken == nil) {
					t.Errorf("direct %t: accounts %+v", direct, acc)
				}
			}
		})
	}

	t.Run("taken by somebody else", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Account.Linking.AllowDifferentEmails = true })
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		browser := srv.SignIn(t)
		oauthWant(t, oauthLink(t, srv, browser, "google", nil), "/failed?error=account_already_linked_to_different_user")
		token, err := srv.Google.IDToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		browser.Post(t, "/link-social", map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}).
			WantError(t, http.StatusConflict, betterauth.ErrSocialAccountAlreadyLinked)
		if acc := oauthAccounts(t, srv, oauthUser(t, browser).ID, "google"); len(acc) != 0 {
			t.Errorf("accounts %+v", acc)
		}
	})
	t.Run("several accounts of one provider", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Account.Linking.AllowDifferentEmails = true })
		browser := srv.SignIn(t)
		for _, sub := range []string{"one", "two", "one"} {
			srv.Google.SetUser(googleUser(sub, sub+"@example.com", nil))
			oauthWant(t, oauthLink(t, srv, browser, "google", nil), "/done")
		}
		if acc := oauthAccounts(t, srv, oauthUser(t, browser).ID, "google"); len(acc) != 2 {
			t.Errorf("accounts %+v", acc)
		}
	})
	t.Run("providers with one identity", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			for _, id := range []string{"corp-web", "corp-mobile"} {
				c.Social = append(c.Social, &oauthStub{id: id, profile: oauth.Profile{Subject: "same", Email: "test@test.com", EmailVerified: true}})
			}
		})
		browser := srv.SignIn(t)
		for _, id := range []string{"corp-web", "corp-mobile"} {
			browser.Post(t, "/link-social", map[string]any{"provider": id, "idToken": map[string]any{"token": "x"}}).Want(t, http.StatusOK)
			if acc := oauthAccounts(t, srv, oauthUser(t, browser).ID, id); len(acc) != 1 || acc[0].AccountID != "same" {
				t.Errorf("%s: accounts %+v", id, acc)
			}
		}
	})
	t.Run("scopes add up", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		browser := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, browser, "google", map[string]any{"scopes": []string{"drive"}}), "/done")
		id := oauthUser(t, browser).ID
		// A later sign-in with fewer scopes takes nothing away.
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		if acc := oauthAccounts(t, srv, id, "google"); oauthText(acc[0].Scope) != "email,profile,openid,drive" {
			t.Errorf("scope after sign-in %s", oauthText(acc[0].Scope))
		}
		srv.Google.EditTokens = func(res map[string]any) { res["scope"] = "calendar openid" }
		start := oauthBegin(t, browser, "/link-social", "google", map[string]any{"scopes": []string{"calendar"}, "loginHint": "user@example.com", "additionalParams": map[string]any{"prompt": "consent"}})
		if q := start.query(t); !strings.Contains(q.Get("scope"), "calendar") || q.Get("prompt") != "consent" || q.Get("login_hint") != "user@example.com" {
			t.Errorf("parameters %v", q)
		}
		oauthWant(t, browser.Open(t, oauthApprove(t, srv, start)), "/done")
		if acc := oauthAccounts(t, srv, id, "google"); oauthText(acc[0].Scope) != "email,profile,openid,drive,calendar" {
			t.Errorf("scope after linking %s", oauthText(acc[0].Scope))
		}
	})
	t.Run("without a session", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		srv.Client().Post(t, "/link-social", map[string]any{"provider": "google"}).Want(t, http.StatusUnauthorized)
		srv.SignIn(t).Post(t, "/link-social", map[string]any{"provider": "unknown"}).WantError(t, http.StatusNotFound, betterauth.ErrProviderNotFound)
	})
}

// TestLinkSession links while the session that asked for it changes.
func TestLinkSession(t *testing.T) {
	t.Parallel()
	different := func(c *betterauth.Config) { c.Account.Linking.AllowDifferentEmails = true }

	t.Run("ends during the redirect", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, different)
		browser := srv.SignIn(t)
		user := oauthUser(t, browser)
		callback := oauthApprove(t, srv, oauthBegin(t, browser, "/link-social", "google", nil))
		if err := srv.Sessions.DeleteByUser(t.Context(), user.ID); err != nil {
			t.Fatal(err)
		}
		oauthWant(t, browser.Open(t, callback), "/failed?error=unable_to_link_account")
		if acc := oauthAccounts(t, srv, user.ID, "google"); len(acc) != 0 {
			t.Errorf("accounts %+v", acc)
		}
	})
	t.Run("is not in the state", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, different)
		browser := srv.SignIn(t)
		start := oauthBegin(t, browser, "/link-social", "google", nil)
		id := "auth-state:" + start.query(t).Get("state")
		v, err := srv.Verifications.Get(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		st := &betterauth.OAuthState{}
		if err := st.UnmarshalJSON([]byte(v.Value)); err != nil {
			t.Fatal(err)
		}
		st.Link.SealedSession = ""
		value, err := st.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.Verifications.Update(t.Context(), id, db.Patch{"value": string(value)}); err != nil {
			t.Fatal(err)
		}
		oauthWant(t, browser.Open(t, oauthApprove(t, srv, start)), "/failed?error=unable_to_link_account")
	})
	t.Run("only in cookies", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { different(c); c.Database = nil })
		browser := srv.SignIn(t)
		// There is no session that could have ended, so its token stays out of the state.
		oauthWant(t, browser.Open(t, oauthApprove(t, srv, oauthBegin(t, browser, "/link-social", "google", nil))), "/done")
	})
	t.Run("secret rotates during the redirect", func(t *testing.T) {
		t.Parallel()
		old, current := secret.Version{Number: 1, Value: "old-link-secret-at-least-32-characters"}, secret.Version{Number: 2, Value: "new-link-secret-at-least-32-characters"}
		shared := oauthSharedDB(t)
		with := func(versions ...secret.Version) func(*betterauth.Config) {
			return func(c *betterauth.Config) {
				different(c)
				c.Secrets, c.Database = versions, shared
				// The signature of the cookie does not survive a rotation.
				c.Account.DisableStateCookieCheck = true
			}
		}
		before := betterauthtest.New(t, with(old))
		browser := before.SignIn(t)
		user := oauthUser(t, browser)
		start := oauthBegin(t, browser, "/link-social", "google", nil)
		v, err := before.Verifications.Get(t.Context(), "auth-state:"+start.query(t).Get("state"))
		if err != nil || !strings.Contains(v.Value, `"encryptedSessionToken":"$ba$1$`) {
			t.Fatalf("state %+v, %v", v, err)
		}
		after := betterauthtest.Options{DisableTestUser: true, DisableMigration: true}.New(t, with(current, old))
		oauthWant(t, after.Client().Open(t, oauthApprove(t, after, start)), "/done")
		if acc := oauthAccounts(t, after, user.ID, "google"); len(acc) != 1 {
			t.Errorf("accounts %+v", acc)
		}
	})
	t.Run("lives on in the cache only", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, different, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
		token, err := srv.Google.IDToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		direct := map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}
		browser := srv.SignIn(t)
		user := oauthUser(t, browser)
		alive := browser.Clone()
		alive.Post(t, "/link-social", direct).Want(t, http.StatusOK)
		if err := srv.Sessions.DeleteByUser(t.Context(), user.ID); err != nil {
			t.Fatal(err)
		}
		if browser.Cookie("better-auth.session_data") == "" {
			t.Fatal("no cached session")
		}
		browser.Clone().Post(t, "/link-social", map[string]any{"provider": "google"}).Want(t, http.StatusUnauthorized)
		browser.Clone().Post(t, "/link-social", direct).Want(t, http.StatusUnauthorized)
	})
}

// oauthColumns are additional columns that a provider may or may not fill.
func oauthColumns() []*db.Column {
	lower := func(v any) (any, error) {
		if s, ok := v.(string); ok {
			return strings.ToLower(s), nil
		}
		return v, nil
	}
	return []*db.Column{
		{Name: "providerSub", Kind: db.KindString, Nullable: true},
		{Name: "code", Kind: db.KindString, Nullable: true, Encode: lower, Validate: func(v any) (any, error) {
			if s, _ := v.(string); len(s) < 3 {
				return nil, errors.New("the code is too short")
			}
			return v, nil
		}},
		{Name: "level", Kind: db.KindString, Nullable: true, ReadOnly: true},
		{Name: "role", Kind: db.KindString, Nullable: true, ReadOnly: true, Default: func() any { return "member" }, DefaultConst: true},
	}
}

func TestProfileOfUser(t *testing.T) {
	t.Parallel()
	mapped := func(edit func(*social.GoogleConfig)) func(*betterauth.Config) {
		return func(c *betterauth.Config) {
			oauthGoogle(func(g *social.GoogleConfig) {
				g.MapProfile = func(_ context.Context, p *oauth.Profile) error {
					p.Extra["providerSub"], p.Extra["code"], p.Extra["level"], p.Extra["role"] = p.Subject, p.Raw["sub"], "elevated", "admin"
					return nil
				}
				if edit != nil {
					edit(g)
				}
			})(c)
			c.User.Table.Extra = oauthColumns()
			c.Session.CookieCache.Enabled = true
		}
	}
	onLink := func(c *betterauth.Config) { c.Account.Linking.UpdateUserInfo = true }
	check := func(t *testing.T, u *betterauth.User, name string, extra map[string]any) {
		t.Helper()
		if u.Name != name || !reflect.DeepEqual(map[string]any(u.Extra), extra) {
			t.Errorf("user %+v", u)
		}
	}

	t.Run("first sign-in", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, mapped(nil))
		srv.Google.SetUser(googleUser("SUB", "a@example.com", nil))
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		check(t, oauthStoredUser(t, srv, "a@example.com"), "Google User", map[string]any{"providerSub": "SUB", "code": "sub", "level": nil, "role": "member"})

		srv.Google.SetUser(googleUser("x", "b@example.com", nil))
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/failed?error=VALIDATION_ERROR&error_description=the+code+is+too+short")
	})
	t.Run("implicit link", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, mapped(nil), onLink)
		oauthLocalUser(t, srv, "a@example.com", true)
		srv.Google.SetUser(googleUser("SUB", "a@example.com", nil))
		browser := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		// The cached session has the new name too.
		if u := oauthUser(t, browser); u.Name != "Google User" || oauthText(u.Image) != "https://example.com/google.jpg" {
			t.Errorf("user of the session %+v", u)
		}
		check(t, oauthStoredUser(t, srv, "a@example.com"), "Google User", map[string]any{"providerSub": "SUB", "code": "sub", "level": nil, "role": "member"})

		// A profile that does not pass the rules does not stop the link.
		_, other := oauthLocalUser(t, srv, "b@example.com", true)
		srv.Google.SetUser(googleUser("x", "b@example.com", nil))
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		check(t, oauthStoredUser(t, srv, "b@example.com"), "Local User", map[string]any{"providerSub": nil, "code": nil, "level": nil, "role": "member"})
		if len(oauthAccounts(t, srv, other.ID, "google")) != 1 {
			t.Error("not linked")
		}
	})
	t.Run("explicit link", func(t *testing.T) {
		t.Parallel()
		for _, direct := range []bool{false, true} {
			for _, update := range []bool{false, true} {
				srv := betterauthtest.New(t, func(c *betterauth.Config) {
					c.Account.Linking.UpdateUserInfo, c.Account.Linking.AllowDifferentEmails = update, true
				})
				browser := srv.SignIn(t)
				if direct {
					token, err := srv.Google.IDToken(nil)
					if err != nil {
						t.Fatal(err)
					}
					browser.Post(t, "/link-social", map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}).Want(t, http.StatusOK)
				} else {
					oauthWant(t, oauthLink(t, srv, browser, "google", nil), "/done")
				}
				want := "test user"
				if update {
					want = "Google User"
				}
				if u := oauthStoredUser(t, srv, betterauthtest.TestUser().Email); u.Name != want || (u.Image != nil) != update {
					t.Errorf("direct %t, update %t: user %+v", direct, update, u)
				}
			}
		}
	})
	t.Run("every sign-in", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, mapped(func(g *social.GoogleConfig) { g.UpdateUserInfo = true }))
		oauthLocalUser(t, srv, "a@example.com", true)
		srv.Google.SetUser(googleUser("SUB", "a@example.com", nil))
		browser := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		if u := oauthUser(t, browser); u.Name != "Google User" {
			t.Errorf("user of the session %+v", u)
		}
		check(t, oauthStoredUser(t, srv, "a@example.com"), "Google User", map[string]any{"providerSub": "SUB", "code": "sub", "level": nil, "role": "member"})
		// The address moves along with the identity, and so does its proof.
		srv.Google.SetUser(googleUser("SUB", "New@Example.com", map[string]any{"name": "Renamed", "email_verified": false}))
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		if u := oauthStoredUser(t, srv, "new@example.com"); u == nil || u.Name != "Renamed" || u.EmailVerified {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("update canceled", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, oauthGoogle(func(g *social.GoogleConfig) { g.UpdateUserInfo = true }), func(c *betterauth.Config) {
			c.DatabaseHooks.User.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.User]) error { return betterauth.ErrCancelWrite }
		})
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		srv.Google.SetUser(googleUser("google-1234567890", "google-user@example.com", map[string]any{"name": "Changed"}))
		browser := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		if u := oauthUser(t, browser); u.Name != "Google User" {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("required column", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) { c.User.Table.Extra = []*db.Column{{Name: "plan", Kind: db.KindString}} })
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/failed?error=MISSING_FIELD&error_description=plan+is+required")
	})
}

func TestProviderRequiresVerifiedEmail(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		required, passwordRequires, onSignIn, noMail bool
		onSignUp                                     betterauth.Switch
		verified                                     bool
		first, second                                bool // whether the sign-in works
		firstMails, secondMails                      int
	}{
		"new user":                    {required: true, firstMails: 1},
		"verified":                    {required: true, onSignUp: betterauth.On, onSignIn: true, verified: true, first: true, second: true},
		"returning user":              {required: true, onSignIn: true, firstMails: 1, secondMails: 1},
		"rule of passwords":           {passwordRequires: true, first: true, second: true},
		"mail without the rule":       {onSignUp: betterauth.On, first: true, second: true, firstMails: 1},
		"mails are not configured":    {required: true, noMail: true},
		"rule off, mail after return": {onSignIn: true, first: true, second: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mails betterauthtest.Recorder[betterauth.VerificationMail]
			srv := betterauthtest.Options{DisableTestUser: true}.New(t, oauthGoogle(func(g *social.GoogleConfig) { g.RequireEmailVerification = tt.required }), func(c *betterauth.Config) {
				c.EmailPassword.RequireEmailVerification = tt.passwordRequires
				c.EmailVerification.SendOnSignUp, c.EmailVerification.SendOnSignIn = tt.onSignUp, tt.onSignIn
				if !tt.noMail {
					c.EmailVerification.Send = mails.Record
				}
			})
			srv.Google.SetUser(googleUser("g1", "gate@example.com", map[string]any{"email_verified": tt.verified}))
			for i, works := range []bool{tt.first, tt.second} {
				want := "/failed?error=email_not_verified"
				if works {
					want = []string{"/welcome", "/done"}[i]
				}
				r := oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", map[string]any{"newUserCallbackURL": "/welcome"}), want)
				if oauthSignedIn(r) != works {
					t.Errorf("sign-in %d: cookies %v", i+1, r.Cookies())
				}
				if n, want := mails.Len(), []int{tt.firstMails, tt.secondMails}[i]; n != want {
					t.Errorf("sign-in %d: %d mails, want %d", i+1, n, want)
				} else if n > 0 {
					m := mails.Last(t)
					if m.User.Email != "gate@example.com" || !strings.HasPrefix(m.URL, srv.BaseURL+"/verify-email?token="+m.Token) || !strings.HasSuffix(m.URL, "&callbackURL=%2Fdone") {
						t.Errorf("mail %+v", m)
					}
				}
				mails.Reset()
			}
			// The user exists even if it may not sign in.
			if u := oauthStoredUser(t, srv, "gate@example.com"); u == nil || u.EmailVerified != tt.verified {
				t.Errorf("user %+v", u)
			}
			if tt.required && !tt.verified {
				token, err := srv.Google.IDToken(nil)
				if err != nil {
					t.Fatal(err)
				}
				srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}).
					WantError(t, http.StatusForbidden, betterauth.ErrEmailNotVerified)
			}
		})
	}
}

func TestValidateExternalUser(t *testing.T) {
	t.Parallel()
	type call struct {
		user betterauth.User
		src  betterauth.ProvisioningSource
	}
	setup := func(t *testing.T, refuse string, err error, more ...func(*betterauth.Config)) (*betterauthtest.Instance, *betterauthtest.Recorder[call]) {
		calls := &betterauthtest.Recorder[call]{}
		return betterauthtest.New(t, append(more, func(c *betterauth.Config) {
			c.User.Validate = func(ctx context.Context, src betterauth.Provisioning) error {
				u := src.User
				if src.Method != "oauth" {
					return nil
				}
				_ = calls.Record(ctx, call{*u, src.ProvisioningSource})
				if string(src.Action) == refuse {
					return err
				}
				return nil
			}
		})...), calls
	}
	actions := func(calls *betterauthtest.Recorder[call]) []string {
		var out []string
		for _, c := range calls.All() {
			out = append(out, string(c.src.Action))
		}
		return out
	}
	idToken := func(t *testing.T, srv *betterauthtest.Instance) map[string]any {
		token, err := srv.Google.IDToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}
	}
	blocked := &betterauth.Rejection{Reason: "domain_blocked", Description: "This email domain is not allowed"}
	const refused = "/failed?error=domain_blocked&error_description=This+email+domain+is+not+allowed"

	t.Run("allowed", func(t *testing.T) {
		t.Parallel()
		srv, calls := setup(t, "", nil)
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		if got := actions(calls); !slices.Equal(got, []string{"create-user", "sign-in"}) {
			t.Errorf("actions %v", got)
		}
		c := calls.All()[0]
		if c.src.ProviderID != "google" || c.src.Profile["sub"] != "google-1234567890" || c.user.Email != "google-user@example.com" {
			t.Errorf("call %+v", c)
		}
	})
	t.Run("new user refused", func(t *testing.T) {
		t.Parallel()
		srv, _ := setup(t, "create-user", blocked)
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), refused)
		if r := srv.Client().Post(t, "/sign-in/social", idToken(t, srv)).Want(t, http.StatusForbidden); r.Code() != "domain_blocked" || r.Message() != blocked.Description {
			t.Errorf("reply %s", r.Body)
		}
		if u := oauthStoredUser(t, srv, "google-user@example.com"); u != nil {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("returning user refused", func(t *testing.T) {
		t.Parallel()
		srv, calls := setup(t, "sign-in", &betterauth.Rejection{Reason: "suspended"})
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		before := oauthAccounts(t, srv, oauthStoredUser(t, srv, "google-user@example.com").ID, "google")[0]
		// The rule sees the identity of today, not the stored user.
		srv.Google.SetUser(googleUser("google-1234567890", "Moved@Blocked.com", nil))
		r := oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/failed?error=suspended&error_description=suspended")
		if c := calls.Last(t); oauthSignedIn(r) || c.user.Email != "moved@blocked.com" || c.user.ID != before.UserID {
			t.Errorf("call %+v", c)
		}
		if r := srv.Client().Post(t, "/sign-in/social", idToken(t, srv)).Want(t, http.StatusForbidden); r.Code() != "suspended" {
			t.Errorf("reply %s", r.Body)
		}
		if after := oauthAccounts(t, srv, before.UserID, "google")[0]; *after.AccessToken != *before.AccessToken {
			t.Error("the tokens of a refused sign-in were stored")
		}
	})
	t.Run("implicit link refused", func(t *testing.T) {
		t.Parallel()
		srv, calls := setup(t, "link-account", blocked)
		_, local := oauthLocalUser(t, srv, "google-user@example.com", true)
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), refused)
		if c := calls.Last(t); c.user.ID != local.ID || len(oauthAccounts(t, srv, local.ID, "google")) != 0 {
			t.Errorf("call %+v", c)
		}
	})
	t.Run("explicit link refused", func(t *testing.T) {
		t.Parallel()
		srv, calls := setup(t, "link-account", blocked, func(c *betterauth.Config) { c.Account.Linking.AllowDifferentEmails = true })
		browser := srv.SignIn(t)
		user := oauthUser(t, browser)
		oauthWant(t, oauthLink(t, srv, browser, "google", nil), refused)
		if c := calls.Last(t); c.user.ID != user.ID || c.src.ProviderID != "google" {
			t.Errorf("call %+v", c)
		}
		if r := browser.Post(t, "/link-social", idToken(t, srv)).Want(t, http.StatusForbidden); r.Code() != "domain_blocked" {
			t.Errorf("reply %s", r.Body)
		}
		if acc := oauthAccounts(t, srv, user.ID, "google"); len(acc) != 0 {
			t.Errorf("accounts %+v", acc)
		}
	})
	t.Run("rule fails", func(t *testing.T) {
		t.Parallel()
		srv, _ := setup(t, "create-user", errors.New("the database of the rule is down"))
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/failed?error=validation_failed&error_description=User+validation+failed")
	})
	t.Run("stateless", func(t *testing.T) {
		t.Parallel()
		srv, _ := setup(t, "create-user", blocked, func(c *betterauth.Config) { c.Database = nil })
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), refused)
	})
}

func TestAccountFields(t *testing.T) {
	t.Parallel()
	type fields = map[string]any
	setup := func(t *testing.T, compute func(*oauth.Tokens, *oauth.Profile) (fields, error), more ...func(*betterauth.Config)) (*betterauthtest.Instance, *betterauthtest.Recorder[db.Patch]) {
		updates := &betterauthtest.Recorder[db.Patch]{}
		return betterauthtest.New(t, append([]func(*betterauth.Config){oauthGoogle(func(g *social.GoogleConfig) {
			if compute != nil {
				g.AccountFields = func(_ context.Context, tokens *oauth.Tokens, p *oauth.Profile) (map[string]any, error) {
					return compute(tokens, p)
				}
			}
		}), func(c *betterauth.Config) {
			prefix := func(v any) (any, error) {
				if s, ok := v.(string); ok {
					return "prefix:" + s, nil
				}
				return v, nil
			}
			c.Account.Table.Extra = append(oauthColumns(), &db.Column{Name: "tagged", Kind: db.KindString, Nullable: true, Encode: prefix})
			c.Account.Linking.AllowDifferentEmails = true
			c.DatabaseHooks.Account.BeforeUpdate = func(ctx context.Context, u *betterauth.Update[betterauth.Account]) error {
				set := u.Set
				return updates.Record(ctx, set)
			}
		}}, more...)...), updates
	}
	google := func(t *testing.T, srv *betterauthtest.Instance, email string) betterauth.Account {
		t.Helper()
		acc := oauthAccounts(t, srv, oauthStoredUser(t, srv, email).ID, "google")
		if len(acc) != 1 {
			t.Fatalf("accounts %+v", acc)
		}
		return acc[0]
	}
	idToken := func(t *testing.T, srv *betterauthtest.Instance) map[string]any {
		token, err := srv.Google.IDToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"provider": "google", "idToken": map[string]any{"token": token, "accessToken": "from-client"}}
	}

	t.Run("every way to an account", func(t *testing.T) {
		t.Parallel()
		value, seen := "first", oauth.Tokens{}
		compute := func(tokens *oauth.Tokens, p *oauth.Profile) (fields, error) {
			seen = *tokens
			return fields{"providerSub": value + " " + p.Email, "code": "ABC", "tagged": "value"}, nil
		}
		for name, run := range map[string]func(t *testing.T, srv *betterauthtest.Instance){
			"sign-in": func(t *testing.T, srv *betterauthtest.Instance) {
				oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
			},
			"link": func(t *testing.T, srv *betterauthtest.Instance) {
				oauthWant(t, oauthLink(t, srv, srv.SignIn(t), "google", nil), "/done")
			},
			"sign-in with an id token": func(t *testing.T, srv *betterauthtest.Instance) {
				srv.Client().Post(t, "/sign-in/social", idToken(t, srv)).Want(t, http.StatusOK)
			},
			"link with an id token": func(t *testing.T, srv *betterauthtest.Instance) {
				srv.SignIn(t).Post(t, "/link-social", idToken(t, srv)).Want(t, http.StatusOK)
			},
			"implicit link": func(t *testing.T, srv *betterauthtest.Instance) {
				if oauthStoredUser(t, srv, "google-user@example.com") == nil {
					oauthLocalUser(t, srv, "google-user@example.com", true)
				}
				oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
			},
		} {
			t.Run(name, func(t *testing.T) {
				srv, _ := setup(t, compute)
				email := "google-user@example.com"
				if strings.HasPrefix(name, "link") {
					email = betterauthtest.TestUser().Email
				}
				for _, value = range []string{"first", "second"} { // Created, then updated.
					run(t, srv)
					acc := google(t, srv, email)
					if acc.Extra["providerSub"] != value+" google-user@example.com" || acc.Extra["code"] != "abc" || acc.Extra["tagged"] != "prefix:value" {
						t.Errorf("%s: %v", value, acc.Extra)
					}
				}
				if strings.HasSuffix(name, "token") != (seen.AccessToken == "from-client") || seen.AccessToken == "" || seen.IDToken == "" {
					t.Errorf("tokens %+v", seen)
				}
			})
		}
	})
	t.Run("own columns are safe", func(t *testing.T) {
		t.Parallel()
		srv, _ := setup(t, func(*oauth.Tokens, *oauth.Profile) (fields, error) {
			return fields{
				"id": "x", "userId": "x", "providerId": "x", "accountId": "x", "accessToken": "x", "refreshToken": "x", "idToken": "x", "scope": "x", "password": "x",
				"accessTokenExpiresAt": nil, "createdAt": nil, "updatedAt": nil, "level": "x", "role": "x", "unknown": "x", "providerSub": "kept",
			}, nil
		})
		for range 2 {
			oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
			acc := google(t, srv, "google-user@example.com")
			if acc.ID == "x" || acc.AccountID != "google-1234567890" || oauthText(acc.AccessToken) == "x" || oauthText(acc.RefreshToken) == "x" || oauthText(acc.IDToken) == "x" ||
				oauthText(acc.Scope) == "x" || acc.Password != nil || acc.AccessTokenExpiresAt == nil || acc.CreatedAt.IsZero() ||
				!reflect.DeepEqual(map[string]any(acc.Extra), fields{"providerSub": "kept", "code": nil, "level": nil, "role": "member", "tagged": nil}) {
				t.Errorf("account %+v", acc)
			}
		}
	})
	t.Run("invalid", func(t *testing.T) {
		t.Parallel()
		for want, compute := range map[string]func(*oauth.Tokens, *oauth.Profile) (fields, error){
			"/failed?error=VALIDATION_ERROR&error_description=the+code+is+too+short": func(*oauth.Tokens, *oauth.Profile) (fields, error) { return fields{"code": "x"}, nil },
			"/failed?error=unable_to_get_user_info":                                  func(*oauth.Tokens, *oauth.Profile) (fields, error) { return nil, errors.New("lookup failed") },
		} {
			srv, _ := setup(t, compute)
			oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), want)
			if u := oauthStoredUser(t, srv, "google-user@example.com"); u != nil {
				t.Errorf("user %+v", u)
			}
		}
	})
	t.Run("left out", func(t *testing.T) {
		t.Parallel()
		result := fields{"providerSub": "stored", "code": "abc"}
		srv, _ := setup(t, func(*oauth.Tokens, *oauth.Profile) (fields, error) { return result, nil })
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		result = fields{"code": nil}
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		// What is missing stays, what is null goes.
		if acc := google(t, srv, "google-user@example.com"); acc.Extra["providerSub"] != "stored" || acc.Extra["code"] != nil {
			t.Errorf("account %+v", acc)
		}
	})
	t.Run("nothing to store", func(t *testing.T) {
		t.Parallel()
		tokens := []string{"accessToken", "accessTokenExpiresAt", "idToken", "providerId", "refreshToken"}
		for name, compute := range map[string]func(*oauth.Tokens, *oauth.Profile) (fields, error){
			"not set": nil,
			"nil":     func(*oauth.Tokens, *oauth.Profile) (fields, error) { return nil, nil },
			"empty":   func(*oauth.Tokens, *oauth.Profile) (fields, error) { return fields{}, nil },
		} {
			srv, updates := setup(t, compute)
			for range 2 {
				oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
			}
			if set := updates.All(); len(set) != 1 || !slices.Equal(slices.Sorted(maps.Keys(set[0])), tokens) {
				t.Errorf("%s: updates %v", name, set)
			}
		}
	})
	t.Run("tokens are kept on sign-in", func(t *testing.T) {
		t.Parallel()
		value := "GOOD"
		srv, updates := setup(t, func(*oauth.Tokens, *oauth.Profile) (fields, error) { return fields{"code": value}, nil }, func(c *betterauth.Config) { c.Account.DisableUpdateOnSignIn = true })
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		value = "OTHER"
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		value = "x"
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/failed?error=VALIDATION_ERROR&error_description=the+code+is+too+short")
		if acc := google(t, srv, "google-user@example.com"); acc.Extra["code"] != "good" || updates.Len() != 0 {
			t.Errorf("account %+v, %d updates", acc, updates.Len())
		}
	})
}

// TestConcurrentSignIn finishes several first sign-ins of one person at once.
func TestConcurrentSignIn(t *testing.T) {
	t.Parallel()
	for _, local := range []bool{false, true} {
		srv := betterauthtest.New(t)
		if local {
			oauthLocalUser(t, srv, "google-user@example.com", true)
		}
		type flow struct {
			browser  *betterauthtest.Client
			callback string
		}
		var flows []flow
		for range 6 {
			browser := srv.Client()
			flows = append(flows, flow{browser, oauthApprove(t, srv, oauthBegin(t, browser, "/sign-in/social", "google", nil))})
		}
		var wg sync.WaitGroup
		for _, f := range flows {
			wg.Go(func() {
				if r := f.browser.Open(t, f.callback); r.Location() != "/done" {
					t.Errorf("redirect to %s", r.Location())
				}
			})
		}
		wg.Wait()
		u := oauthStoredUser(t, srv, "google-user@example.com")
		if acc := oauthAccounts(t, srv, u.ID, "google"); len(acc) != 1 {
			t.Errorf("%d accounts", len(acc))
		}
	}
}

// TestSignInExternal uses the options that only plugins need.
func TestSignInExternal(t *testing.T) {
	t.Parallel()
	type input struct {
		Email   string `json:"email"`
		UserID  string `json:"userId" check:"optional"`
		Subject string `json:"subject"`
		Update  bool   `json:"update" check:"optional"`
		Roll    bool   `json:"roll" check:"optional"`
	}
	var hook func(a *betterauth.Account)
	plugin := func(c *betterauth.Config) {
		trustGoogle(c)
		c.Account.StoreInCookie = true
		c.Account.Linking.TrustedProviders = []string{"sso"}
		c.DatabaseHooks.Account.BeforeCreate = func(_ context.Context, a *betterauth.Account) error {
			if a.ProviderID == "sso" && hook != nil {
				hook(a)
			}
			return nil
		}
		c.Plugins = append(c.Plugins, endpointPlugin{betterauth.NewEndpoint(betterauth.Spec{Name: "sso", Methods: []string{"POST"}, Path: "/sso"},
			func(ctx context.Context, r *betterauth.Request, in *input) (bool, error) {
				id := betterauth.NewExternalIdentity("sso", &oauth.Profile{Subject: in.Subject, Email: in.Email, Name: "SSO"}, nil)
				id.Account.AccessToken = new("")
				var s *betterauth.ExternalSession
				err := r.Auth().DB().InTx(ctx, func(ctx context.Context) (err error) {
					s, err = r.OAuth().SignIn(ctx, betterauth.ExternalSignIn{Identity: id, UserID: in.UserID, UpdateUserInfo: in.Update, IgnoreTrustedProviders: true, Source: betterauth.ProvisioningSource{Method: "sso-oidc"}})
					if err == nil && in.Roll {
						err = betterauth.StatusError(http.StatusTeapot, "rolled back")
					}
					return err
				})
				if e, ok := errors.AsType[*betterauth.OAuthError](err); ok {
					return false, &betterauth.Error{Status: http.StatusUnauthorized, Code: string(e.Code)}
				}
				if err != nil {
					return false, err
				}
				return s.Created, r.StartSession(ctx, &s.SessionUser)
			})})
	}
	srv := betterauthtest.New(t, plugin)
	_, local := oauthLocalUser(t, srv, "local@example.com", true)
	_, other := oauthLocalUser(t, srv, "other@example.com", true)
	post := func(in map[string]any) (*betterauthtest.Client, *betterauthtest.Reply) {
		browser := srv.Client()
		return browser, browser.Post(t, "/sso", in)
	}

	// The names of such providers prove nothing.
	if _, r := post(map[string]any{"email": local.Email, "subject": "s1"}); r.Want(t, http.StatusUnauthorized).Code() != "account_not_linked" {
		t.Errorf("reply %s", r.Body)
	}
	if _, r := post(map[string]any{"email": local.Email, "subject": "s1", "userId": "missing"}); r.Want(t, http.StatusNotFound).Code() != "user_not_found" {
		t.Errorf("reply %s", r.Body)
	}
	// Nothing leaves a transaction that rolls back.
	if _, r := post(map[string]any{"email": "unrelated@example.com", "subject": "s1", "userId": local.ID, "roll": true}); r.Want(t, http.StatusTeapot).Header["Set-Cookie"] != nil {
		t.Errorf("cookies %v", r.Cookies())
	}
	if acc := oauthAccounts(t, srv, local.ID, "sso"); len(acc) != 0 {
		t.Errorf("accounts %+v", acc)
	}
	browser, r := post(map[string]any{"email": "unrelated@example.com", "subject": "s1", "userId": local.ID})
	if r.Want(t, http.StatusOK); string(r.Body) != "false" {
		t.Errorf("reply %s", r.Body)
	}
	if c, ok := r.Cookie("better-auth.account_data"); !ok || c.Value == "" {
		t.Errorf("cookies %v", r.Cookies())
	}
	if u := oauthUser(t, browser); u.ID != local.ID || u.Name != "Local User" || u.Email != local.Email {
		t.Errorf("user %+v", u)
	}
	if acc := oauthAccounts(t, srv, local.ID, "sso"); len(acc) != 1 || oauthText(acc[0].AccessToken) != "" || acc[0].RefreshToken != nil {
		t.Errorf("accounts %+v", acc)
	}
	if _, r := post(map[string]any{"email": local.Email, "subject": "s1", "userId": other.ID}); r.Want(t, http.StatusConflict).Code() != "account_ownership_conflict" {
		t.Errorf("reply %s", r.Body)
	}
	browser, r = post(map[string]any{"email": "renamed@example.com", "subject": "s1", "userId": local.ID, "update": true})
	r.Want(t, http.StatusOK)
	if u := oauthUser(t, browser); u.Name != "SSO" || u.Email != "renamed@example.com" {
		t.Errorf("user %+v", u)
	}
	hook = func(a *betterauth.Account) { a.UserID = local.ID }
	if _, r := post(map[string]any{"email": other.Email, "subject": "s2", "userId": other.ID}); r.Want(t, http.StatusConflict).Code() != "account_hook_binding_conflict" {
		t.Errorf("reply %s", r.Body)
	}
	hook = nil
	if _, r := post(map[string]any{"email": "new@example.com", "subject": "s3"}); string(r.Want(t, http.StatusOK).Body) != "true" {
		t.Errorf("reply %s", r.Body)
	}
}

// endpointPlugin adds one endpoint.
type endpointPlugin struct{ endpoint betterauth.AnyEndpoint }

func (endpointPlugin) ID() string { return "endpoint" }

func (p endpointPlugin) Register(reg *betterauth.Registry) error {
	reg.Endpoint(p.endpoint)
	return nil
}
