package betterauth_test

import (
	"database/sql"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// oauthGoogle replaces the providers with a differently configured Google.
func oauthGoogle(edit func(c *social.GoogleConfig)) func(*betterauth.Config) {
	return func(c *betterauth.Config) {
		g := social.GoogleConfig{Config: social.Config{ClientID: "test", ClientSecret: "test", HTTPClient: c.HTTPClient}}
		if edit != nil {
			edit(&g)
		}
		c.Social = []oauth.Provider{social.Google(g)}
	}
}

type oauthStart struct {
	URL      string `json:"url"`
	Redirect bool   `json:"redirect"`
	Status   bool   `json:"status"`
}

func (s oauthStart) query(t *testing.T) url.Values {
	t.Helper()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

// oauthBegin posts to an endpoint that sends the user to a provider.
func oauthBegin(t *testing.T, browser *betterauthtest.Client, path, provider string, more map[string]any) oauthStart {
	t.Helper()
	body := map[string]any{"provider": provider, "callbackURL": "/done", "errorCallbackURL": "/failed"}
	maps.Copy(body, more)
	maps.DeleteFunc(body, func(_ string, v any) bool { return v == nil })
	return browser.Post(t, path, body).Want(t, http.StatusOK).Decode[oauthStart](t)
}

// oauthApprove returns the callback URL after the user has agreed.
func oauthApprove(t *testing.T, srv *betterauthtest.Instance, start oauthStart) string {
	t.Helper()
	idp := srv.Google
	if strings.Contains(start.URL, "github.com") {
		idp = srv.GitHub
	}
	callback, err := idp.Authorize(start.URL)
	if err != nil {
		t.Fatal(err)
	}
	return callback
}

// oauthSignIn goes through a sign-in and returns the reply of the callback.
func oauthSignIn(t *testing.T, srv *betterauthtest.Instance, browser *betterauthtest.Client, provider string, more map[string]any) *betterauthtest.Reply {
	t.Helper()
	return browser.Open(t, oauthApprove(t, srv, oauthBegin(t, browser, "/sign-in/social", provider, more)))
}

// oauthLink is oauthSignIn for a signed-in user who adds an account.
func oauthLink(t *testing.T, srv *betterauthtest.Instance, browser *betterauthtest.Client, provider string, more map[string]any) *betterauthtest.Reply {
	t.Helper()
	return browser.Open(t, oauthApprove(t, srv, oauthBegin(t, browser, "/link-social", provider, more)))
}

// oauthWant fails the test unless the reply leads to target.
func oauthWant(t *testing.T, r *betterauthtest.Reply, target string) *betterauthtest.Reply {
	t.Helper()
	if r.Want(t, http.StatusFound); r.Location() != target {
		t.Fatalf("redirect to %s, want %s", r.Location(), target)
	}
	return r
}

func oauthSignedIn(r *betterauthtest.Reply) bool {
	c, ok := r.Cookie("better-auth.session_token")
	return ok && c.Value != ""
}

func oauthUser(t *testing.T, browser *betterauthtest.Client) *betterauth.User {
	t.Helper()
	s := browser.Get(t, "/get-session").Want(t, http.StatusOK).Decode[*betterauth.SessionUser](t)
	if s == nil {
		t.Fatal("not signed in")
	}
	return &s.User
}

func oauthStoredUser(t *testing.T, srv *betterauthtest.Instance, email string) *betterauth.User {
	t.Helper()
	u, err := srv.Users.ByEmail(t.Context(), email)
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// oauthAccounts returns the accounts of a user at a provider.
func oauthAccounts(t *testing.T, srv *betterauthtest.Instance, userID, provider string) []betterauth.Account {
	t.Helper()
	all, err := srv.Accounts.ByUser(t.Context(), userID)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(a betterauth.Account) bool { return a.ProviderID != provider })
}

// oauthLocalUser creates a user with a password.
func oauthLocalUser(t *testing.T, srv *betterauthtest.Instance, email string, verified bool) (*betterauthtest.Client, *betterauth.User) {
	t.Helper()
	browser := srv.Client()
	browser.SignUp(t, betterauthtest.Credentials{Name: "Local User", Email: email, Password: "password123"})
	u := oauthStoredUser(t, srv, email)
	if verified {
		var err error
		if u, err = srv.Users.Update(t.Context(), u.ID, db.Patch{"emailVerified": true}); err != nil {
			t.Fatal(err)
		}
	}
	return browser, u
}

// googleUser returns the claims of a user at the fake Google.
func googleUser(sub, email string, more map[string]any) map[string]any {
	claims := map[string]any{"sub": sub, "email": email, "email_verified": true, "name": "Google User", "picture": "https://example.com/google.jpg"}
	maps.Copy(claims, more)
	return claims
}

// oauthSharedDB returns a database for several servers.
func oauthSharedDB(t *testing.T) db.Opener {
	t.Helper()
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = pool.Close() })
	return sqlite.New(pool)
}

// oauthText returns a nullable text for comparisons.
func oauthText(s *string) string {
	if s == nil {
		return "<null>"
	}
	return *s
}
