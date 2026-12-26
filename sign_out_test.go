package betterauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// logoutProvider has a logout page at https://<id>.test/logout.
type logoutProvider struct {
	oauth.Provider
	id   string
	fail error
	none bool
}

func newLogoutProvider(id string) logoutProvider {
	return logoutProvider{Provider: social.GitHub(social.Config{ClientID: "client", ClientSecret: "secret"}), id: id}
}

func (p logoutProvider) ID() string { return p.id }

func (p logoutProvider) EndSessionURL(_ context.Context, req oauth.EndSessionRequest) (*url.URL, error) {
	if p.none || p.fail != nil {
		return nil, p.fail
	}
	q := url.Values{"client_id": {"client"}}
	for name, value := range map[string]string{"id_token_hint": req.IDToken, "post_logout_redirect_uri": req.PostLogoutRedirectURI, "state": req.State} {
		if value != "" {
			q.Set(name, value)
		}
	}
	return &url.URL{Scheme: "https", Host: p.id + ".test", Path: "/logout", RawQuery: q.Encode()}, nil
}

func TestSignOut(t *testing.T) {
	t.Parallel()
	forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
		var deleted betterauthtest.Recorder[*betterauth.Session]
		srv, _ := store.server(t, func(c *betterauth.Config) { c.DatabaseHooks.Session.AfterDelete = deleted.Record })
		browser, other := srv.SignedIn(t), srv.SignedIn(t)
		token := currentSession(t, browser, "").token()
		old := browser.Clone()
		r := browser.Post(t, "/sign-out", nil).Want(t, http.StatusOK)
		if string(r.Body) != `{"success":true}` || r.Location() != "" {
			t.Errorf("reply %s", r.Body)
		}
		if c, ok := r.Cookie(tokenCookie); !ok || c.MaxAge > 0 || c.Value != "" || len(browser.CookieNames()) != 0 {
			t.Errorf("cookie %+v, left %v", c, browser.CookieNames())
		}
		if !sessionGone(t, srv, token) || currentSession(t, old, "") != nil || currentSession(t, other, "") == nil {
			t.Error("not exactly this session has ended")
		}
		if want := 1; store.stored && deleted.Len() != want {
			t.Errorf("%d delete hooks", deleted.Len())
		}
		// Signing out twice, or without a session, is fine.
		for _, c := range []*betterauthtest.Client{old, srv.Client()} {
			if r := c.Post(t, "/sign-out", map[string]any{}).Want(t, http.StatusOK); string(r.Body) != `{"success":true}` {
				t.Errorf("reply %s", r.Body)
			}
		}
	})
}

func TestSignOutStoreFailure(t *testing.T) {
	t.Parallel()
	srv, kv := sessionStore{kv: true}.server(t)
	browser := srv.SignedIn(t)
	kv.failWhen(func(string, string) error { return errors.New("down") })
	r := browser.Post(t, "/sign-out", nil).Want(t, http.StatusOK)
	if c, ok := r.Cookie(tokenCookie); string(r.Body) != `{"success":true}` || !ok || c.MaxAge > 0 || c.Value != "" {
		t.Errorf("reply %s, cookie %+v", r.Body, c)
	}
}

func TestSignOutAtProvider(t *testing.T) {
	t.Parallel()
	type reply struct {
		Success  bool   `json:"success"`
		URL      string `json:"url"`
		Redirect *bool  `json:"redirect"`
	}
	// signOut links the accounts, the first one last, and signs out.
	signOut := func(t *testing.T, providers []oauth.Provider, accounts []string, body map[string]any) (*betterauthtest.Reply, reply) {
		t.Helper()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Social = providers })
		browser := srv.SignedIn(t)
		userID := currentSession(t, browser, "").User["id"].(string)
		for i, id := range accounts {
			token, at := "id-token-"+id, time.Now().Add(-time.Duration(i)*time.Hour)
			if err := srv.Accounts.Link(t.Context(), &betterauth.Account{UserID: userID, ProviderID: id, AccountID: "1", IDToken: &token, UpdatedAt: at}); err != nil {
				t.Fatal(err)
			}
		}
		r := browser.Post(t, "/sign-out", body).Want(t, http.StatusOK)
		if browser.Cookie(tokenCookie) != "" {
			t.Error("the browser is still signed in")
		}
		return r, r.Decode[reply](t)
	}
	one, two := newLogoutProvider("one"), newLogoutProvider("two")
	broken, none := newLogoutProvider("broken"), newLogoutProvider("none")
	broken.fail, none.none = errors.New("no metadata"), true
	all := []oauth.Provider{one, two, broken, none, social.GitHub(social.Config{ClientID: "x", ClientSecret: "y"})}

	t.Run("redirect", func(t *testing.T) {
		t.Parallel()
		r, got := signOut(t, all, []string{"one"}, nil)
		if !got.Success || got.Redirect == nil || !*got.Redirect || r.Location() != got.URL || got.URL != "https://one.test/logout?client_id=client&id_token_hint=id-token-one" {
			t.Errorf("reply %s, location %q", r.Body, r.Location())
		}
	})
	t.Run("without redirect", func(t *testing.T) {
		t.Parallel()
		r, got := signOut(t, all, []string{"one"}, map[string]any{"disableRedirect": true})
		if got.URL == "" || got.Redirect == nil || *got.Redirect || r.Location() != "" {
			t.Errorf("reply %s, location %q", r.Body, r.Location())
		}
	})
	t.Run("callback and state", func(t *testing.T) {
		t.Parallel()
		_, got := signOut(t, all, []string{"one"}, map[string]any{"callbackURL": "/login", "state": "s"})
		u, err := url.Parse(got.URL)
		if err != nil || u.Query().Get("post_logout_redirect_uri") != "http://localhost:3000/login" || u.Query().Get("state") != "s" {
			t.Errorf("url %s, %v", got.URL, err)
		}
	})
	t.Run("the latest account decides", func(t *testing.T) {
		t.Parallel()
		if _, got := signOut(t, all, []string{"two", "one"}, nil); !strings.HasPrefix(got.URL, "https://two.test/") {
			t.Errorf("url %s", got.URL)
		}
	})
	t.Run("the next one if it has no page", func(t *testing.T) {
		t.Parallel()
		if _, got := signOut(t, all, []string{"github", "broken", "none", "one"}, nil); !strings.HasPrefix(got.URL, "https://one.test/") {
			t.Errorf("url %s", got.URL)
		}
	})
	t.Run("nobody has one", func(t *testing.T) {
		t.Parallel()
		for _, accounts := range [][]string{{"github"}, {"broken", "none"}, nil} {
			if r, _ := signOut(t, all, accounts, map[string]any{"callbackURL": "/login"}); string(r.Body) != `{"success":true}` || r.Location() != "" {
				t.Errorf("%v: %s", accounts, r.Body)
			}
		}
	})
	t.Run("untrusted callback", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Social = all })
		browser := srv.SignedIn(t)
		browser.Post(t, "/sign-out", map[string]any{"callbackURL": "https://evil.example.com/logout"}).WantError(t, http.StatusForbidden, betterauth.ErrInvalidCallbackURL)
		if currentSession(t, browser, "") == nil {
			t.Error("the refused request signed the user out")
		}
	})
}
