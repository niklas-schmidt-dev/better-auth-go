package betterauth_test

import (
	"context"
	"encoding/json/v2"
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
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// accountOf stores an account for a user.
func accountOf(t *testing.T, srv *betterauthtest.Instance, userID, provider, id string, edit func(*betterauth.Account)) *betterauth.Account {
	t.Helper()
	acc := &betterauth.Account{UserID: userID, ProviderID: provider, AccountID: id, AccessToken: new("access-" + id)}
	if edit != nil {
		edit(acc)
	}
	if err := srv.Accounts.Link(t.Context(), acc); err != nil {
		t.Fatal(err)
	}
	return acc
}

func expired(token string) func(*betterauth.Account) {
	return func(a *betterauth.Account) {
		a.RefreshToken, a.AccessTokenExpiresAt = &token, new(time.Now().Add(-time.Minute))
	}
}

func byID(acc *betterauth.Account) map[string]any { return map[string]any{"accountId": acc.ID} }

var byCookie = map[string]any{"useAccountCookie": true}

func TestListAccounts(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Account.Table.Extra = []*db.Column{{Name: "plan", Kind: db.KindString, Nullable: true}, {Name: "note", Kind: db.KindString, Nullable: true, Hidden: true}}
	})
	browser := srv.SignedIn(t)
	user := oauthUser(t, browser)
	empty := accountOf(t, srv, user.ID, "google", "empty", func(a *betterauth.Account) {
		a.Scope, a.Extra = new(""), db.Values{"plan": "pro", "note": "secret"}
	})
	accountOf(t, srv, user.ID, "github", "some", func(a *betterauth.Account) { a.Scope = new("repo, user:email,,") })
	list := browser.Get(t, "/list-accounts").Want(t, http.StatusOK).Decode[[]map[string]any](t)
	if len(list) != 3 {
		t.Fatalf("accounts %v", list)
	}
	members := map[string]map[string]any{}
	for _, acc := range list {
		members[acc["providerId"].(string)] = acc
	}
	google := members["google"]
	if google["id"] != empty.ID || google["accountId"] != "empty" || google["userId"] != user.ID || google["plan"] != "pro" || len(google) != 8 {
		t.Errorf("account %v", google)
	}
	if scopes, ok := google["scopes"].([]any); !ok || len(scopes) != 0 {
		t.Errorf("scopes %v", google["scopes"])
	}
	if scopes := members["github"]["scopes"].([]any); len(scopes) != 2 || scopes[1] != "user:email" {
		t.Errorf("scopes %v", scopes)
	}
	if got := browser.Post(t, "/get-access-token", byID(empty)).Want(t, http.StatusOK); string(got.Body) != `{"accessToken":"access-empty","scopes":[]}` {
		t.Errorf("token %s", got.Body)
	}
	srv.Client().Get(t, "/list-accounts").Want(t, http.StatusUnauthorized)
}

func TestUnlinkAccount(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	browser := srv.SignedIn(t)
	user := oauthUser(t, browser)
	password, err := srv.Accounts.Credential(t.Context(), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	browser.Post(t, "/unlink-account", byID(password)).WantError(t, http.StatusBadRequest, betterauth.ErrFailedToUnlinkLastAccount)
	first, second := accountOf(t, srv, user.ID, "google", "1", nil), accountOf(t, srv, user.ID, "google", "2", nil)
	_, other := oauthLocalUser(t, srv, "other@example.com", false)
	foreign := accountOf(t, srv, other.ID, "google", "3", nil)
	for _, id := range []string{"unknown", foreign.ID, first.AccountID} {
		browser.Post(t, "/unlink-account", map[string]any{"accountId": id}).WantError(t, http.StatusBadRequest, betterauth.ErrAccountNotFound)
	}
	if r := browser.Post(t, "/unlink-account", byID(first)).Want(t, http.StatusOK); string(r.Body) != `{"status":true}` {
		t.Errorf("reply %s", r.Body)
	}
	if acc := oauthAccounts(t, srv, user.ID, "google"); len(acc) != 1 || acc[0].ID != second.ID {
		t.Errorf("accounts %+v", acc)
	}
	browser.Post(t, "/unlink-account", byID(second)).Want(t, http.StatusOK)
	browser.Post(t, "/unlink-account", byID(password)).WantError(t, http.StatusBadRequest, betterauth.ErrFailedToUnlinkLastAccount)
	srv.Client().Post(t, "/unlink-account", byID(password)).Want(t, http.StatusUnauthorized)

	all := betterauthtest.New(t, func(c *betterauth.Config) { c.Account.Linking.AllowUnlinkingAll = true })
	browser = all.SignedIn(t)
	if password, err = all.Accounts.Credential(t.Context(), oauthUser(t, browser).ID); err != nil {
		t.Fatal(err)
	}
	browser.Post(t, "/unlink-account", byID(password)).Want(t, http.StatusOK)
}

// TestAccountSelection checks who gets at which account.
func TestAccountSelection(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	browser := srv.SignedIn(t)
	user := oauthUser(t, browser)
	mine := accountOf(t, srv, user.ID, "google", "shared-subject", nil)
	_, other := oauthLocalUser(t, srv, "other@example.com", false)
	foreign := accountOf(t, srv, other.ID, "google", "foreign", nil)
	password, err := srv.Accounts.Credential(t.Context(), user.ID)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("malformed", func(t *testing.T) {
		t.Parallel()
		for _, body := range []map[string]any{{}, {"accountId": "x", "useAccountCookie": true}, {"useAccountCookie": false}, {"providerId": "google"}, {"accountId": "x", "extra": 1}} {
			browser.Post(t, "/get-access-token", body).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
			browser.Post(t, "/refresh-token", body).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
		}
		for _, query := range []string{"", "?accountId=x&useAccountCookie=true", "?useAccountCookie=true", "?accountId=x&extra=1"} {
			browser.Get(t, "/account-info"+query).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
		}
	})
	t.Run("over HTTP", func(t *testing.T) {
		t.Parallel()
		browser.Post(t, "/get-access-token", byID(mine)).Want(t, http.StatusOK)
		for _, id := range []string{foreign.ID, mine.AccountID, "unknown"} {
			body := map[string]any{"accountId": id, "userId": other.ID} // The session decides.
			browser.Post(t, "/get-access-token", body).WantError(t, http.StatusBadRequest, betterauth.ErrAccountNotFound)
			browser.Post(t, "/refresh-token", body).WantError(t, http.StatusBadRequest, betterauth.ErrAccountNotFound)
			browser.Get(t, "/account-info?userId="+other.ID+"&accountId="+id).WantError(t, http.StatusBadRequest, betterauth.ErrAccountNotFound)
		}
		stranger := srv.Client()
		for _, r := range []*betterauthtest.Reply{
			stranger.Post(t, "/get-access-token", map[string]any{"accountId": mine.ID, "userId": user.ID}),
			stranger.Post(t, "/refresh-token", map[string]any{"accountId": mine.ID, "userId": user.ID}),
			stranger.Get(t, "/account-info?userId="+user.ID+"&accountId="+mine.ID),
		} {
			if r.Want(t, http.StatusUnauthorized); len(r.Body) != 0 {
				t.Errorf("body %s", r.Body)
			}
		}
	})
	t.Run("password", func(t *testing.T) {
		t.Parallel()
		if r := browser.Post(t, "/get-access-token", byID(password)).Want(t, http.StatusBadRequest); r.Code() != "PROVIDER_NOT_SUPPORTED" || r.Message() != "Provider credential is not supported." {
			t.Errorf("reply %s", r.Body)
		}
		if r := browser.Post(t, "/refresh-token", byID(password)).Want(t, http.StatusBadRequest); r.Code() != "PROVIDER_NOT_SUPPORTED" {
			t.Errorf("reply %s", r.Body)
		}
		if r := browser.Get(t, "/account-info?accountId="+password.ID).Want(t, http.StatusBadRequest); r.Code() != "PROVIDER_NOT_CONFIGURED" {
			t.Errorf("reply %s", r.Body)
		}
	})
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		res, err := srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(mine.ID, user.ID))
		if err != nil || res.AccessToken != "access-shared-subject" {
			t.Errorf("result %+v, %v", res, err)
		}
		if _, err := srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(foreign.ID, user.ID)); !errors.Is(err, betterauth.ErrAccountNotFound) {
			t.Errorf("error %v", err)
		}
		_, err = srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(mine.ID, ""))
		if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Code != "USER_ID_OR_SESSION_REQUIRED" {
			t.Errorf("error %v", err)
		}
		// Headers make the caller a user, who has to be signed in.
		_, err = srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(mine.ID, user.ID), betterauth.WithHeader(http.Header{}))
		if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Status != http.StatusUnauthorized {
			t.Errorf("error %v", err)
		}
		if _, err = srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(mine.ID, ""), betterauth.WithHeader(browser.Header())); err != nil {
			t.Error(err)
		}
	})
	t.Run("revoked session in the cache", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
		browser := srv.SignedIn(t)
		if err := srv.Sessions.DeleteByUser(t.Context(), oauthUser(t, browser).ID); err != nil {
			t.Fatal(err)
		}
		browser.Clone().Post(t, "/get-access-token", byCookie).Want(t, http.StatusUnauthorized)
		browser.Clone().Post(t, "/get-access-token?disableCookieCache=", byCookie).Want(t, http.StatusUnauthorized)
	})
}

func TestTokenEncryption(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Account.EncryptTokens = true })
	browser := srv.Client()
	oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
	user := oauthUser(t, browser)
	acc := oauthAccounts(t, srv, user.ID, "google")[0]
	access, err := srv.Keys().Decrypt(*acc.AccessToken)
	if err != nil || !strings.HasPrefix(access, "access-") {
		t.Fatalf("access token %q, %v", access, err)
	}
	refresh, err := srv.Keys().Decrypt(*acc.RefreshToken)
	if err != nil || !strings.HasPrefix(refresh, "refresh-") || !strings.HasPrefix(*acc.IDToken, "ey") {
		t.Fatalf("refresh token %q, %v, ID token %q", refresh, err, *acc.IDToken)
	}
	if got := browser.Post(t, "/get-access-token", byID(&acc)).Want(t, http.StatusOK).Decode[betterauth.AccessTokenResult](t); got.AccessToken != access {
		t.Errorf("access token %q", got.AccessToken)
	}
	got := browser.Post(t, "/refresh-token", byID(&acc)).Want(t, http.StatusOK).Decode[betterauth.RefreshTokenResult](t)
	if !strings.HasPrefix(got.AccessToken, "access-") || got.AccessToken == access || !strings.HasPrefix(got.RefreshToken, "refresh-") {
		t.Errorf("result %+v", got)
	}
	now := oauthAccounts(t, srv, user.ID, "google")[0]
	if stored, err := srv.Keys().Decrypt(*now.RefreshToken); err != nil || stored != got.RefreshToken {
		t.Errorf("stored refresh token %q, %v", stored, err)
	}

	// Tokens from before encryption was turned on stay usable.
	for _, token := range []string{"ya29.a0AfB_byC-token_with.dots", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln", "abc", ""} {
		plain := accountOf(t, srv, user.ID, "google", "plain "+token, func(a *betterauth.Account) { a.AccessToken = &token })
		if got := browser.Post(t, "/get-access-token", byID(plain)).Want(t, http.StatusOK).Decode[betterauth.AccessTokenResult](t); got.AccessToken != token {
			t.Errorf("access token %q, want %q", got.AccessToken, token)
		}
	}
	var sent string
	srv.Google.Handle("/token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = r.FormValue("refresh_token")
		_ = json.MarshalWrite(w, map[string]any{"access_token": "new"})
	}))
	plain := accountOf(t, srv, user.ID, "google", "old", func(a *betterauth.Account) { a.RefreshToken = new("1//0g-plain_refresh.token") })
	if browser.Post(t, "/refresh-token", byID(plain)).Want(t, http.StatusOK); sent != "1//0g-plain_refresh.token" {
		t.Errorf("sent %q", sent)
	}
	// What a provider does not send is not stored at all.
	token, err := srv.Google.IDToken(googleUser("bare", "bare@example.com", nil))
	if err != nil {
		t.Fatal(err)
	}
	bare := srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}).Want(t, http.StatusOK).Decode[signInReply](t)
	if acc := oauthAccounts(t, srv, bare.User["id"].(string), "google"); acc[0].AccessToken != nil || acc[0].RefreshToken != nil || acc[0].IDToken == nil {
		t.Errorf("account %+v", acc[0])
	}
	// A value that looks encrypted but is not cannot be used.
	broken := accountOf(t, srv, user.ID, "google", "broken", func(a *betterauth.Account) { a.AccessToken = new("deadbeef") })
	if r := browser.Post(t, "/get-access-token", byID(broken)).Want(t, http.StatusBadRequest); r.Code() != "FAILED_TO_GET_ACCESS_TOKEN" {
		t.Errorf("reply %s", r.Body)
	}
}

func TestRefreshTokens(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, answer map[string]any) (*betterauthtest.Instance, *betterauthtest.Client, *betterauth.User) {
		srv := betterauthtest.New(t)
		if answer != nil {
			srv.Google.Handle("/token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _ = json.MarshalWrite(w, answer) }))
		}
		browser := srv.SignedIn(t)
		return srv, browser, oauthUser(t, browser)
	}

	t.Run("when the token has expired", func(t *testing.T) {
		t.Parallel()
		srv, browser, user := setup(t, map[string]any{"access_token": "new-access", "refresh_token": "new-refresh", "id_token": "new-id", "expires_in": 3600, "scope": "less"})
		acc := accountOf(t, srv, user.ID, "google", "1", func(a *betterauth.Account) {
			expired("old-refresh")(a)
			a.IDToken, a.Scope = new("old-id"), new("openid,drive")
		})
		for range 2 {
			got := browser.Post(t, "/get-access-token", byID(acc)).Want(t, http.StatusOK).Decode[betterauth.AccessTokenResult](t)
			if got.AccessToken != "new-access" || oauthText(got.IDToken) != "new-id" || time.Until(got.AccessTokenExpiresAt) < 59*time.Minute || len(got.Scopes) != 2 {
				t.Errorf("result %+v", got)
			}
		}
		if n := len(srv.Network.Requests("oauth2.googleapis.com")); n != 1 {
			t.Errorf("%d refreshes", n)
		}
		stored := oauthAccounts(t, srv, user.ID, "google")[0]
		if *stored.AccessToken != "new-access" || *stored.RefreshToken != "new-refresh" || *stored.IDToken != "new-id" || *stored.Scope != "openid,drive" {
			t.Errorf("stored %+v", stored)
		}
	})
	t.Run("only then", func(t *testing.T) {
		t.Parallel()
		srv, browser, user := setup(t, map[string]any{"access_token": "new"})
		for name, edit := range map[string]func(*betterauth.Account){
			"valid for longer": func(a *betterauth.Account) {
				a.RefreshToken, a.AccessTokenExpiresAt = new("r"), new(time.Now().Add(10*time.Second))
			},
			"unknown lifetime": func(a *betterauth.Account) { a.RefreshToken = new("r") },
			"no refresh token": func(a *betterauth.Account) { a.AccessTokenExpiresAt = new(time.Now().Add(-time.Hour)) },
			"almost expired it": func(a *betterauth.Account) {
				a.RefreshToken, a.AccessTokenExpiresAt = new("r"), new(time.Now().Add(4*time.Second))
			},
		} {
			acc := accountOf(t, srv, user.ID, "google", name, edit)
			want := "access-" + name
			if name == "almost expired it" {
				want = "new"
			}
			if got := browser.Post(t, "/get-access-token", byID(acc)).Want(t, http.StatusOK).Decode[betterauth.AccessTokenResult](t); got.AccessToken != want {
				t.Errorf("%s: %+v", name, got)
			}
		}
	})
	t.Run("refresh token does not rotate", func(t *testing.T) {
		t.Parallel()
		srv, browser, user := setup(t, map[string]any{"access_token": "new-access", "scope": "openid"})
		acc := accountOf(t, srv, user.ID, "google", "1", func(a *betterauth.Account) { a.RefreshToken, a.Scope = new("kept"), new("openid,drive") })
		r := browser.Post(t, "/refresh-token", byID(acc)).Want(t, http.StatusOK)
		got := r.Decode[map[string]any](t)
		want := map[string]any{"accessToken": "new-access", "refreshToken": "kept", "refreshTokenExpiresAt": nil, "scope": "openid,drive", "idToken": nil, "providerId": "google", "accountId": acc.ID}
		if len(got) != len(want) {
			t.Errorf("reply %s", r.Body)
		}
		for name, v := range want {
			if have, ok := got[name]; !ok || have != v {
				t.Errorf("%s is %v, want %v", name, have, v)
			}
		}
		if stored := oauthAccounts(t, srv, user.ID, "google")[0]; *stored.RefreshToken != "kept" || *stored.AccessToken != "new-access" {
			t.Errorf("stored %+v", stored)
		}
	})
	t.Run("lifetimes", func(t *testing.T) {
		t.Parallel()
		srv, browser, user := setup(t, map[string]any{"access_token": "a", "refresh_token": "r", "expires_in": 60, "refresh_token_expires_in": 120})
		acc := accountOf(t, srv, user.ID, "google", "1", func(a *betterauth.Account) {
			a.RefreshToken, a.RefreshTokenExpiresAt = new("old"), new(time.Now().Add(time.Hour))
		})
		got := browser.Post(t, "/refresh-token", byID(acc)).Want(t, http.StatusOK).Decode[betterauth.RefreshTokenResult](t)
		until, ok := got.RefreshTokenExpiresAt.Get()
		if !ok || time.Until(until) > 2*time.Minute || time.Until(got.AccessTokenExpiresAt) > time.Minute {
			t.Errorf("result %+v", got)
		}
	})
	t.Run("not possible", func(t *testing.T) {
		t.Parallel()
		srv, browser, user := setup(t, nil)
		acc := accountOf(t, srv, user.ID, "google", "1", nil)
		if r := browser.Post(t, "/refresh-token", byID(acc)).Want(t, http.StatusBadRequest); r.Code() != "REFRESH_TOKEN_NOT_FOUND" {
			t.Errorf("reply %s", r.Body)
		}
		none := betterauthtest.New(t, func(c *betterauth.Config) {
			c.Social = append(c.Social, social.Vercel(social.VercelConfig{Config: social.Config{ClientID: "x", ClientSecret: "x"}}))
		})
		browser = none.SignedIn(t)
		acc = accountOf(t, none, oauthUser(t, browser).ID, "vercel", "1", expired("r"))
		if r := browser.Post(t, "/refresh-token", byID(acc)).Want(t, http.StatusBadRequest); r.Code() != "TOKEN_REFRESH_NOT_SUPPORTED" || r.Message() != "Provider vercel does not support token refreshing." {
			t.Errorf("reply %s", r.Body)
		}
		browser.Post(t, "/get-access-token", byID(acc)).Want(t, http.StatusOK)
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		srv, browser, user := setup(t, nil)
		var status atomic.Int32
		srv.GitHub.Handle("/login/oauth/access_token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(int(status.Load()))
			_ = json.MarshalWrite(w, map[string]any{"error": "bad_refresh_token", "error_description": "The refresh token passed is incorrect or expired."})
		}))
		acc := accountOf(t, srv, user.ID, "github", "1", expired("spent"))
		for _, code := range []int{http.StatusOK, http.StatusBadGateway} {
			status.Store(int32(code))
			_, err1 := srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(acc.ID, user.ID))
			_, err2 := srv.API.RefreshToken.Call(t.Context(), betterauth.SelectAccount(acc.ID, user.ID))
			for want, err := range map[string]error{"FAILED_TO_GET_ACCESS_TOKEN": err1, "FAILED_TO_REFRESH_ACCESS_TOKEN": err2} {
				e, ok := errors.AsType[*betterauth.Error](err)
				cause, known := errors.AsType[*oauth.ResponseError](err)
				if !ok || e.Code != want || !known || cause.StatusCode != code || cause.Code != "bad_refresh_token" {
					t.Errorf("status %d: %v", code, err)
				}
			}
		}
		// The cause stays on the server.
		if r := browser.Post(t, "/get-access-token", byID(acc)).Want(t, http.StatusBadRequest); string(r.Body) != `{"code":"FAILED_TO_GET_ACCESS_TOKEN","message":"Failed to get a valid access token"}` {
			t.Errorf("reply %s", r.Body)
		}
		if n := len(srv.Network.Requests("github.com")); n != 5 {
			t.Errorf("%d requests", n)
		}
	})
	t.Run("provider cannot be reached", func(t *testing.T) {
		t.Parallel()
		offline := errors.New("no route to host")
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.Social = []oauth.Provider{social.GitHub(social.Config{ClientID: "x", ClientSecret: "x", HTTPClient: &http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) { return nil, offline })}})}
		})
		user := oauthStoredUser(t, srv, betterauthtest.TestUser.Email)
		acc := accountOf(t, srv, user.ID, "github", "1", expired("r"))
		if _, err := srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(acc.ID, user.ID)); !errors.Is(err, offline) {
			t.Errorf("error %v", err)
		}
	})
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestRefreshRotation refreshes at a provider that accepts a refresh token once.
func TestRefreshRotation(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*betterauthtest.Instance, *oauthStub, *betterauth.User, *atomic.Int32) {
		p, calls := &oauthStub{id: "corp"}, &atomic.Int32{}
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Social = append(c.Social, p) })
		current := atomic.Pointer[string]{}
		current.Store(new("r0"))
		p.refresh = func(_ context.Context, token string) (*oauth.Tokens, error) {
			n := string(rune('0' + calls.Add(1)))
			time.Sleep(20 * time.Millisecond)
			if old := current.Load(); *old != token || !current.CompareAndSwap(old, new("r"+n)) {
				return nil, errors.New("the refresh token was used before")
			}
			return &oauth.Tokens{AccessToken: "a" + n, RefreshToken: "r" + n, AccessTokenExpiresAt: time.Now().Add(time.Hour)}, nil
		}
		return srv, p, oauthStoredUser(t, srv, betterauthtest.TestUser.Email), calls
	}

	t.Run("at the same time", func(t *testing.T) {
		t.Parallel()
		srv, _, user, calls := setup(t)
		acc := accountOf(t, srv, user.ID, "corp", "1", expired("r0"))
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				if got, err := srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(acc.ID, user.ID)); err != nil || got.AccessToken != "a1" {
					t.Errorf("result %+v, %v", got, err)
				}
			})
		}
		wg.Wait()
		if n := calls.Load(); n != 1 {
			t.Errorf("%d refreshes", n)
		}
	})
	t.Run("a caller gives up", func(t *testing.T) {
		t.Parallel()
		srv, _, user, calls := setup(t)
		acc := accountOf(t, srv, user.ID, "corp", "1", expired("r0"))
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Go(func() {
			if _, err := srv.API.RefreshToken.Call(ctx, betterauth.SelectAccount(acc.ID, user.ID)); !errors.Is(err, context.Canceled) {
				t.Errorf("error %v", err)
			}
		})
		for calls.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		cancel()
		wg.Wait()
		if got, err := srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(acc.ID, user.ID)); err != nil || got.AccessToken != "a1" {
			t.Errorf("result %+v, %v", got, err)
		}
	})
	t.Run("another server was faster", func(t *testing.T) {
		t.Parallel()
		srv, p, user, _ := setup(t)
		acc := accountOf(t, srv, user.ID, "corp", "1", expired("r0"))
		p.refresh = func(ctx context.Context, _ string) (*oauth.Tokens, error) {
			set := db.Patch{"accessToken": "theirs", "refreshToken": "r9", "accessTokenExpiresAt": time.Now().Add(time.Hour)}
			if _, err := srv.Accounts.Update(ctx, acc.ID, set); err != nil {
				t.Error(err)
			}
			return nil, errors.New("the refresh token was used before")
		}
		got, err := srv.API.GetAccessToken.Call(t.Context(), betterauth.SelectAccount(acc.ID, user.ID))
		if err != nil || got.AccessToken != "theirs" || time.Until(got.AccessTokenExpiresAt) < 59*time.Minute {
			t.Errorf("result %+v, %v", got, err)
		}
	})
}

func TestAccountInfo(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	browser := srv.Client()
	oauthWant(t, oauthSignIn(t, srv, browser, "github", nil), "/done")
	user := oauthUser(t, browser)
	acc := oauthAccounts(t, srv, user.ID, "github")[0]
	accountOf(t, srv, user.ID, "google", acc.AccountID, nil) // The same subject elsewhere.
	got := browser.Get(t, "/account-info?accountId="+acc.ID).Want(t, http.StatusOK).Decode[map[string]any](t)
	info, _ := got["user"].(map[string]any)
	data, _ := got["data"].(map[string]any)
	ref, _ := got["account"].(map[string]any)
	if len(got) != 3 || info["email"] != "github-user@example.com" || info["emailVerified"] != true || info["name"] != "GitHub User" || info["id"] != nil ||
		data["login"] != "octocat" || len(ref) != 3 || ref["id"] != acc.ID || ref["providerId"] != "github" || ref["accountId"] != "583231" {
		t.Errorf("info %v", got)
	}
	res, err := srv.API.AccountInfo.Call(t.Context(), betterauth.AccountInfoInput{AccountSelector: betterauth.SelectAccount(acc.ID, user.ID)})
	if err != nil || res.User.Name != "GitHub User" || res.Account.ID != acc.ID {
		t.Errorf("result %+v, %v", res, err)
	}
	revoked := accountOf(t, srv, user.ID, "github", "revoked", nil)
	browser.Get(t, "/account-info?accountId="+revoked.ID).WantError(t, http.StatusUnauthorized, betterauth.ErrFailedToGetUserInfo)
	none := accountOf(t, srv, user.ID, "github", "none", func(a *betterauth.Account) { a.AccessToken = nil })
	if r := browser.Get(t, "/account-info?accountId="+none.ID).Want(t, http.StatusBadRequest); r.Code() != "ACCESS_TOKEN_NOT_FOUND" {
		t.Errorf("reply %s", r.Body)
	}
}

func TestAccountCookie(t *testing.T) {
	t.Parallel()
	const name = "better-auth.account_data"
	inCookie := func(c *betterauth.Config) { c.Account.StoreInCookie = true }
	open := func(t *testing.T, srv *betterauthtest.Instance, value string) map[string]any {
		t.Helper()
		token, err := jose.NewSealer(srv.Keys(), "better-auth-account").Open[map[string]any](value)
		if err != nil {
			t.Fatal(err)
		}
		return token.Claims
	}

	t.Run("content", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, inCookie)
		browser := srv.Client()
		r := oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		c, ok := r.Cookie(name)
		if !ok || !strings.HasPrefix(c.Value, "ey") || !c.HTTPOnly || c.MaxAge != 5*time.Minute {
			t.Fatalf("cookie %+v", c)
		}
		acc := oauthAccounts(t, srv, oauthUser(t, browser).ID, "google")[0]
		claims := open(t, srv, c.Value)
		if claims["id"] != acc.ID || claims["providerId"] != "google" || claims["accessToken"] != *acc.AccessToken || claims["refreshToken"] != *acc.RefreshToken || claims["userId"] != acc.UserID {
			t.Errorf("content %v", claims)
		}
		if got := browser.Post(t, "/get-access-token", byCookie).Want(t, http.StatusOK).Decode[betterauth.AccessTokenResult](t); got.AccessToken != *acc.AccessToken {
			t.Errorf("result %+v", got)
		}
		// A row is always read from the database.
		if err := srv.Accounts.Delete(t.Context(), acc.ID); err != nil {
			t.Fatal(err)
		}
		browser.Post(t, "/get-access-token", byCookie).Want(t, http.StatusOK)
		browser.Post(t, "/get-access-token", byID(&acc)).WantError(t, http.StatusBadRequest, betterauth.ErrAccountNotFound)
	})
	t.Run("turned off", func(t *testing.T) {
		t.Parallel()
		on, off := betterauthtest.New(t, inCookie), betterauthtest.New(t)
		browser := on.Client()
		oauthWant(t, oauthSignIn(t, on, browser, "google", nil), "/done")
		other := off.SignedIn(t)
		other.SetCookie(name, browser.Cookie(name))
		other.Post(t, "/get-access-token", byCookie).WantError(t, http.StatusBadRequest, betterauth.ErrAccountNotFound)
	})
	t.Run("of another user", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, inCookie)
		first := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, first, "google", nil), "/done")
		stale := first.Cookie(name)
		second, u := oauthLocalUser(t, srv, "second@example.com", false)
		second.SetCookie(name, stale)
		second.Post(t, "/get-access-token", byCookie).WantError(t, http.StatusBadRequest, betterauth.ErrAccountNotFound)
		sent := ""
		srv.Google.Handle("/token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sent = r.FormValue("refresh_token")
			_ = json.MarshalWrite(w, map[string]any{"access_token": "rotated"})
		}))
		acc := accountOf(t, srv, u.ID, "google", "second", expired("second-refresh"))
		second.Post(t, "/refresh-token", byID(acc)).Want(t, http.StatusOK)
		if now := oauthAccounts(t, srv, u.ID, "google")[0]; sent != "second-refresh" || *now.RefreshToken != "second-refresh" || *now.AccessToken != "rotated" {
			t.Errorf("sent %q, stored %+v", sent, now)
		}
	})
	t.Run("signing in again", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, inCookie, func(c *betterauth.Config) { c.Account.KeepOnSignIn = true })
		browser := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		first := oauthAccounts(t, srv, oauthUser(t, browser).ID, "google")[0]
		if browser.Post(t, "/sign-out", nil).Want(t, http.StatusOK); browser.Cookie(name) != "" {
			t.Error("the cookie outlives the session")
		}
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		if got := browser.Post(t, "/get-access-token", byCookie).Want(t, http.StatusOK).Decode[betterauth.AccessTokenResult](t); got.AccessToken != *first.AccessToken {
			t.Errorf("result %+v", got)
		}
	})
	t.Run("size", func(t *testing.T) {
		t.Parallel()
		for size, chunks := range map[int]int{100: 1, 5000: 3} {
			srv := betterauthtest.New(t, inCookie, func(c *betterauth.Config) {
				c.Account.Table.Extra = []*db.Column{{Name: "large", Kind: db.KindString, Nullable: true, Default: func() any { return strings.Repeat("x", size) }, DefaultConst: true}}
			})
			browser := srv.Client()
			r := oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
			n := 0
			for _, c := range r.Cookies() {
				if strings.HasPrefix(c.Name, name) {
					n++
				}
			}
			if n != chunks {
				t.Errorf("%d bytes: %d cookies", size, n)
			}
			browser.Post(t, "/get-access-token", byCookie).Want(t, http.StatusOK)
		}
	})
	t.Run("refresh", func(t *testing.T) {
		t.Parallel()
		for mode, configure := range map[string]func(*betterauth.Config){"database": inCookie, "stateless": func(c *betterauth.Config) { c.Database = nil }} {
			srv := betterauthtest.New(t, configure)
			srv.Google.EditTokens = func(res map[string]any) { res["expires_in"] = 1 }
			browser := srv.Client()
			oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
			before := open(t, srv, browser.Cookie(name))
			srv.Google.Handle("/token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.FormValue("refresh_token"); got != before["refreshToken"] {
					t.Errorf("%s: sent %q", mode, got)
				}
				_ = json.MarshalWrite(w, map[string]any{"access_token": "new-access", "id_token": "new-id", "expires_in": 3600})
			}))
			for range 2 {
				got := browser.Post(t, "/get-access-token", byCookie).Want(t, http.StatusOK).Decode[betterauth.AccessTokenResult](t)
				if got.AccessToken != "new-access" || oauthText(got.IDToken) != "new-id" {
					t.Errorf("%s: %+v", mode, got)
				}
			}
			if n := len(srv.Network.Requests("oauth2.googleapis.com")); n != 2 {
				t.Errorf("%s: %d token requests", mode, n)
			}
			after := open(t, srv, browser.Cookie(name))
			if after["accessToken"] != "new-access" || after["idToken"] != "new-id" || after["refreshToken"] != before["refreshToken"] {
				t.Errorf("%s: cookie %v", mode, after)
			}
			got := browser.Post(t, "/refresh-token", byCookie).Want(t, http.StatusOK).Decode[betterauth.RefreshTokenResult](t)
			if got.RefreshToken != before["refreshToken"] || got.AccountID != before["id"] {
				t.Errorf("%s: %+v", mode, got)
			}
		}
	})
}

// TestStatelessAccount has several servers without a database, on each of which
// the user has another id.
func TestStatelessAccount(t *testing.T) {
	t.Parallel()
	stateless := func(c *betterauth.Config) { c.Database = nil }
	signIn := func(t *testing.T) *betterauthtest.Client {
		srv := betterauthtest.New(t, stateless)
		browser := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		return browser
	}
	const name = "better-auth.account_data"
	a, b := signIn(t), signIn(t)
	if oauthUser(t, a).ID == oauthUser(t, b).ID {
		t.Fatal("the users have the same id")
	}
	third := betterauthtest.New(t, stateless)
	third.Google.Handle("/token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{"access_token": "refreshed", "refresh_token": "rotated", "expires_in": 3600})
	}))
	browser := third.Client()
	for _, cookieName := range a.CookieNames() {
		browser.SetCookie(cookieName, a.Cookie(cookieName))
	}
	browser.SetCookie(name, b.Cookie(name))
	want, err := jose.NewSealer(third.Keys(), "better-auth-account").Open[map[string]any](b.Cookie(name))
	if err != nil {
		t.Fatal(err)
	}
	got := browser.Post(t, "/get-access-token", byCookie).Want(t, http.StatusOK).Decode[betterauth.AccessTokenResult](t)
	if got.AccessToken != want.Claims["accessToken"] {
		t.Errorf("result %+v", got)
	}
	info, err := third.API.AccountInfo.Call(t.Context(), betterauth.AccountInfoInput{AccountSelector: betterauth.SelectAccountCookie()}, betterauth.WithHeader(browser.Header()))
	if err != nil || info.Account.AccountID != "google-1234567890" || info.User.Name != "Google User" {
		t.Errorf("info %+v, %v", info, err)
	}
	refreshed := browser.Clone().Post(t, "/refresh-token", byCookie).Want(t, http.StatusOK).Decode[betterauth.RefreshTokenResult](t)
	if refreshed.AccessToken != "refreshed" || refreshed.RefreshToken != "rotated" {
		t.Errorf("result %+v", refreshed)
	}
	// A cookie that somebody else has sealed is ignored.
	keys, err := secret.New("another-secret-another-secret-another-secret")
	if err != nil {
		t.Fatal(err)
	}
	forged, err := jose.NewSealer(keys, "better-auth-account").Seal(want.Claims, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	browser.SetCookie(name, forged)
	browser.Post(t, "/get-access-token", byCookie).WantError(t, http.StatusBadRequest, betterauth.ErrAccountNotFound)
}

// TestStatelessAccountRenewal checks that the account cookie is renewed along
// with the session cookies.
func TestStatelessAccountRenewal(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const name = "better-auth.account_data"
		signIn := func() *betterauthtest.Client {
			srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Database = nil })
			browser := srv.Client()
			oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
			return browser
		}
		own, foreign := signIn(), signIn()
		mixed := own.Clone()
		mixed.SetCookie(name, foreign.Cookie(name)) // The same person, seen by another server.
		time.Sleep(6 * 24 * time.Hour)
		for i, browser := range []*betterauthtest.Client{own, mixed} {
			before := browser.Cookie(name)
			r := browser.Get(t, "/get-session").Want(t, http.StatusOK)
			session, _ := r.Cookie("better-auth.session_data")
			account, _ := r.Cookie(name)
			if session.Value == "" || account.Value == "" || account.Value == before || account.MaxAge != 7*24*time.Hour {
				t.Errorf("browser %d: session %+v, account %+v", i, session, account)
			}
		}
	})
}
