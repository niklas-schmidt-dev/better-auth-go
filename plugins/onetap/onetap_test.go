package onetap_test

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/lastloginmethod"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetap"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

const googleEmail = "google-user@example.com"

func newServer(t *testing.T, c onetap.Config, more ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) {
		cfg.Plugins = append(cfg.Plugins, onetap.New(c))
	}}, more...)...)
}

func google(edit func(*social.GoogleConfig)) func(*betterauth.Config) {
	return func(c *betterauth.Config) {
		g := social.GoogleConfig{ClientID: "test", ClientSecret: "test"}
		edit(&g)
		c.Social = []oauth.Provider{social.Google(g)}
	}
}

func noProvider(c *betterauth.Config) { c.Social = nil }

func token(t *testing.T, srv *betterauthtest.Instance, claims map[string]any) string {
	t.Helper()
	s, err := srv.Google.IDToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func tap(t *testing.T, srv *betterauthtest.Instance, claims map[string]any) *betterauthtest.Reply {
	t.Helper()
	return srv.Client().Post(t, "/one-tap/callback", map[string]any{"idToken": token(t, srv, claims)})
}

// localUser creates a user with a password and the address of the Google user.
func localUser(t *testing.T, srv *betterauthtest.Instance, email string, verified bool) *betterauth.User {
	t.Helper()
	srv.Client().SignUp(t, betterauthtest.Credentials{Name: "Local", Email: email, Password: "password123"})
	u, err := srv.Users.ByEmail(t.Context(), email)
	if err == nil && verified {
		u, err = srv.Users.Update(t.Context(), u.ID, db.Patch{"emailVerified": true})
	}
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func googleAccounts(t *testing.T, srv *betterauthtest.Instance) []betterauth.Account {
	t.Helper()
	list, err := srv.DB().Find[betterauth.Account](t.Context(), db.Eq("providerId", "google"))
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	for name, srv := range map[string]*betterauthtest.Instance{
		"provider":  newServer(t, onetap.Config{}),
		"client id": newServer(t, onetap.Config{ClientID: "test"}, noProvider),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			browser := srv.Client()
			idToken := token(t, srv, map[string]any{"email": "Google-User@Example.com"})
			res := browser.Post(t, "/one-tap/callback", map[string]any{"idToken": idToken, "callbackURL": "/dashboard"}).
				Want(t, 200).Decode[betterauth.SignInResult](t)
			u := res.User
			if res.Token == "" || u.Email != googleEmail || !u.EmailVerified || u.Name != "Google User" || *u.Image != "https://lh3.googleusercontent.com/photo.jpg" {
				t.Errorf("result %+v", res)
			}
			if s := browser.Get(t, "/get-session").Decode[*betterauth.SessionUser](t); s == nil || s.User.ID != u.ID {
				t.Errorf("session %+v", s)
			}
			again := tap(t, srv, nil).Want(t, 200).Decode[betterauth.SignInResult](t)
			accounts := googleAccounts(t, srv)
			if again.User.ID != u.ID || len(accounts) != 1 {
				t.Fatalf("user %s, accounts %+v", again.User.ID, accounts)
			}
			if a := accounts[0]; a.AccountID != "google-1234567890" || a.IDToken == nil || *a.Scope != "openid,profile,email" {
				t.Errorf("account %+v", a)
			}
		})
	}
}

func TestRefusedTokens(t *testing.T) {
	t.Parallel()
	domain := func(domain string) func(*betterauth.Config) {
		return google(func(c *social.GoogleConfig) { c.HostedDomain = domain })
	}
	other := onetap.Config{ClientID: "other"}
	const invalid, required = "invalid id token", "Google client ID is required for One Tap. Set it on the oneTap plugin (clientId) or on socialProviders.google."
	for name, test := range map[string]struct {
		config    onetap.Config
		configure func(*betterauth.Config)
		claims    map[string]any
		want      string // empty if the token is accepted
	}{
		"audience":                        {claims: map[string]any{"aud": "other"}, want: invalid},
		"issuer":                          {claims: map[string]any{"iss": "https://evil.test"}, want: invalid},
		"expired":                         {claims: map[string]any{"exp": 1}, want: invalid},
		"no subject":                      {claims: map[string]any{"sub": nil}, want: invalid},
		"no address":                      {claims: map[string]any{"email": nil}, want: "Email not available in token"},
		"empty address, no provider":      {config: other, configure: noProvider, claims: map[string]any{"aud": "other", "email": ""}, want: "Email not available in token"},
		"no client id":                    {configure: noProvider, want: required},
		"empty client id":                 {configure: google(func(c *social.GoogleConfig) { c.ClientID = "" }), want: required},
		"client id of the plugin":         {config: other, claims: map[string]any{"aud": "other"}},
		"client id of the provider":       {config: other, want: invalid},
		"other domain":                    {configure: domain("company.com"), claims: map[string]any{"hd": "other.com"}, want: invalid},
		"no domain":                       {configure: domain("company.com"), want: invalid},
		"right domain":                    {configure: domain("company.com"), claims: map[string]any{"hd": "company.com"}},
		"any domain":                      {configure: domain("*"), claims: map[string]any{"hd": "company.com"}},
		"any domain, but there is none":   {configure: domain("*"), want: invalid},
		"domain that nobody asked for":    {claims: map[string]any{"hd": "anywhere.com"}},
		"domain with an own client id":    {config: other, configure: domain("company.com"), claims: map[string]any{"aud": "other", "hd": "other.com"}, want: invalid},
		"posted ID tokens are turned off": {configure: google(func(c *social.GoogleConfig) { c.DisableIDTokenSignIn = true })},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, test.config, test.configure)
			r := tap(t, srv, test.claims)
			if test.want == "" {
				r.Want(t, 200)
				return
			}
			if r.Want(t, 400).Message() != test.want {
				t.Errorf("message %q", r.Message())
			}
			if test.want == required && len(srv.Network.Requests("")) > 0 {
				t.Error("the token was looked at")
			}
			if len(googleAccounts(t, srv)) != 0 {
				t.Error("an account was created")
			}
		})
	}
	t.Run("forged", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, onetap.Config{})
		for _, forged := range []string{"garbage", "", betterauthtest.ForgedIDToken(map[string]any{"aud": "test"})} {
			srv.Client().Post(t, "/one-tap/callback", map[string]any{"idToken": forged}).Want(t, 400)
		}
	})
	t.Run("too old", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := newServer(t, onetap.Config{})
			old := token(t, srv, map[string]any{"exp": time.Now().Add(24 * time.Hour).Unix()})
			time.Sleep(2 * time.Hour)
			srv.Client().Post(t, "/one-tap/callback", map[string]any{"idToken": old}).Want(t, 400)
		})
	})
}

func TestLinking(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		verified  bool
		configure func(*betterauth.Config)
		status    int
	}{
		"unverified user":          {false, nil, 401},
		"verified user":            {true, nil, 200},
		"unverified users allowed": {false, func(c *betterauth.Config) { c.Account.Linking.AllowUnverifiedLocalEmail = true }, 200},
		"no implicit links":        {true, func(c *betterauth.Config) { c.Account.Linking.DisableImplicit = true }, 401},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, onetap.Config{}, test.configure)
			u := localUser(t, srv, googleEmail, test.verified)
			r := tap(t, srv, nil).Want(t, test.status)
			if test.status != 200 {
				if r.Message() != "account not linked" || len(googleAccounts(t, srv)) != 0 {
					t.Errorf("message %q", r.Message())
				}
				return
			}
			if got := r.Decode[betterauth.SignInResult](t).User.ID; got != u.ID || len(googleAccounts(t, srv)) != 1 {
				t.Errorf("signed in %s, want %s", got, u.ID)
			}
		})
	}
	t.Run("same account id at another provider", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, onetap.Config{})
		other, u := localUser(t, srv, "other@example.com", true), localUser(t, srv, googleEmail, true)
		if err := srv.Accounts.Create(t.Context(), &betterauth.Account{UserID: other.ID, ProviderID: "github", AccountID: "google-1234567890"}); err != nil {
			t.Fatal(err)
		}
		if got := tap(t, srv, nil).Want(t, 200).Decode[betterauth.SignInResult](t).User.ID; got != u.ID {
			t.Errorf("signed in %s, want %s", got, u.ID)
		}
	})
	// The subject decides, not the address.
	t.Run("account of another user", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, onetap.Config{})
		owner := localUser(t, srv, "owner@example.com", true)
		localUser(t, srv, googleEmail, true)
		if err := srv.Accounts.Create(t.Context(), &betterauth.Account{UserID: owner.ID, ProviderID: "google", AccountID: "google-1234567890"}); err != nil {
			t.Fatal(err)
		}
		if got := tap(t, srv, nil).Want(t, 200).Decode[betterauth.SignInResult](t).User.ID; got != owner.ID {
			t.Errorf("signed in %s, want %s", got, owner.ID)
		}
	})
}

func TestVerifiedEmailRequired(t *testing.T) {
	t.Parallel()
	srv := newServer(t, onetap.Config{}, google(func(c *social.GoogleConfig) { c.RequireEmailVerification = true }))
	tap(t, srv, map[string]any{"email_verified": false}).WantError(t, 403, betterauth.ErrEmailNotVerified)
	tap(t, srv, map[string]any{"sub": "2", "email": "other@example.com"}).Want(t, 200)
}

func TestCallbackURL(t *testing.T) {
	t.Parallel()
	srv := newServer(t, onetap.Config{})
	post := func(target string) *betterauthtest.Reply {
		return srv.Client().Post(t, "/one-tap/callback", map[string]any{"idToken": token(t, srv, nil), "callbackURL": target})
	}
	post("https://untrusted.example/callback").WantError(t, 403, betterauth.ErrInvalidCallbackURL)
	post("/dashboard").Want(t, 200)
}

func TestDisableSignUp(t *testing.T) {
	t.Parallel()
	byProvider := google(func(c *social.GoogleConfig) { c.DisableSignUp = true })
	for name, srv := range map[string]*betterauthtest.Instance{
		"provider":                    newServer(t, onetap.Config{}, byProvider),
		"plugin":                      newServer(t, onetap.Config{DisableSignUp: true}),
		"plugin without the provider": newServer(t, onetap.Config{ClientID: "test", DisableSignUp: true}, noProvider),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if r := tap(t, srv, nil).Want(t, 401); r.Message() != "signup disabled" {
				t.Errorf("message %q", r.Message())
			}
			if _, err := srv.Users.ByEmail(t.Context(), googleEmail); !errors.Is(err, db.ErrNotFound) {
				t.Errorf("a user was created: %v", err)
			}
			u := localUser(t, srv, "known@example.com", false)
			if err := srv.Accounts.Create(t.Context(), &betterauth.Account{UserID: u.ID, ProviderID: "google", AccountID: "google-1234567890"}); err != nil {
				t.Fatal(err)
			}
			if got := tap(t, srv, nil).Want(t, 200).Decode[betterauth.SignInResult](t); got.User.ID != u.ID {
				t.Errorf("signed in %+v", got.User)
			}
		})
	}
}

func TestProfile(t *testing.T) {
	t.Parallel()
	t.Run("mapped", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, onetap.Config{}, google(func(c *social.GoogleConfig) {
			c.UpdateUserInfo = true
			c.MapProfile = func(_ context.Context, p *oauth.Profile) error {
				p.Name = "Mapped " + p.Name
				p.Extra["firstName"] = p.Raw["given_name"]
				return nil
			}
		}), func(c *betterauth.Config) {
			c.User.Table.Extra = []*db.Column{{Name: "firstName", Kind: db.KindString, Nullable: true}}
		})
		u := tap(t, srv, map[string]any{"given_name": "Mary Jane"}).Want(t, 200).Decode[betterauth.SignInResult](t).User
		if u.Name != "Mapped Google User" || u.Extra["firstName"] != "Mary Jane" {
			t.Errorf("user %+v", u)
		}
		// Settings of the provider apply to users who return.
		if u := tap(t, srv, map[string]any{"name": "Renamed"}).Want(t, 200).Decode[betterauth.SignInResult](t).User; u.Name != "Mapped Renamed" {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("custom", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, onetap.Config{}, google(func(c *social.GoogleConfig) {
			c.LoadProfile = func(context.Context, *oauth.Tokens) (*oauth.Profile, error) {
				return &oauth.Profile{Subject: "ignored", Name: "Custom", Email: "custom@example.com", EmailVerified: true, Raw: map[string]any{}}, nil
			}
		}))
		u := tap(t, srv, nil).Want(t, 200).Decode[betterauth.SignInResult](t).User
		if u.Name != "Custom" || u.Email != "custom@example.com" || googleAccounts(t, srv)[0].AccountID != "google-1234567890" {
			t.Errorf("user %+v, account %+v", u, googleAccounts(t, srv))
		}
	})
	t.Run("fails", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, onetap.Config{}, google(func(c *social.GoogleConfig) {
			c.MapProfile = func(context.Context, *oauth.Profile) error { return errors.New("mapper failed") }
		}))
		tap(t, srv, nil).Want(t, 500)
	})
}

func TestLastLoginMethod(t *testing.T) {
	t.Parallel()
	srv := newServer(t, onetap.Config{}, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, lastloginmethod.New(lastloginmethod.Config{StoreInDatabase: true}))
	})
	r := tap(t, srv, nil).Want(t, 200)
	if c, _ := r.Cookie("better-auth.last_used_login_method"); c.Value != "google" {
		t.Errorf("cookie %+v", c)
	}
	if u, err := srv.Users.ByEmail(t.Context(), googleEmail); err != nil || u.Extra["lastLoginMethod"] != "google" {
		t.Errorf("user %+v, %v", u, err)
	}
}

func TestCall(t *testing.T) {
	t.Parallel()
	p := onetap.New(onetap.Config{})
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) })
	res, err := p.API.Callback.Call(t.Context(), onetap.CallbackInput{IDToken: token(t, srv, nil)})
	if err != nil || res.User.Email != googleEmail {
		t.Errorf("%+v, %v", res, err)
	}
	_, err = p.API.Callback.Call(t.Context(), onetap.CallbackInput{IDToken: "garbage"})
	if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Status != 400 {
		t.Errorf("error %v", err)
	}
}
