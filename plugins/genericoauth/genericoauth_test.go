package genericoauth_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	issuer       = "https://idp.test"
	discoveryURL = issuer + "/.well-known/openid-configuration"
)

// newIDP returns a provider with a user nobody knows yet.
func newIDP() *betterauthtest.IdentityProvider {
	idp := betterauthtest.NewIdentityProvider(issuer)
	idp.ClientID, idp.ClientSecret = "client", "secret"
	idp.SetUser(user("idp-1", "ada@example.com"))
	return idp
}

func user(sub, email string, more ...map[string]any) map[string]any {
	claims := map[string]any{"sub": sub, "email": email, "email_verified": true, "name": "Ada", "picture": "https://images.test/ada.png"}
	for _, m := range more {
		maps.Copy(claims, m)
	}
	maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
	return claims
}

// discovered is a provider with a discovery document, plain one without.
func discovered(edit ...func(*genericoauth.ProviderConfig)) genericoauth.ProviderConfig {
	c := genericoauth.ProviderConfig{
		ID: "acme", ClientID: "client", ClientSecret: "secret", DiscoveryURL: discoveryURL, Scopes: []string{"openid", "email"},
	}
	for _, f := range edit {
		f(&c)
	}
	return c
}

func plain(edit ...func(*genericoauth.ProviderConfig)) genericoauth.ProviderConfig {
	return discovered(append([]func(*genericoauth.ProviderConfig){func(c *genericoauth.ProviderConfig) {
		c.DiscoveryURL, c.Scopes = "", []string{"email"}
		c.AuthorizationURL, c.TokenURL, c.UserInfoURL = issuer+"/authorize", issuer+"/token", issuer+"/userinfo"
	}}, edit...)...)
}

// start runs a server with the providers. The fake provider is reachable while
// it starts.
func start(t *testing.T, idp *betterauthtest.IdentityProvider, providers []genericoauth.ProviderConfig, more ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		if idp != nil {
			network(c).Add(idp)
		}
		c.Plugins = append(c.Plugins, genericoauth.New(genericoauth.Config{Providers: providers}))
	}}, more...)...)
}

func network(c *betterauth.Config) *betterauthtest.Network {
	return c.HTTPClient.Transport.(*betterauthtest.Network)
}

func one(c genericoauth.ProviderConfig) []genericoauth.ProviderConfig {
	return []genericoauth.ProviderConfig{c}
}

type started struct {
	URL string `json:"url"`
}

// begin starts a sign-in and returns the URL of the provider.
func begin(t *testing.T, browser *betterauthtest.Client, provider string, more map[string]any) string {
	t.Helper()
	body := map[string]any{"provider": provider, "callbackURL": "/done", "newUserCallbackURL": "/new", "errorCallbackURL": "/failed"}
	maps.Copy(body, more)
	return browser.Post(t, "/sign-in/social", body).Want(t, 200).Decode[started](t).URL
}

// signIn goes through a whole sign-in and returns where the user ends up.
func signIn(t *testing.T, browser *betterauthtest.Client, provider string, more map[string]any) string {
	t.Helper()
	return browser.Follow(t, begin(t, browser, provider, more)).Want(t, 302).Location()
}

func query(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func session(t *testing.T, browser *betterauthtest.Client) *betterauth.SessionUser {
	t.Helper()
	return browser.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.SessionUser](t)
}

func accounts(t *testing.T, srv *betterauthtest.Instance, provider string) []betterauth.Account {
	t.Helper()
	list, err := srv.DB().Find[betterauth.Account](t.Context(), db.Eq("providerId", provider))
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func accountIDs(t *testing.T, srv *betterauthtest.Instance, provider string) string {
	t.Helper()
	var ids []string
	for _, a := range accounts(t, srv, provider) {
		ids = append(ids, a.AccountID)
	}
	slices.Sort(ids)
	return strings.Join(ids, " ")
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	idp := newIDP()
	srv := start(t, idp, one(discovered()))
	browser := srv.Client()

	target := begin(t, browser, "acme", nil)
	if !strings.HasPrefix(target, issuer+"/authorize?") {
		t.Errorf("authorization URL %s", target)
	}
	if browser.Cookie("better-auth.state") == "" {
		t.Error("no state cookie")
	}
	r := browser.Follow(t, target)
	if r.Location() != "/new" {
		t.Fatalf("a new user is sent to %s", r.Location())
	}
	if c, ok := r.Cookie("better-auth.state"); !ok || c.Value != "" || c.Path != "/" {
		t.Errorf("state cookie after the callback: %+v", c)
	}
	s := session(t, browser)
	if s == nil || s.User.Email != "ada@example.com" || s.User.Name != "Ada" || !s.User.EmailVerified || *s.User.Image != "https://images.test/ada.png" || s.Session.UserID != s.User.ID {
		t.Errorf("session %+v", s)
	}
	if got := accountIDs(t, srv, "acme"); got != "idp-1" {
		t.Errorf("account ids %q", got)
	}

	other := srv.Client()
	if to := signIn(t, other, "acme", nil); to != "/done" {
		t.Errorf("a known user is sent to %s", to)
	}
	if again := session(t, other); again == nil || again.User.ID != s.User.ID {
		t.Errorf("session %+v", again)
	}
	srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "unknown"}).WantError(t, 404, betterauth.ErrProviderNotFound)
}

func TestAuthorizationURL(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		config genericoauth.ProviderConfig
		body   map[string]any
		want   map[string]string // "" for a missing parameter
	}{
		"discovery": {discovered(), nil, map[string]string{
			"client_id": "client", "response_type": "code", "scope": "openid email", "code_challenge_method": "S256",
			"redirect_uri": betterauthtest.BaseURL + "/api/auth/callback/acme", "prompt": "", "access_type": "", "response_mode": "",
		}},
		"openid is added": {
			discovered(func(c *genericoauth.ProviderConfig) { c.Scopes = []string{"email"} }), nil,
			map[string]string{"scope": "openid email"},
		},
		"scopes of the client": {
			plain(func(c *genericoauth.ProviderConfig) { c.Scopes = []string{"email", "profile"} }),
			map[string]any{"scopes": []string{"calendar"}},
			map[string]string{"scope": "calendar email profile"},
		},
		"options": {
			plain(func(c *genericoauth.ProviderConfig) {
				c.Prompt, c.AccessType, c.ResponseMode, c.ResponseType = "consent", "offline", "form_post", "code"
				c.DisablePKCE, c.RedirectURI = true, "https://app.example.com/back"
				c.AuthorizationParams = netx.Params("audience", "api", "nonce", "fixed", "state", "fixed", "hd", "a")
			}),
			map[string]any{"additionalParams": map[string]string{"hd": "b"}, "loginHint": "ada"},
			map[string]string{
				"prompt": "consent", "access_type": "offline", "response_mode": "form_post", "code_challenge": "",
				"redirect_uri": "https://app.example.com/back", "audience": "api", "nonce": "", "hd": "b", "login_hint": "ada",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, newIDP(), one(test.config))
			q := query(t, begin(t, srv.Client(), "acme", test.body))
			for name, want := range test.want {
				if got := q.Get(name); got != want {
					t.Errorf("%s is %q, want %q", name, got, want)
				}
			}
			if q.Get("state") == "" || q.Get("state") == "fixed" {
				t.Errorf("state %q", q.Get("state"))
			}
		})
	}
}

// The redirect URI follows the host of the request.
func TestRedirectURI(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ basePath, want string }{
		"default base path": {"", "https://tenant.example.com/api/auth/callback/acme"},
		"custom base path":  {"/custom", "https://tenant.example.com/custom/callback/acme"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, newIDP(), one(plain()), func(c *betterauth.Config) {
				c.BaseURL, c.BasePath = "", test.basePath
				c.DynamicBaseURL = &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"tenant.example.com"}, Protocol: "https"}
			})
			if got := query(t, begin(t, srv.Client(), "acme", nil)).Get("redirect_uri"); got != test.want {
				t.Errorf("redirect_uri %q, want %q", got, test.want)
			}
			builtIn := strings.Replace(test.want, "acme", "google", 1)
			if got := query(t, begin(t, srv.Client(), "google", nil)).Get("redirect_uri"); got != builtIn {
				t.Errorf("redirect_uri %q, want %q", got, builtIn)
			}
		})
	}
}

func TestTokenRequest(t *testing.T) {
	t.Parallel()
	key, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(audience oauth.AssertionAudience) oauth.ClientAuth {
		auth, err := oauth.SignedAssertion(key, oauth.AssertionOptions{Audience: audience})
		if err != nil {
			t.Fatal(err)
		}
		return auth
	}
	audience := func(want, typ string) func(t *testing.T, r betterauthtest.OutgoingRequest) {
		return func(t *testing.T, r betterauthtest.OutgoingRequest) {
			if _, err := jose.Verify[jose.Claims](t.Context(), r.Form().Get("client_assertion"), key, jose.Expect{Audiences: []string{want}, Type: typ}); err != nil {
				t.Error(err)
			}
		}
	}
	for name, test := range map[string]struct {
		edit func(*genericoauth.ProviderConfig)
		want func(t *testing.T, r betterauthtest.OutgoingRequest)
	}{
		"default": {func(*genericoauth.ProviderConfig) {}, func(t *testing.T, r betterauthtest.OutgoingRequest) {
			f := r.Form()
			if f.Get("client_id") != "client" || f.Get("client_secret") != "secret" || f.Get("code_verifier") == "" || f.Get("grant_type") != "authorization_code" {
				t.Errorf("form %v", f)
			}
		}},
		"basic with parameters and headers": {func(c *genericoauth.ProviderConfig) {
			c.Auth = oauth.AuthBasic
			c.TokenParams = netx.Params("audience", "api", "grant_type", "password")
			c.TokenHeader = http.Header{"X-Staging": {"token"}}
			c.DisablePKCE = true
		}, func(t *testing.T, r betterauthtest.OutgoingRequest) {
			f := r.Form()
			if user, _, _ := oauth.DecodeBasicCredentials(r.Header.Get("Authorization")); user != "client" || f.Has("client_secret") {
				t.Errorf("authorization %q, form %v", r.Header.Get("Authorization"), f)
			}
			if f.Get("audience") != "api" || f.Get("grant_type") != "authorization_code" || f.Has("code_verifier") || r.Header.Get("X-Staging") != "token" {
				t.Errorf("form %v, header %v", f, r.Header)
			}
		}},
		"private key, for the issuer": {func(c *genericoauth.ProviderConfig) {
			c.ClientSecret, c.Auth = "", signed(oauth.AudienceIssuer)
		}, audience(issuer, "client-authentication+jwt")},
		"private key, for the issuer by default": {func(c *genericoauth.ProviderConfig) {
			c.ClientSecret, c.Auth = "", signed("")
		}, audience(issuer, "client-authentication+jwt")},
		"private key, no issuer": {func(c *genericoauth.ProviderConfig) {
			c.DiscoveryURL, c.Scopes, c.ClientSecret, c.Auth = "", nil, "", signed("")
			c.AuthorizationURL, c.TokenURL, c.UserInfoURL = issuer+"/authorize", issuer+"/token", issuer+"/userinfo"
			c.AccountSubject = func(_ context.Context, _ *oauth.Tokens, p *oauth.Profile) (string, error) { return p.Email, nil }
		}, audience(issuer+"/token", "JWT")},
		"custom": {func(c *genericoauth.ProviderConfig) {
			c.ClientSecret, c.TokenHeader = "", http.Header{"X-Staging": {"token"}}
			c.Auth = oauth.ClientAuthFunc(func(_ context.Context, r *oauth.TokenRequest) error {
				r.Header.Set("Authorization", oauth.EncodeBasicCredentials("client", "secret"))
				return nil
			})
		}, func(t *testing.T, r betterauthtest.OutgoingRequest) {
			if user, _, _ := oauth.DecodeBasicCredentials(r.Header.Get("Authorization")); user != "client" || r.Header.Get("X-Staging") != "token" || r.Form().Has("client_id") {
				t.Errorf("header %v, form %v", r.Header, r.Form())
			}
		}},
		"private key": {func(c *genericoauth.ProviderConfig) {
			c.ClientSecret = ""
			c.Auth = oauth.PrivateKeyJWT(func(_ context.Context, r oauth.AssertionRequest) (string, error) {
				return jose.SignFor(key, jose.Claims{Issuer: r.ClientID, Audience: jose.Audience{r.TokenURL}}, time.Minute)
			})
		}, func(t *testing.T, r betterauthtest.OutgoingRequest) {
			f := r.Form()
			if f.Get("client_assertion_type") != oauth.ClientAssertionType || f.Has("client_secret") {
				t.Errorf("form %v", f)
			}
			if _, err := jose.Verify[jose.Claims](t.Context(), f.Get("client_assertion"), key, jose.Expect{Audiences: []string{issuer + "/token"}}); err != nil {
				t.Error(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, newIDP(), one(discovered(test.edit)))
			if to := signIn(t, srv.Client(), "acme", nil); to != "/new" {
				t.Fatalf("sent to %s", to)
			}
			for _, r := range srv.Network.Requests("idp.test") {
				if r.URL.Path == "/token" {
					test.want(t, r)
				}
			}
		})
	}
}

// Without an issuer there is nobody to make the assertion for, so no request is
// sent.
func TestAssertionWithoutIssuer(t *testing.T) {
	t.Parallel()
	key, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := oauth.SignedAssertion(key, oauth.AssertionOptions{Audience: oauth.AudienceIssuer})
	if err != nil {
		t.Fatal(err)
	}
	srv := start(t, newIDP(), one(plain(func(c *genericoauth.ProviderConfig) { c.ClientSecret, c.Auth = "", auth })))
	to := signIn(t, srv.Client(), "acme", nil)
	if n := len(srv.Network.Requests("idp.test")); to != "/failed?error=invalid_code" || n != 0 {
		t.Errorf("sent to %s after %d requests", to, n)
	}
}

func TestCustomExchange(t *testing.T) {
	t.Parallel()
	t.Run("GET", func(t *testing.T) {
		t.Parallel()
		idp := newIDP()
		idp.SetUser(user("idp-1", "ada@example.com", map[string]any{"id": "id-1"}))
		idp.Handle("/legacy-token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Query().Get("code") == "" {
				http.Error(w, "bad request", 400)
				return
			}
			res, _ := idp.Tokens("email")
			_ = json.MarshalWrite(w, map[string]any{"token": res["access_token"]})
		}))
		var got oauth.CodeExchange
		var srv *betterauthtest.Instance
		srv = start(t, idp, one(plain(func(c *genericoauth.ProviderConfig) {
			c.TokenURL = ""
			c.AccessTokenExpiresIn = time.Hour
			c.Exchange = func(ctx context.Context, req oauth.CodeExchange) (*oauth.Tokens, error) {
				got = req
				r, err := http.NewRequestWithContext(ctx, http.MethodGet, issuer+"/legacy-token?code="+url.QueryEscape(req.Code), nil)
				if err != nil {
					return nil, err
				}
				var res struct {
					Token string `json:"token"`
				}
				err = oauth.Fetcher{Client: srv.HTTPClient()}.JSON(r, &res)
				return &oauth.Tokens{AccessToken: res.Token}, err
			}
		})))
		if to := signIn(t, srv.Client(), "acme", nil); to != "/new" {
			t.Fatalf("sent to %s", to)
		}
		if got.Code == "" || got.CodeVerifier == "" || got.RedirectURI != betterauthtest.BaseURL+"/api/auth/callback/acme" {
			t.Errorf("request %+v", got)
		}
		acc := accounts(t, srv, "acme")[0]
		if acc.AccessTokenExpiresAt == nil || time.Until(*acc.AccessTokenExpiresAt) < 59*time.Minute {
			t.Errorf("the token expires at %v", acc.AccessTokenExpiresAt)
		}
	})
	t.Run("fails", func(t *testing.T) {
		t.Parallel()
		srv := start(t, newIDP(), one(plain(func(c *genericoauth.ProviderConfig) {
			c.Exchange = func(context.Context, oauth.CodeExchange) (*oauth.Tokens, error) { return nil, errors.New("failed") }
		})))
		if to := signIn(t, srv.Client(), "acme", nil); to != "/failed?error=invalid_code" {
			t.Errorf("sent to %s", to)
		}
	})
}

// Which value names the account must not depend on what a response contains.
func TestAccountSubject(t *testing.T) {
	t.Parallel()
	load := func(p oauth.Profile) func(*genericoauth.ProviderConfig) {
		return func(c *genericoauth.ProviderConfig) {
			c.LoadProfile = func(context.Context, *oauth.Tokens) (*oauth.Profile, error) {
				p.Email, p.Name = "ada@example.com", "Ada"
				return &p, nil
			}
		}
	}
	field := func(name string) func(*genericoauth.ProviderConfig) {
		return func(c *genericoauth.ProviderConfig) {
			c.AccountSubject = func(_ context.Context, _ *oauth.Tokens, p *oauth.Profile) (string, error) {
				s, _ := p.Raw[name].(string)
				return s, nil
			}
		}
	}
	const refused = "/failed?error=unable_to_get_user_info"
	for name, test := range map[string]struct {
		config genericoauth.ProviderConfig
		user   map[string]any
		want   string // account id, empty if the sign-in is refused
	}{
		"number":                                {plain(), map[string]any{"id": 123456789}, "123456789"},
		"large number":                          {plain(), map[string]any{"id": 9007199254740991}, "9007199254740991"},
		"plain OAuth uses id":                   {plain(), map[string]any{"id": "id-1"}, "id-1"},
		"plain OAuth without id":                {plain(), nil, ""},
		"plain OAuth with an empty id":          {plain(), map[string]any{"id": ""}, ""},
		"no identifier":                         {plain(), map[string]any{"sub": nil}, ""},
		"OpenID Connect uses sub":               {discovered(), map[string]any{"email": nil, "id": "id-1"}, "idp-1"},
		"OpenID Connect with an empty id":       {discovered(), map[string]any{"id": ""}, "idp-1"},
		"OpenID Connect with a null id":         {discovered(func(c *genericoauth.ProviderConfig) { c.Scopes = nil }), map[string]any{"id": nil}, "idp-1"},
		"other member":                          {plain(field("user_name")), map[string]any{"user_name": "ada"}, "ada"},
		"other member that is missing":          {plain(field("user_name")), nil, ""},
		"custom profile with a number":          {plain(load(oauth.Profile{Raw: map[string]any{"id": 42.0}})), nil, "42"},
		"custom profile with a subject":         {plain(load(oauth.Profile{Subject: "s-1"})), nil, "s-1"},
		"custom profile without identifier":     {plain(load(oauth.Profile{})), nil, ""},
		"custom profile and another subject":    {discovered(load(oauth.Profile{Raw: map[string]any{"sub": "other"}})), nil, ""},
		"custom profile without sub":            {discovered(load(oauth.Profile{Raw: map[string]any{"account": "a-1"}})), nil, "idp-1"},
		"custom profile without sub, by member": {discovered(load(oauth.Profile{Raw: map[string]any{"account": "a-1"}}), field("account")), nil, "a-1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := newIDP()
			idp.SetUser(user("idp-1", "ada@example.com"))
			idp.EditUserInfo = func(claims map[string]any) {
				maps.Copy(claims, test.user)
				maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
				claims["email"] = "ada@example.com"
			}
			// Without an address in the ID token the user info endpoint is asked.
			idp.EditIDToken = func(claims map[string]any) { delete(claims, "email") }
			srv := start(t, idp, one(test.config))
			to := signIn(t, srv.Client(), "acme", nil)
			if test.want == "" {
				if to != refused || accountIDs(t, srv, "acme") != "" {
					t.Errorf("sent to %s with the account %q", to, accountIDs(t, srv, "acme"))
				}
				return
			}
			if got := accountIDs(t, srv, "acme"); to != "/new" || got != test.want {
				t.Fatalf("sent to %s with the account %q, want %q", to, got, test.want)
			}
			// The same account signs in again.
			if to := signIn(t, srv.Client(), "acme", nil); to != "/done" || len(accounts(t, srv, "acme")) != 1 {
				t.Errorf("the second sign-in leads to %s", to)
			}
		})
	}
}

// Users who share an address, a name or a mutable id stay apart or together as
// the subject says.
func TestAccountIdentity(t *testing.T) {
	t.Parallel()
	t.Run("different subjects with one id", func(t *testing.T) {
		t.Parallel()
		idp := newIDP()
		srv := start(t, idp, one(discovered()))
		for _, name := range []string{"ada", "bob"} {
			idp.SetUser(user("sub-"+name, name+"@example.com", map[string]any{"id": "reused"}))
			if to := signIn(t, srv.Client(), "acme", nil); to != "/new" {
				t.Errorf("%s is sent to %s", name, to)
			}
		}
		if got := accountIDs(t, srv, "acme"); got != "sub-ada sub-bob" {
			t.Errorf("accounts %q", got)
		}
	})
	t.Run("two providers with one user", func(t *testing.T) {
		t.Parallel()
		idp := newIDP()
		srv := start(t, idp, []genericoauth.ProviderConfig{discovered(), discovered(func(c *genericoauth.ProviderConfig) { c.ID = "alias" })})
		first, second := srv.Client(), srv.Client()
		signIn(t, first, "acme", nil)
		idp.SetUser(user("idp-1", "ada@example.com", map[string]any{"name": "Renamed", "id": "new"}))
		if to := signIn(t, second, "alias", nil); to != "/done" {
			t.Errorf("sent to %s", to)
		}
		if a, b := session(t, first), session(t, second); a.User.ID != b.User.ID {
			t.Error("the providers have different users")
		}
		if accountIDs(t, srv, "acme") != "idp-1" || accountIDs(t, srv, "alias") != "idp-1" {
			t.Error("each provider needs its account")
		}
	})
}

func TestMapProfile(t *testing.T) {
	t.Parallel()
	idp := newIDP()
	idp.SetUser(map[string]any{"id": 12345678, "username": "ada_runs", "firstname": "Ada", "lastname": "Lovelace", "profile": "https://images.test/a.png"})
	srv := start(t, idp, one(plain(func(c *genericoauth.ProviderConfig) {
		c.UpdateUserInfo = true
		c.MapProfile = func(_ context.Context, p *oauth.Profile) error {
			str := func(name string) string { s, _ := p.Raw[name].(string); return s }
			p.Name, p.Email, p.Image = str("firstname")+" "+str("lastname"), str("username")+"@strava.test", str("profile")
			p.EmailVerified, p.Subject = true, "ignored"
			p.Extra["nickname"] = str("username")
			return nil
		}
	})), func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "nickname", Kind: db.KindString, Nullable: true}}
	})
	browser := srv.Client()
	if to := signIn(t, browser, "acme", nil); to != "/new" {
		t.Fatalf("sent to %s", to)
	}
	u := session(t, browser).User
	if u.Name != "Ada Lovelace" || u.Email != "ada_runs@strava.test" || !u.EmailVerified || *u.Image != "https://images.test/a.png" || u.Extra["nickname"] != "ada_runs" {
		t.Errorf("user %+v", u)
	}
	if got := accountIDs(t, srv, "acme"); got != "12345678" {
		t.Errorf("account %q", got)
	}
	acc := accounts(t, srv, "acme")[0]
	info := browser.Get(t, "/account-info?accountId="+acc.ID).Want(t, 200).Decode[map[string]any](t)
	if data, _ := info["data"].(map[string]any); data["username"] != "ada_runs" || data["emailVerified"] != false {
		t.Errorf("raw profile %v", info)
	}
	t.Run("fails", func(t *testing.T) {
		srv := start(t, newIDP(), one(discovered(func(c *genericoauth.ProviderConfig) {
			c.MapProfile = func(context.Context, *oauth.Profile) error { return errors.New("mapper failed") }
		})))
		browser := srv.Client()
		browser.Follow(t, begin(t, browser, "acme", nil)).Want(t, 500)
	})
}

func TestNoEmail(t *testing.T) {
	t.Parallel()
	idp := newIDP()
	idp.SetUser(map[string]any{"id": "1", "name": "Ada"})
	srv := start(t, idp, one(plain(func(c *genericoauth.ProviderConfig) {
		c.MapProfile = func(context.Context, *oauth.Profile) error { return nil }
	})))
	if to := signIn(t, srv.Client(), "acme", nil); to != "/failed?error=email_not_found" {
		t.Errorf("sent to %s", to)
	}
}

func TestPolicies(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		edit  func(*genericoauth.ProviderConfig)
		body  map[string]any
		user  map[string]any
		want  string
		users int
	}{
		"no sign-up":                {func(c *genericoauth.ProviderConfig) { c.DisableSignUp = true }, map[string]any{"requestSignUp": true}, nil, "/failed?error=signup_disabled", 0},
		"no implicit sign-up":       {func(c *genericoauth.ProviderConfig) { c.DisableImplicitSignUp = true }, nil, nil, "/failed?error=signup_disabled", 0},
		"requested sign-up":         {func(c *genericoauth.ProviderConfig) { c.DisableImplicitSignUp = true }, map[string]any{"requestSignUp": true}, nil, "/new", 1},
		"verified email required":   {func(c *genericoauth.ProviderConfig) { c.RequireEmailVerification = true }, nil, map[string]any{"email_verified": "false"}, "/failed?error=email_not_verified", 1},
		"verified email is present": {func(c *genericoauth.ProviderConfig) { c.RequireEmailVerification = true }, nil, map[string]any{"email_verified": "true"}, "/new", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := newIDP()
			idp.SetUser(user("idp-1", "ada@example.com", test.user))
			srv := start(t, idp, one(discovered(test.edit)))
			browser := srv.Client()
			if to := signIn(t, browser, "acme", test.body); to != test.want {
				t.Errorf("sent to %s, want %s", to, test.want)
			}
			if signedIn := session(t, browser) != nil; signedIn != (test.want == "/new") {
				t.Errorf("signed in: %t", signedIn)
			}
			if n, _ := srv.DB().Count[betterauth.User](t.Context(), db.Eq("email", "ada@example.com")); n != test.users {
				t.Errorf("%d users", n)
			}
		})
	}
}

// Some providers send the claim as a string. "false" is not true.
func TestEmailVerifiedAsText(t *testing.T) {
	t.Parallel()
	for claim, want := range map[any]string{"false": "/failed?error=account_not_linked", "true": "/done", true: "/done", "TRUE": "/failed?error=account_not_linked"} {
		for _, config := range []genericoauth.ProviderConfig{
			discovered(), plain(func(c *genericoauth.ProviderConfig) {
				c.AccountSubject = func(_ context.Context, _ *oauth.Tokens, p *oauth.Profile) (string, error) { return "a", nil }
			}),
		} {
			idp := newIDP()
			idp.SetUser(user("idp-1", betterauthtest.TestUser().Email, map[string]any{"email_verified": claim}))
			srv := start(t, idp, one(config))
			if _, err := srv.DB().UpdateAll[betterauth.User](t.Context(), db.Patch{"emailVerified": true}, db.Ne("id", "")); err != nil {
				t.Fatal(err)
			}
			if to := signIn(t, srv.Client(), "acme", nil); to != want {
				t.Errorf("%v: an existing user is sent to %s, want %s", claim, to, want)
			}

			idp.SetUser(user("idp-2", "new@example.com", map[string]any{"email_verified": claim}))
			if config.AccountSubject == nil {
				browser := srv.Client()
				signIn(t, browser, "acme", nil)
				if got := session(t, browser).User.EmailVerified; got != (want == "/done") {
					t.Errorf("%v: a new user has a verified address: %t", claim, got)
				}
			}
		}
	}
}

func TestIDTokens(t *testing.T) {
	t.Parallel()
	stranger, err := jose.GenerateRSAKey(jose.RS256, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const refused = "/failed?error=unable_to_get_user_info"
	replace := func(change func(claims map[string]any), key *jose.Key) func(map[string]any) {
		return func(res map[string]any) {
			token, _ := jose.DecodeUnverified[map[string]any](res["id_token"].(string))
			if change != nil {
				change(token.Claims)
			}
			res["id_token"], _ = jose.Sign(key, token.Header, token.Claims)
		}
	}
	for name, test := range map[string]struct {
		config genericoauth.ProviderConfig
		claims func(map[string]any)
		tokens func(map[string]any)
		want   string
		nonce  bool // is sent
	}{
		"verified":             {config: discovered(), want: "/new", nonce: true},
		"foreign key":          {config: discovered(), tokens: replace(nil, stranger.WithID("test-key")), want: refused, nonce: true},
		"other issuer":         {config: discovered(), claims: func(c map[string]any) { c["iss"] = "https://evil.test" }, want: refused, nonce: true},
		"other audience":       {config: discovered(), claims: func(c map[string]any) { c["aud"] = "another" }, want: refused, nonce: true},
		"other nonce":          {config: discovered(), claims: func(c map[string]any) { c["nonce"] = "other" }, want: refused, nonce: true},
		"no nonce":             {config: discovered(), claims: func(c map[string]any) { delete(c, "nonce") }, want: refused, nonce: true},
		"nonce turned off":     {config: discovered(func(c *genericoauth.ProviderConfig) { c.DisableNonce = true }), want: "/new"},
		"other subject":        {config: discovered(), claims: func(c map[string]any) { c["sub"] = "other"; delete(c, "email") }, want: refused, nonce: true},
		"without discovery":    {config: plain(func(c *genericoauth.ProviderConfig) { c.Scopes = []string{"openid"}; c.UserInfoURL = "" }), tokens: replace(nil, stranger), want: "/new"},
		"broken, no discovery": {config: plain(), tokens: func(res map[string]any) { res["id_token"] = "garbage" }, want: refused},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := newIDP()
			idp.EditIDToken, idp.EditTokens = test.claims, test.tokens
			srv := start(t, idp, one(test.config))
			browser := srv.Client()
			target := begin(t, browser, "acme", nil)
			if got := query(t, target).Get("nonce") != ""; got != test.nonce {
				t.Errorf("a nonce was sent: %t", got)
			}
			if to := browser.Follow(t, target).Location(); to != test.want {
				t.Errorf("sent to %s, want %s", to, test.want)
			}
		})
	}
	t.Run("state without a nonce", func(t *testing.T) {
		t.Parallel()
		srv := start(t, newIDP(), one(discovered()))
		browser := srv.Client()
		target := begin(t, browser, "acme", nil)
		v, err := srv.DB().First[betterauth.Verification](t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var state map[string]any
		if err := json.Unmarshal([]byte(v.Value), &state); err != nil {
			t.Fatal(err)
		}
		delete(state, "idTokenNonce")
		value, _ := json.Marshal(state)
		if _, err := srv.DB().Update[betterauth.Verification](t.Context(), db.Patch{"value": string(value)}, db.Eq("id", v.ID)); err != nil {
			t.Fatal(err)
		}
		if to := browser.Follow(t, target).Location(); to != "/failed?error=nonce_binding_missing" {
			t.Errorf("sent to %s", to)
		}
	})
}

// A client can post any access token next to a valid ID token, so only the
// latter says who the user is.
func TestPostedIDToken(t *testing.T) {
	t.Parallel()
	idp := newIDP()
	srv := start(t, idp, one(discovered()))
	post := func(claims map[string]any) *betterauthtest.Reply {
		token, err := idp.IDToken(claims)
		if err != nil {
			t.Fatal(err)
		}
		return srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "acme", "idToken": map[string]any{"token": token, "accessToken": "of-somebody-else"}})
	}
	post(nil).Want(t, 200)
	if got := accountIDs(t, srv, "acme"); got != "idp-1" {
		t.Errorf("accounts %q", got)
	}
	post(map[string]any{"sub": "idp-2", "email": nil}).Want(t, 401)
	post(map[string]any{"aud": "another"}).Want(t, 401)
	for _, r := range srv.Network.Requests("idp.test") {
		if r.URL.Path == "/userinfo" {
			t.Error("the access token of the client was used")
		}
	}

	t.Run("custom profile", func(t *testing.T) {
		var received []oauth.Tokens
		srv := start(t, idp, one(discovered(func(c *genericoauth.ProviderConfig) {
			c.LoadProfile = func(_ context.Context, tokens *oauth.Tokens) (*oauth.Profile, error) {
				received = append(received, *tokens)
				return nil, oauth.ErrNoProfile
			}
		})))
		token, err := idp.IDToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"/sign-in/social", "/link-social"} {
			received = nil
			body := func(token string) map[string]any {
				return map[string]any{"provider": "acme", "idToken": map[string]any{"token": token, "accessToken": "a", "refreshToken": "r"}}
			}
			srv.SignIn(t).Post(t, path, body("invalid")).Want(t, 401)
			if received != nil {
				t.Errorf("%s: an invalid token reached LoadProfile", path)
			}
			srv.SignIn(t).Post(t, path, body(token)).Want(t, 401)
			if len(received) != 1 || received[0].IDToken != token || received[0].AccessToken != "" || received[0].RefreshToken != "" {
				t.Errorf("%s: LoadProfile got %+v", path, received)
			}
		}
	})
	t.Run("without discovery", func(t *testing.T) {
		srv := start(t, idp, one(plain()))
		srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "acme", "idToken": map[string]any{"token": "x"}}).
			WantError(t, 404, betterauth.ErrIDTokenNotSupported)
	})
}

func TestAccountInfo(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := start(t, newIDP(), one(discovered(func(c *genericoauth.ProviderConfig) {
			c.LoadProfile = func(context.Context, *oauth.Tokens) (*oauth.Profile, error) {
				return &oauth.Profile{Email: "ada@example.com", Name: "Ada", Raw: map[string]any{"account_id": "a-1"}}, nil
			}
		})))
		browser := srv.Client()
		signIn(t, browser, "acme", nil)
		path := "/account-info?accountId=" + accounts(t, srv, "acme")[0].ID
		check := func(when string) {
			t.Helper()
			res := browser.Get(t, path).Want(t, 200).Decode[map[string]any](t)
			if data, _ := res["data"].(map[string]any); data["account_id"] != "a-1" {
				t.Errorf("%s: %v", when, res)
			}
		}
		check("stored tokens")
		time.Sleep(2 * time.Hour)
		check("refreshed tokens")
		if acc := accounts(t, srv, "acme")[0]; acc.AccessTokenExpiresAt.Before(time.Now()) {
			t.Error("the tokens were not refreshed")
		}
	})
}

func TestRefresh(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		edit   func(*genericoauth.ProviderConfig)
		header string
		want   url.Values // extra parameters, nil if there is no refresh
	}{
		"unknown lifetime": {func(*genericoauth.ProviderConfig) {}, "", nil},
		"lifetime from the configuration": {func(c *genericoauth.ProviderConfig) {
			c.AccessTokenExpiresIn = time.Hour
			c.TokenHeader = http.Header{"X-Staging": {"token"}}
		}, "", url.Values{}},
		"parameters": {func(c *genericoauth.ProviderConfig) {
			c.AccessTokenExpiresIn = time.Hour
			c.RefreshParams = func(context.Context) (netx.Query, error) {
				return netx.Params("audience", "api", "grant_type", "password", "refresh_token", "other"), nil
			}
		}, "", url.Values{"audience": {"api"}}},
		"parameters from the request": {func(c *genericoauth.ProviderConfig) {
			c.AccessTokenExpiresIn = time.Hour
			c.RefreshParams = func(ctx context.Context) (netx.Query, error) {
				r, ok := betterauth.RequestFrom(ctx)
				if !ok {
					return netx.Query{}, errors.New("no request")
				}
				return netx.Params("scope", "org:"+r.Header.Get("X-Org")), nil
			}
		}, "org-1", url.Values{"scope": {"org:org-1"}}},
		"no parameters": {func(c *genericoauth.ProviderConfig) {
			c.AccessTokenExpiresIn = time.Hour
			c.RefreshParams = func(context.Context) (netx.Query, error) { return netx.Query{}, nil }
		}, "", url.Values{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				idp := newIDP()
				idp.EditTokens = func(res map[string]any) { delete(res, "expires_in") }
				srv := start(t, idp, one(discovered(test.edit)))
				browser := srv.Client()
				signIn(t, browser, "acme", nil)
				if test.header != "" {
					browser.SetHeader("X-Org", test.header)
				}
				acc := accounts(t, srv, "acme")[0]
				get := func() string {
					return browser.Post(t, "/get-access-token", map[string]any{"accountId": acc.ID}).Want(t, 200).Decode[struct {
						AccessToken string `json:"accessToken"`
					}](t).AccessToken
				}
				first := get()
				time.Sleep(2 * time.Hour)
				second := get()
				if (first != second) != (test.want != nil) {
					t.Fatalf("refreshed: %t", first != second)
				}
				var refreshes []betterauthtest.OutgoingRequest
				for _, r := range srv.Network.Requests("idp.test") {
					if r.URL.Path == "/token" && r.Form().Get("grant_type") == "refresh_token" {
						refreshes = append(refreshes, r)
					}
				}
				if test.want == nil {
					if len(refreshes) > 0 {
						t.Error("a token was refreshed")
					}
					return
				}
				if len(refreshes) != 1 {
					t.Fatalf("%d refresh requests", len(refreshes))
				}
				f := refreshes[0].Form()
				if f.Get("refresh_token") != *acc.RefreshToken {
					t.Errorf("refresh token %q", f.Get("refresh_token"))
				}
				for _, name := range []string{"grant_type", "refresh_token", "client_id", "client_secret"} {
					f.Del(name)
				}
				if f.Encode() != test.want.Encode() {
					t.Errorf("parameters %v, want %v", f, test.want)
				}
				if name == "lifetime from the configuration" && refreshes[0].Header.Get("X-Staging") != "token" {
					t.Error("TokenHeader was not sent")
				}
			})
		})
	}
}

func TestIDPInitiated(t *testing.T) {
	t.Parallel()
	allowed := discovered(func(c *genericoauth.ProviderConfig) { c.AllowIDPInitiated = true })
	for name, test := range map[string]struct {
		config genericoauth.ProviderConfig
		query  string
		bounce bool
	}{
		"allowed":     {allowed, "?code=portal", true},
		"not allowed": {discovered(), "?code=portal", false},
		"empty state": {allowed, "?code=portal&state=", false},
		"with state":  {allowed, "?code=portal&state=unknown", false},
		"no code":     {allowed, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, newIDP(), one(test.config))
			browser := srv.Client()
			to := browser.Open(t, "/callback/acme"+test.query).Want(t, 302).Location()
			if !test.bounce {
				if !strings.Contains(to, "/error?error=state_") {
					t.Errorf("sent to %s", to)
				}
				return
			}
			q := query(t, to)
			if !strings.HasPrefix(to, issuer+"/authorize?") || q.Get("state") == "" || q.Get("code_challenge") == "" {
				t.Fatalf("sent to %s", to)
			}
			if to := browser.Follow(t, to).Location(); to != betterauthtest.BaseURL {
				t.Errorf("the restarted flow ends at %s", to)
			}
			if session(t, browser) == nil {
				t.Error("not signed in")
			}
		})
	}
}

// RFC 9207: an answer that names another issuer belongs to another provider.
func TestIssuer(t *testing.T) {
	t.Parallel()
	idp := newIDP()
	idp.SendIssuer = true
	srv := start(t, idp, one(discovered()))
	if to := signIn(t, srv.Client(), "acme", nil); to != "/new" {
		t.Errorf("sent to %s", to)
	}
	browser := srv.Client()
	callback, err := idp.Authorize(begin(t, browser, "acme", nil))
	if err != nil {
		t.Fatal(err)
	}
	callback = strings.Replace(callback, "iss="+url.QueryEscape(issuer), "iss=https%3A%2F%2Fevil.test", 1)
	if to := browser.Open(t, callback).Location(); to != "/failed?error=issuer_mismatch" {
		t.Errorf("sent to %s", to)
	}
}

func TestLogout(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		edit   func(*genericoauth.ProviderConfig)
		body   map[string]any
		url    string
		params map[string]string
	}{
		"discovered": {func(*genericoauth.ProviderConfig) {}, map[string]any{}, issuer + "/logout", map[string]string{"client_id": ""}},
		"configured, with a target": {func(c *genericoauth.ProviderConfig) {
			c.EndSessionURL, c.PostLogoutRedirectURI = "https://sso.test/bye?x=1", "/signed-out"
		}, map[string]any{"state": "s"}, "https://sso.test/bye", map[string]string{
			"x": "1", "post_logout_redirect_uri": betterauthtest.BaseURL + "/signed-out", "client_id": "client", "state": "s",
		}},
		"target of the client": {func(*genericoauth.ProviderConfig) {}, map[string]any{"callbackURL": "/bye"}, issuer + "/logout", map[string]string{
			"post_logout_redirect_uri": betterauthtest.BaseURL + "/bye", "client_id": "client",
		}},
		"turned off": {func(c *genericoauth.ProviderConfig) { c.DisableProviderLogout = true }, map[string]any{}, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := newIDP()
			idp.Discovery = map[string]any{"end_session_endpoint": issuer + "/logout"}
			srv := start(t, idp, one(discovered(test.edit)))
			browser := srv.Client()
			signIn(t, browser, "acme", nil)
			res := browser.Post(t, "/sign-out", test.body).Want(t, 200).Decode[betterauth.SignOutResult](t)
			target, _, _ := strings.Cut(res.URL, "?")
			if target != test.url {
				t.Fatalf("logout URL %q, want %q", res.URL, test.url)
			}
			if test.url == "" {
				return
			}
			q := query(t, res.URL)
			if q.Get("id_token_hint") != *accounts(t, srv, "acme")[0].IDToken {
				t.Error("the ID token is missing")
			}
			for name, want := range test.params {
				if q.Get(name) != want {
					t.Errorf("%s is %q, want %q", name, q.Get(name), want)
				}
			}
		})
	}
}

func TestFlowFailures(t *testing.T) {
	t.Parallel()
	t.Run("user info endpoint fails", func(t *testing.T) {
		t.Parallel()
		idp := newIDP()
		idp.Handle("/userinfo", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "{}", 500) }))
		srv := start(t, idp, one(plain()))
		if to := signIn(t, srv.Client(), "acme", nil); to != "/failed?error=unable_to_get_user_info" {
			t.Errorf("sent to %s", to)
		}
	})
	t.Run("session hook refuses", func(t *testing.T) {
		t.Parallel()
		srv := start(t, newIDP(), one(discovered()), func(c *betterauth.Config) {
			c.TrustedOrigins = []string{"https://app.example.com"}
			c.EmailPassword.DisableSignUp = true
			c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error {
				return betterauth.NewError("BANNED", "You are banned").WithStatus(403)
			}
		})
		to := signIn(t, srv.Client(), "acme", map[string]any{"errorCallbackURL": "https://app.example.com/failed"})
		if to != "https://app.example.com/failed?error=BANNED&error_description=You+are+banned" {
			t.Errorf("sent to %s", to)
		}
	})
	t.Run("no endpoints", func(t *testing.T) {
		t.Parallel()
		srv := start(t, newIDP(), one(genericoauth.ProviderConfig{ID: "acme", ClientID: "client"}))
		srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "acme"}).WantError(t, 400, genericoauth.ErrInvalidConfiguration)
	})
	t.Run("callback without state", func(t *testing.T) {
		t.Parallel()
		srv := start(t, newIDP(), one(discovered()))
		if to := srv.Client().Open(t, "/callback/acme").Want(t, 302).Location(); !strings.Contains(to, "error=state_not_found") {
			t.Errorf("sent to %s", to)
		}
	})
}

// The ways to store the state and the account work with these providers, too.
func TestStorage(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"state in a cookie": func(c *betterauth.Config) { c.Account.StoreStateInCookie = true },
		"hashed identifiers": func(c *betterauth.Config) {
			c.Verification.Identifiers = map[string]secret.Storage{"": secret.Hashed}
		},
		"account in a cookie": func(c *betterauth.Config) {
			c.Account.StoreInCookie = true
			c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: betterauth.CacheJWE}
		},
		"stateless": func(c *betterauth.Config) { c.Database = nil },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, newIDP(), one(discovered()), configure)
			browser := srv.Client()
			target := begin(t, browser, "acme", nil)
			if name == "state in a cookie" {
				other := browser.Clone()
				forged := strings.Replace(target, "state=", "state=x", 1)
				if to := other.Follow(t, forged).Location(); !strings.Contains(to, "error=state_mismatch") {
					t.Errorf("another state leads to %s", to)
				}
			}
			if to := browser.Follow(t, target).Location(); to != "/new" {
				t.Fatalf("sent to %s", to)
			}
			if s := session(t, browser); s == nil || s.User.Email != "ada@example.com" {
				t.Errorf("session %+v", s)
			}
			if name == "account in a cookie" || name == "stateless" {
				browser.Post(t, "/get-access-token", map[string]any{"useAccountCookie": true}).Want(t, 200)
			}
		})
	}
}

// Another server without a database can use the account of an implicit link.
func TestStatelessLink(t *testing.T) {
	t.Parallel()
	idp := newIDP()
	providers := []genericoauth.ProviderConfig{discovered(), discovered(func(c *genericoauth.ProviderConfig) { c.ID = "second" })}
	stateless := func(c *betterauth.Config) { c.Database = nil }
	srv := start(t, idp, providers, stateless)
	browser := srv.Client()
	if to := signIn(t, browser, "acme", nil); to != "/new" {
		t.Fatalf("sent to %s", to)
	}
	first := session(t, browser).User.ID
	idp.SetUser(user("second-1", "ada@example.com"))
	if to := signIn(t, browser, "second", nil); to != "/done" {
		t.Fatalf("sent to %s", to)
	}
	if session(t, browser).User.ID != first {
		t.Error("the account belongs to another user")
	}
	other := start(t, idp, providers, stateless).Client()
	for _, name := range browser.CookieNames() {
		other.SetCookie(name, browser.Cookie(name))
	}
	if token := other.Post(t, "/get-access-token", map[string]any{"useAccountCookie": true}).Want(t, 200).Decode[map[string]any](t)["accessToken"]; token == nil {
		t.Error("no access token")
	}
}

func TestVerificationMail(t *testing.T) {
	t.Parallel()
	idp := newIDP()
	idp.SetUser(user("idp-1", "ada@example.com", map[string]any{"email_verified": false}))
	var link string
	srv := start(t, idp, one(discovered()), func(c *betterauth.Config) {
		c.EmailVerification.SendOnSignUp = betterauth.On
		c.EmailVerification.Send = func(_ context.Context, m betterauth.VerificationMail) error { link = m.URL; return nil }
		c.User.DeleteUser = betterauth.UserDeletionConfig{Enabled: true, SendVerification: func(_ context.Context, m betterauth.DeleteUserMail) error {
			link = m.URL
			return nil
		}}
	})
	browser := srv.Client()
	callback := betterauthtest.BaseURL + "/welcome?ref=oauth&plan=pro"
	signIn(t, browser, "acme", map[string]any{"callbackURL": callback})
	if got := query(t, link).Get("callbackURL"); got != callback {
		t.Errorf("callbackURL %q", got)
	}
	// Users without a password delete themselves with a link.
	browser.Post(t, "/delete-user", map[string]any{"callbackURL": "/gone"}).Want(t, 200)
	if to := browser.Open(t, link).Location(); to != "/gone" {
		t.Errorf("sent to %s", to)
	}
	if session(t, browser) != nil || len(accounts(t, srv, "acme")) != 0 {
		t.Error("the user still exists")
	}
}

func TestValidateUser(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){"database": nil, "stateless": func(c *betterauth.Config) { c.Database = nil }} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := newIDP()
			idp.SetUser(user("idp-1", "ada@example.com", map[string]any{"groups": []string{"guests"}}))
			var got betterauth.ProvisioningSource
			srv := start(t, idp, one(discovered()), configure, func(c *betterauth.Config) {
				c.User.Validate = func(_ context.Context, src betterauth.Provisioning) error {
					if src.Method != "oauth" {
						return nil
					}
					got = src.ProvisioningSource
					return &betterauth.Rejection{Reason: "not_a_member", Description: "Members only"}
				}
			})
			if to := signIn(t, srv.Client(), "acme", nil); to != "/failed?error=not_a_member&error_description=Members+only" {
				t.Errorf("sent to %s", to)
			}
			if groups, _ := got.Profile["groups"].([]any); got.ProviderID != "acme" || got.Action != betterauth.ActionCreateUser || len(groups) != 1 {
				t.Errorf("source %+v", got)
			}
		})
	}
}

// logBuffer collects log output.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestConfiguration(t *testing.T) {
	t.Parallel()
	named := func(ids ...string) (out []genericoauth.ProviderConfig) {
		for _, id := range ids {
			out = append(out, plain(func(c *genericoauth.ProviderConfig) { c.ID = id }))
		}
		return out
	}
	auth := func(method oauth.ClientAuth, secret string) []genericoauth.ProviderConfig {
		return one(plain(func(c *genericoauth.ProviderConfig) { c.Auth, c.ClientSecret = method, secret }))
	}
	assertion := oauth.PrivateKeyJWT(func(context.Context, oauth.AssertionRequest) (string, error) { return "", nil })
	header := func(name string) []genericoauth.ProviderConfig {
		return one(plain(func(c *genericoauth.ProviderConfig) { c.TokenHeader = http.Header{name: {"Bearer token"}} }))
	}
	es384, err := jose.GenerateKey(jose.ES384)
	if err != nil {
		t.Fatal(err)
	}
	const duplicate, shadow = "duplicate provider ids found", "shadows a social provider"
	for name, test := range map[string]struct {
		providers []genericoauth.ProviderConfig
		err, log  string
		not       string // must not be logged
	}{
		"one":                       {named("a"), "", "", duplicate},
		"unique ids":                {named("a", "b"), "", "", duplicate},
		"twice":                     {named("a", "a"), "", duplicate + ", the first one wins: a\"", ""},
		"three times":               {named("a", "a", "a"), "", duplicate + ", the first one wins: a\"", ""},
		"several":                   {named("a", "b", "a", "b", "c"), "", duplicate + ", the first one wins: a, b\"", ""},
		"built-in provider":         {named("google"), "", shadow, ""},
		"no id":                     {named(""), "ID must not be empty", "", ""},
		"private key and secret":    {auth(assertion, "secret"), "cannot be combined with a client secret", "", ""},
		"none and secret":           {auth(oauth.AuthNone, "secret"), "cannot be combined with a client secret", "", ""},
		"basic without secret":      {auth(oauth.AuthBasic, ""), "requires a client secret", "", ""},
		"post without secret":       {auth(oauth.AuthPost, ""), "requires a client secret", "", ""},
		"verified without document": {one(plain(func(c *genericoauth.ProviderConfig) { c.RequireVerifiedIDToken = true })), "needs a DiscoveryURL", "", ""},
		"issuer without document":   {one(plain(func(c *genericoauth.ProviderConfig) { c.Issuer = issuer })), "Issuer needs a DiscoveryURL", "", ""},
		"push without endpoint":     {one(plain(func(c *genericoauth.ProviderConfig) { c.PushedAuthorization = betterauth.On })), "needs a PushedAuthorizationURL", "", ""},
		"unusable DPoP key":         {one(plain(func(c *genericoauth.ProviderConfig) { c.DPoPKey = es384 })), "DPoP proofs cannot be signed with ES384", "", ""},
		"Authorization":             {header("Authorization"), "Auth to an oauth.ClientAuthFunc", "", ""},
		"authorization":             {header("authorization"), "Auth to an oauth.ClientAuthFunc", "", ""},
		"AUTHORIZATION":             {header("AUTHORIZATION"), "Auth to an oauth.ClientAuthFunc", "", ""},
		"multi-tenant Entra ID":     {one(genericoauth.MicrosoftEntraID("common", genericoauth.ProviderConfig{ClientID: "id"})), "concrete Microsoft Entra tenant GUID", "", ""},
		"no tenant":                 {one(genericoauth.MicrosoftEntraID("", genericoauth.ProviderConfig{ClientID: "id"})), "concrete Microsoft Entra tenant GUID", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var logs logBuffer
			cfg := betterauth.Config{
				BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, HTTPClient: betterauthtest.NewNetwork().Client(),
				Logger: slog.New(slog.NewTextHandler(&logs, nil)), Plugins: []betterauth.Plugin{genericoauth.New(genericoauth.Config{Providers: test.providers})},
			}
			cfg.Social = betterauthtest.New(t).Config().Social
			a, err := betterauth.New(t.Context(), cfg)
			if test.err != "" {
				if err == nil || !strings.Contains(err.Error(), test.err) {
					t.Errorf("error %v, want %q", err, test.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close(t.Context())
			if out := logs.String(); !strings.Contains(out, test.log) || test.not != "" && strings.Contains(out, test.not) {
				t.Errorf("log %s", out)
			}
			if p, ok := a.Provider(test.providers[0].ID); !ok || p.Name() != test.providers[0].ID {
				t.Errorf("provider %v", p)
			}
		})
	}
}

func TestName(t *testing.T) {
	t.Parallel()
	srv := start(t, newIDP(), one(plain(func(c *genericoauth.ProviderConfig) { c.Name = "Acme Inc." })))
	if p, ok := srv.Provider("acme"); !ok || p.Name() != "Acme Inc." {
		t.Errorf("provider %v", p)
	}
}
