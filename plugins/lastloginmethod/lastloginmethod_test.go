package lastloginmethod_test

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/lastloginmethod"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

type object = map[string]any

const defaultName = "better-auth.last_used_login_method"

var user = betterauthtest.TestUser()

func newServer(t *testing.T, c lastloginmethod.Config, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) {
		cfg.Plugins = append(cfg.Plugins, lastloginmethod.New(c))
	}}, configure...)...)
}

func userID(t *testing.T, srv *betterauthtest.Instance, email string) string {
	t.Helper()
	u, err := srv.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func stored(t *testing.T, srv *betterauthtest.Instance, email string) string {
	t.Helper()
	u, err := srv.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	return lastloginmethod.Method(u)
}

// endpoint stands for endpoints of plugins that sign users in, by path. One without
// a path can only be called from Go.
type endpoint map[string]betterauth.SignInOptions

func (endpoint) ID() string { return "test-endpoints" }

func (p endpoint) Register(reg *betterauth.Registry) error {
	for path, how := range p {
		reg.Endpoint(betterauth.NewEndpoint(betterauth.Spec{Name: cmp.Or(path, "sign in from Go"), Methods: []string{"POST"}, Path: path},
			func(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (betterauth.SuccessResult, error) {
				u, err := r.Auth().Users.ByEmail(ctx, user.Email)
				if err == nil {
					_, err = r.SignIn(ctx, u, how)
				}
				return betterauth.SuccessResult{Success: err == nil}, err
			}))
	}
	return nil
}

func TestMethods(t *testing.T) {
	t.Parallel()
	for name, config := range map[string]lastloginmethod.Config{"cookie": {}, "database": {StoreInDatabase: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var links betterauthtest.Recorder[magiclink.Mail]
			var codes betterauthtest.Recorder[emailotp.Mail]
			others := endpoint{
				"/siwe": {Method: betterauth.MethodSIWE}, "/passkey/": {Method: betterauth.MethodPasskey},
				"/google": {Method: betterauth.MethodOAuth, ProviderID: "google"}, "/my-provider": {Method: betterauth.MethodOAuth, ProviderID: "my-provider"},
				"/of-another-plugin": {Method: "of-another-plugin"},
			}
			unnamed := endpoint{
				"/no-sign-in": {},
				"/phone-code": {Method: betterauth.MethodPhoneNumber}, "/sso": {Method: betterauth.MethodOIDC, ProviderID: "corp"},
				"/verify-email": {Method: betterauth.MethodEmailVerification}, "/second-step": {Method: betterauth.MethodTwoFactor},
				"/anonymous": {Method: betterauth.MethodAnonymous},
			}
			paths := endpoint{}
			want := map[string]string{}
			for path, how := range others {
				paths[path], want[path] = how, strings.Trim(path, "/")
			}
			for path, how := range unnamed {
				paths[path], want[path] = how, ""
			}
			srv := newServer(t, config, func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, magiclink.New(magiclink.Config{Send: links.Record}), emailotp.New(emailotp.Config{Send: codes.Record}),
					username.New(username.Config{}), phonenumber.New(phonenumber.Config{}), paths)
				c.Account.Linking.TrustedProviders = []string{"google"}
				c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error { u.EmailVerified = true; return nil }
			})
			check := func(t *testing.T, c *betterauthtest.Client, email, want string) {
				t.Helper()
				if got := c.Cookie(defaultName); got != want {
					t.Errorf("cookie %q, want %q", got, want)
				}
				if config.StoreInDatabase && stored(t, srv, email) != want {
					t.Errorf("stored %q, want %q", stored(t, srv, email), want)
				}
			}
			ada := betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password-1234"}

			c := srv.Client()
			c.Post(t, "/sign-up/email", object{"name": ada.Name, "email": ada.Email, "password": ada.Password, "username": "ada"}).Want(t, 200)
			check(t, c, ada.Email, "email")
			c.Post(t, "/sign-in/magic-link", object{"email": ada.Email}).Want(t, 200)
			c.Open(t, links.Last(t).URL)
			check(t, c, ada.Email, "magic-link")
			c.Post(t, "/sign-in/username", object{"username": "ada", "password": ada.Password}).Want(t, 200)
			check(t, c, ada.Email, "username")
			if _, err := srv.Users.Update(t.Context(), userID(t, srv, ada.Email), db.Patch{"phoneNumber": "+251911121314", "phoneNumberVerified": true}); err != nil {
				t.Fatal(err)
			}
			c.Post(t, "/sign-in/phone-number", object{"phoneNumber": "+251911121314", "password": ada.Password}).Want(t, 200)
			check(t, c, ada.Email, "phone-number")
			c.Post(t, "/email-otp/send-verification-otp", object{"email": ada.Email, "type": "sign-in"}).Want(t, 200)
			c.Post(t, "/sign-in/email-otp", object{"email": ada.Email, "otp": codes.Last(t).Code}).Want(t, 200)
			check(t, c, ada.Email, "email-otp")
			srv.Google.SetUser(object{"sub": "1", "email": ada.Email, "email_verified": true, "name": ada.Name})
			c.SignInSocial(t, "google", "/home")
			check(t, c, ada.Email, "google")
			c.SignIn(t, ada.Email, ada.Password)
			check(t, c, ada.Email, "email")

			for path, want := range want {
				c := srv.Client()
				c.Post(t, path, object{}).Want(t, 200)
				if got := c.Cookie(defaultName); got != want {
					t.Errorf("%s: cookie %q, want %q", path, got, want)
				}
				if want != "" && config.StoreInDatabase && stored(t, srv, user.Email) != want {
					t.Errorf("%s: stored %q, want %q", path, stored(t, srv, user.Email), want)
				}
			}
			if !config.StoreInDatabase && srv.Schema().Table("user").Column("lastLoginMethod") != nil {
				t.Error("the user has a column that was not asked for")
			}
		})
	}
}

func TestFailedSignIn(t *testing.T) {
	t.Parallel()
	srv := newServer(t, lastloginmethod.Config{StoreInDatabase: true})
	c := srv.Client()
	c.Post(t, "/sign-in/email", object{"email": user.Email, "password": "wrong-password"}).Want(t, 401)
	c.Open(t, "/callback/google?code=invalid&state=invalid")
	if got := c.Cookie(defaultName); got != "" {
		t.Errorf("cookie %q", got)
	}
	c.SignIn(t, user.Email, user.Password)
	s := c.Get(t, "/get-session").Decode[object](t)
	if s["user"].(object)["lastLoginMethod"] != "email" {
		t.Errorf("session %v", s)
	}
	c.Post(t, "/update-user", object{"lastLoginMethod": "forged"}).WantError(t, 400, betterauth.ErrFieldNotAllowed)
}

// Writes outside a request are no sign-in.
func TestOutsideRequest(t *testing.T) {
	t.Parallel()
	called := false
	srv := newServer(t, lastloginmethod.Config{StoreInDatabase: true, ResolveMethod: func(context.Context) (string, error) { called = true; return "custom", nil }})
	called = false
	u := &betterauth.User{Name: "Bob", Email: "bob@example.com"}
	if err := srv.Users.Create(t.Context(), u, betterauth.ProvisioningSource{Method: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Sessions.Create(t.Context(), betterauth.SessionParams{UserID: u.ID}); err != nil {
		t.Fatal(err)
	}
	if got := stored(t, srv, u.Email); got != "" || called {
		t.Errorf("stored %q", got)
	}
}

func TestEndpointWithoutPath(t *testing.T) {
	t.Parallel()
	var seen []string
	srv := newServer(t, lastloginmethod.Config{StoreInDatabase: true, ResolveMethod: func(ctx context.Context) (string, error) {
		r, _ := betterauth.RequestFrom(ctx)
		seen = append(seen, r.Path)
		if strings.HasPrefix(r.Path, "/magic-link") {
			return "magic-link", nil
		}
		return "", nil
	}}, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, endpoint{"": {}})
	})
	seen = nil
	res, err := srv.CallByName(t.Context(), "sign in from Go", betterauth.RawCall{})
	if err != nil || res.Status != 200 || len(res.Header["Set-Cookie"]) != 1 {
		t.Fatalf("response %+v, %v", res, err)
	}
	if got := stored(t, srv, user.Email); got != "email" { // of the sign-up
		t.Errorf("stored %q", got)
	}
	if !slices.Equal(seen, []string{"", ""}) {
		t.Errorf("asked about the paths %q", seen)
	}
}

func TestCookie(t *testing.T) {
	t.Parallel()
	crossSite := func(k *cookie.Cookie) { k.SameSite = http.SameSiteNoneMode }
	for _, tt := range []struct {
		name      string
		config    lastloginmethod.Config
		configure func(*betterauth.Config)
		want      cookie.Cookie
	}{
		{name: "default", want: cookie.Cookie{Name: defaultName, Attributes: cookie.Attributes{MaxAge: 30 * 24 * time.Hour, SameSite: http.SameSiteLaxMode}}},
		{name: "prefix of other cookies", configure: func(c *betterauth.Config) { c.Advanced.Cookies.Prefix = "custom-auth" },
			want: cookie.Cookie{Name: defaultName, Attributes: cookie.Attributes{MaxAge: 30 * 24 * time.Hour, SameSite: http.SameSiteLaxMode}}},
		{name: "own name and age", config: lastloginmethod.Config{CookieName: "my-app.last_method", ExpiresIn: time.Hour},
			want: cookie.Cookie{Name: "my-app.last_method", Attributes: cookie.Attributes{MaxAge: time.Hour, SameSite: http.SameSiteLaxMode}}},
		{name: "own name without the prefix", config: lastloginmethod.Config{CookieName: "last_login_method"}, configure: func(c *betterauth.Config) { c.Advanced.Cookies.Prefix = "my-app" },
			want: cookie.Cookie{Name: "last_login_method", Attributes: cookie.Attributes{MaxAge: 30 * 24 * time.Hour, SameSite: http.SameSiteLaxMode}}},
		{name: "subdomains", configure: func(c *betterauth.Config) {
			c.BaseURL = "https://auth.example.com"
			c.Advanced.Cookies = betterauth.CookieConfig{CrossSubDomain: true, Domain: "example.com"}
		}, want: cookie.Cookie{Name: defaultName, Attributes: cookie.Attributes{Domain: "example.com", Secure: true, MaxAge: 30 * 24 * time.Hour, SameSite: http.SameSiteLaxMode}}},
		{name: "other sites", configure: func(c *betterauth.Config) {
			c.BaseURL = "https://api.example.com"
			c.Advanced.Cookies.Customize = func(_ string, k *cookie.Cookie) { crossSite(k) }
		}, want: cookie.Cookie{Name: defaultName, Attributes: cookie.Attributes{Secure: true, MaxAge: 30 * 24 * time.Hour, SameSite: http.SameSiteNoneMode}}},
		{name: "other sites without https", configure: func(c *betterauth.Config) {
			c.Advanced.Cookies.Customize = func(_ string, k *cookie.Cookie) { crossSite(k) }
		}, want: cookie.Cookie{Name: defaultName, Attributes: cookie.Attributes{Secure: true, MaxAge: 30 * 24 * time.Hour, SameSite: http.SameSiteNoneMode}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, tt.config, tt.configure)
			r := srv.Client().SignIn(t, user.Email, user.Password)
			got, _ := r.Cookie(tt.want.Name)
			tt.want.Value, tt.want.Path = "email", "/"
			if got != tt.want {
				t.Errorf("cookie\n%+v, want\n%+v", got, tt.want)
			}
			// Apart from its age and HttpOnly it is like the session cookie.
			for _, k := range r.Cookies() {
				if strings.HasSuffix(k.Name, ".session_token") && (k.Domain != got.Domain || k.Path != got.Path || k.Secure != got.Secure || k.SameSite != got.SameSite || !k.HTTPOnly) {
					t.Errorf("session cookie %+v", k)
				}
			}
		})
	}
}

func TestAllowCookie(t *testing.T) {
	t.Parallel()
	var srv *betterauthtest.Instance
	consent, fail := false, error(nil)
	var method, path string
	srv = newServer(t, lastloginmethod.Config{StoreInDatabase: true, AllowCookie: func(ctx context.Context, m string) (bool, error) {
		r, _ := betterauth.RequestFrom(ctx)
		method, path = m, r.Path
		return consent && m == "email", fail
	}})
	signIn := func(want string) {
		t.Helper()
		c := srv.Client()
		c.SignIn(t, user.Email, user.Password)
		if got := c.Cookie(defaultName); got != want {
			t.Errorf("cookie %q, want %q", got, want)
		}
		if got := stored(t, srv, user.Email); got != "email" {
			t.Errorf("stored %q", got) // consent is about the cookie only
		}
	}
	signIn("")
	if method != "email" || path != "/sign-in/email" {
		t.Errorf("called with %q for %q", method, path)
	}
	consent = true
	signIn("email")
	c := srv.Client()
	c.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password-1234"})
	if c.Cookie(defaultName) != "email" {
		t.Error("no cookie after sign-up")
	}
	c = srv.Client()
	c.SignInSocial(t, "google", "/home")
	if c.Cookie(defaultName) != "" || method != "google" {
		t.Errorf("cookie %q for %q", c.Cookie(defaultName), method)
	}
	fail = errors.New("GDPR check failed")
	signIn("")
}

func TestCustomMethod(t *testing.T) {
	t.Parallel()
	srv := newServer(t, lastloginmethod.Config{ResolveMethod: func(ctx context.Context) (string, error) {
		if r, _ := betterauth.RequestFrom(ctx); strings.HasPrefix(r.Path, "/sign-up/") {
			return "registration", nil
		}
		return "ignored", errors.New("no other name")
	}})
	c := srv.Client()
	c.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password-1234"})
	if got := c.Cookie(defaultName); got != "registration" {
		t.Errorf("cookie %q", got)
	}
	c.SignIn(t, user.Email, user.Password)
	if got := c.Cookie(defaultName); got != "email" {
		t.Errorf("cookie %q", got)
	}
}

// second adds a cookie of its own to sign-ins.
type second struct{}

func (second) ID() string { return "second-cookie" }

func (second) Register(reg *betterauth.Registry) error {
	reg.After(betterauth.Always, func(_ context.Context, r *betterauth.Request) error {
		if r.NewSession() == nil {
			return nil
		}
		return r.SetCookie(cookie.Cookie{Name: "additional", Value: "test-value", Attributes: cookie.Attributes{Path: "/"}})
	})
	return nil
}

func TestOtherCookies(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, second{}, lastloginmethod.New(lastloginmethod.Config{}))
	})
	c := srv.SignIn(t)
	if c.Cookie("additional") != "test-value" || c.Cookie(defaultName) != "email" {
		t.Errorf("cookies %v", c.CookieNames())
	}
}
