package electron_test

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json/v2"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

const (
	codeCookie    = "better-auth.electron"
	requestCookie = "better-auth.transfer_token"
)

// guarded is a site whose test user needs a second factor.
type guarded struct {
	site
	factors *twofactor.Plugin
	otps    *betterauthtest.Recorder[twofactor.Message]
	// started are the tokens of all sessions, in order.
	started *betterauthtest.Recorder[string]
	key     string // of the authenticator app
	backup  []string
}

func newGuarded(t *testing.T, factorsFirst bool, configure ...func(*betterauth.Config)) *guarded {
	t.Helper()
	g := &guarded{otps: &betterauthtest.Recorder[twofactor.Message]{}, started: &betterauthtest.Recorder[string]{}}
	g.factors = twofactor.New(twofactor.Config{OTP: twofactor.OTP{Send: g.otps.Record}, DisableSetupVerification: true})
	g.site = newSite(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, g.factors)
		if factorsFirst {
			slices.Reverse(c.Plugins)
		}
		c.DatabaseHooks.Session.AfterCreate = func(ctx context.Context, s *betterauth.Session) error { return g.started.Record(ctx, s.Token) }
	}}, configure...)...)
	res := g.SignIn(t).Post(t, "/two-factor/enable", body{"password": betterauthtest.TestUser().Password}).Want(t, 200).Decode[twofactor.EnableResult](t)
	u, err := url.Parse(res.TOTPURI)
	if err != nil {
		t.Fatal(err)
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		t.Fatal(err)
	}
	g.key, g.backup = string(key), res.BackupCodes
	return g
}

func credentials() body {
	return body{"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password}
}

// challenge lets a browser take the first step for the app.
func (g *guarded) challenge(t *testing.T, browser *betterauthtest.Client) *betterauthtest.Reply {
	t.Helper()
	r := browser.Post(t, "/sign-in/email"+asked(), credentials()).Want(t, 200)
	if !r.Decode[twofactor.Required](t).Redirect || r.Decode[transferred](t).Code != "" || handedOver(t, r) != "" {
		t.Fatalf("%s, cookies %v", r.Body, r.Cookies())
	}
	return r
}

// handedOver returns the code in the cookie for the website, or "".
func handedOver(t *testing.T, r *betterauthtest.Reply) string {
	t.Helper()
	c, _ := r.Cookie(codeCookie)
	for _, set := range r.Cookies() { // the last one counts
		if set.Name == codeCookie {
			c = set
		}
	}
	if c.Value == "" {
		return ""
	}
	raw, err := base64.URLEncoding.DecodeString(c.Value)
	var token struct{ Identifier, State string }
	if err == nil {
		err = json.Unmarshal(raw, &token, json.MatchCaseInsensitiveNames(true))
	}
	if err != nil || token.State != "abc" {
		t.Fatalf("cookie %s, %v", raw, err)
	}
	return token.Identifier
}

func hashOf(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (g *guarded) otp(t *testing.T, browser *betterauthtest.Client) string {
	t.Helper()
	browser.Post(t, "/two-factor/send-otp", body{}).Want(t, 200)
	return g.otps.Last(t).Code
}

func TestSecondFactor(t *testing.T) {
	t.Parallel()
	methods := map[string]func(t *testing.T, g *guarded, browser *betterauthtest.Client) *betterauthtest.Reply{
		"otp": func(t *testing.T, g *guarded, browser *betterauthtest.Client) *betterauthtest.Reply {
			code := g.otp(t, browser)
			if r := browser.Post(t, "/two-factor/verify-otp", body{"code": "wrong"}).Want(t, 401); handedOver(t, r) != "" {
				t.Error("a wrong code was enough")
			}
			return browser.Post(t, "/two-factor/verify-otp", body{"code": code})
		},
		"totp": func(t *testing.T, g *guarded, browser *betterauthtest.Client) *betterauthtest.Reply {
			code, err := g.factors.API.GenerateTOTP.Call(t.Context(), twofactor.GenerateTOTPInput{Secret: g.key})
			if err != nil {
				t.Fatal(err)
			}
			return browser.Post(t, "/two-factor/verify-totp", body{"code": code.Code})
		},
		"backup code": func(t *testing.T, g *guarded, browser *betterauthtest.Client) *betterauthtest.Reply {
			return browser.Post(t, "/two-factor/verify-backup-code", body{"code": g.backup[0]})
		},
	}
	for order, factorsFirst := range map[string]bool{"electron first": false, "two-factor first": true} {
		for method, verify := range methods {
			t.Run(order+"/"+method, func(t *testing.T) {
				t.Parallel()
				g := newGuarded(t, factorsFirst)
				browser := g.Client()
				r := g.challenge(t, browser)
				if c, ok := r.Cookie(requestCookie); !ok || c.MaxAge != 5*time.Minute || !c.HTTPOnly {
					t.Errorf("cookie %+v", c)
				}

				// Not even a code for the session of the first step would be good.
				value, err := json.Marshal(body{"userId": g.userID(t), "sourceSessionTokenHash": hashOf(g.started.Last(t)), "codeChallenge": oauth.CodeChallenge(verifier), "state": "abc"})
				if err != nil {
					t.Fatal(err)
				}
				g.put(t, "early", string(value))
				g.Client().Post(t, "/electron/token", exchange("early")).WantError(t, 404, betterauth.ErrInvalidToken)

				r = verify(t, g, browser).Want(t, 200)
				code := r.Decode[transferred](t).Code
				if code == "" || handedOver(t, r) != code || browser.Cookie(requestCookie) != "" {
					t.Fatalf("%s, cookies %v", r.Body, r.Cookies())
				}
				if got := g.Client().Post(t, "/electron/token", exchange(code)).Want(t, 200).Decode[exchanged](t); got.User.Email != betterauthtest.TestUser().Email {
					t.Errorf("%+v", got)
				}
			})
		}
	}
}

func TestSecondFactorOfOtherPasswords(t *testing.T) {
	t.Parallel()
	for path, name := range map[string]body{
		"/sign-in/username":     {"username": "ada"},
		"/sign-in/phone-number": {"phoneNumber": "+15551234567"},
	} {
		t.Run(path[len("/sign-in/"):], func(t *testing.T) {
			t.Parallel()
			g := newGuarded(t, false, func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, username.New(username.Config{}), phonenumber.New(phonenumber.Config{}))
			})
			if _, err := g.Users.Update(t.Context(), g.userID(t), db.Patch{"username": "ada", "phoneNumber": "+15551234567", "phoneNumberVerified": true}); err != nil {
				t.Fatal(err)
			}
			browser := g.Client()
			name["password"] = betterauthtest.TestUser().Password
			if r := browser.Post(t, path+asked(), name).Want(t, 200); !r.Decode[twofactor.Required](t).Redirect || handedOver(t, r) != "" {
				t.Fatalf("%s", r.Body)
			}
			code := browser.Post(t, "/two-factor/verify-otp", body{"code": g.otp(t, browser)}).Want(t, 200).Decode[transferred](t).Code
			g.Client().Post(t, "/electron/token", exchange(code)).Want(t, 200)
		})
	}
}

func TestTrustedDevice(t *testing.T) {
	t.Parallel()
	g := newGuarded(t, false)
	browser := g.Client()
	browser.Post(t, "/sign-in/email", credentials()).Want(t, 200)
	r := browser.Post(t, "/two-factor/verify-otp", body{"code": g.otp(t, browser), "trustDevice": true}).Want(t, 200)
	if code := r.Decode[transferred](t).Code; code != "" {
		t.Error("a code although no app has asked")
	}
	r = browser.Post(t, "/sign-in/email"+asked(), credentials()).Want(t, 200)
	g.Client().Post(t, "/electron/token", exchange(r.Decode[transferred](t).Code)).Want(t, 200)
}

// The request of an app waits for the user who has taken the first step.
func TestOtherUser(t *testing.T) {
	t.Parallel()
	g := newGuarded(t, false)
	other := betterauthtest.Credentials{Name: "Eve", Email: "eve@example.com", Password: "password-1234"}
	g.Client().SignUp(t, other)
	eve, err := g.Users.ByEmail(t.Context(), other.Email)
	if err == nil {
		_, err = g.Users.Update(t.Context(), eve.ID, db.Patch{"twoFactorEnabled": true})
	}
	if err != nil {
		t.Fatal(err)
	}
	browser := g.Client()
	g.challenge(t, browser)
	browser.Post(t, "/sign-in/email", body{"email": other.Email, "password": other.Password}).Want(t, 200)
	if browser.Cookie(requestCookie) == "" {
		t.Fatal("the request is forgotten")
	}
	r := browser.Post(t, "/two-factor/verify-otp", body{"code": g.otp(t, browser)}).Want(t, 200)
	if r.Decode[transferred](t).Code != "" || handedOver(t, r) != "" || browser.Cookie(requestCookie) != "" {
		t.Errorf("%s, cookies %v", r.Body, r.Cookies())
	}

	// Nor does a second factor answer a request that has no user, or one that only
	// comes with it.
	browser = g.Client()
	browser.Post(t, "/sign-in/social"+asked(), body{"provider": "google"}).Want(t, 200)
	browser.Post(t, "/sign-in/email", credentials()).Want(t, 200)
	r = browser.Post(t, "/two-factor/verify-otp"+asked(), body{"code": g.otp(t, browser)}).Want(t, 200)
	if r.Decode[transferred](t).Code != "" || browser.Cookie(requestCookie) != "" {
		t.Errorf("%s, cookies %v", r.Body, r.Cookies())
	}
}

func TestEarlierCode(t *testing.T) {
	t.Parallel()
	g := newGuarded(t, false)
	browser := g.Client()
	browser.SetCookie(codeCookie, "earlier")
	r := browser.Post(t, "/sign-in/email", credentials()).Want(t, 200)
	if c, ok := r.Cookie(codeCookie); !ok || c.Value != "" || browser.Cookie(codeCookie) != "" {
		t.Errorf("cookies %v", r.Cookies())
	}
	browser.SetCookie(codeCookie, "earlier")
	browser.Post(t, "/two-factor/verify-otp", body{"code": "wrong"})
	if browser.Cookie(codeCookie) != "" {
		t.Error("the code is still there")
	}
}

func TestDeadline(t *testing.T) {
	t.Parallel()
	t.Run("second factor", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			g := newGuarded(t, false)
			browser := g.Client()
			g.challenge(t, browser)
			// The browser may keep the cookie for longer than it was told to.
			kept := browser.Cookie(requestCookie)
			time.Sleep(5*time.Minute + time.Second)
			browser.SetCookie(requestCookie, kept)
			r := browser.Post(t, "/two-factor/verify-otp", body{"code": g.otp(t, browser)}).Want(t, 200)
			if got := r.Decode[transferred](t); got.Token == "" || got.Code != "" || handedOver(t, r) != "" {
				t.Errorf("%s", r.Body)
			}
		})
	})
	t.Run("requests in between", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			s := newSite(t)
			browser := s.SignIn(t)
			browser.Post(t, "/sign-in/social"+asked(), body{"provider": "google"}).Want(t, 200)
			first := browser.Cookie(requestCookie)
			time.Sleep(2 * time.Minute)
			r := browser.Post(t, "/update-user", body{"name": "Ada"}).Want(t, 200)
			if c, ok := r.Cookie(requestCookie); !ok || c.MaxAge != 3*time.Minute || browser.Cookie(requestCookie) != first {
				t.Errorf("cookie %+v", c)
			}
			time.Sleep(3*time.Minute + time.Second)
			browser.SetCookie(requestCookie, first)
			if _, ok := browser.Post(t, "/update-user", body{"name": "Eve"}).Want(t, 200).Cookie(requestCookie); ok {
				t.Error("the request lives on")
			}
			if r := browser.Post(t, "/sign-in/email", credentials()).Want(t, 200); r.Decode[transferred](t).Code != "" {
				t.Errorf("%s", r.Body)
			}
		})
	})
}

func TestMagicLink(t *testing.T) {
	t.Parallel()
	var mails betterauthtest.Recorder[magiclink.Mail]
	s := newSite(t, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, magiclink.New(magiclink.Config{Send: mails.Record}))
	})
	browser := s.Client()
	browser.Post(t, "/sign-in/magic-link"+asked(), body{"email": betterauthtest.TestUser().Email, "callbackURL": "/signed-in"}).Want(t, 200)
	link := mails.Last(t).URL
	r := browser.Open(t, strings.Replace(link, "token=", "token=x", 1)).Want(t, 302)
	if !strings.Contains(r.Location(), "error=") || handedOver(t, r) != "" || browser.Cookie(requestCookie) == "" {
		t.Errorf("to %s, cookies %v", r.Location(), r.Cookies())
	}
	r = browser.Open(t, link).Want(t, 302)
	if !strings.HasSuffix(r.Location(), "/signed-in") {
		t.Errorf("to %s", r.Location())
	}
	s.Client().Post(t, "/electron/token", exchange(handedOver(t, r))).Want(t, 200)
}

// refuser is a plugin that comes after this one and lets nobody in.
type refuser struct {
	end func(ctx context.Context, r *betterauth.Request) error
}

func (*refuser) ID() string { return "refuser" }
func (p *refuser) Register(reg *betterauth.Registry) error {
	reg.After(betterauth.Paths("/sign-in/email"), p.end)
	return nil
}

func TestRefusedSignIn(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		status int
		end    func(ctx context.Context, s site, r *betterauth.Request) error
	}{
		"error": {403, func(context.Context, site, *betterauth.Request) error {
			return betterauth.StatusError(403, "Sign-in rejected")
		}},
		"session ended": {200, func(ctx context.Context, s site, r *betterauth.Request) error {
			return s.Sessions.Delete(ctx, r.NewSession().Session.Token)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var s site
			s = newSite(t, func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, &refuser{func(ctx context.Context, r *betterauth.Request) error { return test.end(ctx, s, r) }})
			})
			r := s.Client().Post(t, "/sign-in/email"+asked(), credentials()).Want(t, test.status)
			if handedOver(t, r) != "" || test.status == 200 && r.Decode[transferred](t).Code != "" {
				t.Errorf("%s, cookies %v", r.Body, r.Cookies())
			}
			if n, err := s.DB().Count[betterauth.Verification](t.Context(), db.HasPrefix("identifier", "electron:")); n != 0 || err != nil {
				t.Errorf("%d codes, %v", n, err)
			}
		})
	}
}

// The cookie cache still knows a session that has been revoked.
func TestTransferRevokedSession(t *testing.T) {
	t.Parallel()
	s := newSite(t, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
	browser := s.SignIn(t)
	if err := s.Sessions.DeleteByUser(t.Context(), s.userID(t)); err != nil {
		t.Fatal(err)
	}
	if r := browser.Clone().Get(t, "/get-session").Want(t, 200); string(r.Body) == "null" {
		t.Fatal("the cookie cache is off")
	}
	browser.Post(t, "/electron/transfer-user"+asked(), body{}).Want(t, 401)
}
