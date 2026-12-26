package anonymous_test

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/anonymous"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
)

type object = map[string]any

var testUser = betterauthtest.TestUser()

// server is a test server with the plugin that records links.
type server struct {
	*betterauthtest.Instance
	plugin *anonymous.Plugin
	links  *betterauthtest.Recorder[anonymous.Link]
}

func newServer(t *testing.T, c anonymous.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	s := &server{links: &betterauthtest.Recorder[anonymous.Link]{}}
	if c.OnLink == nil {
		c.OnLink = s.links.Record
	}
	s.plugin = anonymous.New(c)
	s.Instance = betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, s.plugin)
	}}, configure...)...)
	return s
}

type session struct {
	Session betterauth.Session `json:"session"`
	User    betterauth.User    `json:"user"`
}

// current returns the session of a browser, or nil.
func current(t *testing.T, browser *betterauthtest.Client) *session {
	t.Helper()
	return browser.Get(t, "/get-session").Want(t, 200).Decode[*session](t)
}

// visitor returns a browser with an anonymous session and the id of the user.
func (s *server) visitor(t *testing.T) (*betterauthtest.Client, string) {
	t.Helper()
	browser := s.Client()
	res := browser.Post(t, "/sign-in/anonymous", nil).Want(t, 200).Decode[session](t)
	return browser, res.User.ID
}

func (s *server) exists(t *testing.T, id string) bool {
	t.Helper()
	_, err := s.Users.Get(t.Context(), id)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

// wantLink checks that the anonymous user was linked to the current user of the
// browser and deleted.
func (s *server) wantLink(t *testing.T, browser *betterauthtest.Client, id string) {
	t.Helper()
	if s.links.Len() != 1 {
		t.Fatalf("OnLink ran %d times", s.links.Len())
	}
	l, now := s.links.Last(t), current(t, browser)
	if l.Anonymous.User.ID != id || l.Anonymous.Session.UserID != id || !anonymous.IsAnonymous(&l.Anonymous.User) {
		t.Errorf("linked from %+v, want the user %s", l.Anonymous, id)
	}
	if now == nil || l.New.User.ID != now.User.ID || l.New.Session.Token != now.Session.Token || anonymous.IsAnonymous(&now.User) {
		t.Errorf("linked to %+v, but signed in as %+v", l.New, now)
	}
	if s.exists(t, id) {
		t.Error("the anonymous user was not deleted")
	}
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	s := newServer(t, anonymous.Config{})
	browser := s.Client()
	res := browser.Post(t, "/sign-in/anonymous", nil).Want(t, 200).Decode[object](t)
	user, _ := res["user"].(object)
	email, _ := user["email"].(string)
	if user["isAnonymous"] != true || user["name"] != "Anonymous" || user["emailVerified"] != false {
		t.Errorf("user %v", user)
	}
	if !regexp.MustCompile(`^[a-z0-9]{32}@anonymous\.placeholder\.invalid$`).MatchString(email) {
		t.Errorf("address %q", email)
	}
	now := current(t, browser)
	if now == nil || !anonymous.IsAnonymous(&now.User) || now.Session.Token != res["token"] {
		t.Fatalf("session %+v", now)
	}

	t.Run("again", func(t *testing.T) {
		reply := browser.Post(t, "/sign-in/anonymous", nil).WantError(t, 400, anonymous.ErrAlreadyAnonymous)
		if reply.Message() != "Anonymous users cannot sign in again anonymously" || len(reply.Cookies()) != 0 {
			t.Errorf("reply %s, cookies %v", reply.Body, reply.Cookies())
		}
	})
	t.Run("from Go", func(t *testing.T) {
		res, err := s.plugin.API.SignIn.Call(t.Context(), betterauth.None{})
		if err != nil || !anonymous.IsAnonymous(&res.User.User) {
			t.Errorf("SignIn = %+v, %v", res, err)
		}
	})
	t.Run("from a real account", func(t *testing.T) {
		browser := s.SignIn(t)
		browser.Post(t, "/sign-in/anonymous", nil).Want(t, 200)
		if now := current(t, browser); now == nil || !anonymous.IsAnonymous(&now.User) {
			t.Errorf("session %+v", now)
		}
	})
	if s.links.Len() != 0 {
		t.Error("an anonymous sign-in was linked")
	}
}

func TestGenerated(t *testing.T) {
	t.Parallel()
	text := func(v string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return v, nil }
	}
	fail := func(context.Context) (string, error) { return "", errors.New("down") }
	for _, test := range []struct {
		name        string
		config      anonymous.Config
		email, user string // patterns
		status      int
		err         *betterauth.Error
	}{
		{"name", anonymous.Config{GenerateName: text("i-am-anonymous")}, `placeholder`, `^i-am-anonymous$`, 200, nil},
		{"empty name", anonymous.Config{GenerateName: text("")}, `placeholder`, `^Anonymous$`, 200, nil},
		{"failing name", anonymous.Config{GenerateName: fail}, "", "", 500, nil},
		{"domain", anonymous.Config{EmailDomain: "guests.example.com"}, `^temp-[a-z0-9]{32}@guests\.example\.com$`, "", 200, nil},
		{"address", anonymous.Config{GenerateEmail: text("custom-1@example.com"), EmailDomain: "x.com"}, `^custom-1@example\.com$`, "", 200, nil},
		{"empty address", anonymous.Config{GenerateEmail: text("")}, `placeholder`, "", 200, nil},
		{"invalid address", anonymous.Config{GenerateEmail: text("not-an-email")}, "", "", 400, anonymous.ErrInvalidEmailFormat},
		{"failing address", anonymous.Config{GenerateEmail: fail}, "", "", 500, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			reply := newServer(t, test.config).Client().Post(t, "/sign-in/anonymous", nil).Want(t, test.status)
			if test.err != nil {
				reply.WantError(t, test.status, test.err)
			}
			if test.status != 200 {
				return
			}
			u := reply.Decode[session](t).User
			if !regexp.MustCompile(test.email).MatchString(u.Email) || !regexp.MustCompile(test.user).MatchString(u.Name) {
				t.Errorf("user %+v", u)
			}
		})
	}
}

func TestSignInRefused(t *testing.T) {
	t.Parallel()
	t.Run("policy", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, anonymous.Config{}, func(c *betterauth.Config) {
			c.User.Validate = func(_ context.Context, src betterauth.Provisioning) error {
				if src.Method != "anonymous" {
					return nil
				}
				if src.Action != betterauth.ActionCreateUser {
					t.Errorf("action %q", src.Action)
				}
				return &betterauth.Rejection{Reason: "anonymous_blocked", Description: "Anonymous users are not allowed"}
			}
		})
		reply := s.Client().Post(t, "/sign-in/anonymous", nil).Want(t, 403)
		if reply.Code() != "anonymous_blocked" || reply.Message() != "Anonymous users are not allowed" {
			t.Errorf("reply %s", reply.Body)
		}
	})
	for _, test := range []struct {
		name   string
		user   bool
		status int
		err    *betterauth.Error
	}{
		{"hook refuses the user", true, 500, betterauth.ErrFailedToCreateUser},
		{"hook refuses the session", false, 400, anonymous.ErrFailedToCreateSession},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			refuse := false
			s := newServer(t, anonymous.Config{}, func(c *betterauth.Config) {
				c.DatabaseHooks.User.BeforeCreate = func(context.Context, *betterauth.User) error {
					if refuse && test.user {
						return betterauth.ErrCancelWrite
					}
					return nil
				}
				c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error {
					if refuse && !test.user {
						return betterauth.ErrCancelWrite
					}
					return nil
				}
			})
			refuse = true
			if reply := s.Client().Post(t, "/sign-in/anonymous", nil).WantError(t, test.status, test.err); len(reply.Cookies()) != 0 {
				t.Errorf("cookies %v", reply.Cookies())
			}
		})
	}
}

func TestOrigins(t *testing.T) {
	t.Parallel()
	s := newServer(t, anonymous.Config{})
	for _, test := range []struct {
		name               string
		origin, site, mode string
		status             int
	}{
		{"foreign", "https://untrusted.example", "cross-site", "no-cors", 403},
		{"foreign, old browser", "https://untrusted.example", "", "", 403},
		{"own", betterauthtest.BaseURL, "same-origin", "cors", 200},
		{"no browser", "", "", "", 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			reply := s.Client().Post(t, "/sign-in/anonymous", nil,
				betterauthtest.WithHeader("Origin", test.origin), betterauthtest.WithHeader("Sec-Fetch-Site", test.site),
				betterauthtest.WithHeader("Sec-Fetch-Mode", test.mode), betterauthtest.WithHeader("Sec-Fetch-Dest", "")).Want(t, test.status)
			if test.status == 403 && len(reply.Cookies()) != 0 {
				t.Errorf("cookies %v", reply.Cookies())
			}
		})
	}
}

func TestLink(t *testing.T) {
	t.Parallel()

	t.Run("sign-in", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, anonymous.Config{})
		browser, id := s.visitor(t)
		browser.Post(t, "/sign-in/email", object{"email": testUser.Email, "password": "wrong password"}).Want(t, 401)
		if s.links.Len() != 0 || current(t, browser).User.ID != id {
			t.Error("a failed sign-in has ended the anonymous session")
		}
		browser.SignIn(t, testUser.Email, testUser.Password)
		s.wantLink(t, browser, id)
	})
	t.Run("sign-up", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, anonymous.Config{})
		browser, id := s.visitor(t)
		browser.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password1234"})
		s.wantLink(t, browser, id)
	})
	t.Run("verified address", func(t *testing.T) {
		t.Parallel()
		var mails betterauthtest.Recorder[betterauth.VerificationMail]
		s := newServer(t, anonymous.Config{}, func(c *betterauth.Config) {
			c.EmailPassword.RequireEmailVerification = true
			c.EmailVerification.AutoSignIn = true
			c.EmailVerification.Send = mails.Record
		})
		browser, id := s.visitor(t)
		browser.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password1234"})
		if s.links.Len() != 0 || !s.exists(t, id) {
			t.Error("linked before the address was verified")
		}
		browser.Open(t, mails.Last(t).URL).Want(t, 302)
		s.wantLink(t, browser, id)
	})
	t.Run("social", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, anonymous.Config{})
		browser, id := s.visitor(t)
		if to := browser.SignInSocial(t, "google", "/dashboard").Location(); to != "/dashboard" {
			t.Fatalf("redirect to %q", to)
		}
		s.wantLink(t, browser, id)
	})
	t.Run("social, callback without the session cookie", func(t *testing.T) {
		t.Parallel()
		// The browser inside a mobile app has the cookie of the OAuth state only.
		s := newServer(t, anonymous.Config{})
		browser, id := s.visitor(t)
		reply := browser.Post(t, "/sign-in/social", object{"provider": "google", "callbackURL": "/dashboard"}).Want(t, 200)
		browser.SetCookie("better-auth.session_token", "")
		browser.Follow(t, reply.Decode[object](t)["url"].(string))
		s.wantLink(t, browser, id)
	})
	t.Run("generic provider, callback without the session cookie", func(t *testing.T) {
		t.Parallel()
		idp := betterauthtest.NewIdentityProvider("https://idp.test")
		idp.SetUser(object{"id": "1", "sub": "1", "email": "ada@example.com", "email_verified": true, "name": "Ada"})
		s := newServer(t, anonymous.Config{}, func(c *betterauth.Config) {
			c.Plugins = append(c.Plugins, genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{{
				ID: "acme", ClientID: "test", ClientSecret: "test", Scopes: []string{"email"},
				AuthorizationURL: "https://idp.test/authorize", TokenURL: "https://idp.test/token", UserInfoURL: "https://idp.test/userinfo",
			}}}))
		})
		s.Network.Add(idp)
		browser, id := s.visitor(t)
		reply := browser.Post(t, "/sign-in/social", object{"provider": "acme", "callbackURL": "/dashboard"}).Want(t, 200)
		browser.SetCookie("better-auth.session_token", "")
		if to := browser.Follow(t, reply.Decode[object](t)["url"].(string)).Location(); to != "/dashboard" {
			t.Fatalf("redirect to %q", to)
		}
		s.wantLink(t, browser, id)
	})
	t.Run("the browser cannot name the anonymous user", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, anonymous.Config{})
		_, victim := s.visitor(t)
		attacker := s.Client()
		reply := attacker.Post(t, "/sign-in/social", object{
			"provider": "google", "callbackURL": "/dashboard", "additionalData": object{"anonymousUserId": victim},
		}).Want(t, 200)
		attacker.Follow(t, reply.Decode[object](t)["url"].(string))
		if current(t, attacker) == nil {
			t.Fatal("not signed in")
		}
		if s.links.Len() != 0 || !s.exists(t, victim) {
			t.Error("the user of somebody else was linked")
		}
	})
	t.Run("signed out during a social sign-in", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, anonymous.Config{})
		browser, id := s.visitor(t)
		reply := browser.Post(t, "/sign-in/social", object{"provider": "google", "callbackURL": "/dashboard"}).Want(t, 200)
		browser.Post(t, "/sign-out", nil).Want(t, 200)
		browser.Follow(t, reply.Decode[object](t)["url"].(string))
		if s.links.Len() != 0 || !s.exists(t, id) {
			t.Error("a user whose session has ended was linked")
		}
	})
}

// signInPlugin signs the test user in with any method.
type signInPlugin struct {
	betterauth.SignInOptions
	auth *betterauth.Auth
}

func (*signInPlugin) ID() string { return "sign-in-test" }

func (p *signInPlugin) Register(reg *betterauth.Registry) error {
	p.auth = reg.Auth()
	reg.Endpoint(betterauth.NewEndpoint(betterauth.Spec{
		Name: "signInTest", Methods: []string{http.MethodPost}, Path: "/test",
	}, func(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (betterauth.None, error) {
		u, err := p.auth.Users.ByEmail(ctx, testUser.Email)
		if err == nil {
			_, err = r.SignIn(ctx, u, p.SignInOptions)
		}
		return betterauth.None{}, err
	}))
	return nil
}

// Every way to sign in links, whichever plugin provides it.
func TestLinkMethods(t *testing.T) {
	t.Parallel()
	for method, links := range map[betterauth.SignInMethod]bool{
		betterauth.MethodEmailOTP: true, betterauth.MethodMagicLink: true, betterauth.MethodEmailVerification: true, betterauth.MethodOAuth: true,
		betterauth.MethodPasskey: true, betterauth.MethodPhoneNumber: true, betterauth.MethodSIWE: true, "of-another-plugin": true,
		"": false, betterauth.MethodOIDC: false, betterauth.MethodSAML: false, betterauth.MethodTwoFactor: false,
	} {
		t.Run(string(method), func(t *testing.T) {
			t.Parallel()
			s := newServer(t, anonymous.Config{}, func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, &signInPlugin{SignInOptions: betterauth.SignInOptions{Method: method}})
			})
			browser, id := s.visitor(t)
			browser.Post(t, "/test", nil).Want(t, 200)
			if links {
				s.wantLink(t, browser, id)
			} else if s.links.Len() != 0 || !s.exists(t, id) {
				t.Error("linked")
			}
		})
	}
}

func TestLinkKeepsUser(t *testing.T) {
	t.Parallel()
	t.Run("by configuration", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, anonymous.Config{DisableDeletion: true})
		browser, id := s.visitor(t)
		browser.SignIn(t, testUser.Email, testUser.Password)
		if s.links.Len() != 1 || !s.exists(t, id) {
			t.Errorf("%d links, user exists: %v", s.links.Len(), s.exists(t, id))
		}
	})
	t.Run("if OnLink fails", func(t *testing.T) {
		t.Parallel()
		refused := betterauth.NewError("CART_LOCKED", "Try again")
		var err error = refused.WithStatus(409)
		s := newServer(t, anonymous.Config{OnLink: func(context.Context, anonymous.Link) error { return err }})
		browser, id := s.visitor(t)
		browser.Post(t, "/sign-in/email", object{"email": testUser.Email, "password": testUser.Password}).WantError(t, 409, refused)
		err = errors.New("down")
		browser, id2 := s.visitor(t)
		if reply := browser.Post(t, "/sign-in/email", object{"email": testUser.Email, "password": testUser.Password}).Want(t, 500); len(reply.Cookies()) != 0 {
			t.Errorf("cookies %v", reply.Cookies())
		}
		if !s.exists(t, id) || !s.exists(t, id2) {
			t.Error("the anonymous user was deleted")
		}
	})
	t.Run("if it cannot be deleted", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, anonymous.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.User.BeforeDelete = func(context.Context, *betterauth.User) error { return errors.New("locked") }
		})
		browser, _ := s.visitor(t)
		browser.SignIn(t, testUser.Email, testUser.Password)
		if now := current(t, browser); now == nil || now.User.Email != testUser.Email {
			t.Errorf("session %+v", now)
		}
	})
	t.Run("that is the new one", func(t *testing.T) {
		t.Parallel()
		// An anonymous user who adds a password signs in as the same user.
		s := newServer(t, anonymous.Config{})
		browser, id := s.visitor(t)
		u := current(t, browser).User
		hash, err := s.Hasher().Hash(t.Context(), "password1234")
		if err == nil {
			err = s.Auth.ResetPassword(t.Context(), id, hash, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		browser.SignIn(t, u.Email, "password1234")
		if !s.exists(t, id) {
			t.Error("the user has deleted themselves")
		}
	})
}

// The cookie of an old session is still there when the user signs in again.
// Looking at it must not sign them out.
func TestEndedSession(t *testing.T) {
	t.Parallel()
	for _, cache := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			s := newServer(t, anonymous.Config{}, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = cache })
			browser := s.SignIn(t)
			if err := s.Sessions.DeleteByUser(t.Context(), current(t, browser).User.ID); err != nil {
				t.Fatal(err)
			}
			time.Sleep(6 * time.Minute) // the cached copy has expired
			browser.SignIn(t, testUser.Email, testUser.Password)
			if current(t, browser) == nil {
				t.Error("signed out right after the sign-in")
			}
		})
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	s := newServer(t, anonymous.Config{})
	browser, id := s.visitor(t)
	if res := browser.Post(t, "/delete-anonymous-user", nil).Want(t, 200).Decode[betterauth.SuccessResult](t); !res.Success {
		t.Error("no success")
	}
	if s.exists(t, id) || current(t, browser) != nil || browser.Cookie("better-auth.session_token") != "" {
		t.Error("the user or the session is still there")
	}
	s.SignIn(t).Post(t, "/delete-anonymous-user", nil).WantError(t, 403, anonymous.ErrNotAnonymous)
	s.Client().Post(t, "/delete-anonymous-user", nil).Want(t, 401)

	kv := db.NewMemoryKV()
	cached := newServer(t, anonymous.Config{}, func(c *betterauth.Config) { c.SecondaryStorage = kv })
	browser, _ = cached.visitor(t)
	token := current(t, browser).Session.Token
	if _, ok, err := kv.Get(t.Context(), token); !ok || err != nil {
		t.Errorf("no session in secondary storage, %v", err)
	}
	browser.Post(t, "/delete-anonymous-user", nil).Want(t, 200)
	if _, ok, err := kv.Get(t.Context(), token); ok || err != nil || current(t, browser) != nil {
		t.Errorf("the session is still in secondary storage, %v", err)
	}

	kept := newServer(t, anonymous.Config{DisableDeletion: true})
	browser, id = kept.visitor(t)
	browser.Post(t, "/delete-anonymous-user", nil).WantError(t, 400, anonymous.ErrDeleteDisabled)
	if !kept.exists(t, id) {
		t.Error("the user was deleted")
	}

	for _, sessions := range []bool{true, false} {
		s := newServer(t, anonymous.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.Session.BeforeDelete = func(context.Context, *betterauth.Session) error {
				if sessions {
					return errors.New("down")
				}
				return nil
			}
			c.DatabaseHooks.User.BeforeDelete = func(context.Context, *betterauth.User) error { return errors.New("down") }
		})
		want := anonymous.ErrFailedToDelete
		if sessions {
			want = anonymous.ErrFailedToDeleteSessions
		}
		browser, _ := s.visitor(t)
		browser.Post(t, "/delete-anonymous-user", nil).WantError(t, 500, want)
	}
}

// Nobody can become or stop being anonymous by saying so.
func TestColumnIsReadOnly(t *testing.T) {
	t.Parallel()
	s := newServer(t, anonymous.Config{})
	browser := s.Client()
	browser.Post(t, "/sign-up/email", object{"email": "a@example.com", "password": "password1234", "name": "A", "isAnonymous": true}).Want(t, 200)
	if anonymous.IsAnonymous(&current(t, browser).User) {
		t.Error("anonymous after a sign-up")
	}
	browser.Post(t, "/update-user", object{"isAnonymous": true}).WantError(t, 400, betterauth.ErrFieldNotAllowed)
	visitor, _ := s.visitor(t)
	visitor.Post(t, "/update-user", object{"name": "Real", "isAnonymous": false}).Want(t, 200)
	if !anonymous.IsAnonymous(&current(t, visitor).User) {
		t.Error("not anonymous anymore")
	}
}

func TestSecondFactor(t *testing.T) {
	t.Parallel()
	for _, first := range []bool{true, false} {
		name := "two-factor first"
		if first {
			name = "anonymous first"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var codes betterauthtest.Recorder[twofactor.Message]
			s := &server{links: &betterauthtest.Recorder[anonymous.Link]{}}
			s.plugin = anonymous.New(anonymous.Config{OnLink: s.links.Record})
			factor := twofactor.New(twofactor.Config{DisableSetupVerification: true, OTP: twofactor.OTP{Send: codes.Record}})
			s.Instance = betterauthtest.New(t, func(c *betterauth.Config) {
				if c.Plugins = []betterauth.Plugin{factor, s.plugin}; first {
					c.Plugins = []betterauth.Plugin{s.plugin, factor}
				}
			})
			s.SignIn(t).Post(t, "/two-factor/enable", object{"password": testUser.Password}).Want(t, 200)
			signIn := func(b *betterauthtest.Client) object {
				return b.SignIn(t, testUser.Email, testUser.Password).Decode[object](t)
			}

			browser, id := s.visitor(t)
			if res := signIn(browser); res["twoFactorRedirect"] != true {
				t.Fatalf("no second factor: %v", res)
			}
			if s.links.Len() != 0 || !s.exists(t, id) {
				t.Error("linked before the second factor was verified")
			}

			// A device that is trusted completes the sign-in at once.
			trusted := s.Client()
			signIn(trusted)
			trusted.Post(t, "/two-factor/send-otp", object{}).Want(t, 200)
			trusted.Post(t, "/two-factor/verify-otp", object{"code": codes.Last(t).Code, "trustDevice": true}).Want(t, 200)
			trusted.Post(t, "/sign-out", nil).Want(t, 200)
			res := trusted.Post(t, "/sign-in/anonymous", nil).Want(t, 200).Decode[session](t)
			if res := signIn(trusted); res["token"] == nil || res["twoFactorRedirect"] != nil {
				t.Fatalf("the device is not trusted: %v", res)
			}
			s.wantLink(t, trusted, res.User.ID)
		})
	}
}

func TestStateless(t *testing.T) {
	t.Parallel()
	s := newServer(t, anonymous.Config{}, func(c *betterauth.Config) { c.Database = nil })
	browser, _ := s.visitor(t)
	if now := current(t, browser); now == nil || !anonymous.IsAnonymous(&now.User) || !strings.HasSuffix(now.User.Email, ".invalid") {
		t.Errorf("session %+v", now)
	}
}
