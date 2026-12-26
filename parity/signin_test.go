package parity_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/anonymous"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/electron"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/lastloginmethod"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/multisession"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetap"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetimetoken"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/siwe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

// The TypeScript plugins compare the path of a request with these prefixes to find
// out whether somebody has signed in, and how. The Go plugins look at the
// SignInOptions of the new session.
var (
	anonymousPaths = []string{
		"/sign-in", "/sign-up", "/callback", "/magic-link/verify", "/email-otp/verify-email", "/one-tap/callback",
		"/passkey/verify-authentication", "/phone-number/verify", "/siwe/verify", "/verify-email",
	}
	electronPaths = []string{
		"/sign-in", "/sign-up", "/callback", "/magic-link/verify", "/email-otp/verify-email", "/verify-email", "/one-tap/callback",
		"/passkey/verify-authentication", "/phone-number/verify", "/two-factor/verify-",
	}
	passwordPaths = []string{"/sign-in/email", "/sign-in/username", "/sign-in/phone-number"}
)

func lastMethod(path string, params map[string]string) string {
	switch {
	case strings.HasPrefix(path, "/callback/"):
		return params["id"]
	case path == "/one-tap/callback":
		return "google"
	case path == "/sign-in/email", path == "/sign-up/email":
		return "email"
	case strings.Contains(path, "siwe"):
		return "siwe"
	case strings.HasPrefix(path, "/magic-link/verify"):
		return "magic-link"
	case path == "/sign-in/email-otp", path == "/sign-in/username", path == "/sign-in/phone-number":
		return strings.TrimPrefix(path, "/sign-in/")
	}
	return ""
}

func below(prefixes []string, path string) bool {
	return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(path, p) })
}

// TestSignInMethods runs ways to sign in, or to get a session without that, as a
// visitor who is an anonymous user and comes from an Electron app.
func TestSignInMethods(t *testing.T) {
	t.Parallel()
	type object = map[string]any
	ada := betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password-1234"}
	const phone = "+251911121314"
	type server struct {
		*betterauthtest.Instance
		links betterauthtest.Recorder[magiclink.Mail]
		mails betterauthtest.Recorder[betterauth.VerificationMail]
		codes betterauthtest.Recorder[emailotp.Mail]
		texts betterauthtest.Recorder[phonenumber.Message]
		otps  betterauthtest.Recorder[twofactor.Message]
	}
	idToken := func(t *testing.T, s *server, claims object) string {
		s.Google.SetUser(object{"sub": "1", "email": ada.Email, "email_verified": true, "name": ada.Name})
		token, err := s.Google.IDToken(claims)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	update := func(t *testing.T, s *server, set db.Patch) {
		u, err := s.Users.ByEmail(t.Context(), ada.Email)
		if err == nil {
			_, err = s.Users.Update(t.Context(), u.ID, set)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for path, flow := range map[string]func(t *testing.T, s *server, c *betterauthtest.Client){
		"/sign-up/email": func(t *testing.T, s *server, c *betterauthtest.Client) {
			c.Post(t, "/sign-up/email", object{"name": "Eve", "email": "eve@example.com", "password": ada.Password}).Want(t, 200)
		},
		"/sign-in/email": func(t *testing.T, s *server, c *betterauthtest.Client) {
			c.Post(t, "/sign-in/email", object{"email": ada.Email, "password": ada.Password}).Want(t, 200)
		},
		"/sign-in/username": func(t *testing.T, s *server, c *betterauthtest.Client) {
			c.Post(t, "/sign-in/username", object{"username": "ada", "password": ada.Password}).Want(t, 200)
		},
		"/sign-in/phone-number": func(t *testing.T, s *server, c *betterauthtest.Client) {
			c.Post(t, "/sign-in/phone-number", object{"phoneNumber": phone, "password": ada.Password}).Want(t, 200)
		},
		"/phone-number/verify": func(t *testing.T, s *server, c *betterauthtest.Client) {
			c.Post(t, "/phone-number/send-otp", object{"phoneNumber": phone}).Want(t, 200)
			c.Post(t, "/phone-number/verify", object{"phoneNumber": phone, "code": s.texts.Last(t).Code}).Want(t, 200)
		},
		"/sign-in/social": func(t *testing.T, s *server, c *betterauthtest.Client) {
			c.Post(t, "/sign-in/social", object{"provider": "google", "idToken": object{"token": idToken(t, s, nil)}}).Want(t, 200)
		},
		"/callback/{id}": func(t *testing.T, s *server, c *betterauthtest.Client) {
			idToken(t, s, nil)
			c.SignInSocial(t, "google", "/home")
		},
		"/one-tap/callback": func(t *testing.T, s *server, c *betterauthtest.Client) {
			nonce := c.Post(t, "/one-tap/nonce", nil).Want(t, 200).Decode[betterauth.NonceResult](t).Nonce
			c.Post(t, "/one-tap/callback", object{"idToken": idToken(t, s, object{"nonce": nonce}), "nonce": nonce}).Want(t, 200)
		},
		"/magic-link/verify": func(t *testing.T, s *server, c *betterauthtest.Client) {
			c.Post(t, "/sign-in/magic-link", object{"email": ada.Email}).Want(t, 200)
			c.Open(t, s.links.Last(t).URL)
		},
		"/sign-in/email-otp": func(t *testing.T, s *server, c *betterauthtest.Client) {
			c.Post(t, "/email-otp/send-verification-otp", object{"email": ada.Email, "type": "sign-in"}).Want(t, 200)
			c.Post(t, "/sign-in/email-otp", object{"email": ada.Email, "otp": s.codes.Last(t).Code}).Want(t, 200)
		},
		"/email-otp/verify-email": func(t *testing.T, s *server, c *betterauthtest.Client) {
			update(t, s, db.Patch{"emailVerified": false})
			c.Post(t, "/email-otp/send-verification-otp", object{"email": ada.Email, "type": "email-verification"}).Want(t, 200)
			c.Post(t, "/email-otp/verify-email", object{"email": ada.Email, "otp": s.codes.Last(t).Code}).Want(t, 200)
		},
		"/verify-email": func(t *testing.T, s *server, c *betterauthtest.Client) {
			update(t, s, db.Patch{"emailVerified": false})
			s.Client().Post(t, "/send-verification-email", object{"email": ada.Email}).Want(t, 200)
			c.Open(t, s.mails.Last(t).URL)
		},
		"/siwe/verify": func(t *testing.T, s *server, c *betterauthtest.Client) {
			const wallet = "0x52908400098527886E0F7030069857D2E4169EE7"
			nonce := c.Post(t, "/siwe/nonce", nil).Want(t, 200).Decode[siwe.NonceResult](t).Nonce
			c.Post(t, "/siwe/verify", object{"signature": "0x", "message": "example.com wants you to sign in with your Ethereum account:\n" + wallet +
				"\n\nSign in\n\nURI: https://example.com\nVersion: 1\nChain ID: 1\nNonce: " + nonce + "\nIssued At: 2024-01-01T00:00:00.000Z"}).Want(t, 200)
		},
		"/one-time-token/verify": func(t *testing.T, s *server, c *betterauthtest.Client) {
			other := s.Client()
			other.SignIn(t, ada.Email, ada.Password)
			token := other.Get(t, "/one-time-token/generate").Want(t, 200).Decode[onetimetoken.GenerateResult](t).Token
			c.Post(t, "/one-time-token/verify", object{"token": token}).Want(t, 200)
		},
		"/two-factor/verify-otp": func(t *testing.T, s *server, c *betterauthtest.Client) {
			update(t, s, db.Patch{"twoFactorEnabled": true})
			c.Post(t, "/sign-in/email", object{"email": ada.Email, "password": ada.Password}).Want(t, 200)
			c.Post(t, "/two-factor/send-otp", object{}).Want(t, 200)
			c.Post(t, "/two-factor/verify-otp", object{"code": s.otps.Last(t).Code}).Want(t, 200)
		},
		"/update-user": func(t *testing.T, s *server, c *betterauthtest.Client) {
			c.Post(t, "/update-user", object{"name": "Eve"}).Want(t, 200)
		},
	} {
		t.Run(path[1:], func(t *testing.T) {
			t.Parallel()
			var linked betterauthtest.Recorder[anonymous.Link]
			var last struct {
				path   string
				params map[string]string
				s      *betterauth.NewSession
			}
			s := &server{}
			s.Instance = betterauthtest.New(t, func(c *betterauth.Config) {
				c.Plugins = []betterauth.Plugin{
					anonymous.New(anonymous.Config{OnLink: linked.Record}), twofactor.New(twofactor.Config{OTP: twofactor.OTP{Send: s.otps.Record}}),
					electron.New(electron.Config{}), lastloginmethod.New(lastloginmethod.Config{}), username.New(username.Config{}),
					siwe.New(siwe.Config{Domain: "example.com", VerifyMessage: func(context.Context, siwe.SignedMessage) (bool, error) { return true, nil }}),
					phonenumber.New(phonenumber.Config{Send: s.texts.Record}), magiclink.New(magiclink.Config{Send: s.links.Record}),
					emailotp.New(emailotp.Config{Send: s.codes.Record}), onetap.New(onetap.Config{}), onetimetoken.New(onetimetoken.Config{}),
					multisession.New(multisession.Config{}), admin.New(admin.Config{}),
				}
				c.EmailVerification = betterauth.EmailVerificationConfig{Send: s.mails.Record, AutoSignIn: true}
				c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
					if r.NewSession() != nil {
						last.path, last.params, last.s = r.Path, r.Params, r.NewSession()
					}
					return nil
				}
			})
			s.Client().Post(t, "/sign-up/email", object{"name": ada.Name, "email": ada.Email, "password": ada.Password, "username": "ada"}).Want(t, 200)
			update(t, s, db.Patch{"emailVerified": true, "phoneNumber": phone, "phoneNumberVerified": true})
			browser := s.Client()
			browser.Post(t, "/sign-in/anonymous", object{}).Want(t, 200)
			// The request of the app stays in a cookie, since this sign-in ends elsewhere.
			browser.Post(t, "/sign-in/social?client_id=electron&state=s&code_challenge=c", object{"provider": "google"}).Want(t, 200)
			const request = "better-auth.transfer_token"
			if browser.Cookie(request) == "" {
				t.Fatal("no request of an app")
			}
			linked.Reset()
			flow(t, s, browser)

			if last.path != path {
				t.Fatalf("the last session is from %q", last.path)
			}
			if got, want := linked.Len() > 0, below(anonymousPaths, path); got != want {
				t.Errorf("linked the anonymous user: %t, want %t", got, want)
			}
			if got, want := browser.Cookie(request) == "", below(electronPaths, path); got != want {
				t.Errorf("answered the app: %t, want %t", got, want)
			}
			if got, want := last.s.Password, slices.Contains(passwordPaths, path); got != want {
				t.Errorf("a password: %t, want %t", got, want)
			}
			want := lastMethod(path, last.params)
			if path == "/two-factor/verify-otp" {
				want = "email" // of the first step
			}
			if got := browser.Cookie("better-auth.last_used_login_method"); got != want {
				t.Errorf("last method %q, want %q", got, want)
			}
		})
	}
}
