package twofactor_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func TestChallenge(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{}, cookieCache)
	_, setup := srv.enrolled(t)
	sessions := srv.sessions(t)

	c := srv.Client()
	r := c.Post(t, "/sign-in/email", object{"email": user.Email, "password": user.Password, "rememberMe": false}).Want(t, 200)
	if string(r.Body) != `{"twoFactorRedirect":true,"twoFactorMethods":["totp","otp"]}` {
		t.Errorf("reply %s", r.Body)
	}
	k, _ := r.Cookie("better-auth.two_factor")
	if k.Value == "" || k.MaxAge != 10*time.Minute || !k.HTTPOnly {
		t.Errorf("challenge cookie %+v", k)
	}
	if got := c.CookieNames(); !slices.Equal(got, []string{"better-auth.dont_remember", "better-auth.two_factor"}) {
		t.Errorf("cookies %v", got)
	}
	if n := srv.sessions(t); n != sessions {
		t.Errorf("%d sessions, want %d", n, sessions)
	}

	t.Run("without the cookie", func(t *testing.T) {
		other := srv.Client()
		other.Post(t, "/two-factor/send-otp", object{}).WantError(t, 401, twofactor.ErrInvalidCookie)
		verifyOTP(t, other, "000000").WantError(t, 401, twofactor.ErrInvalidCookie)
		verifyTOTP(t, other, srv.code(t, setup.TOTPURI)).WantError(t, 401, twofactor.ErrInvalidCookie)
		verifyBackup(t, other, setup.BackupCodes[0]).WantError(t, 401, twofactor.ErrInvalidCookie)
		value := c.Cookie("better-auth.two_factor")
		other.SetCookie("better-auth.two_factor", "x"+value)
		verifyTOTP(t, other, srv.code(t, setup.TOTPURI)).WantError(t, 401, twofactor.ErrInvalidCookie)
	})
	t.Run("message", func(t *testing.T) {
		code := srv.sendCode(t, c)
		if len(code) != 6 || srv.sent.Last(t).User.Email != user.Email {
			t.Errorf("message %+v", srv.sent.Last(t))
		}
		r := verifyOTP(t, c, code).Want(t, 200)
		if token, _ := r.Cookie("better-auth.session_token"); token.Value == "" || token.MaxAge != 0 {
			t.Errorf("the choice not to be remembered was lost: %+v", token)
		}
		if c.Cookie("better-auth.two_factor") != "" {
			t.Error("the challenge cookie is left")
		}
		if s := current(t, c); s == nil || s.Session.Token != r.Decode[twofactor.VerifyResult](t).Token {
			t.Errorf("session %+v", s)
		}
	})
}

func TestMethods(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	send := func(context.Context, twofactor.Message) error { return nil }
	for _, tt := range []struct {
		name     string
		config   twofactor.Config
		enabled  bool
		factor   bool
		verified *bool
		want     []twofactor.Method // nil without a challenge
	}{
		{name: "not enabled"},
		{name: "setup not completed", factor: true, verified: &no},
		{name: "totp", enabled: true, factor: true, verified: &yes, want: []twofactor.Method{"totp"}},
		{name: "legacy totp", enabled: true, factor: true, want: []twofactor.Method{"totp"}},
		{name: "otp", config: twofactor.Config{OTP: twofactor.OTP{Send: send}}, enabled: true, want: []twofactor.Method{"otp"}},
		{name: "otp and pending totp", config: twofactor.Config{OTP: twofactor.OTP{Send: send}}, enabled: true, factor: true, verified: &no, want: []twofactor.Method{"otp"}},
		{name: "both", config: twofactor.Config{OTP: twofactor.OTP{Send: send}}, enabled: true, factor: true, verified: &yes, want: []twofactor.Method{"totp", "otp"}},
		{name: "totp disabled", config: twofactor.Config{OTP: twofactor.OTP{Send: send}, TOTP: twofactor.TOTP{Disabled: true}}, enabled: true, factor: true, verified: &yes, want: []twofactor.Method{"otp"}},
		{name: "none left", enabled: true, want: []twofactor.Method{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newServerWithoutOTP(t, tt.config)
			id := srv.user(t).ID
			if _, err := srv.Users.Update(t.Context(), id, db.Patch{"twoFactorEnabled": tt.enabled}); err != nil {
				t.Fatal(err)
			}
			if tt.factor {
				if err := srv.DB().Insert(t.Context(), &twofactor.Factor{UserID: id, Secret: "x", BackupCodes: "x"}); err != nil {
					t.Fatal(err)
				}
				srv.updateFactor(t, db.Patch{"verified": tt.verified})
			}
			r := srv.Client().SignIn(t, user.Email, user.Password)
			got := r.Decode[twofactor.Required](t)
			if got.Redirect != (tt.want != nil) || tt.want != nil && !reflect.DeepEqual(got.Methods, tt.want) {
				t.Errorf("reply %s, want methods %v", r.Body, tt.want)
			}
			if tt.want == nil && r.Decode[betterauth.SignInEmailResult](t).User == nil {
				t.Errorf("reply %s", r.Body)
			}
		})
	}
}

// From Go a challenge is an error, so that nobody takes it for a session.
func TestChallengeFromGo(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{})
	enableOTP(t, srv.SignIn(t))
	var header http.Header
	res, err := srv.API.SignInEmail.Call(t.Context(), betterauth.SignInEmailInput{Email: user.Email, Password: user.Password},
		betterauth.WithHeader(srv.Client().Header()), betterauth.WithResponseHeader(&header))
	if second, ok := errors.AsType[*twofactor.Required](err); !ok || !slices.Equal(second.Methods, []twofactor.Method{"otp"}) || res.Token != "" {
		t.Fatalf("result %+v, %v", res, err)
	}
	cookies := http.Header{}
	cookie.ApplyToRequest(cookies, header.Values("Set-Cookie")...)
	if _, err := srv.plugin.API.SendOTP.Call(t.Context(), twofactor.SendOTPInput{}, betterauth.WithHeader(cookies)); err != nil {
		t.Fatal(err)
	}
	verified, err := srv.plugin.API.VerifyOTP.Call(t.Context(), twofactor.VerifyInput{Code: srv.sent.Last(t).Code}, betterauth.WithHeader(cookies))
	if err != nil || verified.Token == "" {
		t.Errorf("result %+v, %v", verified, err)
	}
}

// probe shows whether hooks after the plugin see a session.
type probe struct{}

func (probe) ID() string { return "new-session-probe" }

func (probe) Register(reg *betterauth.Registry) error {
	reg.After(betterauth.Always, func(_ context.Context, r *betterauth.Request) error {
		if r.NewSession() != nil {
			r.ResponseHeader().Set("X-New-Session", "yes")
		}
		return nil
	})
	return nil
}

// A sign-in first creates a session and then takes it back. Nothing of it may
// be left in the response.
func TestNoSessionLeaks(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 2200)
	for _, tt := range []struct {
		name      string
		configure func(*betterauth.Config)
		set       db.Patch
	}{
		{"cache off", nil, nil},
		{"cache on", cookieCache, nil},
		{"cache in chunks", func(c *betterauth.Config) {
			cookieCache(c)
			c.User.Table.Extra = []*db.Column{{Name: "blob1", Kind: db.KindString, Nullable: true}, {Name: "blob2", Kind: db.KindString, Nullable: true}}
		}, db.Patch{"blob1": long, "blob2": long}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, twofactor.Config{}, tt.configure, func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, username.New(username.Config{}), phonenumber.New(phonenumber.Config{}), probe{})
			})
			set := db.Patch{"username": "security_user", "phoneNumber": "+15551230000", "phoneNumberVerified": true}
			for name, value := range tt.set {
				set[name] = value
			}
			if _, err := srv.Users.Update(t.Context(), srv.user(t).ID, set); err != nil {
				t.Fatal(err)
			}
			first := srv.Client().SignIn(t, user.Email, user.Password)
			if first.Header.Get("X-New-Session") == "" {
				t.Fatal("the probe does not work")
			}
			if _, chunked := first.Cookie("better-auth.session_data.0"); chunked != (tt.set != nil) {
				t.Fatalf("chunked is %t", chunked)
			}
			srv.enrolled(t)
			for path, body := range map[string]object{
				"/sign-in/email":        {"email": user.Email, "password": user.Password},
				"/sign-in/username":     {"username": "security_user", "password": user.Password},
				"/sign-in/phone-number": {"phoneNumber": "+15551230000", "password": user.Password},
			} {
				r := srv.Client().Post(t, path, body).Want(t, 200)
				if r.Header.Get("X-New-Session") != "" {
					t.Errorf("%s: later hooks see the session", path)
				}
				replay := srv.Client()
				challenged := false
				for _, k := range r.Cookies() {
					switch {
					case strings.HasPrefix(k.Name, "better-auth.session_"):
						if k.Value != "" {
							t.Errorf("%s: the response sets %s", path, k.Name)
							replay.SetCookie(k.Name, k.Value)
						}
					case k.Name == "better-auth.two_factor":
						challenged = true
					}
				}
				if !challenged {
					t.Errorf("%s: no challenge", path)
				}
				if s := replay.Get(t, "/get-session").Decode[*betterauth.GetSessionResult](t); s != nil {
					t.Errorf("%s: the cookies are a session", path)
				}
				replay.Post(t, "/two-factor/disable", object{"password": user.Password}).Want(t, 401)
			}
		})
	}
}

func trust(t *testing.T, srv *server, c *betterauthtest.Client) *betterauthtest.Reply {
	t.Helper()
	r := c.Post(t, "/two-factor/verify-otp", object{"code": srv.sendCode(t, c), "trustDevice": true}).Want(t, 200)
	if c.Cookie("better-auth.trust_device") == "" {
		t.Fatal("the device is not trusted")
	}
	return r
}

// trustedID returns the identifier of the value behind the cookie.
func trustedID(t *testing.T, c *betterauthtest.Client) string {
	t.Helper()
	value, _, _ := strings.Cut(c.Cookie("better-auth.trust_device"), ".")
	_, id, ok := strings.Cut(value, "!")
	if !ok {
		_, id, ok = strings.Cut(value, "%21")
	}
	if !ok || !strings.HasPrefix(id, "trust-device-") {
		t.Fatalf("cookie %q", c.Cookie("better-auth.trust_device"))
	}
	return id
}

func TestTrustedDevice(t *testing.T) {
	t.Parallel()
	signIn := func(t *testing.T, c *betterauthtest.Client) (challenged bool) {
		t.Helper()
		return c.SignIn(t, user.Email, user.Password).Decode[twofactor.Required](t).Redirect
	}
	for name, age := range map[string]time.Duration{"default": 0, "7 days": 7 * 24 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := newServer(t, twofactor.Config{TrustedDeviceExpiresIn: age, ChallengeExpiresIn: 15 * time.Minute})
				enableOTP(t, srv.SignIn(t))
				want := age
				if want == 0 {
					want = 30 * 24 * time.Hour
				}
				c := srv.Client()
				if k, _ := srv.challenge(t, c).Cookie("better-auth.two_factor"); k.MaxAge != 15*time.Minute {
					t.Errorf("the challenge lasts %v", k.MaxAge)
				}
				if k, _ := trust(t, srv, c).Cookie("better-auth.trust_device"); k.MaxAge != want {
					t.Errorf("trusted for %v, want %v", k.MaxAge, want)
				}
				v, err := srv.Verifications.Get(t.Context(), trustedID(t, c))
				if err != nil || v.Value != srv.user(t).ID || !v.ExpiresAt.Equal(time.Now().Add(want)) {
					t.Errorf("stored value %+v, %v", v, err)
				}

				// Each sign-in extends the trust and voids the old cookie.
				old := c.Clone()
				time.Sleep(want - time.Hour)
				if signIn(t, c) {
					t.Fatal("a trusted device was challenged")
				}
				if !signIn(t, old) || old.Cookie("better-auth.trust_device") != "" {
					t.Error("the old cookie still works")
				}
				time.Sleep(want - time.Hour)
				if signIn(t, c.Clone()) {
					t.Error("the trust was not extended")
				}
			})
		})
	}
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		enableOTP(t, srv.SignIn(t))
		c := srv.challenged(t)
		trust(t, srv, c)
		if _, err := srv.Verifications.Update(t.Context(), trustedID(t, c), db.Patch{"expiresAt": time.Now().Add(-time.Second)}); err != nil {
			t.Fatal(err)
		}
		if !signIn(t, c) || c.Cookie("better-auth.trust_device") != "" {
			t.Error("the expired value still counts")
		}
	})
	t.Run("of another user", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		enableOTP(t, srv.SignIn(t))
		c := srv.challenged(t)
		trust(t, srv, c)
		eve := betterauthtest.Credentials{Name: "Eve", Email: "eve@example.com", Password: "eve-password"}
		other := srv.Client()
		other.SignUp(t, eve)
		other.Post(t, "/two-factor/enable", object{"password": eve.Password, "method": "otp"}).Want(t, 200)
		if !c.SignIn(t, eve.Email, eve.Password).Decode[twofactor.Required](t).Redirect {
			t.Error("the trust of one user counts for another")
		}
	})
	t.Run("sign out", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		enableOTP(t, srv.SignIn(t))
		c := srv.challenged(t)
		trust(t, srv, c)
		c.Post(t, "/sign-out", object{}).Want(t, 200)
		if signIn(t, c) {
			t.Error("signing out ended the trust")
		}
	})
	t.Run("disabled second factor", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		enableOTP(t, srv.SignIn(t))
		c := srv.challenged(t)
		trust(t, srv, c)
		id := trustedID(t, c)
		c.Post(t, "/two-factor/disable", object{"password": user.Password}).Want(t, 200)
		if c.Cookie("better-auth.trust_device") != "" {
			t.Error("the cookie is left")
		}
		if _, err := srv.Verifications.Get(t.Context(), id); err == nil {
			t.Error("the stored value is left")
		}
	})
	t.Run("ends the choice not to be remembered", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		enableOTP(t, srv.SignIn(t))
		c := srv.Client()
		c.Post(t, "/sign-in/email", object{"email": user.Email, "password": user.Password, "rememberMe": false}).Want(t, 200)
		trust(t, srv, c)
		if c.Cookie("better-auth.dont_remember") != "" {
			t.Error("the marker is left")
		}
	})
	t.Run("refused by a hook", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(_ context.Context, v *betterauth.Verification) error {
				if strings.HasPrefix(v.Identifier, "trust-device-") {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		})
		enableOTP(t, srv.SignIn(t))
		c := srv.challenged(t)
		c.Post(t, "/two-factor/verify-otp", object{"code": srv.sendCode(t, c), "trustDevice": true}).Want(t, 200)
		if c.Cookie("better-auth.trust_device") != "" || current(t, c) == nil {
			t.Error("the sign-in has to succeed without trust")
		}
	})
	t.Run("renewal refused by a hook", func(t *testing.T) {
		t.Parallel()
		var refuse atomic.Bool
		srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
				if refuse.Load() {
					return betterauth.ErrCancelWrite
				}
				return nil
			}
		})
		enableOTP(t, srv.SignIn(t))
		c := srv.challenged(t)
		trust(t, srv, c)
		c.SetCookie("better-auth.session_token", "")
		refuse.Store(true)
		c.SignIn(t, user.Email, user.Password)
		if c.Cookie("better-auth.trust_device") != "" || current(t, c) == nil {
			t.Error("the sign-in has to succeed and to end the trust")
		}
	})
}

// customSignIn signs users in without a password, like an application may do.
type customSignIn struct{ second *twofactor.Plugin }

func (customSignIn) ID() string { return "custom-sign-in" }

func (p customSignIn) Register(reg *betterauth.Registry) error {
	type input struct {
		Email string `json:"email"`
	}
	for _, path := range []string{"/sign-in/ticket", "/sign-in/open"} {
		reg.Endpoint(betterauth.NewEndpoint(betterauth.Spec{Name: path[9:], Methods: []string{"POST"}, Path: path},
			func(ctx context.Context, r *betterauth.Request, in *input) (*betterauth.SignInEmailResult, error) {
				u, err := r.Auth().Users.ByEmail(ctx, in.Email)
				if err != nil {
					return nil, err
				}
				s, err := r.SignIn(ctx, u, betterauth.SignInOptions{Method: "ticket"})
				if err != nil {
					return nil, err
				}
				return &betterauth.SignInEmailResult{Token: s.Token, User: r.Auth().PublicUser(u)}, nil
			}))
	}
	reg.After(betterauth.Paths("/sign-in/ticket"), p.second.RequireSecondFactor)
	return nil
}

func TestOtherSignIns(t *testing.T) {
	t.Parallel()
	second := &twofactor.Plugin{}
	srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) {
		second = c.Plugins[0].(*twofactor.Plugin)
		c.Plugins = append(c.Plugins, customSignIn{second})
	})
	signedIn := srv.SignIn(t)
	enableOTP(t, signedIn)

	// Only sign-ins with a password are challenged by default.
	c := srv.Client()
	if r := c.Post(t, "/sign-in/open", object{"email": user.Email}).Want(t, 200); r.Decode[betterauth.SignInEmailResult](t).Token == "" || current(t, c) == nil {
		t.Errorf("reply %s", r.Body)
	}
	if r := signedIn.Post(t, "/update-user", object{"name": "updated"}).Want(t, 200); string(r.Body) != `{"status":true}` {
		t.Errorf("reply %s", r.Body)
	}

	// Others can be added, with trusted devices.
	c = srv.Client()
	ticket := func() *betterauthtest.Reply {
		return c.Post(t, "/sign-in/ticket", object{"email": user.Email}).Want(t, 200)
	}
	if r := ticket(); !r.Decode[twofactor.Required](t).Redirect || current(t, c.Clone()) != nil {
		t.Errorf("reply %s", r.Body)
	}
	trust(t, srv, c)
	before := c.Cookie("better-auth.trust_device")
	if r := ticket(); r.Decode[betterauth.SignInEmailResult](t).Token == "" || r.Decode[twofactor.Required](t).Redirect {
		t.Errorf("reply %s", r.Body)
	}
	if after := c.Cookie("better-auth.trust_device"); after == "" || after == before {
		t.Error("the trust was not extended")
	}
}

// TestGate checks that hooks of other plugins do not see a sign-in that waits for a
// second factor, whatever their order.
func TestGate(t *testing.T) {
	t.Parallel()
	for _, order := range []string{"other first", "two-factor first"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			p := &recorder{}
			srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) {
				if c.Plugins = append(c.Plugins, p); order == "other first" {
					slices.Reverse(c.Plugins)
				}
			})
			setup := srv.SignIn(t)
			enableOTP(t, setup)
			id := srv.user(t).ID
			p.seen = nil
			c := srv.challenged(t)
			trust(t, srv, c)
			c.SignIn(t, user.Email, user.Password)
			// The sign-in, what trust does to finish it, and the one on a trusted device.
			if n := len(p.seen); n < 3 || p.seen[0] != "pending "+id || p.seen[n-2] != "signed in "+id || p.seen[n-1] != "signed in "+id {
				t.Errorf("seen %q", p.seen)
			}
		})
	}
}

// recorder records what an after hook knows about the user.
type recorder struct{ seen []string }

func (*recorder) ID() string { return "recorder" }
func (p *recorder) Register(reg *betterauth.Registry) error {
	reg.After(betterauth.Always, func(_ context.Context, r *betterauth.Request) error {
		s := r.NewSession()
		switch {
		case s != nil && r.PendingUser() != "":
			p.seen = append(p.seen, "both")
		case s != nil:
			p.seen = append(p.seen, "signed in "+s.User.ID)
		case r.PendingUser() != "":
			p.seen = append(p.seen, "pending "+r.PendingUser())
		}
		return nil
	})
	return nil
}

func TestBackupCodes(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{}, cookieCache)
	c, setup := srv.enrolled(t)
	view := func() []string {
		t.Helper()
		res, err := srv.plugin.API.ViewBackupCodes.Call(t.Context(), twofactor.ViewBackupCodesInput{UserID: srv.user(t).ID})
		if err != nil || !res.Status {
			t.Fatalf("result %+v, %v", res, err)
		}
		return res.BackupCodes
	}
	if got := view(); !slices.Equal(got, setup.BackupCodes) {
		t.Errorf("codes %q, want %q", got, setup.BackupCodes)
	}
	srv.Client().Post(t, "/two-factor/view-backup-codes", object{"userId": srv.user(t).ID}).Want(t, 404)

	codes := setup.BackupCodes
	for range 3 {
		res := c.Post(t, "/two-factor/generate-backup-codes", object{"password": user.Password}).Want(t, 200).Decode[twofactor.BackupCodesResult](t)
		if !res.Status || len(res.BackupCodes) != 10 || slices.Contains(codes, res.BackupCodes[0]) || !slices.Equal(view(), res.BackupCodes) {
			t.Errorf("result %+v", res)
		}
		codes = res.BackupCodes
	}
	c.Post(t, "/two-factor/generate-backup-codes", object{"password": "wrong-password"}).WantError(t, 400, betterauth.ErrInvalidPassword)

	other := srv.challenged(t)
	verifyBackup(t, other, setup.BackupCodes[0]).WantError(t, 401, twofactor.ErrInvalidBackupCode)
	if res := verifyBackup(t, other, codes[3]).Want(t, 200).Decode[twofactor.VerifyResult](t); res.Token == "" || current(t, other) == nil {
		t.Errorf("result %+v", res)
	}
	if want := slices.Delete(slices.Clone(codes), 3, 4); !slices.Equal(view(), want) {
		t.Errorf("codes left %q, want %q", view(), want)
	}
	verifyBackup(t, srv.challenged(t), codes[3]).WantError(t, 401, twofactor.ErrInvalidBackupCode)

	t.Run("without a session", func(t *testing.T) {
		pending := srv.challenged(t)
		r := pending.Post(t, "/two-factor/verify-backup-code", object{"code": codes[4], "disableSession": true}).Want(t, 200)
		if res := r.Decode[object](t); res["token"] != nil || res["user"] == nil || len(r.Cookies()) != 0 {
			t.Errorf("reply %s", r.Body)
		}
		// For a signed-in user it only confirms the code.
		r = c.Post(t, "/two-factor/verify-backup-code", object{"code": codes[5], "disableSession": true}).Want(t, 200)
		if res := r.Decode[twofactor.VerifyResult](t); !strings.HasPrefix(c.Cookie("better-auth.session_token"), res.Token) || res.Token == "" {
			t.Errorf("reply %s", r.Body)
		}
	})
	t.Run("pending setup", func(t *testing.T) {
		srv := newServer(t, twofactor.Config{})
		c := srv.SignIn(t)
		enableOTP(t, c)
		setup := enableTOTP(t, c)
		other := srv.challenged(t)
		verifyTOTP(t, other, srv.code(t, setup.TOTPURI)).WantError(t, 400, twofactor.ErrTOTPNotEnabled)
		verifyBackup(t, other, setup.BackupCodes[0]).Want(t, 200)
	})
	t.Run("damaged", func(t *testing.T) {
		srv := newServer(t, twofactor.Config{BackupCodes: twofactor.BackupCodes{Storage: secret.Plain}})
		srv.enrolled(t)
		srv.updateFactor(t, db.Patch{"backupCodes": "no list"})
		if _, err := srv.plugin.API.ViewBackupCodes.Call(t.Context(), twofactor.ViewBackupCodesInput{UserID: srv.user(t).ID}); err == nil {
			t.Error("damaged codes were returned")
		}
		verifyBackup(t, srv.challenged(t), "no list").WantError(t, 401, twofactor.ErrInvalidBackupCode)
	})
}

func TestBackupCodeStorage(t *testing.T) {
	t.Parallel()
	decode := func(_ context.Context, s string) (string, error) {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(s, ":custom"))
		return string(b), err
	}
	custom := twofactor.BackupCodes{Count: 4, Length: 6, Storage: secret.EncryptedBy(func(_ context.Context, s string) (string, error) {
		return base64.StdEncoding.EncodeToString([]byte(s)) + ":custom", nil
	}, decode)}
	for _, tt := range []struct {
		name   string
		config twofactor.BackupCodes
		open   func(srv *server, stored string) (string, error)
	}{
		{"plain", twofactor.BackupCodes{Storage: secret.Plain}, func(_ *server, s string) (string, error) { return s, nil }},
		{"encrypted", twofactor.BackupCodes{}, func(srv *server, s string) (string, error) { return srv.Keys().Decrypt(s) }},
		{"custom", custom, func(_ *server, s string) (string, error) { return decode(context.Background(), s) }},
		{"generated", twofactor.BackupCodes{Storage: secret.Plain, Generate: func(context.Context) ([]string, error) { return []string{"one", "two", "three"}, nil }}, func(_ *server, s string) (string, error) { return s, nil }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, twofactor.Config{BackupCodes: tt.config, DisableSetupVerification: true})
			stored := func() (codes []string) {
				t.Helper()
				raw, err := tt.open(srv, srv.factor(t).BackupCodes)
				if err == nil {
					err = jsonx.Unmarshal([]byte(raw), &codes)
				}
				if err != nil {
					t.Fatal(err)
				}
				return codes
			}
			setup := enableTOTP(t, srv.SignIn(t))
			if !slices.Equal(stored(), setup.BackupCodes) {
				t.Errorf("stored %q, want %q", stored(), setup.BackupCodes)
			}
			if tt.name == "custom" && (len(setup.BackupCodes) != 4 || len(setup.BackupCodes[0]) != 7) {
				t.Errorf("codes %q", setup.BackupCodes)
			}
			verifyBackup(t, srv.challenged(t), setup.BackupCodes[0]).Want(t, 200)
			if !slices.Equal(stored(), setup.BackupCodes[1:]) {
				t.Errorf("stored %q, want %q", stored(), setup.BackupCodes[1:])
			}
		})
	}
}
