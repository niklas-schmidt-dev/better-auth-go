package twofactor_test

import (
	"context"
	"encoding/json/jsontext"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func TestSetup(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{}, cookieCache)
	c := srv.SignIn(t)
	before := c.Cookie("better-auth.session_token")

	res := enableTOTP(t, c)
	if len(res.BackupCodes) != 10 || len(res.BackupCodes[0]) != 11 || res.BackupCodes[0][5] != '-' {
		t.Errorf("backup codes %q", res.BackupCodes)
	}
	if f := srv.factor(t); f == nil || f.Verified == nil || *f.Verified || f.Secret == "" || f.BackupCodes == "" {
		t.Errorf("stored factor %+v", f)
	}
	if twofactor.Enabled(srv.user(t)) {
		t.Error("enabled before the first code")
	}
	if c.Cookie("better-auth.session_token") != before {
		t.Error("the session was replaced before the first code")
	}

	verifyTOTP(t, c, "invalid-code").WantError(t, 401, twofactor.ErrInvalidCode)
	reply := verifyTOTP(t, c, srv.code(t, res.TOTPURI)).Want(t, 200).Decode[twofactor.VerifyResult](t)
	if reply.Token == "" || reply.User.Email != user.Email {
		t.Errorf("reply %+v", reply)
	}
	if !twofactor.Enabled(srv.user(t)) || !*srv.factor(t).Verified {
		t.Error("the first code did not complete the setup")
	}
	if c.Cookie("better-auth.session_token") == before {
		t.Error("the session was kept")
	}
	if s := current(t, c); s == nil || !twofactor.Enabled(&s.User.User) {
		t.Errorf("session after the setup: %+v", s)
	}
	if n := srv.sessions(t); n != 2 { // the other one is that of the sign-up
		t.Errorf("%d sessions", n)
	}
	// Another code only confirms who the user is.
	after := c.Cookie("better-auth.session_token")
	verifyTOTP(t, c, srv.code(t, res.TOTPURI)).Want(t, 200)
	if c.Cookie("better-auth.session_token") != after {
		t.Error("the session was replaced again")
	}
}

func TestURI(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, configured, requested, want string
		configure                         func(*betterauth.Config)
	}{
		{name: "app name", want: "Better Auth"},
		{name: "configured app name", want: "Example & Söhne", configure: func(c *betterauth.Config) { c.AppName = "Example & Söhne" }},
		{name: "issuer", configured: "My Issuer", want: "My Issuer"},
		{name: "issuer of the request", configured: "My Issuer", requested: "Custom App Name", want: "Custom App Name"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, twofactor.Config{Issuer: tt.configured}, tt.configure)
			c := srv.SignIn(t)
			body := object{"password": user.Password}
			if tt.requested != "" {
				body["issuer"] = tt.requested
			}
			uri := c.Post(t, "/two-factor/enable", body).Want(t, 200).Decode[twofactor.EnableResult](t).TOTPURI
			prefix := "otpauth://totp/" + url.PathEscape(tt.want) + ":test%40test.com?secret="
			if tt.want == "Example & Söhne" {
				prefix = "otpauth://totp/Example%20%26%20S%C3%B6hne:test%40test.com?secret="
			}
			if !strings.HasPrefix(uri, prefix) {
				t.Errorf("URI %s, want prefix %s", uri, prefix)
			}
			if !strings.HasSuffix(uri, "&issuer="+url.QueryEscape(tt.want)+"&digits=6&period=30") {
				t.Errorf("URI %s has another issuer, digits or period", uri)
			}
			if tt.requested != "" {
				return
			}
			again := c.Post(t, "/two-factor/get-totp-uri", object{"password": user.Password}).Want(t, 200).Decode[twofactor.TOTPURIResult](t)
			if again.TOTPURI != uri {
				t.Errorf("get-totp-uri returned %s, want %s", again.TOTPURI, uri)
			}
		})
	}
}

func TestSetupAgain(t *testing.T) {
	t.Parallel()
	t.Run("pending", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		c := srv.SignIn(t)
		first := enableTOTP(t, c)
		old := srv.factor(t)
		second := enableTOTP(t, c)
		f := srv.factor(t)
		if f.ID != old.ID || f.Secret == old.Secret || f.BackupCodes == old.BackupCodes || *f.Verified {
			t.Errorf("before %+v, after %+v", old, f)
		}
		verifyTOTP(t, c, srv.code(t, first.TOTPURI)).WantError(t, 401, twofactor.ErrInvalidCode)
		verifyTOTP(t, c, srv.code(t, second.TOTPURI)).Want(t, 200)
	})
	yes := true
	for name, verified := range map[string]*bool{"verified": &yes, "legacy": nil} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, twofactor.Config{})
			c, _ := srv.enrolled(t)
			srv.updateFactor(t, db.Patch{"verified": verified})
			old := srv.factor(t)
			c.Post(t, "/two-factor/enable", object{"password": user.Password}).WantError(t, 400, twofactor.ErrTOTPAlreadyEnabled)
			if f := srv.factor(t); !reflect.DeepEqual(f, old) {
				t.Errorf("before %+v, after %+v", old, f)
			}
		})
	}
	t.Run("completed at the same time", func(t *testing.T) {
		t.Parallel()
		// The backup codes are made after the row was read, so this is the moment
		// between the two.
		var srv *server
		var complete func()
		srv = newServer(t, twofactor.Config{BackupCodes: twofactor.BackupCodes{Generate: func(context.Context) ([]string, error) {
			if complete != nil {
				complete()
			}
			return []string{"a", "b"}, nil
		}}})
		c := srv.SignIn(t)
		res := enableTOTP(t, c)
		other := c.Clone()
		complete = func() { verifyTOTP(t, other, srv.code(t, res.TOTPURI)).Want(t, 200) }
		c.Post(t, "/two-factor/enable", object{"password": user.Password}).WantError(t, 400, twofactor.ErrTOTPAlreadyEnabled)
		if f := srv.factor(t); !*f.Verified {
			t.Error("the completed setup was replaced")
		}
	})
}

// A row from before the column "verified" existed.
func TestLegacyRow(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{})
	c := srv.SignIn(t)
	res := enableTOTP(t, c)
	srv.updateFactor(t, db.Patch{"verified": nil})
	verifyTOTP(t, c, srv.code(t, res.TOTPURI)).Want(t, 200)
	if f := srv.factor(t); f.Verified == nil || !*f.Verified || !twofactor.Enabled(srv.user(t)) {
		t.Errorf("factor %+v, user %+v", f, srv.user(t))
	}
}

func TestDisableSetupVerification(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{DisableSetupVerification: true})
	c := srv.SignIn(t)
	before := c.Cookie("better-auth.session_token")
	enableTOTP(t, c)
	if !twofactor.Enabled(srv.user(t)) || !*srv.factor(t).Verified || c.Cookie("better-auth.session_token") == before {
		t.Error("not enabled at once")
	}
}

func TestEnableOTP(t *testing.T) {
	t.Parallel()
	t.Run("at once", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		c := srv.SignIn(t)
		if r := enableOTP(t, c); string(r.Body) != `{"method":"otp"}` {
			t.Errorf("reply %s", r.Body)
		}
		if s := current(t, c); s == nil || !twofactor.Enabled(&s.User.User) {
			t.Errorf("session %+v", s)
		}
		if got := srv.challenge(t, srv.Client()).Decode[twofactor.Required](t).Methods; !reflect.DeepEqual(got, []twofactor.Method{"otp"}) {
			t.Errorf("methods %v", got)
		}
	})
	t.Run("by verifying a code", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		c := srv.SignIn(t)
		before := c.Cookie("better-auth.session_token")
		res := verifyOTP(t, c, srv.sendCode(t, c)).Want(t, 200).Decode[twofactor.VerifyResult](t)
		if !twofactor.Enabled(&res.User.User) || c.Cookie("better-auth.session_token") == before || !strings.HasPrefix(c.Cookie("better-auth.session_token"), res.Token) {
			t.Errorf("reply %+v", res)
		}
	})
	t.Run("keeps an authenticator app", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		c, _ := srv.enrolled(t)
		old := srv.factor(t)
		enableOTP(t, c)
		if f := srv.factor(t); !reflect.DeepEqual(f, old) {
			t.Errorf("before %+v, after %+v", old, f)
		}
		if got := srv.challenge(t, srv.Client()).Decode[twofactor.Required](t).Methods; !reflect.DeepEqual(got, []twofactor.Method{"totp", "otp"}) {
			t.Errorf("methods %v", got)
		}
	})
}

func TestNotConfigured(t *testing.T) {
	t.Parallel()
	t.Run("otp", func(t *testing.T) {
		t.Parallel()
		srv := newServerWithoutOTP(t, twofactor.Config{})
		c := srv.SignIn(t)
		c.Post(t, "/two-factor/enable", object{"password": user.Password, "method": "otp"}).WantError(t, 400, twofactor.ErrOTPNotConfigured)
		if r := c.Post(t, "/two-factor/send-otp", object{}).WantError(t, 400, twofactor.ErrOTPNotConfigured); r.Message() != "otp isn't configured" {
			t.Errorf("message %q", r.Message())
		}
	})
	t.Run("totp", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{TOTP: twofactor.TOTP{Disabled: true}})
		c := srv.SignIn(t)
		c.Post(t, "/two-factor/enable", object{"password": user.Password, "method": "totp"}).WantError(t, 400, twofactor.ErrTOTPNotConfigured)
		c.Post(t, "/two-factor/get-totp-uri", object{"password": user.Password}).WantError(t, 400, twofactor.ErrTOTPNotConfigured)
		verifyTOTP(t, c, "000000").WantError(t, 400, twofactor.ErrTOTPNotConfigured)
		if _, err := srv.plugin.API.GenerateTOTP.Call(t.Context(), twofactor.GenerateTOTPInput{Secret: "x"}); err == nil {
			t.Error("GenerateTOTP works")
		}
	})
	t.Run("nothing enabled", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{}, cookieCache)
		c := srv.SignIn(t)
		c.Post(t, "/two-factor/generate-backup-codes", object{"password": user.Password}).WantError(t, 400, twofactor.ErrNotEnabled)
		c.Post(t, "/two-factor/get-totp-uri", object{"password": user.Password}).WantError(t, 400, twofactor.ErrTOTPNotEnabled)
		verifyTOTP(t, c, "000000").WantError(t, 400, twofactor.ErrTOTPNotEnabled)
		verifyBackup(t, c, "000000").WantError(t, 400, twofactor.ErrBackupCodesNotEnabled)
		if _, err := srv.plugin.API.ViewBackupCodes.Call(t.Context(), twofactor.ViewBackupCodesInput{UserID: srv.user(t).ID}); err == nil {
			t.Error("ViewBackupCodes works")
		}
		enableOTP(t, c) // which has no backup codes
		c.Post(t, "/two-factor/generate-backup-codes", object{"password": user.Password}).WantError(t, 400, twofactor.ErrNotEnabled)
	})
}

// A copy of the session in the cookie cache must neither outlive the session nor
// hide what another session has changed.
func TestStaleSession(t *testing.T) {
	t.Parallel()
	revoke := func(t *testing.T, srv *server, c *betterauthtest.Client) {
		t.Helper()
		token, _, _ := strings.Cut(c.Cookie("better-auth.session_token"), ".")
		if err := srv.Sessions.Delete(t.Context(), token); err != nil {
			t.Fatal(err)
		}
		if s := c.Clone().Get(t, "/get-session").Decode[*betterauth.GetSessionResult](t); s == nil {
			t.Fatal("the cookie cache is off")
		}
	}
	t.Run("setup after revocation", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{}, cookieCache)
		c := srv.SignIn(t)
		res := enableTOTP(t, c)
		revoke(t, srv, c)
		c.Clone().Post(t, "/two-factor/enable", object{"password": user.Password}).Want(t, 401)
		c.Clone().Post(t, "/two-factor/disable", object{"password": user.Password}).Want(t, 401)
		verifyTOTP(t, c, srv.code(t, res.TOTPURI)).Want(t, 401)
		if *srv.factor(t).Verified || twofactor.Enabled(srv.user(t)) {
			t.Error("a revoked session completed the setup")
		}
	})
	for _, method := range []twofactor.Method{twofactor.MethodTOTP, twofactor.MethodOTP} {
		t.Run("setup without a password by "+string(method), func(t *testing.T) {
			t.Parallel()
			for _, revoked := range []bool{false, true} {
				srv := newServer(t, twofactor.Config{AllowPasswordless: true, DisableSetupVerification: true}, cookieCache)
				c := passwordless(t, srv)
				id := current(t, c).User.ID
				status, left := 200, 1
				if revoked {
					revoke(t, srv, c)
					status, left = 401, 0
				}
				c.Post(t, "/two-factor/enable", object{"method": method}).Want(t, status)

				u, err := srv.Users.Get(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				sessions, err := srv.Sessions.ByUser(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				factors, err := srv.DB().Count[twofactor.Factor](t.Context(), db.Eq("userId", id), db.Eq("verified", true))
				if err != nil {
					t.Fatal(err)
				}
				if twofactor.Enabled(u) == revoked || len(sessions) != left || (factors == 1) != (method == twofactor.MethodTOTP && !revoked) {
					t.Errorf("revoked %v: enabled %v, %d sessions, %d factors", revoked, twofactor.Enabled(u), len(sessions), factors)
				}
			}
		})
	}
	t.Run("backup codes", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{}, cookieCache)
		stale := srv.SignIn(t)
		srv.enrolled(t)
		if s := stale.Clone().Get(t, "/get-session").Decode[*betterauth.GetSessionResult](t); twofactor.Enabled(&s.User.User) {
			t.Fatal("the cached user is not stale")
		}
		old := srv.factor(t).BackupCodes
		res := stale.Post(t, "/two-factor/generate-backup-codes", object{"password": user.Password}).Want(t, 200).Decode[twofactor.BackupCodesResult](t)
		if !res.Status || len(res.BackupCodes) != 10 || srv.factor(t).BackupCodes == old {
			t.Errorf("reply %+v", res)
		}
		revoke(t, srv, stale)
		stale.Post(t, "/two-factor/generate-backup-codes", object{"password": user.Password}).Want(t, 401)
	})
}

func TestDisable(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{}, cookieCache)
	c, _ := srv.enrolled(t)
	before := c.Cookie("better-auth.session_token")
	c.Post(t, "/two-factor/disable", object{"password": "wrong-password"}).WantError(t, 400, betterauth.ErrInvalidPassword)
	c.Post(t, "/two-factor/disable", object{"password": ""}).WantError(t, 400, betterauth.ErrInvalidPassword)
	if r := c.Post(t, "/two-factor/disable", object{"password": user.Password}).Want(t, 200); string(r.Body) != `{"status":true}` {
		t.Errorf("reply %s", r.Body)
	}
	if srv.factor(t) != nil || twofactor.Enabled(srv.user(t)) || c.Cookie("better-auth.session_token") == before {
		t.Error("still enabled")
	}
	if s := current(t, c); s == nil || twofactor.Enabled(&s.User.User) {
		t.Errorf("session %+v", s)
	}
	if res := srv.Client().SignIn(t, user.Email, user.Password).Decode[betterauth.SignInEmailResult](t); res.User == nil {
		t.Error("the sign-in is still challenged")
	}
}

// passwordless returns a browser of a user who only has a social account.
func passwordless(t *testing.T, srv *server) *betterauthtest.Client {
	t.Helper()
	srv.Google.SetUser(object{"sub": "1", "email": "social@example.com", "email_verified": true, "name": "Social"})
	c := srv.Client()
	c.SignInSocial(t, "google", "/home")
	if current(t, c) == nil {
		t.Fatal("not signed in")
	}
	return c
}

func TestPasswordless(t *testing.T) {
	t.Parallel()
	t.Run("allowed", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{AllowPasswordless: true})
		c := passwordless(t, srv)
		res := c.Post(t, "/two-factor/enable", object{}).Want(t, 200).Decode[twofactor.EnableResult](t)
		if len(res.BackupCodes) != 10 || res.TOTPURI == "" {
			t.Errorf("enable returned %+v", res)
		}
		verifyTOTP(t, c, srv.code(t, res.TOTPURI)).Want(t, 200)
		if uri := c.Post(t, "/two-factor/get-totp-uri", object{}).Want(t, 200).Decode[twofactor.TOTPURIResult](t); uri.TOTPURI != res.TOTPURI {
			t.Errorf("URI %q", uri.TOTPURI)
		}
		if codes := c.Post(t, "/two-factor/generate-backup-codes", object{}).Want(t, 200).Decode[twofactor.BackupCodesResult](t); len(codes.BackupCodes) != 10 {
			t.Errorf("codes %+v", codes)
		}
		c.Post(t, "/two-factor/disable", object{}).Want(t, 200)
		// A password that is not needed is not looked at.
		c.Post(t, "/two-factor/enable", object{"password": strings.Repeat("x", 129)}).Want(t, 200)
	})
	t.Run("users with a password", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{AllowPasswordless: true})
		c := srv.SignIn(t)
		for _, path := range []string{"/two-factor/enable", "/two-factor/disable"} {
			c.Post(t, path, object{}).WantError(t, 400, betterauth.ErrInvalidPassword)
		}
	})
	t.Run("not allowed", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		c := passwordless(t, srv)
		c.Post(t, "/two-factor/enable", object{}).WantError(t, 400, betterauth.ErrValidationError)
		c.Post(t, "/two-factor/enable", object{"password": "anything-1234"}).WantError(t, 400, betterauth.ErrInvalidPassword)
	})
	t.Run("overrides", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{
			AllowPasswordless: true, DisableSetupVerification: true,
			TOTP: twofactor.TOTP{AllowPasswordless: betterauth.Off}, BackupCodes: twofactor.BackupCodes{AllowPasswordless: betterauth.On},
		})
		c := passwordless(t, srv)
		c.Post(t, "/two-factor/enable", object{}).Want(t, 200)
		c.Post(t, "/two-factor/get-totp-uri", object{}).WantError(t, 400, betterauth.ErrValidationError)
		c.Post(t, "/two-factor/get-totp-uri", object{"password": "anything-1234"}).WantError(t, 400, betterauth.ErrInvalidPassword)
		c.Post(t, "/two-factor/generate-backup-codes", object{}).Want(t, 200)
	})
}

// A user without a password gets the answer of a wrong one.
func TestPasswordEnumeration(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{})
	c := srv.SignIn(t)
	enableTOTP(t, c)
	uri := func(password string) *betterauthtest.Reply {
		return c.Post(t, "/two-factor/get-totp-uri", object{"password": password})
	}
	wrong := uri("not-the-real-password").WantError(t, 400, betterauth.ErrInvalidPassword)
	accounts, err := srv.Accounts.ByUser(t.Context(), srv.user(t).ID)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("accounts %+v, %v", accounts, err)
	}
	if err := srv.Accounts.Delete(t.Context(), accounts[0].ID); err != nil {
		t.Fatal(err)
	}
	if missing := uri(user.Password).WantError(t, 400, betterauth.ErrInvalidPassword); string(missing.Body) != string(wrong.Body) {
		t.Errorf("%s differs from %s", missing.Body, wrong.Body)
	}
}

type countingHasher struct {
	betterauthtest.Hasher
	calls *betterauthtest.Recorder[string]
}

func (h countingHasher) Hash(ctx context.Context, password string) (string, error) {
	_ = h.calls.Record(ctx, password)
	return h.Hasher.Hash(ctx, password)
}

func (h countingHasher) Verify(ctx context.Context, hash, password string) (bool, error) {
	_ = h.calls.Record(ctx, password)
	return h.Hasher.Verify(ctx, hash, password)
}

func TestPasswordLength(t *testing.T) {
	t.Parallel()
	calls := &betterauthtest.Recorder[string]{}
	srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) { c.EmailPassword.Hasher = countingHasher{calls: calls} })
	c := srv.SignIn(t)
	long := object{"password": strings.Repeat("x", 129)}
	calls.Reset()
	c.Post(t, "/two-factor/enable", long).WantError(t, 400, betterauth.ErrPasswordTooLong)
	if calls.Len() != 0 {
		t.Error("enable hashed the password")
	}
	enableTOTP(t, c)
	calls.Reset()
	c.Post(t, "/two-factor/get-totp-uri", long).WantError(t, 400, betterauth.ErrPasswordTooLong)
	if calls.Len() != 0 {
		t.Error("get-totp-uri hashed the password")
	}
}

// A replaced session is as old as the one before, so that it is not taken for a
// recent sign-in.
func TestSessionRotation(t *testing.T) {
	t.Parallel()
	setup := twofactor.Config{AllowPasswordless: true}
	atOnce := setup
	atOnce.DisableSetupVerification = true
	password := object{"password": user.Password}
	for _, tt := range []struct {
		name   string
		config twofactor.Config
		signIn func(*testing.T, *server) *betterauthtest.Client
		run    func(*testing.T, *server, *betterauthtest.Client)
	}{
		{"enable otp", atOnce, passwordless, func(t *testing.T, _ *server, c *betterauthtest.Client) {
			c.Post(t, "/two-factor/enable", object{"method": "otp"}).Want(t, 200)
		}},
		{"enable totp at once", atOnce, passwordless, func(t *testing.T, _ *server, c *betterauthtest.Client) {
			c.Post(t, "/two-factor/enable", object{}).Want(t, 200)
		}},
		{"complete totp", setup, passwordless, func(t *testing.T, srv *server, c *betterauthtest.Client) {
			res := c.Post(t, "/two-factor/enable", object{}).Want(t, 200).Decode[twofactor.EnableResult](t)
			verifyTOTP(t, c, srv.code(t, res.TOTPURI)).Want(t, 200)
		}},
		{"complete otp", setup, passwordless, func(t *testing.T, srv *server, c *betterauthtest.Client) {
			verifyOTP(t, c, srv.sendCode(t, c)).Want(t, 200)
		}},
		{"disable", setup, passwordless, func(t *testing.T, _ *server, c *betterauthtest.Client) {
			c.Post(t, "/two-factor/disable", object{}).Want(t, 200)
		}},
		{"disable with the password", setup, func(t *testing.T, srv *server) *betterauthtest.Client { return srv.SignIn(t) },
			func(t *testing.T, _ *server, c *betterauthtest.Client) {
				c.Post(t, "/two-factor/disable", password).Want(t, 200)
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := newServer(t, tt.config)
				c := tt.signIn(t, srv)
				c.SetHeader("User-Agent", "another agent")
				old := current(t, c).Session.Session
				time.Sleep(2 * 24 * time.Hour)
				tt.run(t, srv, c)
				s := current(t, c)
				if s == nil || s.Session.Token == old.Token || !s.Session.CreatedAt.Equal(old.CreatedAt) || *s.Session.UserAgent != *old.UserAgent {
					t.Fatalf("before %+v, after %+v", old, s)
				}
				if _, err := srv.Sessions.Get(t.Context(), old.Token); err == nil {
					t.Error("the old session goes on")
				}
				c.Get(t, "/list-sessions").WantError(t, 403, betterauth.ErrSessionNotFresh)
			})
		})
	}
}

func TestSessionRotationColumns(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) {
		c.Session.Table.Extra = []*db.Column{
			{Name: "deviceKey", Kind: db.KindString, Unique: true, Sortable: true, Default: func() any { return secret.RandomString(16) }},
			{Name: "theme", Kind: db.KindString, Nullable: true},
		}
	})
	c := srv.SignIn(t)
	c.Post(t, "/update-session", object{"theme": "dark"}).Want(t, 200)
	old := current(t, c).Session.Extra
	enableOTP(t, c)
	s := current(t, c).Session.Extra
	if key, _ := s["deviceKey"].(string); key == "" || key == old["deviceKey"] {
		t.Errorf("device key %q, before %q", s["deviceKey"], old["deviceKey"])
	}
	if s["theme"] != "dark" {
		t.Errorf("theme %v", s["theme"])
	}
}

// Secrets of another provider are stored with a prefix.
func TestImportedSecret(t *testing.T) {
	t.Parallel()
	const canonical = "JBSWY3DPEHPK3PXP"
	for _, imported := range []string{canonical, strings.ToLower(canonical)} {
		t.Run(imported, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, twofactor.Config{})
			c := srv.SignIn(t)
			enableTOTP(t, c)
			srv.updateFactor(t, db.Patch{"secret": srv.Keys().Encrypt("base32:" + imported)})
			uri := c.Post(t, "/two-factor/get-totp-uri", object{"password": user.Password}).Want(t, 200).Decode[twofactor.TOTPURIResult](t).TOTPURI
			if u, err := url.Parse(uri); err != nil || u.Query().Get("secret") != canonical {
				t.Errorf("URI %s", uri)
			}
			if res := verifyTOTP(t, c, srv.code(t, uri)).Want(t, 200).Decode[twofactor.VerifyResult](t); res.Token == "" {
				t.Error("no token")
			}
		})
	}
	t.Run("sign in", func(t *testing.T) {
		t.Parallel()
		srv := newServerWithoutOTP(t, twofactor.Config{})
		// Like the migration guides insert it, without the column verified.
		f := &twofactor.Factor{UserID: srv.user(t).ID, Secret: srv.Keys().Encrypt("base32:" + canonical), BackupCodes: srv.Keys().Encrypt("[]")}
		if err := srv.DB().Insert(t.Context(), f); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.Users.Update(t.Context(), f.UserID, db.Patch{"twoFactorEnabled": true}); err != nil {
			t.Fatal(err)
		}
		c := srv.Client()
		if got := srv.challenge(t, c).Decode[twofactor.Required](t).Methods; !reflect.DeepEqual(got, []twofactor.Method{"totp"}) {
			t.Errorf("methods %v", got)
		}
		res := verifyTOTP(t, c, srv.code(t, "otpauth://totp/x?secret="+canonical)).Want(t, 200).Decode[twofactor.VerifyResult](t)
		if res.Token == "" || res.User.ID != f.UserID {
			t.Errorf("reply %+v", res)
		}
	})
}

func TestTableName(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{Table: db.TableOptions{
		Name: "custom_two_factor", Columns: map[string]string{"userId": "user_id"},
		Extra: []*db.Column{{Name: "label", Kind: db.KindString, Default: func() any { return "phone" }}},
	}},
		func(c *betterauth.Config) {
			c.User.Table.Columns = map[string]string{"twoFactorEnabled": "second_factor"}
		})
	srv.enrolled(t)
	if f := srv.factor(t); f == nil || f.Secret == "" || f.Extra["label"] != "phone" {
		t.Errorf("factor %+v", f)
	}
	if table := srv.Schema().Table("twoFactor"); table.Name != "custom_two_factor" || table.Column("userId").Physical() != "user_id" {
		t.Errorf("table %+v", table)
	}
	if name := srv.Schema().Table("user").Column("twoFactorEnabled").Physical(); name != "second_factor" {
		t.Errorf("column %s", name)
	}
	// The names are those of one server only.
	if table := newServer(t, twofactor.Config{}).Schema().Table("twoFactor"); table.Name != "twoFactor" || table.Column("userId").Physical() != "userId" || table.Column("label") != nil {
		t.Errorf("table of another server %+v", table)
	}
}

func TestDeletedUser(t *testing.T) {
	t.Parallel()
	srv := newServerOn(t, "memory", twofactor.Config{}, func(c *betterauth.Config) { c.User.DeleteUser.Enabled = true })
	c, _ := srv.enrolled(t)
	c.Post(t, "/delete-user", object{"password": user.Password}).Want(t, 200)
	if n, err := srv.DB().Count[twofactor.Factor](t.Context()); n != 0 || err != nil {
		t.Errorf("%d rows are left, %v", n, err)
	}
}

func TestInvalidConfig(t *testing.T) {
	t.Parallel()
	for want, c := range map[string]twofactor.Config{
		"TOTP.Digits must be 6 or 8":         {TOTP: twofactor.TOTP{Digits: 7}},
		"TOTP.Period must be whole seconds":  {TOTP: twofactor.TOTP{Period: 1500 * time.Millisecond}},
		"BackupCodes.Storage must be":        {BackupCodes: twofactor.BackupCodes{Storage: secret.Hashed}},
		"OTP.MaxAttempts must be positive":   {OTP: twofactor.OTP{MaxAttempts: -1}},
		"ChallengeExpiresIn must be positiv": {ChallengeExpiresIn: -time.Second},
	} {
		_, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{twofactor.New(c)}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want %q", err, want)
		}
	}
}

// The secret of RFC 6238 and its codes.
func TestTOTPVectors(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// Many years pass, in which a connection pool would check its connections.
		srv := newServerOn(t, "memory", twofactor.Config{TOTP: twofactor.TOTP{Digits: 8}})
		for _, tt := range []struct {
			at   int64
			code string
		}{{1111111109, "07081804"}, {1234567890, "89005924"}, {2000000000, "69279037"}} {
			time.Sleep(time.Until(time.Unix(tt.at, 0)))
			if time.Now().Unix() != tt.at {
				continue // the clock of the bubble starts later
			}
			res, err := srv.plugin.API.GenerateTOTP.Call(t.Context(), twofactor.GenerateTOTPInput{Secret: "12345678901234567890"})
			if err != nil || res.Code != tt.code {
				t.Errorf("at %d: %q, %v, want %q", tt.at, res.Code, err, tt.code)
			}
		}
	})
}

func TestTOTPWindow(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		srv := newServer(t, twofactor.Config{})
		c, res := srv.enrolled(t)
		time.Sleep(30*time.Second - time.Duration(time.Now().UnixNano()%int64(30*time.Second)))
		code := srv.code(t, res.TOTPURI)
		time.Sleep(59 * time.Second)
		verifyTOTP(t, c, code).Want(t, 200)
		time.Sleep(time.Second)
		verifyTOTP(t, c, code).WantError(t, 401, twofactor.ErrInvalidCode)
	})
}

// Hidden columns must not reach the client.
func TestFactorJSON(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{})
	c, _ := srv.enrolled(t)
	body := jsontext.Value(c.Get(t, "/get-session").Want(t, 200).Body)
	if !strings.Contains(string(body), `"twoFactorEnabled":true`) {
		t.Errorf("session %s", body)
	}
	c.Post(t, "/update-user", object{"twoFactorEnabled": true}).WantError(t, 400, betterauth.ErrFieldNotAllowed)
}
