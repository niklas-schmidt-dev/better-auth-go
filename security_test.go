package betterauth_test

import (
	"context"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// TestVerifiedAddressRace lets an attacker switch to the address of a victim
// while the attacker's own address is being verified. Whichever request writes
// last, the address nobody has proved must not end up verified: other users,
// invitations and identity providers rely on that.
func TestVerifiedAddressRace(t *testing.T) {
	t.Parallel()
	const own, victim = "attacker@evil.example", "victim@corp.example"
	type attack struct {
		srv     *betterauthtest.Instance
		browser *betterauthtest.Client // signed in with own
		mails   *betterauthtest.Recorder[betterauth.VerificationMail]
		// meanwhile runs once, in the middle of the request under test.
		meanwhile atomic.Pointer[func()]
	}
	during := func(a *attack) {
		if f := a.meanwhile.Swap(nil); f != nil {
			(*f)()
		}
	}
	setup := func(t *testing.T, hooks func(a *attack) betterauth.DatabaseHooks) *attack {
		a := &attack{mails: &betterauthtest.Recorder[betterauth.VerificationMail]{}}
		a.srv = betterauthtest.New(t, func(c *betterauth.Config) {
			c.User.ChangeEmail.Enabled, c.User.ChangeEmail.UpdateWithoutVerification = true, true
			c.EmailVerification.Send = a.mails.Record
			c.DatabaseHooks = hooks(a)
		})
		return a
	}
	signUp := func(t *testing.T, a *attack) {
		a.browser = a.srv.Client()
		a.browser.SignUp(t, betterauthtest.Credentials{Name: "Mallory", Email: own, Password: "password-of-mallory"}).Want(t, 200)
	}
	switchAddress := func(t *testing.T, a *attack) func() {
		return func() { a.browser.Post(t, "/change-email", map[string]any{"newEmail": victim}).Want(t, 200) }
	}
	check := func(t *testing.T, a *attack) {
		t.Helper()
		if a.meanwhile.Load() != nil {
			t.Fatal("the requests did not overlap")
		}
		u, err := a.srv.Users.ByEmail(t.Context(), victim)
		if err != nil {
			t.Fatal(err)
		}
		if u.EmailVerified {
			t.Errorf("%s is verified", u.Email)
		}
	}

	t.Run("verification link during the change", func(t *testing.T) {
		t.Parallel()
		a := setup(t, func(a *attack) betterauth.DatabaseHooks {
			return betterauth.DatabaseHooks{User: betterauth.Hooks[betterauth.User]{BeforeUpdate: func(_ context.Context, set db.Patch) error {
				if set["email"] == victim {
					during(a)
				}
				return nil
			}}}
		})
		signUp(t, a)
		a.browser.Post(t, "/send-verification-email", map[string]any{"email": own}).Want(t, 200)
		link := a.mails.Last(t).URL
		verify := func() { a.srv.Client().Open(t, link).Want(t, 302) }
		a.meanwhile.Store(&verify)
		switchAddress(t, a)()
		check(t, a)
	})
	t.Run("change during a claim", func(t *testing.T) {
		t.Parallel()
		a := setup(t, func(a *attack) betterauth.DatabaseHooks {
			return betterauth.DatabaseHooks{Account: betterauth.Hooks[betterauth.Account]{BeforeDelete: func(context.Context, *betterauth.Account) error {
				during(a)
				return nil
			}}}
		})
		signUp(t, a)
		// What a magic link does after its token was accepted.
		u, err := a.srv.Users.ByEmail(t.Context(), own)
		if err != nil {
			t.Fatal(err)
		}
		change := switchAddress(t, a)
		a.meanwhile.Store(&change)
		if got, err := a.srv.Users.ClaimEmail(t.Context(), u); err == nil {
			t.Errorf("claimed %+v", got)
		}
		check(t, a)
	})
	t.Run("change before a claim", func(t *testing.T) {
		t.Parallel()
		a := setup(t, func(*attack) betterauth.DatabaseHooks { return betterauth.DatabaseHooks{} })
		signUp(t, a)
		u, err := a.srv.Users.ByEmail(t.Context(), own)
		if err != nil {
			t.Fatal(err)
		}
		switchAddress(t, a)()
		if got, err := a.srv.Users.ClaimEmail(t.Context(), u); err == nil {
			t.Errorf("claimed %+v", got)
		}
		check(t, a)
	})
	t.Run("change during a sign-in with a provider", func(t *testing.T) {
		t.Parallel()
		a := setup(t, func(a *attack) betterauth.DatabaseHooks {
			return betterauth.DatabaseHooks{Account: betterauth.Hooks[betterauth.Account]{BeforeUpdate: func(context.Context, db.Patch) error {
				during(a)
				return nil
			}}}
		})
		a.srv.Google.SetUser(googleUser("g1", own, map[string]any{"email_verified": false}))
		a.browser = a.srv.Client()
		oauthWant(t, oauthSignIn(t, a.srv, a.browser, "google", nil), "/done")
		a.srv.Google.SetUser(googleUser("g1", own, nil))
		change := switchAddress(t, a)
		a.meanwhile.Store(&change)
		oauthWant(t, oauthSignIn(t, a.srv, a.srv.Client(), "google", nil), "/done")
		check(t, a)
	})
}

// TestRateLimitLongKeys floods the limiter with paths of a megabyte. The rate
// limit comes before routing, so it counts them although nothing is there.
func TestRateLimitLongKeys(t *testing.T) {
	limiter := betterauth.NewMemoryLimiter()
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before, padding := heap(), strings.Repeat("x", 1<<20)
	const n = 300
	rule := betterauth.RateLimitRule{Window: time.Minute, Max: 1}
	for i := range n {
		if ok, _, err := limiter.Allow(t.Context(), "1.2.3.4|/"+padding+strconv.Itoa(i), rule); !ok || err != nil {
			t.Fatalf("%d: %v, %v", i, ok, err)
		}
	}
	if after := heap(); after > before+n<<19 {
		t.Errorf("%d counters hold %d MB", n, (after-before)>>20)
	}
	if ok, _, _ := limiter.Allow(t.Context(), "1.2.3.4|/"+padding+"0", rule); ok {
		t.Error("the request was not counted")
	}
	runtime.KeepAlive(limiter)
}

// busyHasher runs meanwhile once, after it has checked a password.
type busyHasher struct {
	betterauthtest.Hasher
	meanwhile atomic.Pointer[func()]
}

func (h *busyHasher) Verify(ctx context.Context, hash, password string) (bool, error) {
	ok, err := h.Hasher.Verify(ctx, hash, password)
	if f := h.meanwhile.Swap(nil); f != nil {
		(*f)()
	}
	return ok, err
}

// TestPasswordResetRace resets a password that somebody else knows while they use
// it. Checking a password takes long, so such requests are easy to have under way.
func TestPasswordResetRace(t *testing.T) {
	t.Parallel()
	const known, fresh = "password123", "chosen-by-the-owner"
	setup := func(t *testing.T) (srv *betterauthtest.Instance, hasher *busyHasher, reset func()) {
		mails := &betterauthtest.Recorder[betterauth.ResetPasswordMail]{}
		hasher = &busyHasher{}
		srv = betterauthtest.New(t, func(c *betterauth.Config) {
			c.EmailPassword.Hasher, c.EmailPassword.RevokeSessionsOnReset = hasher, true
			c.EmailPassword.SendResetPassword = mails.Record
		})
		srv.Client().SignUp(t, betterauthtest.Credentials{Name: "Owner", Email: "owner@example.com", Password: known}).Want(t, 200)
		srv.Client().Post(t, "/request-password-reset", map[string]any{"email": "owner@example.com"}).Want(t, 200)
		return srv, hasher, func() {
			srv.Client().Post(t, "/reset-password", map[string]any{"token": mails.Last(t).Token, "newPassword": fresh}).Want(t, 200)
		}
	}
	signIn := func(t *testing.T, srv *betterauthtest.Instance, password string) *betterauthtest.Reply {
		return srv.Client().Post(t, "/sign-in/email", map[string]any{"email": "owner@example.com", "password": password})
	}
	sessions := func(t *testing.T, srv *betterauthtest.Instance) int {
		t.Helper()
		u, err := srv.Users.ByEmail(t.Context(), "owner@example.com")
		if err != nil {
			t.Fatal(err)
		}
		list, err := srv.Sessions.ByUser(t.Context(), u.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	t.Run("sign-in", func(t *testing.T) {
		t.Parallel()
		srv, hasher, reset := setup(t)
		hasher.meanwhile.Store(&reset)
		r := signIn(t, srv, known).WantError(t, 401, betterauth.ErrInvalidEmailOrPassword)
		if oauthSignedIn(r) || sessions(t, srv) != 0 {
			t.Errorf("cookies %v, %d sessions", r.Cookies(), sessions(t, srv))
		}
	})
	for _, revoke := range []bool{false, true} {
		t.Run("change of the password, revoking "+strconv.FormatBool(revoke), func(t *testing.T) {
			t.Parallel()
			srv, hasher, reset := setup(t)
			thief := srv.Client()
			thief.SignIn(t, "owner@example.com", known).Want(t, 200)
			hasher.meanwhile.Store(&reset)
			thief.Post(t, "/change-password", map[string]any{"currentPassword": known, "newPassword": "chosen-by-the-thief", "revokeOtherSessions": revoke}).
				WantError(t, 400, betterauth.ErrInvalidPassword)
			if n := sessions(t, srv); n != 0 {
				t.Errorf("%d sessions", n)
			}
			signIn(t, srv, "chosen-by-the-thief").Want(t, 401)
			signIn(t, srv, fresh).Want(t, 200)
		})
	}
}
