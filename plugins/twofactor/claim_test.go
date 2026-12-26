package twofactor_test

import (
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
)

// The owner of an address who takes an account over does not have the second factor
// that somebody else has set up.
func TestClaim(t *testing.T) {
	t.Parallel()
	for name, enable := range map[string]func(t *testing.T, srv *server){
		"app":     func(t *testing.T, srv *server) { srv.enrolled(t) },
		"message": func(t *testing.T, srv *server) { enableOTP(t, srv.SignIn(t)) },
		"none":    func(*testing.T, *server) {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, twofactor.Config{})
			enable(t, srv)
			pending := srv.Client()
			pending.SignIn(t, user.Email, user.Password)
			u, err := srv.Users.ClaimEmail(t.Context(), srv.user(t))
			if err != nil || !u.EmailVerified || twofactor.Enabled(u) {
				t.Fatalf("user %+v, %v", u, err)
			}
			if f := srv.factor(t); f != nil {
				t.Errorf("the factor %+v is left", f)
			}
			// A sign-in that has begun before does not go on.
			if name != "none" {
				pending.Post(t, "/two-factor/send-otp", object{}).Want(t, 200)
				verifyOTP(t, pending, srv.sent.Last(t).Code).Want(t, 400)
			}
			if s := current(t, pending); s != nil {
				t.Errorf("session %+v", s)
			}
		})
	}
}

// Devices are trusted by the user who had the account at that time.
func TestClaimEndsTrust(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"database":          func(*betterauth.Config) {},
		"secondary storage": func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, twofactor.Config{}, configure)
			enableOTP(t, srv.SignIn(t))
			trust := func(c *betterauthtest.Client) {
				t.Helper()
				srv.challenge(t, c)
				c.Post(t, "/two-factor/verify-otp", object{"code": srv.sendCode(t, c), "trustDevice": true}).Want(t, 200)
			}
			asked := func(c *betterauthtest.Client) bool {
				t.Helper()
				return c.SignIn(t, user.Email, user.Password).Want(t, 200).Decode[twofactor.Required](t).Redirect
			}
			early := srv.Client()
			trust(early)
			if asked(early) {
				t.Fatal("the device is not trusted")
			}
			account, err := srv.Accounts.Credential(t.Context(), srv.user(t).ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := srv.Users.ClaimEmail(t.Context(), srv.user(t)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(2 * time.Millisecond)

			// The owner sets a password, here the same one, and a second factor.
			account.ID = ""
			if err := srv.Accounts.Create(t.Context(), account); err != nil {
				t.Fatal(err)
			}
			enableOTP(t, srv.SignIn(t))
			if !asked(early) {
				t.Error("the device of the earlier holder is still trusted")
			}
			own := srv.Client()
			trust(own)
			if asked(own) {
				t.Error("the device of the owner is not trusted")
			}
		})
	}
}
