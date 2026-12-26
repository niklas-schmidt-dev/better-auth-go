package phonenumber_test

import (
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
)

// A number is a way to sign in, so it does not stay on an account that the owner
// of the address takes over.
func TestClaim(t *testing.T) {
	t.Parallel()
	eachStore(t, func(t *testing.T, s *server) {
		browser := s.Client()
		browser.Post(t, "/sign-up/email", object{"name": "Early", "email": "claim@example.com", "password": "password-1234"}).Want(t, 200)
		code := s.send(t, number)
		browser.Post(t, "/phone-number/verify", object{"phoneNumber": number, "code": code, "updatePhoneNumber": true}).Want(t, 200)
		early, err := s.Users.ByEmail(t.Context(), "claim@example.com")
		if err != nil || phonenumber.PhoneNumber(early) != number {
			t.Fatalf("user %+v, %v", early, err)
		}
		u, err := s.Users.ClaimEmail(t.Context(), early)
		if err != nil || !u.EmailVerified || phonenumber.PhoneNumber(u) != "" || phonenumber.Verified(u) {
			t.Fatalf("user %+v, %v", u, err)
		}
		// The number is free, and signs in to an account of its own.
		if got := s.verify(t, number, s.send(t, number)).Want(t, 200).Decode[session](t); got.User.ID == u.ID {
			t.Error("the number still leads to the claimed account")
		}

		// A verified user keeps it.
		owner := s.give(t, other, db.Patch{"emailVerified": true, "phoneNumberVerified": true})
		if u, err := s.Users.ClaimEmail(t.Context(), owner); err != nil || phonenumber.PhoneNumber(u) != other {
			t.Errorf("user %+v, %v", u, err)
		}
	})
}

// Where a sign-up does not reveal whether an address is known, one with a number
// does not either.
func TestSignUpWithNumber(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"concealing": func(c *betterauth.Config) { c.EmailPassword.RequireEmailVerification = true },
		"no session": func(c *betterauth.Config) { c.EmailPassword.DisableAutoSignIn = true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, phonenumber.Config{}, configure)
			post := func(email string, more object) (int, string) {
				in := object{"name": "Ada", "email": email, "password": "password-1234"}
				for k, v := range more {
					in[k] = v
				}
				reply := s.Client().Post(t, "/sign-up/email", in)
				return reply.Status, reply.Code()
			}
			for _, in := range []object{{"phoneNumber": number}, {"phoneNumber": "x"}, {"phoneNumber": ""}, {"phoneNumber": nil}, {}, {"phoneNumber": 1}} {
				status, code := post("new@example.com", in)
				if u, err := s.Users.ByEmail(t.Context(), "new@example.com"); err == nil {
					if err := s.Users.Delete(t.Context(), u.ID); err != nil {
						t.Fatal(err)
					}
				}
				if s2, c2 := post(testUser.Email, in); s2 != status || c2 != code {
					t.Errorf("%v: %d %s for a new address, %d %s for a known one", in, status, code, s2, c2)
				}
			}
			if status, code := post("new@example.com", object{"phoneNumber": number}); status != 400 || code != phonenumber.ErrCannotBeSet.Code {
				t.Errorf("%d %s", status, code)
			}
		})
	}
}
