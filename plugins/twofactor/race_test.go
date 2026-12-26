package twofactor_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
)

// busyHasher runs meanwhile once, after it has checked a password.
type busyHasher struct {
	betterauthtest.Hasher
	meanwhile func()
}

func (h *busyHasher) Verify(ctx context.Context, hash, password string) (bool, error) {
	ok, err := h.Hasher.Verify(ctx, hash, password)
	if f := h.meanwhile; f != nil {
		h.meanwhile = nil
		f()
	}
	return ok, err
}

// TestRevokedDuringChange ends all sessions while one of them changes the second
// factor. The change replaces the token of its session, which must not bring back
// one that was revoked.
func TestRevokedDuringChange(t *testing.T) {
	t.Parallel()
	for name, storage := range map[string]func(*betterauth.Config){"database": func(*betterauth.Config) {}, "secondary storage": func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hasher := &busyHasher{}
			s := newServer(t, twofactor.Config{}, storage, func(c *betterauth.Config) { c.EmailPassword.Hasher = hasher })
			thief := s.SignIn(t)
			hasher.meanwhile = func() {
				if err := s.Sessions.DeleteByUser(t.Context(), s.user(t).ID); err != nil {
					t.Fatal(err)
				}
			}
			thief.Post(t, "/two-factor/enable", object{"password": user.Password, "method": "otp"}).Want(t, 401)
			if n := s.sessions(t); n != 0 {
				t.Errorf("%d sessions", n)
			}
			if twofactor.Enabled(s.user(t)) {
				t.Error("the change was stored")
			}
		})
	}
}

// raceStores are all kinds of databases, and ids that follow from nothing.
var raceStores = []struct {
	name, database string
	configure      func(*betterauth.Config)
}{
	{"sqlite", "sqlite", nil},
	{"memory", "memory", nil},
	{"postgres", "postgres", nil},
	{"mysql", "mysql", nil},
	{"mssql", "mssql", nil},
	{"mongodb", "mongodb", nil},
	{"serial ids", "sqlite", func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs }},
	{"serial ids, postgres", "postgres", func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs }},
	{"serial ids, mysql", "mysql", func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs }},
	{"uuids", "postgres", func(c *betterauth.Config) { c.Advanced.IDs = db.UUIDs }},
}

func (s *server) factors(t *testing.T) []twofactor.Factor {
	t.Helper()
	rows, err := s.DB().Find[twofactor.Factor](t.Context(), db.Eq("userId", s.user(t).ID))
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// Every guess belongs to a sign-in of its own, so that only the lockout limits them.
func TestLockoutAtTheSameTime(t *testing.T) {
	t.Parallel()
	const allowed, guesses = 5, 30
	for method, guess := range map[string]func(*testing.T, *betterauthtest.Client, string) *betterauthtest.Reply{
		"totp": verifyTOTP, "backup code": verifyBackup, "message": verifyOTP, "message without an app": verifyOTP,
	} {
		for _, store := range raceStores {
			t.Run(method+" "+store.name, func(t *testing.T) {
				t.Parallel()
				srv := newServerOn(t, store.database, twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: allowed}}, store.configure)
				if method == "message without an app" {
					enableOTP(t, srv.SignIn(t))
				} else {
					srv.enrolled(t)
				}
				pending := make([]*betterauthtest.Client, guesses)
				for i := range pending {
					pending[i] = srv.challenged(t)
					if method != "totp" && method != "backup code" {
						srv.sendCode(t, pending[i])
					}
				}
				start := time.Now()
				codes := together(t, srv.Client(), guesses, func(_ *betterauthtest.Client, i int) *betterauthtest.Reply {
					return guess(t, pending[i], "wrong")
				})
				if compared := codes["INVALID_CODE"] + codes["INVALID_BACKUP_CODE"]; compared != allowed || codes["ACCOUNT_TEMPORARILY_LOCKED"] != guesses-allowed {
					t.Errorf("replies %v, want %d guesses compared and the others refused", codes, allowed)
				}
				rows := srv.factors(t)
				if len(rows) != 1 {
					t.Fatalf("%d rows", len(rows))
				}
				if f := rows[0]; *f.FailedVerificationCount != allowed || f.LockedUntil == nil || f.LockedUntil.Before(start.Add(15*time.Minute-time.Second)) {
					t.Errorf("%d failures, locked until %v", *f.FailedVerificationCount, f.LockedUntil)
				}
			})
		}
	}
}

// Requests that compare nothing must not use up guesses, nor leave a lock behind.
func TestRightCodesAtTheSameTime(t *testing.T) {
	t.Parallel()
	for _, app := range []bool{false, true} {
		for _, store := range raceStores {
			t.Run(fmt.Sprint(store.name, ", app ", app), func(t *testing.T) {
				t.Parallel()
				srv := newServerOn(t, store.database, twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: 2}}, store.configure)
				if app {
					srv.enrolled(t)
				} else {
					enableOTP(t, srv.SignIn(t))
				}
				for range 2 {
					c := srv.challenged(t)
					code := srv.sendCode(t, c)
					codes := together(t, c, 12, func(c *betterauthtest.Client, _ int) *betterauthtest.Reply { return verifyOTP(t, c, code) })
					if codes[""] != 1 || codes["INVALID_CODE"] != 0 {
						t.Errorf("replies %v", codes)
					}
				}
				rows := srv.factors(t)
				if !app && len(rows) != 0 {
					t.Errorf("the rows %+v are left", rows)
				}
				if app && (*rows[0].FailedVerificationCount != 0 || rows[0].LockedUntil != nil) {
					t.Errorf("%d failures, locked until %v", *rows[0].FailedVerificationCount, rows[0].LockedUntil)
				}
			})
		}
	}
}
