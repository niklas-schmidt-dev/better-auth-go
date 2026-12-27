package twofactor_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// stores are the places that hold challenges, codes and counters.
var stores = []struct {
	name, database string
	configure      func(*betterauth.Config)
}{
	{"sqlite", "sqlite", nil},
	{"memory", "memory", nil},
	{"postgres", "postgres", nil},
	{"secondary", "sqlite", func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }},
	{"both", "sqlite", func(c *betterauth.Config) {
		c.SecondaryStorage = db.NewMemoryKV()
		c.Verification.StoreInDatabase = true
	}},
}

func eachStore(t *testing.T, config twofactor.Config, f func(t *testing.T, srv *server)) {
	t.Helper()
	for _, s := range stores {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			f(t, newServerOn(t, s.database, config, s.configure))
		})
	}
}

// together sends n requests of clones of c at the same time and returns how
// often each error code occurred, with "" for success.
func together(t *testing.T, c *betterauthtest.Client, n int, send func(c *betterauthtest.Client, i int) *betterauthtest.Reply) map[string]int {
	t.Helper()
	clients := make([]*betterauthtest.Client, n)
	for i := range clients {
		clients[i] = c.Clone()
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{})
	codes := map[string]int{}
	for i, c := range clients {
		wg.Go(func() {
			<-start
			r := send(c, i)
			code := r.Code()
			if r.Status != http.StatusOK && code == "" {
				code = r.Message()
			}
			if r.Status >= 500 {
				t.Errorf("status %d: %s", r.Status, r.Body)
			}
			mu.Lock()
			defer mu.Unlock()
			codes[code]++
		})
	}
	close(start)
	wg.Wait()
	return codes
}

func TestAttemptsPerSignIn(t *testing.T) {
	t.Parallel()
	for _, method := range []string{"totp", "backup code"} {
		t.Run(method, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, twofactor.Config{})
			_, setup := srv.enrolled(t)
			guess, invalid := verifyTOTP, twofactor.ErrInvalidCode
			right := func() string { return srv.code(t, setup.TOTPURI) }
			if method == "backup code" {
				guess, invalid = verifyBackup, twofactor.ErrInvalidBackupCode
				right = func() string { return setup.BackupCodes[0] }
			}
			c := srv.challenged(t)
			for range 5 {
				guess(t, c, "0000-0000").WantError(t, 401, invalid)
			}
			before := c.Clone()
			guess(t, c, right()).WantError(t, 400, twofactor.ErrTooManyAttempts)
			if c.Cookie("better-auth.two_factor") != "" {
				t.Error("the cookie of the canceled sign-in is left")
			}
			guess(t, before.Clone(), right()).WantError(t, 401, twofactor.ErrInvalidCookie)
			before.Post(t, "/two-factor/send-otp", object{}).WantError(t, 401, twofactor.ErrInvalidCookie)
			guess(t, srv.challenged(t), right()).Want(t, 200)
		})
	}
	// Somebody who is signed in only confirms who they are.
	t.Run("signed in", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: 2}})
		c, setup := srv.enrolled(t)
		for range 7 {
			verifyTOTP(t, c, "wrong").WantError(t, 401, twofactor.ErrInvalidCode)
		}
		verifyTOTP(t, c, srv.code(t, setup.TOTPURI)).Want(t, 200)
	})
	t.Run("server error", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) { c.OnError.Handle = func(context.Context, error) {} })
		_, setup := srv.enrolled(t)
		c := srv.challenged(t)
		stored := srv.factor(t)
		srv.updateFactor(t, db.Patch{"secret": "not-an-encrypted-secret", "backupCodes": "neither"})
		for range 6 {
			verifyTOTP(t, c, "000000").Want(t, 500)
			verifyBackup(t, c, "000000").Want(t, 500)
		}
		srv.updateFactor(t, db.Patch{"secret": stored.Secret})
		verifyTOTP(t, c, srv.code(t, setup.TOTPURI)).Want(t, 200)
	})
	t.Run("damaged counter", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		_, setup := srv.enrolled(t)
		c := srv.challenged(t)
		id, _, _ := strings.Cut(c.Cookie("better-auth.two_factor"), ".")
		if _, err := srv.Verifications.Update(t.Context(), "2fa-attempts-"+id, db.Patch{"value": "-1"}); err != nil {
			t.Fatal(err)
		}
		verifyTOTP(t, c, srv.code(t, setup.TOTPURI)).WantError(t, 400, twofactor.ErrTooManyAttempts)
	})
}

func TestConcurrentGuesses(t *testing.T) {
	t.Parallel()
	const burst = 20
	t.Run("totp", func(t *testing.T) {
		t.Parallel()
		eachStore(t, twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: -1}}, func(t *testing.T, srv *server) {
			_, setup := srv.enrolled(t)
			c := srv.challenged(t)
			before := srv.sessions(t)
			guess := wrong(srv.code(t, setup.TOTPURI))
			compared := 0
			for range 4 { // until the budget is spent for sure
				codes := together(t, c, burst, func(c *betterauthtest.Client, _ int) *betterauthtest.Reply { return verifyTOTP(t, c, guess) })
				if codes[""] != 0 {
					t.Error("a wrong code was accepted")
				}
				compared += codes["INVALID_CODE"]
			}
			if compared == 0 || compared > 5 {
				t.Errorf("%d guesses were compared, want at most 5", compared)
			}
			if n := srv.sessions(t); n != before {
				t.Errorf("%d new sessions", n-before)
			}
		})
	})
	t.Run("message", func(t *testing.T) {
		t.Parallel()
		eachStore(t, twofactor.Config{OTP: twofactor.OTP{MaxAttempts: 3}}, func(t *testing.T, srv *server) {
			enableOTP(t, srv.SignIn(t))
			c := srv.challenged(t)
			guess := wrong(srv.sendCode(t, c))
			compared := 0
			for range 4 {
				codes := together(t, c, burst, func(c *betterauthtest.Client, _ int) *betterauthtest.Reply { return verifyOTP(t, c, guess) })
				if codes[""] != 0 {
					t.Error("a wrong code was accepted")
				}
				compared += codes["INVALID_CODE"]
			}
			if compared == 0 || compared > 3 {
				t.Errorf("%d guesses were compared, want at most 3", compared)
			}
			verifyOTP(t, c, srv.sent.Last(t).Code).Want(t, 400)
		})
	})
	// Each guess belongs to a sign-in of its own, so only the account counts them.
	t.Run("account", func(t *testing.T) {
		t.Parallel()
		eachStore(t, twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: 4}}, func(t *testing.T, srv *server) {
			_, setup := srv.enrolled(t)
			pending := make([]*betterauthtest.Client, 4)
			for i := range pending {
				pending[i] = srv.challenged(t)
			}
			codes := together(t, srv.Client(), len(pending), func(_ *betterauthtest.Client, i int) *betterauthtest.Reply {
				return verifyBackup(t, pending[i], "wrong")
			})
			if codes["INVALID_BACKUP_CODE"] != 4 {
				t.Errorf("replies %v", codes)
			}
			if f := srv.factor(t); f.LockedUntil == nil || *f.FailedVerificationCount != 4 {
				t.Errorf("failures were lost: %+v", f)
			}
			verifyBackup(t, srv.challenged(t), setup.BackupCodes[0]).WantError(t, 429, twofactor.ErrLocked)
		})
	})
}

// Without an authenticator app the first wrong guess creates what counts them, and
// several first ones at the same time share it.
func TestConcurrentGuessesWithoutApp(t *testing.T) {
	t.Parallel()
	eachStore(t, twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: 6}}, func(t *testing.T, srv *server) {
		enableOTP(t, srv.SignIn(t))
		pending := make([]*betterauthtest.Client, 6)
		for i := range pending {
			pending[i] = srv.challenged(t)
			srv.sendCode(t, pending[i])
		}
		codes := together(t, srv.Client(), len(pending), func(_ *betterauthtest.Client, i int) *betterauthtest.Reply {
			return verifyOTP(t, pending[i], "wrong")
		})
		if codes["INVALID_CODE"] != len(pending) {
			t.Errorf("replies %v", codes)
		}
		c := srv.challenged(t)
		verifyOTP(t, c, srv.sendCode(t, c)).WantError(t, 429, twofactor.ErrLocked)
	})
}

func TestConcurrentSuccess(t *testing.T) {
	t.Parallel()
	one := func(t *testing.T, srv *server, before int, codes map[string]int) {
		t.Helper()
		if codes[""] != 1 {
			t.Errorf("%d requests succeeded: %v", codes[""], codes)
		}
		if n := srv.sessions(t) - before; n != 1 {
			t.Errorf("%d new sessions", n)
		}
	}
	t.Run("totp", func(t *testing.T) {
		t.Parallel()
		eachStore(t, twofactor.Config{}, func(t *testing.T, srv *server) {
			_, setup := srv.enrolled(t)
			c := srv.challenged(t)
			before := srv.sessions(t)
			one(t, srv, before, together(t, c, 8, func(c *betterauthtest.Client, _ int) *betterauthtest.Reply {
				return verifyTOTP(t, c, srv.code(t, setup.TOTPURI))
			}))
		})
	})
	t.Run("message", func(t *testing.T) {
		t.Parallel()
		eachStore(t, twofactor.Config{}, func(t *testing.T, srv *server) {
			enableOTP(t, srv.SignIn(t))
			c := srv.challenged(t)
			code := srv.sendCode(t, c)
			before := srv.sessions(t)
			one(t, srv, before, together(t, c, 8, func(c *betterauthtest.Client, _ int) *betterauthtest.Reply { return verifyOTP(t, c, code) }))
		})
	})
	// Methods share the challenge: a code of each completes it once.
	t.Run("two methods", func(t *testing.T) {
		t.Parallel()
		eachStore(t, twofactor.Config{}, func(t *testing.T, srv *server) {
			_, setup := srv.enrolled(t)
			c := srv.challenged(t)
			code := srv.sendCode(t, c)
			before := srv.sessions(t)
			one(t, srv, before, together(t, c, 2, func(c *betterauthtest.Client, i int) *betterauthtest.Reply {
				if i == 0 {
					return verifyOTP(t, c, code)
				}
				return verifyTOTP(t, c, srv.code(t, setup.TOTPURI))
			}))
		})
	})
	// Different sign-ins with the same backup code.
	t.Run("backup code", func(t *testing.T) {
		t.Parallel()
		eachStore(t, twofactor.Config{}, func(t *testing.T, srv *server) {
			_, setup := srv.enrolled(t)
			pending := make([]*betterauthtest.Client, 6)
			for i := range pending {
				pending[i] = srv.challenged(t)
			}
			before := srv.sessions(t)
			codes := together(t, srv.Client(), len(pending), func(_ *betterauthtest.Client, i int) *betterauthtest.Reply {
				return verifyBackup(t, pending[i], setup.BackupCodes[0])
			})
			one(t, srv, before, codes)
			res, err := srv.plugin.API.ViewBackupCodes.Call(t.Context(), twofactor.ViewBackupCodesInput{UserID: srv.user(t).ID})
			if err != nil || len(res.BackupCodes) != 9 {
				t.Errorf("codes left %q, %v", res.BackupCodes, err)
			}
			// Who came too late to find the code has guessed wrong, the others have not.
			if n := *srv.factor(t).FailedVerificationCount; n > int64(codes["INVALID_BACKUP_CODE"]) {
				t.Errorf("%d failures after the replies %v", n, codes)
			}
		})
	})
}

func TestLockout(t *testing.T) {
	t.Parallel()
	limit := twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: 3}}
	t.Run("any factor", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, limit)
		_, setup := srv.enrolled(t)
		verifyTOTP(t, srv.challenged(t), "wrong").WantError(t, 401, twofactor.ErrInvalidCode)
		verifyBackup(t, srv.challenged(t), "wrong").WantError(t, 401, twofactor.ErrInvalidBackupCode)
		c := srv.challenged(t)
		verifyOTP(t, c, wrong(srv.sendCode(t, c))).WantError(t, 401, twofactor.ErrInvalidCode)

		verifyTOTP(t, srv.challenged(t), srv.code(t, setup.TOTPURI)).WantError(t, 429, twofactor.ErrLocked)
		verifyBackup(t, srv.challenged(t), setup.BackupCodes[0]).WantError(t, 429, twofactor.ErrLocked)
		c = srv.challenged(t)
		verifyOTP(t, c, srv.sendCode(t, c)).WantError(t, 429, twofactor.ErrLocked)
	})
	t.Run("ends", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := newServer(t, limit)
			_, setup := srv.enrolled(t)
			for range 3 {
				verifyTOTP(t, srv.challenged(t), "wrong").Want(t, 401)
			}
			time.Sleep(15*time.Minute - time.Second)
			verifyTOTP(t, srv.challenged(t), srv.code(t, setup.TOTPURI)).WantError(t, 429, twofactor.ErrLocked)
			time.Sleep(time.Second)
			verifyTOTP(t, srv.challenged(t), "wrong").Want(t, 401)
			if f := srv.factor(t); f.LockedUntil != nil || *f.FailedVerificationCount != 1 {
				t.Errorf("the count did not start over: %+v", f)
			}
			verifyTOTP(t, srv.challenged(t), srv.code(t, setup.TOTPURI)).Want(t, 200)
		})
	})
	t.Run("stored values", func(t *testing.T) {
		t.Parallel()
		for _, method := range []string{"totp", "backup code", "message", "message without an app"} {
			t.Run(method, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					srv := newServer(t, limit, func(c *betterauth.Config) {
						c.OnError.Handle = func(context.Context, error) {}
						c.RateLimit.Enabled = betterauth.Off
					})
					if method == "message without an app" {
						enableOTP(t, srv.SignIn(t))
					} else {
						srv.enrolled(t)
					}
					guess := func(want int) {
						t.Helper()
						c := srv.challenged(t)
						switch method {
						case "totp":
							verifyTOTP(t, c, "wrong").Want(t, want)
						case "backup code":
							verifyBackup(t, c, "wrong").Want(t, want)
						default:
							srv.sendCode(t, c)
							verifyOTP(t, c, "wrong").Want(t, want)
						}
					}
					stored := func(failures int64, locked *time.Time) {
						t.Helper()
						f := srv.factor(t)
						if f.FailedVerificationCount == nil || *f.FailedVerificationCount != failures || !reflect.DeepEqual(f.LockedUntil, locked) {
							t.Fatalf("stored %+v, want %d failures and a lock until %v", f, failures, locked)
						}
					}
					until := func() *time.Time { return new(time.Now().UTC().Truncate(time.Millisecond).Add(15 * time.Minute)) }
					guess(401)
					stored(1, nil)
					time.Sleep(time.Minute)
					guess(401)
					stored(2, nil)
					guess(401)
					lock := until()
					stored(3, lock)
					time.Sleep(time.Minute)
					guess(429)
					stored(3, lock)

					// The next guess after the lock starts over.
					time.Sleep(14 * time.Minute)
					guess(401)
					stored(1, nil)

					// A limit that was higher before only counts from the next guess on.
					srv.updateFactor(t, db.Patch{"failedVerificationCount": 7})
					guess(401)
					stored(8, until())
				})
			})
		}
	})
	t.Run("nothing compared", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: 1}}, func(c *betterauth.Config) { c.OnError.Handle = func(context.Context, error) {} })
		_, setup := srv.enrolled(t)
		old := srv.factor(t)
		srv.updateFactor(t, db.Patch{"secret": "not-an-encrypted-secret", "backupCodes": "neither"})
		verifyTOTP(t, srv.challenged(t), "000000").Want(t, 500)
		verifyBackup(t, srv.challenged(t), "000000").Want(t, 500)
		verifyOTP(t, srv.challenged(t), "000000").WantError(t, 400, twofactor.ErrCodeExpired) // none was sent
		srv.updateFactor(t, db.Patch{"secret": old.Secret, "backupCodes": old.BackupCodes})
		if f := srv.factor(t); !reflect.DeepEqual(f, old) {
			t.Errorf("before %+v, after %+v", old, f)
		}
		verifyTOTP(t, srv.challenged(t), srv.code(t, setup.TOTPURI)).Want(t, 200)
	})
	t.Run("nothing compared, without an app", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: 1}})
		enableOTP(t, srv.SignIn(t))
		c := srv.challenged(t)
		verifyOTP(t, c, "000000").WantError(t, 400, twofactor.ErrCodeExpired)
		if f := srv.factor(t); f != nil {
			t.Errorf("the row %+v is left", f)
		}
		verifyOTP(t, c, srv.sendCode(t, c)).Want(t, 200)
	})
	t.Run("success in between", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, limit)
		_, setup := srv.enrolled(t)
		for range 2 {
			for range 2 {
				verifyTOTP(t, srv.challenged(t), "wrong").Want(t, 401)
			}
			verifyTOTP(t, srv.challenged(t), srv.code(t, setup.TOTPURI)).Want(t, 200)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{Lockout: twofactor.Lockout{MaxFailures: -1}})
		_, setup := srv.enrolled(t)
		for range 5 {
			verifyTOTP(t, srv.challenged(t), "wrong").Want(t, 401)
		}
		verifyTOTP(t, srv.challenged(t), srv.code(t, setup.TOTPURI)).Want(t, 200)
	})
	t.Run("without an app", func(t *testing.T) {
		t.Parallel()
		eachStore(t, limit, func(t *testing.T, srv *server) {
			enableOTP(t, srv.SignIn(t))
			guess := func(want int) {
				t.Helper()
				c := srv.challenged(t)
				verifyOTP(t, c, wrong(srv.sendCode(t, c))).Want(t, want)
			}
			// A right code starts the count over and leaves nothing behind.
			for range 2 {
				guess(401)
				guess(401)
				c := srv.challenged(t)
				verifyOTP(t, c, srv.sendCode(t, c)).Want(t, 200)
				if f := srv.factor(t); f != nil {
					t.Errorf("the row %+v is left", f)
				}
			}
			for range 3 {
				guess(401)
			}
			c := srv.challenged(t)
			verifyOTP(t, c, srv.sendCode(t, c)).WantError(t, 429, twofactor.ErrLocked)

			// What counts is no authenticator app.
			if r := srv.challenge(t, srv.Client()).Decode[twofactor.Required](t); !slices.Equal(r.Methods, []twofactor.Method{twofactor.MethodOTP}) {
				t.Errorf("methods %v", r.Methods)
			}
			verifyTOTP(t, c, "000000").WantError(t, 400, twofactor.ErrTOTPNotEnabled)
			verifyBackup(t, c, "wrong").WantError(t, 400, twofactor.ErrBackupCodesNotEnabled)
			srv.updateFactor(t, db.Patch{"lockedUntil": time.Now().Add(-time.Second)})
			c = srv.challenged(t)
			verifyOTP(t, c, srv.sendCode(t, c)).Want(t, 200)
		})
	})
	t.Run("without an app, serial ids", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, limit, func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs })
		enableOTP(t, srv.SignIn(t))
		for _, want := range []int{401, 401, 401, 429} {
			c := srv.challenged(t)
			verifyOTP(t, c, wrong(srv.sendCode(t, c))).Want(t, want)
		}
	})
	t.Run("an app after wrong messages", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, limit)
		c := srv.SignIn(t)
		enableOTP(t, c)
		other := srv.challenged(t)
		verifyOTP(t, other, wrong(srv.sendCode(t, other))).Want(t, 401)
		res := enableTOTP(t, c)
		verifyTOTP(t, c, srv.code(t, res.TOTPURI)).Want(t, 200)
		if n, err := srv.DB().Count[twofactor.Factor](t.Context()); n != 1 || err != nil {
			t.Errorf("%d rows, %v", n, err)
		}
		verifyTOTP(t, srv.challenged(t), srv.code(t, res.TOTPURI)).Want(t, 200)
	})
	t.Run("row without a count", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, limit)
		_, setup := srv.enrolled(t)
		srv.updateFactor(t, db.Patch{"failedVerificationCount": nil})
		verifyTOTP(t, srv.challenged(t), "wrong").Want(t, 401)
		if f := srv.factor(t); f.FailedVerificationCount == nil || *f.FailedVerificationCount != 1 || f.LockedUntil != nil {
			t.Errorf("factor %+v", f)
		}
		verifyTOTP(t, srv.challenged(t), srv.code(t, setup.TOTPURI)).Want(t, 200)
	})
}

func TestExpiredChallenge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// Without cleanup the expired row is still there.
		srv := newServer(t, twofactor.Config{ChallengeExpiresIn: time.Minute}, func(c *betterauth.Config) { c.Verification.DisableCleanup = true })
		_, setup := srv.enrolled(t)
		c := srv.challenged(t)
		value := c.Cookie("better-auth.two_factor")
		time.Sleep(time.Minute)
		if n, err := srv.DB().Count[betterauth.Verification](t.Context()); n != 2 || err != nil {
			t.Fatalf("%d rows, %v", n, err)
		}
		before := srv.sessions(t)
		for range 2 {
			c.SetCookie("better-auth.two_factor", value)
			if r := verifyTOTP(t, c, srv.code(t, setup.TOTPURI)).WantError(t, 401, twofactor.ErrInvalidCookie); strings.Contains(strings.Join(r.Header["Set-Cookie"], "\n"), "session_token=ey") {
				t.Error("a session cookie was set")
			}
			c.Post(t, "/two-factor/send-otp", object{}).WantError(t, 401, twofactor.ErrInvalidCookie)
			verifyOTP(t, c, "000000").WantError(t, 401, twofactor.ErrInvalidCookie)
		}
		if srv.sent.Len() != 0 {
			t.Error("a code was sent")
		}
		if n := srv.sessions(t); n != before {
			t.Errorf("%d new sessions", n-before)
		}
	})
}

// A value in secondary storage whose expiry cannot be read counts as expired.
func TestDamagedChallenge(t *testing.T) {
	t.Parallel()
	kv := db.NewMemoryKV()
	srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) { c.SecondaryStorage = kv })
	enableOTP(t, srv.SignIn(t))
	c := srv.challenged(t)
	id, _, _ := strings.Cut(c.Cookie("better-auth.two_factor"), ".")
	raw, ok, err := kv.Get(t.Context(), "verification:"+id)
	if !ok || err != nil {
		t.Fatalf("no value: %v", err)
	}
	start := strings.Index(raw, `"expiresAt":"`) + len(`"expiresAt":"`)
	damaged := raw[:start] + "never" + raw[start+strings.IndexByte(raw[start:], '"'):]
	if err := kv.Set(t.Context(), "verification:"+id, damaged, time.Hour); err != nil {
		t.Fatal(err)
	}
	c.Post(t, "/two-factor/send-otp", object{}).WantError(t, 401, twofactor.ErrInvalidCookie)
	if srv.sent.Len() != 0 {
		t.Error("a code was sent")
	}
}

func TestMessageCodes(t *testing.T) {
	t.Parallel()
	for name, storage := range map[string]secret.Storage{
		"plain": secret.Plain, "hashed": secret.Hashed, "encrypted": secret.Encrypted,
		"custom hash": secret.HashedBy(func(_ context.Context, code string) (string, error) { return "custom_" + code, nil }),
		"custom cipher": secret.EncryptedBy(
			func(_ context.Context, code string) (string, error) { return "sealed:" + code, nil },
			func(_ context.Context, s string) (string, error) { return strings.TrimPrefix(s, "sealed:"), nil },
		),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				srv := newServer(t, twofactor.Config{OTP: twofactor.OTP{Storage: storage, Digits: 7, MaxAttempts: 4}})
				enableOTP(t, srv.SignIn(t))
				c := srv.challenged(t)
				verifyOTP(t, c, "0000000").WantError(t, 400, twofactor.ErrCodeExpired) // none was sent
				code := srv.sendCode(t, c)
				if len(code) != 7 {
					t.Errorf("code %q", code)
				}
				id, _, _ := strings.Cut(c.Cookie("better-auth.two_factor"), ".")
				v, err := srv.Verifications.Get(t.Context(), "2fa-otp-"+id)
				if err != nil || (v.Value == code+":0") != (name == "plain") {
					t.Errorf("stored %+v, %v", v, err)
				}
				for range 3 {
					verifyOTP(t, c, wrong(code)).WantError(t, 401, twofactor.ErrInvalidCode)
				}
				verifyOTP(t, c, code).Want(t, 200)

				c = srv.challenged(t)
				code = srv.sendCode(t, c)
				for range 4 {
					verifyOTP(t, c, wrong(code)).WantError(t, 401, twofactor.ErrInvalidCode)
				}
				verifyOTP(t, c, code).WantError(t, 400, twofactor.ErrTooManyAttempts)
				verifyOTP(t, c, code).WantError(t, 400, twofactor.ErrCodeExpired)
				verifyOTP(t, c, srv.sendCode(t, c)).Want(t, 200)

				c = srv.challenged(t)
				code = srv.sendCode(t, c)
				time.Sleep(3*time.Minute + time.Second)
				verifyOTP(t, c, code).WantError(t, 400, twofactor.ErrCodeExpired)
			})
		})
	}
	// Sending is a background task, whose failure is not the user's.
	t.Run("not delivered", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		enableOTP(t, srv.SignIn(t))
		srv.sent.Fail(errors.New("mail server is down"))
		c := srv.challenged(t)
		verifyOTP(t, c, srv.sendCode(t, c)).Want(t, 200)
	})
	t.Run("turned off in the meantime", func(t *testing.T) {
		t.Parallel()
		srv := newServer(t, twofactor.Config{})
		signedIn := srv.SignIn(t)
		enableOTP(t, signedIn)
		c := srv.challenged(t)
		code := srv.sendCode(t, c)
		signedIn.Post(t, "/two-factor/disable", object{"password": user.Password}).Want(t, 200)
		verifyOTP(t, c, code).WantError(t, 400, betterauth.ErrFailedToCreateSession)
	})
}

// A code that is sent while a wrong guess is compared replaces the one that the
// guess puts back.
func TestResendDuringGuess(t *testing.T) {
	t.Parallel()
	for _, s := range stores {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			const guess = "wrong"
			comparing, resent := make(chan struct{}), make(chan struct{})
			srv := newServerOn(t, s.database, twofactor.Config{OTP: twofactor.OTP{Storage: secret.HashedBy(func(_ context.Context, code string) (string, error) {
				if code == guess {
					close(comparing)
					<-resent
				}
				return "custom_" + code, nil
			})}}, s.configure)
			enableOTP(t, srv.SignIn(t))
			c := srv.challenged(t)
			first := srv.sendCode(t, c)
			var wg sync.WaitGroup
			wg.Go(func() { verifyOTP(t, c.Clone(), guess).WantError(t, 401, twofactor.ErrInvalidCode) })
			<-comparing
			second := srv.sendCode(t, c)
			close(resent)
			wg.Wait()
			if first != second {
				verifyOTP(t, c, first).WantError(t, 401, twofactor.ErrInvalidCode)
			}
			verifyOTP(t, c, second).Want(t, 200)
		})
	}
}

func TestDefaultAttempts(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{})
	enableOTP(t, srv.SignIn(t))
	c := srv.challenged(t)
	code := srv.sendCode(t, c)
	for range 5 {
		verifyOTP(t, c, wrong(code)).WantError(t, 401, twofactor.ErrInvalidCode)
	}
	if r := verifyOTP(t, c, code).WantError(t, 400, twofactor.ErrTooManyAttempts); r.Message() != "Too many attempts. Please request a new code." {
		t.Errorf("message %q", r.Message())
	}
}

// Hooks can refuse to store the values a sign-in depends on.
func TestVetoedChallenge(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, prefix string
		totp         bool
		status       int
	}{
		{"challenge", "2fa-", false, 500},
		{"counter", "2fa-attempts-", true, 500},
		{"counter that is not needed", "2fa-attempts-", false, 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) {
				c.DatabaseHooks.Verification.BeforeCreate = func(_ context.Context, v *betterauth.Verification) error {
					if strings.HasPrefix(v.Identifier, tt.prefix) && !strings.HasPrefix(v.Identifier, "2fa-otp-") {
						return betterauth.ErrCancelWrite
					}
					return nil
				}
			})
			if tt.totp {
				srv.enrolled(t)
			} else {
				enableOTP(t, srv.SignIn(t))
			}
			sessions := srv.sessions(t)
			c := srv.Client()
			r := c.Post(t, "/sign-in/email", object{"email": user.Email, "password": user.Password}).Want(t, tt.status)
			if tt.status == 200 {
				verifyOTP(t, c, srv.sendCode(t, c)).Want(t, 200)
				return
			}
			r.WantError(t, 500, betterauth.ErrFailedToCreateVerification)
			if c.Cookie("better-auth.two_factor") != "" || c.Cookie("better-auth.session_token") != "" || srv.sessions(t) != sessions {
				t.Error("something of the sign-in is left")
			}
			if n, err := srv.DB().Count[betterauth.Verification](t.Context()); n != 0 || err != nil {
				t.Errorf("%d values are left, %v", n, err)
			}
		})
	}
}

func TestVetoedCode(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) {
		c.DatabaseHooks.Verification.BeforeCreate = func(_ context.Context, v *betterauth.Verification) error {
			if strings.HasPrefix(v.Identifier, "2fa-otp-") {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
	})
	enableOTP(t, srv.SignIn(t))
	c := srv.challenged(t)
	srv.sent.Reset()
	c.Post(t, "/two-factor/send-otp", object{}).WantError(t, 500, betterauth.ErrFailedToCreateVerification)
	if srv.sent.Len() != 0 {
		t.Error("a code that is not stored was sent")
	}
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	srv := newServer(t, twofactor.Config{}, func(c *betterauth.Config) { c.RateLimit.Enabled = betterauth.On })
	c := srv.Client()
	for i := range 4 {
		want := 401
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		verifyTOTP(t, c, "000000").Want(t, want)
	}
}
