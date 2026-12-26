package emailotp_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func secondary(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }

func mirrored(c *betterauth.Config) {
	secondary(c)
	c.Verification.StoreInDatabase = true
}

// stores are the places a code can be in.
var stores = map[string]struct {
	database  string
	configure func(*betterauth.Config)
}{
	"memory": {"memory", nil}, "sqlite": {"sqlite", nil}, "postgres": {"postgres", nil},
	"secondary": {"", secondary}, "mirrored": {"", mirrored},
}

func eachStore(t *testing.T, c emailotp.Config, test func(t *testing.T, s *server)) {
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, newServerOn(t, store.database, c, store.configure))
		})
	}
}

func TestAttempts(t *testing.T) {
	t.Parallel()
	eachStore(t, emailotp.Config{MaxAttempts: 2}, func(t *testing.T, s *server) {
		email := testUser.Email
		// A check with the right code leaves it for the request it is meant for, and
		// a wrong one counts for that request, too.
		code := s.send(t, email, emailotp.SignIn)
		s.check(t, email, emailotp.SignIn, code).Want(t, 200)
		s.check(t, email, emailotp.SignIn, "000000x").WantError(t, 400, emailotp.ErrInvalid)
		s.check(t, email, emailotp.SignIn, code).Want(t, 200)
		if got := s.stored(t, emailotp.SignIn, email); got != code+":1" {
			t.Errorf("stored value %q", got)
		}
		s.signIn(t, email, code).Want(t, 200)
		s.signIn(t, email, code).WantError(t, 400, emailotp.ErrInvalid)

		code = s.send(t, email, emailotp.VerifyEmail)
		s.check(t, email, emailotp.VerifyEmail, code).Want(t, 200)
		s.verify(t, email, code).Want(t, 200)
		if got := s.stored(t, emailotp.VerifyEmail, email); got != "" {
			t.Errorf("stored value %q of a used code", got)
		}

		code = s.send(t, email, emailotp.ResetPassword)
		s.check(t, email, emailotp.ResetPassword, code).Want(t, 200)
		s.reset(t, email, code, "new-password-123").Want(t, 200)
		s.reset(t, email, code, "new-password-456").WantError(t, 400, emailotp.ErrInvalid)

		code = s.send(t, email, emailotp.SignIn)
		s.check(t, email, emailotp.SignIn, "wrong").WantError(t, 400, emailotp.ErrInvalid)
		s.signIn(t, email, "wrong").WantError(t, 400, emailotp.ErrInvalid)
		s.check(t, email, emailotp.SignIn, code).WantError(t, 403, emailotp.ErrTooManyAttempts)
		s.signIn(t, email, code).WantError(t, 400, emailotp.ErrInvalid)
	})

	t.Run("default", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, emailotp.Config{})
		email := testUser.Email
		for _, try := range []func(code string) *betterauthtest.Reply{
			func(code string) *betterauthtest.Reply { return s.verify(t, email, code) },
			func(code string) *betterauthtest.Reply { return s.reset(t, email, code, "new-password") },
			func(code string) *betterauthtest.Reply { return s.signIn(t, email, code) },
		} {
			for _, purpose := range []emailotp.Purpose{emailotp.VerifyEmail, emailotp.ResetPassword, emailotp.SignIn} {
				s.send(t, email, purpose)
			}
			for range 3 {
				if m := try("wrong-otp").WantError(t, 400, emailotp.ErrInvalid).Message(); m != "Invalid OTP" {
					t.Errorf("message %q", m)
				}
			}
			if m := try("000000").WantError(t, 403, emailotp.ErrTooManyAttempts).Message(); m != "Too many attempts" {
				t.Errorf("message %q", m)
			}
		}
	})
	t.Run("new code after several", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, emailotp.Config{Generate: generator("111111", "222222", "333333")})
		for range 3 {
			s.send(t, testUser.Email, emailotp.VerifyEmail)
		}
		s.verify(t, testUser.Email, "111111").WantError(t, 400, emailotp.ErrInvalid)
		s.verify(t, testUser.Email, "333333").Want(t, 200)
	})
}

func generator(list ...string) func(context.Context, string, emailotp.Purpose) (string, error) {
	next := codes(list...)
	var mu sync.Mutex
	return func(context.Context, string, emailotp.Purpose) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		return next(), nil
	}
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()
	eachStore(t, emailotp.Config{}, func(t *testing.T, s *server) {
		for name, use := range map[string]struct {
			purpose emailotp.Purpose
			do      func(code string) *betterauthtest.Reply
		}{
			"sign in":        {emailotp.SignIn, func(code string) *betterauthtest.Reply { return s.signIn(t, "race@example.com", code) }},
			"verify":         {emailotp.VerifyEmail, func(code string) *betterauthtest.Reply { return s.verify(t, testUser.Email, code) }},
			"reset password": {emailotp.ResetPassword, func(code string) *betterauthtest.Reply { return s.reset(t, testUser.Email, code, "new-password") }},
		} {
			email := testUser.Email
			if name == "sign in" {
				email = "race@example.com"
			}
			code := s.send(t, email, use.purpose)
			var accepted atomic.Int64
			var wg sync.WaitGroup
			for range 12 {
				wg.Go(func() {
					switch reply := use.do(code); reply.Status {
					case 200:
						accepted.Add(1)
					case 400:
						if reply.Code() != emailotp.ErrInvalid.Code {
							t.Errorf("%s: %s", name, reply.Body)
						}
					default:
						t.Errorf("%s: status %d: %s", name, reply.Status, reply.Body)
					}
				})
			}
			wg.Wait()
			// A reset looks at the code twice. If all requests miss the moment in
			// which it is there, none succeeds, but never more than one.
			if n := accepted.Load(); n > 1 || n == 0 && name != "reset password" {
				t.Errorf("%s: the code was accepted %d times", name, n)
			}
		}
	})
}

func TestConcurrentGuesses(t *testing.T) {
	t.Parallel()
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var compared atomic.Int64
			s := newServerOn(t, store.database, emailotp.Config{Storage: emailotp.Storage{Hash: func(_ context.Context, code string) (string, error) {
				if code == "guess" {
					compared.Add(1)
				}
				return "stored-" + code, nil
			}}}, store.configure)
			code := s.send(t, testUser.Email, emailotp.SignIn)
			var wg sync.WaitGroup
			for i := range 30 {
				wg.Go(func() {
					// The endpoints share the attempts of a code.
					if i%2 == 0 {
						s.signIn(t, testUser.Email, "guess")
					} else {
						s.check(t, testUser.Email, emailotp.SignIn, "guess")
					}
				})
			}
			wg.Wait()
			for range 3 - compared.Load() {
				s.signIn(t, testUser.Email, "guess").WantError(t, 400, emailotp.ErrInvalid)
			}
			if n := compared.Load(); n != 3 {
				t.Errorf("%d guesses were compared, 3 are allowed", n)
			}
			if s.signIn(t, testUser.Email, code).Status == 200 {
				t.Error("the code was accepted after its attempts were used up")
			}
		})
	}
}

// gate makes the first comparison of a code wait until the test continues.
type gate struct {
	code           string
	armed          atomic.Bool
	started, leave chan struct{}
}

func newGate(code string) *gate {
	return &gate{code: code, started: make(chan struct{}), leave: make(chan struct{})}
}

func (g *gate) hash(_ context.Context, code string) (string, error) {
	if code == g.code && g.armed.CompareAndSwap(true, false) {
		close(g.started)
		<-g.leave
	}
	return "stored-" + code, nil
}

// A code that is sent while another request checks the previous one is the one
// that counts, whatever the clocks of the servers say.
func TestSendDuringCheck(t *testing.T) {
	t.Parallel()
	for name, store := range stores {
		if name == "postgres" {
			continue // a network connection would block the synctest bubble
		}
		for _, guess := range []string{"000000", "111111"} {
			t.Run(name+" guess "+guess, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					g := newGate(guess)
					s := newServerOn(t, store.database, emailotp.Config{
						Generate: generator("111111", "222222"), Storage: emailotp.Storage{Hash: g.hash},
					}, store.configure)
					s.send(t, testUser.Email, emailotp.SignIn)
					time.Sleep(time.Second)
					g.armed.Store(true)
					done := make(chan *betterauthtest.Reply)
					go func() { done <- s.check(t, testUser.Email, emailotp.SignIn, guess) }()
					<-g.started
					// Nobody else gets to compare a guess meanwhile.
					s.check(t, testUser.Email, emailotp.SignIn, "333333").WantError(t, 400, emailotp.ErrInvalid)
					time.Sleep(time.Second)
					s.send(t, testUser.Email, emailotp.SignIn)
					time.Sleep(time.Second)
					close(g.leave)
					(<-done).WantError(t, 400, emailotp.ErrInvalid)
					if got := s.stored(t, emailotp.SignIn, testUser.Email); got != "stored-222222:0" {
						t.Errorf("stored value %q", got)
					}
					s.signIn(t, testUser.Email, "111111").WantError(t, 400, emailotp.ErrInvalid)
					s.signIn(t, testUser.Email, "222222").Want(t, 200)
				})
			})
		}
	}
}

// Hooks let a test act at a moment that is hard to hit otherwise.
func TestSendAtBadMoments(t *testing.T) {
	t.Parallel()
	t.Run("while a checked code is written back", func(t *testing.T) {
		t.Parallel()
		var s *server
		during := false
		s = newServerOn(t, "memory", emailotp.Config{Generate: generator("111111", "222222")}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
				if during {
					during = false
					s.send(t, testUser.Email, emailotp.SignIn)
				}
				return nil
			}
		})
		s.send(t, testUser.Email, emailotp.SignIn)
		during = true
		s.check(t, testUser.Email, emailotp.SignIn, "111111").WantError(t, 400, emailotp.ErrInvalid)
		s.signIn(t, testUser.Email, "111111").WantError(t, 400, emailotp.ErrInvalid)
		s.signIn(t, testUser.Email, "222222").Want(t, 200)
	})
	t.Run("while an expired code is removed", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			var s *server
			during := false
			s = newServerOn(t, "memory", emailotp.Config{Generate: generator("111111", "222222")}, func(c *betterauth.Config) {
				c.DatabaseHooks.Verification.AfterDelete = func(context.Context, *betterauth.Verification) error {
					if during {
						during = false
						s.send(t, testUser.Email, emailotp.SignIn)
					}
					return nil
				}
			})
			s.send(t, testUser.Email, emailotp.SignIn)
			time.Sleep(10 * time.Minute)
			during = true
			s.signIn(t, testUser.Email, "111111").WantError(t, 400, emailotp.ErrExpired)
			if during {
				t.Fatal("no code was sent meanwhile")
			}
			s.signIn(t, testUser.Email, "222222").Want(t, 200)
		})
	})
	t.Run("while another one is sent", func(t *testing.T) {
		t.Parallel()
		// The first mail is slow, and the second code is issued in the same
		// millisecond.
		synctest.Test(t, func(t *testing.T) {
			var mu sync.Mutex
			var sent []string
			slow := make(chan struct{})
			s := newServer(t, emailotp.Config{Generate: generator("000001", "000002"), Send: func(_ context.Context, m emailotp.Mail) error {
				mu.Lock()
				sent = append(sent, m.Code)
				first := len(sent) == 1
				mu.Unlock()
				if first {
					<-slow
				}
				return nil
			}})
			send := func() {
				s.Client().Post(t, "/email-otp/send-verification-otp", object{"email": testUser.Email, "type": "sign-in"}).Want(t, 200)
			}
			var wg sync.WaitGroup
			wg.Go(send)
			synctest.Wait()
			send()
			close(slow)
			wg.Wait()
			if strings.Join(sent, " ") != "000001 000002" {
				t.Errorf("sent %q", sent)
			}
			s.check(t, testUser.Email, emailotp.SignIn, "000002").Want(t, 200)
			s.check(t, testUser.Email, emailotp.SignIn, "000001").WantError(t, 400, emailotp.ErrInvalid)
		})
	})
}

// Of two codes that are sent at the same time none may be void, unless they are
// stored in a form that cannot be sent again.
func TestConcurrentSend(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		storage emailotp.Storage
		unique  bool
		valid   int
	}{
		"encrypted":          {emailotp.Storage{Encrypted: true}, false, 2},
		"unique identifiers": {emailotp.Storage{Encrypted: true}, true, 2},
		"hashed":             {emailotp.Storage{Hashed: true}, false, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var arrivals atomic.Int64
			both := make(chan struct{})
			s := newServer(t, emailotp.Config{Storage: test.storage, Generate: generator("111111", "222222")}, func(c *betterauth.Config) {
				c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
					switch arrivals.Add(1) {
					case 1:
						<-both
					case 2:
						close(both)
					}
					return nil
				}
				if test.unique {
					c.Verification.Table.Indexes = []db.Index{{Columns: []string{"identifier"}, Unique: true}}
				}
			})
			var wg sync.WaitGroup
			for range 2 {
				wg.Go(func() {
					s.Client().Post(t, "/email-otp/send-verification-otp", object{"email": testUser.Email, "type": "sign-in"}).Want(t, 200)
				})
			}
			wg.Wait()
			valid := 0
			for _, m := range s.mails.All() {
				if s.check(t, testUser.Email, emailotp.SignIn, m.Code).Status == 200 {
					valid++
				}
			}
			if s.mails.Len() != 2 || valid != test.valid {
				t.Errorf("%d codes were sent and %d are valid, want %d", s.mails.Len(), valid, test.valid)
			}
		})
	}
}

func TestRows(t *testing.T) {
	t.Parallel()
	t.Run("one per identifier", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, emailotp.Config{Generate: generator("111111", "222222"), Storage: emailotp.Storage{Hashed: true}})
		s.send(t, testUser.Email, emailotp.SignIn)
		s.signIn(t, testUser.Email, "000000").WantError(t, 400, emailotp.ErrInvalid)
		s.send(t, testUser.Email, emailotp.SignIn)
		n, err := s.DB().Count[betterauth.Verification](t.Context(), db.Eq("identifier", "sign-in-otp-"+testUser.Email))
		if n != 1 || err != nil {
			t.Errorf("%d rows, %v", n, err)
		}
		s.signIn(t, testUser.Email, "111111").WantError(t, 400, emailotp.ErrInvalid)
		s.signIn(t, testUser.Email, "222222").Want(t, 200)
	})
	t.Run("older one from before identifiers were hashed", func(t *testing.T) {
		t.Parallel()
		for name, configure := range map[string]func(*betterauth.Config){"database": func(*betterauth.Config) {}, "mirrored": mirrored} {
			s := newServer(t, emailotp.Config{}, configure, func(c *betterauth.Config) {
				c.Verification.Identifiers = map[string]secret.Storage{"": secret.Hashed}
			})
			now := time.Now()
			err := s.DB().Insert(t.Context(), &betterauth.Verification{
				Identifier: "sign-in-otp-" + testUser.Email, Value: "111111:0", ExpiresAt: now.Add(time.Minute),
				CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute),
			})
			if err != nil {
				t.Fatal(err)
			}
			code := s.send(t, testUser.Email, emailotp.SignIn)
			s.check(t, testUser.Email, emailotp.SignIn, "000000").WantError(t, 400, emailotp.ErrInvalid)
			if reply := s.signIn(t, testUser.Email, code); reply.Status != 200 {
				t.Errorf("%s: status %d: %s", name, reply.Status, reply.Body)
			}
		}
	})
}

// A code that a hook keeps from being stored is not sent, and the answer does
// not tell known addresses from others by that.
func TestVeto(t *testing.T) {
	t.Parallel()
	refuse := false
	s := newServer(t, emailotp.Config{AllowEmailChange: true}, func(c *betterauth.Config) {
		c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
			if refuse {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
	})
	checked := s.send(t, testUser.Email, emailotp.SignIn)
	browser := s.SignIn(t)
	s.mails.Reset()
	refuse = true

	post := func(path string, body object) *betterauthtest.Reply { return browser.Post(t, path, body) }
	post("/email-otp/send-verification-otp", object{"email": testUser.Email, "type": "sign-in"}).
		WantError(t, 500, betterauth.ErrFailedToCreateVerification)
	for name, send := range map[string]func(email string) *betterauthtest.Reply{
		"email-verification": func(email string) *betterauthtest.Reply {
			return post("/email-otp/send-verification-otp", object{"email": email, "type": "email-verification"})
		},
		"forget-password": func(email string) *betterauthtest.Reply {
			return post("/email-otp/send-verification-otp", object{"email": email, "type": "forget-password"})
		},
		"request-password-reset": func(email string) *betterauthtest.Reply {
			return post("/email-otp/request-password-reset", object{"email": email})
		},
		"former name": func(email string) *betterauthtest.Reply {
			return post("/forget-password/email-otp", object{"email": email})
		},
	} {
		known, unknown := send(testUser.Email).Want(t, 200), send("missing@test.com").Want(t, 200)
		if string(known.Body) != string(unknown.Body) {
			t.Errorf("%s: answers %s and %s", name, known.Body, unknown.Body)
		}
	}
	refuse = false
	s.signUp(t, "taken@test.com")
	refuse = true
	free := post("/email-otp/request-email-change", object{"newEmail": "free@test.com"}).Want(t, 200)
	taken := post("/email-otp/request-email-change", object{"newEmail": "taken@test.com"}).Want(t, 200)
	if string(free.Body) != string(taken.Body) {
		t.Errorf("answers %s and %s", free.Body, taken.Body)
	}
	if s.mails.Len() != 0 {
		t.Errorf("mails %+v", s.mails.All())
	}
	_, err := s.plugin.API.CreateCode.Call(t.Context(), emailotp.SendCodeInput{Email: testUser.Email, Purpose: emailotp.SignIn})
	if !errors.Is(err, betterauth.ErrFailedToCreateVerification) {
		t.Errorf("CreateCode: %v", err)
	}

	t.Run("a check that cannot be written back", func(t *testing.T) {
		// The send above has replaced the code of the start.
		refuse = false
		checked = s.send(t, testUser.Email, emailotp.SignIn)
		refuse = true
		if m := s.check(t, testUser.Email, emailotp.SignIn, checked).Want(t, 500).Message(); m != "Unable to complete OTP verification" {
			t.Errorf("message %q", m)
		}
		s.signIn(t, testUser.Email, checked).WantError(t, 400, emailotp.ErrInvalid)
	})
	t.Run("a replacement after a concurrent send", func(t *testing.T) {
		var s *server
		during := true
		s = newServerOn(t, "memory", emailotp.Config{Generate: generator("111111", "222222"), Storage: emailotp.Storage{Hashed: true}}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
				if during {
					during = false
					s.send(t, testUser.Email, emailotp.SignIn)
				}
				return nil
			}
			c.DatabaseHooks.Verification.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.Verification]) error {
				return betterauth.ErrCancelWrite
			}
		})
		s.Client().Post(t, "/email-otp/send-verification-otp", object{"email": testUser.Email, "type": "sign-in"}).
			WantError(t, 500, betterauth.ErrFailedToCreateVerification)
		if s.mails.Len() != 1 || s.mails.Last(t).Code != "222222" {
			t.Errorf("mails %+v", s.mails.All())
		}
		s.check(t, testUser.Email, emailotp.SignIn, "222222").Want(t, 200)
	})
	t.Run("a hook that fails is no concurrent send", func(t *testing.T) {
		fail := true
		s := newServer(t, emailotp.Config{Storage: emailotp.Storage{Encrypted: true}}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.AfterCreate = func(context.Context, *betterauth.Verification) error {
				if fail {
					fail = false
					return errors.New("create hook failed")
				}
				return nil
			}
		})
		s.Client().Post(t, "/email-otp/send-verification-otp", object{"email": testUser.Email, "type": "sign-in"}).Want(t, 500)
		if s.mails.Len() != 0 {
			t.Errorf("mails %+v", s.mails.All())
		}
	})
}
