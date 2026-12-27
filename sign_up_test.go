package betterauth_test

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

var signUpEmpty = betterauthtest.Options{DisableTestUser: true}

func signUpBody(email string, more ...map[string]any) map[string]any {
	body := map[string]any{"name": "Ada", "email": email, "password": "password123"}
	for _, m := range more {
		maps.Copy(body, m)
	}
	return body
}

type signUpReply struct {
	Token *string        `json:"token"`
	User  map[string]any `json:"user"`
}

func signUpUser(t *testing.T, srv *betterauthtest.Instance, email string) *betterauth.User {
	t.Helper()
	u, err := srv.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatalf("user %s: %v", email, err)
	}
	return u
}

func signUpNoUser(t *testing.T, srv *betterauthtest.Instance, email string) {
	t.Helper()
	if _, err := srv.Users.ByEmail(t.Context(), email); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("user %s: %v, want none", email, err)
	}
}

// signUpColumns are additional columns of all sorts.
var signUpColumns = []*db.Column{
	{Name: "newField", Kind: db.KindString, Nullable: true},
	{Name: "isAdmin", Kind: db.KindBool, ReadOnly: true, Default: func() any { return true }},
	{Name: "role", Kind: db.KindString, ReadOnly: true, Nullable: true},
	{Name: "note", Kind: db.KindString, Hidden: true, Nullable: true},
}

func TestSignUpEmail(t *testing.T) {
	t.Parallel()
	var mails betterauthtest.Recorder[betterauth.VerificationMail]
	srv := signUpEmpty.New(t, func(c *betterauth.Config) {
		c.User.Table.Extra = signUpColumns
		c.EmailVerification = betterauth.EmailVerificationConfig{Send: mails.Record, SendOnSignUp: betterauth.On}
	})

	t.Run("creates user, account and session", func(t *testing.T) {
		t.Parallel()
		browser := srv.Client()
		got := browser.Post(t, "/sign-up/email", signUpBody("Mixed.Case@Test.COM", map[string]any{
			"image": "https://example.com/a.png", "newField": "custom", "note": "internal",
		})).Want(t, http.StatusOK).Decode[signUpReply](t)
		if got.Token == nil || *got.Token == "" {
			t.Fatal("no token")
		}
		u := got.User
		if u["email"] != "mixed.case@test.com" || u["name"] != "Ada" || u["image"] != "https://example.com/a.png" || u["emailVerified"] != false ||
			u["newField"] != "custom" || u["isAdmin"] != true || u["role"] != nil {
			t.Errorf("user %v", u)
		}
		if _, ok := u["note"]; ok {
			t.Error("a hidden column is in the response")
		}
		stored := signUpUser(t, srv, "mixed.case@test.com")
		if stored.ID != u["id"] || stored.Extra["note"] != "internal" || stored.Extra["isAdmin"] != true {
			t.Errorf("stored %+v", stored)
		}
		account, err := srv.Accounts.Credential(t.Context(), stored.ID)
		if err != nil || account.ProviderID != "credential" || account.AccountID != stored.ID {
			t.Errorf("account %+v, %v", account, err)
		}
		if ok, err := srv.VerifyPassword(t.Context(), stored.ID, "password123"); !ok || err != nil {
			t.Errorf("password: %v, %v", ok, err)
		}
		if s, err := srv.Sessions.Get(t.Context(), *got.Token); err != nil || s.User.ID != stored.ID {
			t.Errorf("session %+v, %v", s, err)
		}
		if c, ok := srv.Client().SignIn(t, "MIXED.case@test.com", "password123").Cookie("better-auth.session_token"); !ok || c.MaxAge == 0 {
			t.Errorf("sign-in with another spelling: %+v", c)
		}
		i := slices.IndexFunc(mails.All(), func(m betterauth.VerificationMail) bool { return m.User.ID == stored.ID })
		if i < 0 {
			t.Fatal("no verification mail")
		}
		m := mails.All()[i]
		if want := srv.BaseURL + "/verify-email?token=" + m.Token + "&callbackURL=%2F"; m.Token == "" || m.URL != want {
			t.Errorf("link %s, want %s", m.URL, want)
		}
	})

	t.Run("empty name", func(t *testing.T) {
		t.Parallel()
		browser := srv.Client()
		browser.Post(t, "/sign-up/email", signUpBody("noname@test.com", map[string]any{"name": ""})).Want(t, http.StatusOK)
		if u := signUpUser(t, srv, "noname@test.com"); u.Name != "" {
			t.Errorf("name %q", u.Name)
		}
	})

	t.Run("client address and user agent", func(t *testing.T) {
		t.Parallel()
		header := http.Header{"X-Forwarded-For": {"127.0.0.1"}, "User-Agent": {"test-user-agent"}}
		res, err := srv.API.SignUpEmail.Call(t.Context(), betterauth.SignUpEmailInput{Name: "A", Email: "headers@test.com", Password: "password"}, betterauth.WithHeader(header))
		if err != nil {
			t.Fatal(err)
		}
		s, err := srv.Sessions.Get(t.Context(), *res.Token)
		if err != nil || s.Session.UserAgent == nil || *s.Session.UserAgent != "test-user-agent" || s.Session.IPAddress == nil || *s.Session.IPAddress != "127.0.0.1" {
			t.Errorf("session %+v, %v", s, err)
		}
	})

	t.Run("read-only column", func(t *testing.T) {
		t.Parallel()
		r := srv.Client().Post(t, "/sign-up/email", signUpBody("input-false@test.com", map[string]any{"role": "admin"})).WantError(t, http.StatusBadRequest, betterauth.ErrFieldNotAllowed)
		if r.Message() != "role is not allowed to be set" {
			t.Errorf("message %q", r.Message())
		}
		signUpNoUser(t, srv, "input-false@test.com")
	})

	t.Run("duplicate in another spelling", func(t *testing.T) {
		t.Parallel()
		srv.Client().SignUp(t, betterauthtest.Credentials{Name: "First", Email: "duplicate.test@example.com", Password: "password123"})
		srv.Client().Post(t, "/sign-up/email", signUpBody("DUPLICATE.TEST@example.com")).
			WantError(t, http.StatusUnprocessableEntity, betterauth.ErrUserAlreadyExistsUseAnotherEmail)
	})

	t.Run("of concurrent requests one wins", func(t *testing.T) {
		t.Parallel()
		var statuses [4]int
		var wg sync.WaitGroup
		for i := range statuses {
			wg.Go(func() { statuses[i] = srv.Client().Post(t, "/sign-up/email", signUpBody("race@test.com")).Status })
		}
		wg.Wait()
		slices.Sort(statuses[:])
		if statuses != [4]int{200, 422, 422, 422} {
			t.Errorf("statuses %v", statuses)
		}
	})

	t.Run("session ends with the browser", func(t *testing.T) {
		t.Parallel()
		browser := srv.Client()
		r := browser.Post(t, "/sign-up/email", signUpBody("temporary@test.com", map[string]any{"rememberMe": false})).Want(t, http.StatusOK)
		if c, ok := r.Cookie("better-auth.session_token"); !ok || c.MaxAge != 0 || !c.Expires.IsZero() {
			t.Errorf("cookie %+v", c)
		}
		if _, ok := r.Cookie("better-auth.dont_remember"); !ok {
			t.Error("the choice is not kept")
		}
		s, err := srv.Sessions.Get(t.Context(), *r.Decode[signUpReply](t).Token)
		if err != nil || time.Until(s.Session.ExpiresAt) > 24*time.Hour {
			t.Errorf("session %+v, %v", s, err)
		}
	})
}

func TestSignUpInput(t *testing.T) {
	t.Parallel()
	srv := signUpEmpty.New(t)
	for name, tt := range map[string]struct {
		body    any
		code    string
		message string
	}{
		"no body":            {nil, "VALIDATION_ERROR", "[body] Invalid input: expected object, received undefined; [body] Invalid input: expected record, received undefined"},
		"no password":        {map[string]any{"name": "a", "email": "a@test.com"}, "VALIDATION_ERROR", "[body.password] Invalid input: expected string, received undefined"},
		"empty password":     {signUpBody("a@test.com", map[string]any{"password": ""}), "VALIDATION_ERROR", "[body.password] Too small: expected string to have >=1 characters"},
		"bad address":        {signUpBody("not an address"), "VALIDATION_ERROR", "[body.email] Invalid email address"},
		"null image":         {signUpBody("a@test.com", map[string]any{"image": nil}), "VALIDATION_ERROR", "[body.image] Invalid input: expected string, received null"},
		"rememberMe as text": {signUpBody("a@test.com", map[string]any{"rememberMe": "false"}), "VALIDATION_ERROR", "[body.rememberMe] Invalid input: expected boolean, received string"},
		"short password":     {signUpBody("a@test.com", map[string]any{"password": "short"}), "PASSWORD_TOO_SHORT", "Password too short"},
		"long password":      {signUpBody("a@test.com", map[string]any{"password": strings.Repeat("x", 129)}), "PASSWORD_TOO_LONG", "Password too long"},
		// The length counts like JavaScript: this one has 8 UTF-16 units.
		"short in code points": {signUpBody("emoji@test.com", map[string]any{"password": "🔑🔑🔑🔑"}), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := srv.Client().Post(t, "/sign-up/email", tt.body)
			if tt.code == "" {
				r.Want(t, http.StatusOK)
			} else if r.Want(t, http.StatusBadRequest); r.Code() != tt.code || r.Message() != tt.message {
				t.Errorf("%s: %s", r.Code(), r.Message())
			}
		})
	}
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		_, err := srv.API.SignUpEmail.Call(t.Context(), betterauth.SignUpEmailInput{Name: "a", Email: "a@test.com"})
		if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Status != http.StatusBadRequest {
			t.Errorf("%v", err)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		for _, c := range []betterauth.EmailPasswordConfig{{}, {Enabled: true, DisableSignUp: true}} {
			srv := betterauthtest.New(t, func(cfg *betterauth.Config) { cfg.EmailPassword = c })
			if r := srv.Client().Post(t, "/sign-up/email", signUpBody("a@test.com")).Want(t, http.StatusBadRequest); r.Code() != "EMAIL_PASSWORD_SIGN_UP_DISABLED" {
				t.Errorf("%+v: %s", c, r.Body)
			}
		}
	})
}

func TestSignUpReadOnlyDefault(t *testing.T) {
	t.Parallel()
	approved := &db.Column{Name: "approved", Kind: db.KindBool, Nullable: true, ReadOnly: true, Default: func() any { return false }}
	var seen betterauthtest.Recorder[any]
	srv := signUpEmpty.New(t, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{approved}
		c.EmailPassword.RequireEmailVerification = true
		c.DatabaseHooks.User.BeforeCreate = func(ctx context.Context, u *betterauth.User) error {
			return seen.Record(ctx, u.Extra["approved"])
		}
	})
	sent := signUpBody("a@test.com", map[string]any{"approved": true})
	first := srv.Client().Post(t, "/sign-up/email", sent).Want(t, http.StatusOK).Decode[signUpReply](t).User
	if first["approved"] != false || !slices.Equal(seen.All(), []any{false}) {
		t.Errorf("user %v, hook saw %v", first, seen.All())
	}
	if u := signUpUser(t, srv, "a@test.com"); u.Extra["approved"] != false {
		t.Errorf("stored %v", u.Extra)
	}
	second := srv.Client().Post(t, "/sign-up/email", sent).Want(t, http.StatusOK).Decode[signUpReply](t).User
	if second["approved"] != false || second["id"] == first["id"] {
		t.Errorf("existing address: %v", second)
	}
}

func TestSignUpRollsBack(t *testing.T) {
	t.Parallel()
	broken := errors.New("broken")
	for name, tt := range map[string]struct {
		configure func(*betterauth.Config)
		status    int
	}{
		"session cannot be created": {func(c *betterauth.Config) {
			c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error { return broken }
		}, http.StatusInternalServerError},
		"session is vetoed": {func(c *betterauth.Config) {
			c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error { return betterauth.ErrCancelWrite }
		}, http.StatusBadRequest},
		"user is vetoed": {func(c *betterauth.Config) {
			c.DatabaseHooks.User.BeforeCreate = func(context.Context, *betterauth.User) error { return betterauth.ErrCancelWrite }
		}, http.StatusBadRequest},
		"user cannot be created": {func(c *betterauth.Config) {
			c.DatabaseHooks.User.BeforeCreate = func(context.Context, *betterauth.User) error { return broken }
		}, http.StatusUnprocessableEntity},
		"secondary storage is down": {func(c *betterauth.Config) {
			c.SecondaryStorage = signUpBrokenKV{db.NewMemoryKV(), new(atomic.Bool)}
		}, http.StatusInternalServerError},
		"secondary storage is down for a preserved session": {func(c *betterauth.Config) {
			c.SecondaryStorage = signUpBrokenKV{db.NewMemoryKV(), new(atomic.Bool)}
			c.Session.StoreInDatabase, c.Session.PreserveInDatabase = true, true
		}, http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mails betterauthtest.Recorder[betterauth.VerificationMail]
			srv := signUpEmpty.New(t, tt.configure, func(c *betterauth.Config) {
				c.EmailVerification = betterauth.EmailVerificationConfig{Send: mails.Record, SendOnSignUp: betterauth.On}
			})
			r := srv.Client().Post(t, "/sign-up/email", signUpBody("rollback@test.com")).Want(t, tt.status)
			if len(r.Cookies()) > 0 {
				t.Errorf("cookies %v", r.Cookies())
			}
			signUpNoUser(t, srv, "rollback@test.com")
			if n, err := srv.DB().Count[betterauth.Account](t.Context()); n != 0 || err != nil {
				t.Errorf("%d accounts, %v", n, err)
			}
			if mails.Len() != 0 {
				t.Error("a mail was sent")
			}
		})
	}
}

// signUpBrokenKV fails to write until the flag is set.
type signUpBrokenKV struct {
	*db.MemoryKV
	works *atomic.Bool
}

func (kv signUpBrokenKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if !kv.works.Load() {
		return errors.New("storage unavailable")
	}
	return kv.MemoryKV.Set(ctx, key, value, ttl)
}

func TestSignUpSessionCache(t *testing.T) {
	t.Parallel()
	t.Run("nothing is cached after a rollback", func(t *testing.T) {
		t.Parallel()
		var writes atomic.Int32
		srv := signUpEmpty.New(t, func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase = signUpCountingKV{db.NewMemoryKV(), &writes}, true
		})
		// The first request checks the schema, for which SQLite has no second
		// connection.
		srv.Client().Get(t, "/ok").Want(t, http.StatusOK)
		broken := errors.New("broken")
		err := srv.DB().InTx(t.Context(), func(ctx context.Context) error {
			if _, err := srv.API.SignUpEmail.Call(ctx, betterauth.SignUpEmailInput{Name: "a", Email: "a@test.com", Password: "password"}); err != nil {
				return err
			}
			return broken
		})
		if !errors.Is(err, broken) || writes.Load() != 0 {
			t.Errorf("%v, %d writes", err, writes.Load())
		}
		signUpNoUser(t, srv, "a@test.com")
	})
	t.Run("a hook revokes the session", func(t *testing.T) {
		t.Parallel()
		var srv *betterauthtest.Instance
		srv = signUpEmpty.New(t, func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase = db.NewMemoryKV(), true
			c.DatabaseHooks.Session.AfterCreate = func(ctx context.Context, s *betterauth.Session) error {
				return srv.Sessions.Delete(ctx, s.Token)
			}
		})
		token := srv.Client().Post(t, "/sign-up/email", signUpBody("a@test.com")).Want(t, http.StatusOK).Decode[signUpReply](t).Token
		if s, err := srv.Sessions.Get(t.Context(), *token); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("session %+v, %v", s, err)
		}
	})
	t.Run("the database has what the cache lacks", func(t *testing.T) {
		t.Parallel()
		kv := signUpBrokenKV{db.NewMemoryKV(), new(atomic.Bool)}
		srv := signUpEmpty.New(t, func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase = kv, true
		})
		got := srv.Client().Post(t, "/sign-up/email", signUpBody("a@test.com")).Want(t, http.StatusOK).Decode[signUpReply](t)
		kv.works.Store(true)
		sessions, err := srv.Sessions.ByUser(t.Context(), got.User["id"].(string))
		if err != nil || len(sessions) != 1 || sessions[0].Token != *got.Token {
			t.Errorf("sessions %+v, %v", sessions, err)
		}
	})
}

type signUpCountingKV struct {
	*db.MemoryKV
	writes *atomic.Int32
}

func (kv signUpCountingKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	kv.writes.Add(1)
	return kv.MemoryKV.Set(ctx, key, value, ttl)
}

func TestSignUpValidate(t *testing.T) {
	t.Parallel()
	var asked betterauthtest.Recorder[string]
	validate := func(ctx context.Context, src betterauth.Provisioning) error {
		u := src.User
		_ = asked.Record(ctx, string(src.Action)+" "+string(src.Method)+" "+u.Email)
		if db.InTransaction(ctx) {
			t.Error("the function keeps a transaction open")
		}
		if strings.HasSuffix(u.Email, "@blocked.com") {
			return &betterauth.Rejection{Reason: "email_not_allowed", Description: "Only company emails are allowed"}
		}
		return nil
	}
	srv := signUpEmpty.New(t, func(c *betterauth.Config) { c.User.Validate = validate })
	srv.Client().Post(t, "/sign-up/email", signUpBody("allowed@test.com")).Want(t, http.StatusOK)
	if got := asked.All(); !slices.Equal(got, []string{"create-user email-password allowed@test.com"}) {
		t.Errorf("asked %q", got)
	}
	r := srv.Client().Post(t, "/sign-up/email", signUpBody("new@blocked.com")).Want(t, http.StatusForbidden)
	if r.Code() != "email_not_allowed" || r.Message() != "Only company emails are allowed" {
		t.Errorf("refused with %s", r.Body)
	}
	signUpNoUser(t, srv, "new@blocked.com")

	concealing := signUpEmpty.New(t, func(c *betterauth.Config) {
		c.User.Validate, c.EmailPassword.DisableAutoSignIn = validate, true
	})
	got := concealing.Client().Post(t, "/sign-up/email", signUpBody("ghost@blocked.com")).Want(t, http.StatusOK).Decode[signUpReply](t)
	if got.Token != nil || got.User["email"] != "ghost@blocked.com" {
		t.Errorf("reply %+v", got)
	}
	signUpNoUser(t, concealing, "ghost@blocked.com")
}

// A sign-up that does not sign in must not tell whether the address is known.
func TestSignUpConcealsUsers(t *testing.T) {
	t.Parallel()
	columns := []*db.Column{
		{Name: "displayName", Kind: db.KindString, Nullable: true},
		{Name: "isAdmin", Kind: db.KindBool, ReadOnly: true, Default: func() any { return false }},
		{Name: "role", Kind: db.KindString, ReadOnly: true, Nullable: true},
		{Name: "secret", Kind: db.KindString, Hidden: true, Nullable: true},
	}
	for name, change := range map[string]func(*betterauth.EmailPasswordConfig){
		"verification required": func(c *betterauth.EmailPasswordConfig) { c.RequireEmailVerification = true },
		"no sign-in":            func(c *betterauth.EmailPasswordConfig) { c.DisableAutoSignIn = true },
		"both":                  func(c *betterauth.EmailPasswordConfig) { c.RequireEmailVerification, c.DisableAutoSignIn = true, true },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var known betterauthtest.Recorder[*betterauth.User]
			srv := signUpEmpty.New(t, func(c *betterauth.Config) {
				c.User.Table.Extra = columns
				c.EmailPassword.OnExistingUserSignUp = known.Record
				// What the admin plugin does to real users.
				c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error {
					u.Extra["role"] = "user"
					return nil
				}
				c.EmailPassword.SyntheticUser = func(_ context.Context, u betterauth.User) (betterauth.User, error) {
					u.Extra["role"] = "user"
					return u, nil
				}
				change(&c.EmailPassword)
			})
			first := srv.Client().Post(t, "/sign-up/email", signUpBody("a@test.com", map[string]any{"name": "First", "displayName": "One"})).Want(t, http.StatusOK)
			if known.Len() != 0 {
				t.Error("a new user was reported as existing")
			}
			second := srv.Client().Post(t, "/sign-up/email", signUpBody("A@test.com", map[string]any{"name": "Second", "displayName": "Two"})).Want(t, http.StatusOK)
			if known.Len() != 1 || known.Last(t).Email != "a@test.com" || known.Last(t).Name != "First" {
				t.Errorf("reported %+v", known.All())
			}
			a, b := first.Decode[signUpReply](t), second.Decode[signUpReply](t)
			if a.Token != nil || b.Token != nil || len(first.Cookies())+len(second.Cookies()) != 0 {
				t.Error("signed in")
			}
			members := regexp.MustCompile(`"\w+":`)
			if x, y := members.FindAllString(string(first.Body), -1), members.FindAllString(string(second.Body), -1); !slices.Equal(x, y) {
				t.Errorf("members %v and %v", x, y)
			}
			if b.User["name"] != "Second" || b.User["displayName"] != "Two" || b.User["email"] != "a@test.com" || b.User["emailVerified"] != false {
				t.Errorf("reply %v", b.User)
			}
			for _, same := range []string{"image", "isAdmin", "role"} {
				if v, ok := b.User[same]; !ok || v != a.User[same] {
					t.Errorf("%s: %v and %v", same, a.User[same], b.User[same])
				}
			}
			if x, y := a.User["id"].(string), b.User["id"].(string); x == y || len(x) != len(y) {
				t.Errorf("ids %q and %q", x, y)
			}
			if u := signUpUser(t, srv, "a@test.com"); u.Name != "First" {
				t.Errorf("the user has changed: %+v", u)
			}
		})
	}
	t.Run("not with automatic sign-in", func(t *testing.T) {
		t.Parallel()
		var known betterauthtest.Recorder[*betterauth.User]
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.EmailPassword.OnExistingUserSignUp = known.Record })
		srv.Client().Post(t, "/sign-up/email", signUpBody(betterauthtest.TestUser().Email)).
			WantError(t, http.StatusUnprocessableEntity, betterauth.ErrUserAlreadyExistsUseAnotherEmail)
		if known.Len() != 0 {
			t.Error("the callback ran")
		}
	})
	t.Run("hashes as often", func(t *testing.T) {
		t.Parallel()
		h := &passwordCounter{}
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.EmailPassword.Hasher, c.EmailPassword.DisableAutoSignIn = h, true
		})
		for _, email := range []string{betterauthtest.TestUser().Email, "new@test.com"} {
			before := h.hashed.Load()
			srv.Client().Post(t, "/sign-up/email", signUpBody(email)).Want(t, http.StatusOK)
			if n := h.hashed.Load() - before; n != 1 {
				t.Errorf("%s: %d hashes", email, n)
			}
		}
	})
}

// passwordCounter counts the work of the test hasher.
type passwordCounter struct {
	betterauthtest.Hasher
	hashed, verified atomic.Int32
}

func (h *passwordCounter) Hash(ctx context.Context, password string) (string, error) {
	h.hashed.Add(1)
	return h.Hasher.Hash(ctx, password)
}

func (h *passwordCounter) Verify(ctx context.Context, hash, password string) (bool, error) {
	h.verified.Add(1)
	want, err := h.Hasher.Hash(ctx, password)
	return hash == want, err
}

func (h *passwordCounter) work() int32 { return h.hashed.Load() + h.verified.Load() }

// signUpOrigins are the ways a browser sends a form or a script to sign-up and
// sign-in.
var signUpOrigins = map[string]struct {
	header map[string]string
	status int
	want   *betterauth.Error
}{
	"form on another site": {
		map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Origin": "https://evil.com"},
		http.StatusForbidden, betterauth.ErrCrossSiteNavigationLoginBlocked,
	},
	"form on the same origin": {map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, http.StatusOK, nil},
	"form on the same site":   {map[string]string{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, http.StatusOK, nil},
	"script":                  {map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}, http.StatusOK, nil},
	"cookies and a trusted origin": {
		map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Cookie": "some_cookie=value"}, http.StatusOK, nil,
	},
	"cookies and another origin": {
		map[string]string{"Origin": "https://evil.com", "Cookie": "some_cookie=value"}, http.StatusForbidden, betterauth.ErrInvalidOrigin,
	},
}

func signUpHeaders(header map[string]string) (opts []betterauthtest.RequestOption) {
	for name, value := range header {
		opts = append(opts, betterauthtest.WithHeader(name, value))
	}
	return opts
}

func TestSignUpOrigins(t *testing.T) {
	t.Parallel()
	srv := signUpEmpty.New(t)
	for name, tt := range signUpOrigins {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			email := strings.ReplaceAll(name, " ", "-") + "@test.com"
			for kind, body := range map[string]any{
				"json": signUpBody("json-" + email),
				"form": url.Values{"name": {"Form User"}, "email": {"form-" + email}, "password": {"password123"}},
			} {
				r := srv.Client().Post(t, "/sign-up/email", body, signUpHeaders(tt.header)...)
				if tt.want != nil {
					r.WantError(t, tt.status, tt.want)
					signUpNoUser(t, srv, kind+"-"+email)
					continue
				}
				if got := r.Want(t, tt.status).Decode[signUpReply](t); got.Token == nil || got.User["email"] != kind+"-"+email {
					t.Errorf("%s: %s", kind, r.Body)
				}
			}
		})
	}
}

func TestSignUpSendsVerification(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		config   betterauth.EmailVerificationConfig
		required bool
		want     int
	}{
		"by default if required": {betterauth.EmailVerificationConfig{}, true, 1},
		"by default":             {betterauth.EmailVerificationConfig{}, false, 0},
		"turned off":             {betterauth.EmailVerificationConfig{SendOnSignUp: betterauth.Off}, true, 0},
		"turned on":              {betterauth.EmailVerificationConfig{SendOnSignUp: betterauth.On}, false, 1},
		"turned on and required": {betterauth.EmailVerificationConfig{SendOnSignUp: betterauth.On}, true, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var mails betterauthtest.Recorder[betterauth.VerificationMail]
			srv := signUpEmpty.New(t, func(c *betterauth.Config) {
				c.EmailVerification, c.EmailPassword.RequireEmailVerification = tt.config, tt.required
				c.EmailVerification.Send = mails.Record
			})
			srv.Client().Post(t, "/sign-up/email", signUpBody("a@test.com", map[string]any{"callbackURL": "/welcome?a=1&b=2"})).Want(t, http.StatusOK)
			if mails.Len() != tt.want {
				t.Fatalf("%d mails, want %d", mails.Len(), tt.want)
			}
			if tt.want > 0 && !strings.HasSuffix(mails.Last(t).URL, "&callbackURL=%2Fwelcome%3Fa%3D1%26b%3D2") {
				t.Errorf("link %s", mails.Last(t).URL)
			}
		})
	}
}

// conflicting is a database whose transactions fail at the commit, as many times as
// it says. A conflict lets the work run again.
type conflicting struct {
	db.Opener
	times int
}

type conflictingDriver struct {
	db.Driver
	left *int
}

type conflictingTx struct {
	db.Tx
	left *int
}

func (c *conflicting) Open(ctx context.Context, o db.OpenOptions) (db.Driver, error) {
	d, err := c.Opener.Open(ctx, o)
	return conflictingDriver{d, &c.times}, err
}

func (d conflictingDriver) Begin(ctx context.Context) (db.Tx, error) {
	tx, err := d.Driver.Begin(ctx)
	return conflictingTx{tx, d.left}, err
}

func (tx conflictingTx) Commit(ctx context.Context) error {
	if *tx.left > 0 {
		*tx.left--
		return errors.Join(db.ErrTxConflict, tx.Rollback(ctx))
	}
	return tx.Tx.Commit(ctx)
}

// A transaction that runs again mails once, and one that fails does not mail.
func TestSignUpTransactionRepeated(t *testing.T) {
	t.Parallel()
	const always = 1000
	for name, tt := range map[string]struct{ conflicts, status, mails int }{
		"never": {0, 200, 1}, "twice": {2, 200, 1}, "always": {always, 500, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				mails := betterauthtest.Recorder[betterauth.VerificationMail]{}
				database := &conflicting{Opener: memory.New()}
				srv := signUpEmpty.New(t, func(c *betterauth.Config) {
					c.Database = database
					c.EmailVerification.SendOnSignUp, c.EmailVerification.Send = betterauth.On, mails.Record
				})
				database.times = tt.conflicts
				srv.Client().Post(t, "/sign-up/email", signUpBody("a@test.com")).Want(t, tt.status)
				users, err := srv.DB().Count[betterauth.User](t.Context())
				if err != nil || users != tt.mails || mails.Len() != tt.mails {
					t.Errorf("%d users and %d mails, %v", users, mails.Len(), err)
				}
			})
		})
	}
}

// The token of the mail lives from when it is sent, however long the hooks before it
// take.
func TestSignUpSlowHook(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		mails := betterauthtest.Recorder[betterauth.VerificationMail]{}
		srv := signUpEmpty.New(t, func(c *betterauth.Config) {
			c.EmailVerification.SendOnSignUp, c.EmailVerification.Send = betterauth.On, mails.Record
			c.DatabaseHooks.User.AfterCreate = func(context.Context, *betterauth.User) error { time.Sleep(2 * time.Hour); return nil }
		})
		srv.Client().Post(t, "/sign-up/email", signUpBody("a@test.com")).Want(t, 200)
		if _, err := srv.API.VerifyEmail.Call(t.Context(), betterauth.VerifyEmailInput{Token: mails.Last(t).Token}); err != nil {
			t.Error(err)
		}
	})
}

// Callbacks run once the user is stored, and their failure does not undo it.
func TestSignUpCallbacksAfterCommit(t *testing.T) {
	t.Parallel()
	for _, background := range []bool{false, true} {
		t.Run(cmp.Or(map[bool]string{true: "in the background"}[background], "at once"), func(t *testing.T) {
			t.Parallel()
			done := make(chan error, 2)
			var srv *betterauthtest.Instance
			stored := func(ctx context.Context, email string) error {
				if db.InTransaction(ctx) {
					return errors.New("runs inside the transaction")
				}
				u, err := srv.Users.ByEmail(ctx, email)
				if err != nil {
					return err
				}
				return srv.Verifications.Create(ctx, &betterauth.Verification{Identifier: "note-" + u.ID, Value: "x", ExpiresAt: time.Now().Add(time.Minute)})
			}
			srv = signUpEmpty.New(t, func(c *betterauth.Config) {
				c.Advanced.RunInBackground = background
				c.EmailPassword.RequireEmailVerification = true
				c.EmailVerification.Send = func(ctx context.Context, m betterauth.VerificationMail) error {
					done <- stored(ctx, m.User.Email)
					return errors.New("mailer down")
				}
				c.EmailPassword.OnExistingUserSignUp = func(ctx context.Context, u *betterauth.User) error {
					done <- stored(ctx, u.Email)
					return errors.New("mailer down")
				}
			})
			for range 2 {
				srv.Client().Post(t, "/sign-up/email", signUpBody("a@test.com")).Want(t, http.StatusOK)
				if err := <-done; err != nil {
					t.Error(err)
				}
			}
			u := signUpUser(t, srv, "a@test.com")
			if _, err := srv.Verifications.Get(t.Context(), "note-"+u.ID); err != nil {
				t.Errorf("what the callback stored: %v", err)
			}
		})
	}
}
