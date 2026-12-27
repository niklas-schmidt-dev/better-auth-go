package betterauth_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func usersError(t *testing.T, err error, status int, code string) {
	t.Helper()
	e, ok := errors.AsType[*betterauth.Error](err)
	if !ok || e.Status != status || e.Code != code {
		t.Errorf("error %#v, want %d %s", err, status, code)
	}
}

func TestUsersCreate(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	ctx := t.Context()
	idLength := 32
	if srv.DB().Driver().Name() == "mongodb" {
		idLength = 24
	}
	u := &betterauth.User{Name: "Ada", Email: "Ada@Example.COM"}
	if err := srv.Users.Create(ctx, u, sessionTestSource); err != nil {
		t.Fatal(err)
	}
	if u.Email != "ada@example.com" || len(u.ID) != idLength || u.EmailVerified || u.CreatedAt.IsZero() || u.UpdatedAt.IsZero() {
		t.Errorf("user %+v", u)
	}
	for _, email := range []string{"ada@example.com", "ADA@example.com"} {
		if got, err := srv.Users.ByEmail(ctx, email); err != nil || got.ID != u.ID {
			t.Errorf("%s: %+v, %v", email, got, err)
		}
	}
	if got, err := srv.Users.Get(ctx, u.ID); err != nil || !got.CreatedAt.Equal(u.CreatedAt) {
		t.Errorf("by id: %+v, %v", got, err)
	}
	if err := srv.Users.Create(ctx, &betterauth.User{Name: "Eve", Email: "ada@example.com"}, sessionTestSource); !errors.Is(err, db.ErrUnique) {
		t.Errorf("same address: %v", err)
	}
	for _, id := range []string{"", "unknown"} {
		if _, err := srv.Users.Get(ctx, id); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("id %q: %v", id, err)
		}
	}
	if _, err := srv.Users.ByEmail(ctx, "nobody@example.com"); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("unknown address: %v", err)
	}
}

// wrappedDatabase wraps the driver of another database.
type wrappedDatabase struct {
	db.Opener
	wrap func(db.Driver) db.Driver
}

func (o wrappedDatabase) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	if err != nil {
		return nil, err
	}
	return o.wrap(d), nil
}

// foldingDriver matches addresses that only look alike, like a collation that
// ignores accents.
type foldingDriver struct{ db.Driver }

func (d foldingDriver) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	if len(q.Where) == 1 && q.Where[0].Column != nil && q.Where[0].Column.Name == "email" {
		c := *q
		c.Where = []db.Cond{q.Where[0]}
		c.Where[0].Value = strings.NewReplacer("é", "e", "e\u0301", "e").Replace(q.Where[0].Value.(string))
		q = &c
	}
	return d.Driver.Select(ctx, q)
}

func TestUsersByEmailLookalikes(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	auth, err := betterauth.New(t.Context(), betterauth.Config{
		BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret,
		Database: wrappedDatabase{srv.Config().Database, func(d db.Driver) db.Driver { return foldingDriver{d} }},
	})
	if err != nil {
		t.Fatal(err)
	}
	victim := sessionUser(t, srv, "rene@test.com")
	if got, err := auth.Users.ByEmail(t.Context(), "rene@test.com"); err != nil || got.ID != victim.ID {
		t.Errorf("own address: %v, %v", got, err)
	}
	for _, email := range []string{"rené@test.com", "rene\u0301@test.com"} {
		if got, err := auth.Users.ByEmail(t.Context(), email); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("%s returned %+v, %v", email, got, err)
		}
		if got, _, err := auth.Users.ByEmailWithAccounts(t.Context(), email); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("%s with accounts returned %+v, %v", email, got, err)
		}
	}
}

func TestUsersCreateWithAccount(t *testing.T) {
	t.Parallel()
	ids := []string{}
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Advanced.IDs = db.CustomIDs(func(table string) string {
			ids = append(ids, table)
			return table + "-" + time.Now().Format("150405.000000000")
		})
		c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error {
			switch u.Name {
			case "veto":
				return betterauth.ErrCancelWrite
			case "own id":
				u.ID = "chosen-by-hook"
			}
			return nil
		}
		c.DatabaseHooks.Account.BeforeCreate = func(_ context.Context, a *betterauth.Account) error {
			if a.AccountID == "veto" {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
	})
	ctx := t.Context()
	create := func(name, email, account string) (*betterauth.User, *betterauth.Account, error) {
		u := &betterauth.User{Name: name, Email: email}
		acc := &betterauth.Account{ProviderID: "google", AccountID: account}
		return u, acc, srv.Users.CreateWithAccount(ctx, u, acc, sessionTestSource)
	}
	t.Run("stored together", func(t *testing.T) {
		u, acc, err := create("ok", "Together@test.com", "1")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(u.ID, "user-") || !strings.HasPrefix(acc.ID, "account-") || acc.UserID != u.ID || !slices.Contains(ids, "user") {
			t.Errorf("user %+v, account %+v", u, acc)
		}
		got, accounts, err := srv.Users.ByEmailWithAccounts(ctx, "together@test.com")
		if err != nil || got.ID != u.ID || len(accounts) != 1 || accounts[0].ID != acc.ID {
			t.Errorf("got %+v, %+v, %v", got, accounts, err)
		}
	})
	t.Run("id from a hook", func(t *testing.T) {
		if u, acc, err := create("own id", "own@test.com", "2"); err != nil || u.ID != "chosen-by-hook" || acc.UserID != u.ID {
			t.Errorf("user %+v, account %+v, %v", u, acc, err)
		}
	})
	for name, tc := range map[string][3]string{"user vetoed": {"veto", "a@test.com", "3"}, "account vetoed": {"ok", "b@test.com", "veto"}} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := create(tc[0], tc[1], tc[2]); !errors.Is(err, betterauth.ErrCancelWrite) {
				t.Errorf("error %v", err)
			}
			if _, err := srv.Users.ByEmail(ctx, tc[1]); !errors.Is(err, db.ErrNotFound) {
				t.Errorf("the user is stored: %v", err)
			}
			if _, err := srv.Accounts.ByKey(ctx, betterauth.AccountKey{ProviderID: "google", AccountID: tc[2]}); !errors.Is(err, db.ErrNotFound) {
				t.Errorf("the account is stored: %v", err)
			}
		})
	}
}

func TestUsersValidate(t *testing.T) {
	t.Parallel()
	var seen betterauthtest.Recorder[betterauth.ProvisioningSource]
	var hookSource atomic.Pointer[betterauth.ProvisioningSource]
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.DatabaseHooks.User.BeforeCreate = func(ctx context.Context, _ *betterauth.User) error {
			src, _ := betterauth.SourceFrom(ctx)
			hookSource.Store(&src)
			return nil
		}
		c.User.Validate = func(ctx context.Context, src betterauth.Provisioning) error {
			u := src.User
			switch u.Name {
			case "rejected":
				return &betterauth.Rejection{Reason: "not_invited", Description: "Ask for an invitation"}
			case "no description":
				return &betterauth.Rejection{Reason: "not_invited"}
			case "failing":
				return errors.New("directory at 10.0.0.1 is down")
			}
			return seen.Record(ctx, src.ProvisioningSource)
		}
	})
	ctx := t.Context()
	create := func(name string, src betterauth.ProvisioningSource) error {
		return srv.Users.Create(ctx, &betterauth.User{Name: name, Email: strings.ReplaceAll(name, " ", "-") + "@test.com"}, src)
	}
	// Validation also guards calls that belong to no request.
	for _, tc := range []struct {
		name, code, message string
		src                 betterauth.ProvisioningSource
	}{
		{"rejected", "not_invited", "Ask for an invitation", sessionTestSource},
		{"no description", "not_invited", "not_invited", sessionTestSource},
		{"failing", "validation_failed", "User validation failed", sessionTestSource},
		{"no source", "validation_source_missing", "User validation source is required", betterauth.ProvisioningSource{}},
		{"oauth", "validation_source_missing", "OAuth user validation source requires oauth.providerId", betterauth.ProvisioningSource{Method: "oauth"}},
		{"oidc", "validation_source_missing", "SSO user validation source requires sso.providerId", betterauth.ProvisioningSource{Method: "sso-oidc"}},
		{"saml", "validation_source_missing", "SSO user validation source requires sso.providerId", betterauth.ProvisioningSource{Method: "sso-saml"}},
	} {
		err := create(tc.name, tc.src)
		usersError(t, err, http.StatusForbidden, tc.code)
		if e, ok := errors.AsType[*betterauth.Error](err); ok && e.Message != tc.message {
			t.Errorf("%s: message %q", tc.name, e.Message)
		}
		if _, err := srv.Users.ByEmail(ctx, strings.ReplaceAll(tc.name, " ", "-")+"@test.com"); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("%s: the user was stored", tc.name)
		}
	}
	if err := create("accepted", betterauth.ProvisioningSource{Method: "oauth", ProviderID: "google", Action: betterauth.ActionSignIn}); err != nil {
		t.Fatal(err)
	}
	if src := seen.Last(t); src.Action != betterauth.ActionCreateUser || src.ProviderID != "google" {
		t.Errorf("source %+v", src)
	}

	// An approved user is not checked again, but its source approves nobody else.
	n := seen.Len()
	u := &betterauth.User{Name: "approved", Email: "Approved@test.com"}
	src, err := srv.Users.Approve(ctx, u, sessionTestSource)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Users.Create(ctx, u, src); err != nil || u.Email != "approved@test.com" || seen.Len() != n+1 {
		t.Errorf("%+v, %v, asked %d times", u, err, seen.Len()-n)
	}
	if inHook := hookSource.Load(); inHook == nil || inHook.Method != sessionTestSource.Method {
		t.Errorf("the hook has seen %+v", inHook)
	} else if err := create("rejected", *inHook); err == nil {
		t.Error("the source of a hook skips the validation")
	}
	if _, err := srv.Users.Approve(ctx, &betterauth.User{Name: "rejected", Email: "rejected@test.com"}, sessionTestSource); err == nil {
		t.Error("approved")
	}
}

func TestUsersUpdate(t *testing.T) {
	t.Parallel()
	var after betterauthtest.Recorder[*betterauth.User]
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.DatabaseHooks.User.AfterUpdate = after.Record })
	ctx := t.Context()
	u := sessionUser(t, srv, "update@test.com")
	set := db.Patch{"email": "New@Test.com"}
	got, err := srv.Users.Update(ctx, u.ID, set)
	if err != nil || got.Email != "new@test.com" || got.UpdatedAt.Before(u.UpdatedAt) || set["email"] != "New@Test.com" {
		t.Errorf("user %+v, patch %v, %v", got, set, err)
	}
	after.Reset()
	for name, update := range map[string]func() (*betterauth.User, error){
		"unknown": func() (*betterauth.User, error) { return srv.Users.Update(ctx, "unknown", db.Patch{"name": "x"}) },
		"guard": func() (*betterauth.User, error) {
			return srv.Users.Update(ctx, u.ID, db.Patch{"emailVerified": true}, db.Eq("email", "update@test.com"))
		},
	} {
		if got, err := update(); got != nil || !errors.Is(err, db.ErrNotFound) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if after.Len() != 0 {
		t.Error("after hooks ran although nothing changed")
	}
	if got, err := srv.Users.Update(ctx, u.ID, db.Patch{"emailVerified": true}, db.Eq("email", "new@test.com")); err != nil || !got.EmailVerified {
		t.Errorf("matching guard: %+v, %v", got, err)
	}
}

func TestUsersDelete(t *testing.T) {
	t.Parallel()
	t.Run("everything goes", func(t *testing.T) {
		t.Parallel()
		forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
			srv, kv := store.server(t)
			ctx := t.Context()
			u := sessionUser(t, srv, "bye@test.com")
			s := newSession(t, srv, u.ID)
			if err := srv.Accounts.Create(ctx, &betterauth.Account{UserID: u.ID, ProviderID: "google", AccountID: "1"}); err != nil {
				t.Fatal(err)
			}
			if err := srv.Users.Delete(ctx, u.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := srv.Users.Get(ctx, u.ID); !errors.Is(err, db.ErrNotFound) {
				t.Errorf("user: %v", err)
			}
			if accounts, err := srv.Accounts.ByUser(ctx, u.ID); err != nil || len(accounts) != 0 {
				t.Errorf("accounts %v, %v", accounts, err)
			}
			if !sessionGone(t, srv, s.Token) {
				t.Error("session")
			}
			if store.stored {
				if n, err := srv.DB().Count[betterauth.Session](ctx, db.Eq("userId", u.ID)); err != nil || n != 0 {
					t.Errorf("%d session rows, %v", n, err)
				}
			}
			if kv != nil && (kv.has(s.Token) || kv.has("active-sessions-"+u.ID)) {
				t.Error("secondary storage is not clean")
			}
			if err := srv.Users.Delete(ctx, u.ID); err != nil {
				t.Errorf("again: %v", err)
			}
		})
	})
	t.Run("veto", func(t *testing.T) {
		t.Parallel()
		forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
			srv, _ := store.server(t, func(c *betterauth.Config) {
				c.DatabaseHooks.User.BeforeDelete = func(context.Context, *betterauth.User) error { return betterauth.ErrCancelWrite }
			})
			u := sessionUser(t, srv, "stay@test.com")
			s := newSession(t, srv, u.ID)
			if err := srv.Users.Delete(t.Context(), u.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := srv.Users.Get(t.Context(), u.ID); err != nil || sessionGone(t, srv, s.Token) {
				t.Errorf("user: %v, session gone: %v", err, sessionGone(t, srv, s.Token))
			}
		})
	})
	t.Run("skipped by the database", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		u := sessionUser(t, srv, "policy@test.com")
		s := newSession(t, srv, u.ID)
		auth, err := betterauth.New(t.Context(), betterauth.Config{
			BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret,
			Database: wrappedDatabase{srv.Config().Database, func(d db.Driver) db.Driver { return undeletable{d} }},
		})
		if err != nil {
			t.Fatal(err)
		}
		usersError(t, auth.Users.Delete(t.Context(), u.ID), http.StatusBadRequest, "FAILED_TO_DELETE_USER")
		if sessionGone(t, srv, s.Token) {
			t.Error("the session is gone although the user is not")
		}
	})
	t.Run("session created in between", func(t *testing.T) {
		t.Parallel()
		forSessionStores(t, nil, func(t *testing.T, store sessionStore) {
			var srv *betterauthtest.Instance
			var late *betterauth.Session
			srv, _ = store.server(t, func(c *betterauth.Config) {
				c.DatabaseHooks.Account.BeforeDelete = func(ctx context.Context, a *betterauth.Account) (err error) {
					late, err = srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: a.UserID})
					return err
				}
			})
			ctx := t.Context()
			u := sessionUser(t, srv, "between@test.com")
			if err := srv.Accounts.Create(ctx, &betterauth.Account{UserID: u.ID, ProviderID: "google", AccountID: "1"}); err != nil {
				t.Fatal(err)
			}
			if err := srv.Users.Delete(ctx, u.ID); err != nil {
				t.Fatal(err)
			}
			if !sessionGone(t, srv, late.Token) {
				t.Error("the late session is valid")
			}
		})
	})
	t.Run("after hooks run when the storage fails", func(t *testing.T) {
		t.Parallel()
		var deleted betterauthtest.Recorder[*betterauth.User]
		srv, kv := sessionStore{kv: true}.server(t, func(c *betterauth.Config) { c.DatabaseHooks.User.AfterDelete = deleted.Record })
		u := sessionUser(t, srv, "evict@test.com")
		newSession(t, srv, u.ID)
		down := errors.New("read-only replica")
		kv.failWhen(func(op, _ string) error {
			if op == "set" || op == "delete" {
				return down
			}
			return nil
		})
		if err := srv.Users.Delete(t.Context(), u.ID); !errors.Is(err, down) {
			t.Errorf("error %v", err)
		}
		if deleted.Len() != 1 || deleted.Last(t).ID != u.ID {
			t.Errorf("after hook ran %d times", deleted.Len())
		}
	})
}

// undeletable keeps users, like a row-level policy.
type undeletable struct{ db.Driver }

func (d undeletable) Begin(ctx context.Context) (db.Tx, error) {
	tx, err := d.Driver.Begin(ctx)
	return undeletableTx{tx}, err
}

type undeletableTx struct{ db.Tx }

func (d undeletableTx) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	if q.Table.Key == "user" {
		return nil, 0, nil
	}
	return d.Tx.Delete(ctx, q)
}

func TestUsersClaimEmail(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *betterauth.User, *betterauth.Session) {
		srv := betterauthtest.New(t, configure...)
		u := sessionUser(t, srv, "claim@test.com")
		hash := "attacker"
		if err := srv.Accounts.Create(t.Context(), &betterauth.Account{UserID: u.ID, ProviderID: "credential", AccountID: u.ID, Password: &hash}); err != nil {
			t.Fatal(err)
		}
		return srv, u, newSession(t, srv, u.ID)
	}
	t.Run("removes what came before", func(t *testing.T) {
		t.Parallel()
		srv, u, s := setup(t)
		got, err := srv.Users.ClaimEmail(t.Context(), u)
		if err != nil || !got.EmailVerified {
			t.Fatalf("user %+v, %v", got, err)
		}
		if accounts, _ := srv.Accounts.ByUser(t.Context(), u.ID); len(accounts) != 0 || !sessionGone(t, srv, s.Token) {
			t.Errorf("accounts %v, session gone %v", accounts, sessionGone(t, srv, s.Token))
		}
		if n, err := srv.DB().Count[betterauth.Verification](t.Context()); err != nil || n != 0 {
			t.Errorf("%d locks are left, %v", n, err)
		}
	})
	t.Run("keeps a verified user", func(t *testing.T) {
		t.Parallel()
		srv, u, s := setup(t)
		if _, err := srv.Users.Update(t.Context(), u.ID, db.Patch{"emailVerified": true}); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.Users.ClaimEmail(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		if accounts, _ := srv.Accounts.ByUser(t.Context(), u.ID); len(accounts) != 1 || sessionGone(t, srv, s.Token) {
			t.Error("a verified user lost access")
		}
	})
	t.Run("waits for a concurrent claim", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv, u, s := setup(t)
			lock := betterauth.Reservation{Identifier: "revoke-unproven-account-access:" + u.ID, Value: u.ID, ExpiresAt: time.Now().Add(time.Minute)}
			if ok, err := srv.Verifications.Reserve(t.Context(), lock); !ok || err != nil {
				t.Fatal(ok, err)
			}
			start := time.Now()
			got, err := srv.Users.ClaimEmail(t.Context(), u)
			if err != nil || got.EmailVerified || sessionGone(t, srv, s.Token) {
				t.Errorf("the loser did the work: %+v, %v", got, err)
			}
			if d := time.Since(start); d != 2*time.Second {
				t.Errorf("waited %v", d)
			}
		})
	})
	t.Run("secondary storage only", func(t *testing.T) {
		t.Parallel()
		srv, u, s := setup(t, func(c *betterauth.Config) { c.SecondaryStorage = newSessionKV() })
		for range 2 {
			if got, err := srv.Users.ClaimEmail(t.Context(), u); err != nil || !got.EmailVerified || !sessionGone(t, srv, s.Token) {
				t.Errorf("user %+v, %v", got, err)
			}
		}
	})
}

func TestAccounts(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	ctx := t.Context()
	u := sessionUser(t, srv, "accounts@test.com")
	google := &betterauth.Account{UserID: u.ID, ProviderID: "google", AccountID: "1"}
	first := "hash-1"
	password := &betterauth.Account{UserID: u.ID, ProviderID: betterauth.CredentialProvider, AccountID: u.ID, Password: &first}
	for _, acc := range []*betterauth.Account{google, password} {
		if err := srv.Accounts.Create(ctx, acc); err != nil {
			t.Fatal(err)
		}
	}
	key := betterauth.AccountKey{ProviderID: "google", AccountID: "1"}
	acc, owner, err := srv.Accounts.Owner(ctx, key)
	if err != nil || acc.ID != google.ID || owner.ID != u.ID {
		t.Errorf("owner %+v of %+v, %v", owner, acc, err)
	}
	for _, unknown := range []betterauth.AccountKey{{ProviderID: "google", AccountID: "2"}, {ProviderID: "github", AccountID: "1"}} {
		if _, _, err := srv.Accounts.Owner(ctx, unknown); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("%v: %v", unknown, err)
		}
	}

	if _, err := srv.Users.Update(ctx, u.ID, db.Patch{"email": "renamed@test.com"}); err != nil {
		t.Fatal(err)
	}
	if got, err := srv.Accounts.Credential(ctx, u.ID); err != nil || got.ID != password.ID {
		t.Errorf("password account %+v, %v", got, err)
	}
	if err := srv.Accounts.SetPassword(ctx, u.ID, "hash-2"); err != nil {
		t.Fatal(err)
	}
	if got, err := srv.Accounts.Credential(ctx, u.ID); err != nil || *got.Password != "hash-2" {
		t.Errorf("password account %+v, %v", got, err)
	}
	if got, _ := srv.Accounts.ByKey(ctx, key); got.Password != nil {
		t.Error("the other account got a password")
	}
	if err := srv.Accounts.SetPassword(ctx, "nobody", "x"); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("no password account: %v", err)
	}

	scope := "email,profile"
	if got, err := srv.Accounts.Update(ctx, google.ID, db.Patch{"scope": scope}); err != nil || *got.Scope != scope {
		t.Errorf("update %+v, %v", got, err)
	}
	if err := srv.Accounts.Delete(ctx, google.ID); err != nil {
		t.Fatal(err)
	}
	if left, err := srv.Accounts.ByUser(ctx, u.ID); err != nil || len(left) != 1 || left[0].ID != password.ID {
		t.Errorf("left %v, %v", left, err)
	}
	if err := srv.Accounts.DeleteByUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if left, err := srv.Accounts.ByUser(ctx, u.ID); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
}

func TestAccountsAmbiguousKey(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	ctx := t.Context()
	for _, email := range []string{"one@test.com", "two@test.com"} {
		u := sessionUser(t, srv, email)
		if err := srv.Accounts.Create(ctx, &betterauth.Account{UserID: u.ID, ProviderID: "google", AccountID: "same"}); err != nil {
			t.Fatal(err)
		}
	}
	key := betterauth.AccountKey{ProviderID: "google", AccountID: "same"}
	if acc, err := srv.Accounts.ByKey(ctx, key); acc != nil || err == nil || errors.Is(err, db.ErrNotFound) || strings.Contains(err.Error(), "same;") {
		t.Errorf("account %+v, %v", acc, err)
	}
	if _, u, err := srv.Accounts.Owner(ctx, key); u != nil || err == nil {
		t.Errorf("owner %+v, %v", u, err)
	}
}

func TestAccountsOrphan(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.Options{Database: "memory"}.New(t)
	ctx := t.Context()
	acc := &betterauth.Account{UserID: "gone", ProviderID: "google", AccountID: "1"}
	if err := srv.Accounts.Create(ctx, acc); err != nil {
		t.Fatal(err)
	}
	got, u, err := srv.Accounts.Owner(ctx, betterauth.AccountKey{ProviderID: "google", AccountID: "1"})
	if err != nil || got.ID != acc.ID || u != nil {
		t.Errorf("account %+v, user %+v, %v", got, u, err)
	}
}
