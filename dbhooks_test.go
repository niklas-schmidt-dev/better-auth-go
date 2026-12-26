package betterauth_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type hookLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *hookLog) add(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
}

func (l *hookLog) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := strings.Join(l.lines, " ")
	l.lines = nil
	return s
}

// hookPlugin logs every write to the user table.
type hookPlugin struct {
	id  string
	log *hookLog
}

func (p hookPlugin) ID() string { return p.id }

func (p hookPlugin) Register(reg *betterauth.Registry) error {
	reg.DatabaseHooks(betterauth.DatabaseHooks{User: loggingHooks(p.id, p.log)})
	return nil
}

func loggingHooks(name string, log *hookLog) betterauth.Hooks[betterauth.User] {
	return betterauth.Hooks[betterauth.User]{
		BeforeCreate: func(_ context.Context, u *betterauth.User) error {
			log.add(name + ":before-create(" + u.Name + ")")
			u.Name += "+" + name
			return nil
		},
		AfterCreate: func(_ context.Context, u *betterauth.User) error {
			log.add(name + ":after-create(" + u.Name + ")")
			u.Name = "changed by an after hook"
			return nil
		},
		BeforeUpdate: func(_ context.Context, up *betterauth.Update[betterauth.User]) error {
			set := up.Set
			log.add(name + ":before-update(" + set["name"].(string) + ")")
			set["name"] = set["name"].(string) + "+" + name
			return nil
		},
		AfterUpdate: func(_ context.Context, u *betterauth.User) error {
			log.add(name + ":after-update(" + u.Name + ")")
			return nil
		},
		BeforeDelete: func(_ context.Context, u *betterauth.User) error {
			log.add(name + ":before-delete(" + u.Name + ")")
			return nil
		},
		AfterDelete: func(_ context.Context, u *betterauth.User) error {
			log.add(name + ":after-delete(" + u.Name + ")")
			return nil
		},
	}
}

func TestDatabaseHooks(t *testing.T) {
	t.Parallel()
	log := &hookLog{}
	srv := betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) {
		c.DatabaseHooks.User = loggingHooks("app", log)
		c.Plugins = append(c.Plugins, hookPlugin{"p1", log}, hookPlugin{"p2", log})
	})
	ctx := t.Context()
	want := func(t *testing.T, want string) {
		t.Helper()
		if got := log.take(); got != want {
			t.Errorf("hooks ran as\n\t%s\nwant\n\t%s", got, want)
		}
	}

	u := &betterauth.User{Name: "ada", Email: "ada@test.com"}
	if err := srv.Users.Create(ctx, u, sessionTestSource); err != nil {
		t.Fatal(err)
	}
	want(t, "p1:before-create(ada) p2:before-create(ada+p1) app:before-create(ada+p1+p2) "+
		"p1:after-create(ada+p1+p2+app) p2:after-create(ada+p1+p2+app) app:after-create(ada+p1+p2+app)")
	if got, err := srv.Users.Get(ctx, u.ID); err != nil || got.Name != "ada+p1+p2+app" || u.Name != got.Name {
		t.Errorf("stored %+v, returned %+v, %v", got, u, err)
	}

	set := db.Patch{"name": "x"}
	if _, err := srv.Users.Update(ctx, u.ID, set); err != nil {
		t.Fatal(err)
	}
	want(t, "p1:before-update(x) p2:before-update(x+p1) app:before-update(x+p1+p2) "+
		"p1:after-update(x+p1+p2+app) p2:after-update(x+p1+p2+app) app:after-update(x+p1+p2+app)")
	if set["name"] != "x" {
		t.Errorf("the caller's patch is now %v", set)
	}

	stop := errors.New("stop")
	err := srv.DB().InTx(ctx, func(ctx context.Context) error {
		if err := srv.Users.Create(ctx, &betterauth.User{Name: "eve", Email: "eve@test.com"}, sessionTestSource); err != nil {
			return err
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
	want(t, "p1:before-create(eve) p2:before-create(eve+p1) app:before-create(eve+p1+p2)")

	err = srv.DB().InTx(ctx, func(ctx context.Context) error {
		if _, err := srv.Users.Update(ctx, u.ID, db.Patch{"name": "y"}); err != nil {
			return err
		}
		log.add("work")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := log.take(); !strings.Contains(got, "app:before-update(y+p1+p2) work p1:after-update(y+p1+p2+app)") {
		t.Errorf("after hooks did not wait for the commit: %s", got)
	}

	if err := srv.Users.Delete(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	const name = "(y+p1+p2+app)"
	want(t, "p1:before-delete"+name+" p2:before-delete"+name+" app:before-delete"+name+" p1:after-delete"+name+" p2:after-delete"+name+" app:after-delete"+name)
	if err := srv.Users.Delete(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	want(t, "")
}

func TestDatabaseHooksCancel(t *testing.T) {
	t.Parallel()
	log := &hookLog{}
	fail := errors.New("no")
	refuse := betterauth.ErrCancelWrite
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, hookPlugin{"p1", log})
		c.DatabaseHooks.User = betterauth.Hooks[betterauth.User]{
			BeforeCreate: func(_ context.Context, u *betterauth.User) error {
				if strings.HasPrefix(u.Email, "refused") {
					return refuse
				}
				if strings.HasPrefix(u.Email, "failing") {
					return fail
				}
				return nil
			},
			BeforeUpdate: func(context.Context, *betterauth.Update[betterauth.User]) error { return refuse },
			BeforeDelete: func(context.Context, *betterauth.User) error { return refuse },
		}
	})
	ctx := t.Context()
	log.take()
	for email, want := range map[string]error{"refused@test.com": refuse, "failing@test.com": fail} {
		if err := srv.Users.Create(ctx, &betterauth.User{Name: "x", Email: email}, sessionTestSource); !errors.Is(err, want) {
			t.Errorf("%s: %v", email, err)
		}
		if _, err := srv.Users.ByEmail(ctx, email); !errors.Is(err, db.ErrNotFound) {
			t.Errorf("%s was stored", email)
		}
	}
	u := sessionUser(t, srv, "stays@test.com")
	log.take()
	if got, err := srv.Users.Update(ctx, u.ID, db.Patch{"name": "changed"}); got != nil || !errors.Is(err, refuse) {
		t.Errorf("update: %+v, %v", got, err)
	}
	if err := srv.Users.Delete(ctx, u.ID); err != nil {
		t.Errorf("delete: %v", err)
	}
	if got, err := srv.Users.Get(ctx, u.ID); err != nil || got.Name != u.Name {
		t.Errorf("user %+v, %v", got, err)
	}
	if got := log.take(); strings.Contains(got, "after") {
		t.Errorf("after hooks ran for canceled writes: %s", got)
	}
}

// Hooks learn about the request from the context, also in after hooks of a
// transaction.
func TestDatabaseHooksRequest(t *testing.T) {
	t.Parallel()
	log := &hookLog{}
	path := func(ctx context.Context) string {
		if r, ok := betterauth.RequestFrom(ctx); ok {
			return r.Path
		}
		return "none"
	}
	srv := betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) {
		c.DatabaseHooks.User = betterauth.Hooks[betterauth.User]{
			BeforeCreate: func(ctx context.Context, _ *betterauth.User) error { log.add("before " + path(ctx)); return nil },
			AfterCreate:  func(ctx context.Context, _ *betterauth.User) error { log.add("after " + path(ctx)); return nil },
		}
	})
	sessionUser(t, srv, "outside@test.com")
	if got := log.take(); got != "before none after none" {
		t.Error(got)
	}
	srv.Client().SignUp(t, betterauthtest.Credentials{Name: "In", Email: "inside@test.com", Password: "password1234"}).Want(t, 200)
	if got := log.take(); got != "before /sign-up/email after /sign-up/email" {
		t.Error(got)
	}
}

func TestDatabaseHooksAccounts(t *testing.T) {
	t.Parallel()
	var updated, deleted betterauthtest.Recorder[*betterauth.Account]
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.DatabaseHooks.Account = betterauth.Hooks[betterauth.Account]{AfterUpdate: updated.Record, AfterDelete: deleted.Record}
	})
	ctx := t.Context()
	u := sessionUser(t, srv, "hooked@test.com")
	hash := "old"
	for _, acc := range []betterauth.Account{{ProviderID: betterauth.CredentialProvider, AccountID: u.ID, Password: &hash}, {ProviderID: "google", AccountID: "1"}} {
		acc.UserID = u.ID
		if err := srv.Accounts.Create(ctx, &acc); err != nil {
			t.Fatal(err)
		}
	}
	if err := srv.Accounts.SetPassword(ctx, u.ID, "new"); err != nil {
		t.Fatal(err)
	}
	if all := updated.All(); len(all) != 1 || *all[0].Password != "new" {
		t.Errorf("updated %+v", all)
	}
	if err := srv.Accounts.DeleteByUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if deleted.Len() != 2 {
		t.Errorf("%d delete hooks", deleted.Len())
	}
}

func TestDatabaseHooksTrace(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var spans []string
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, hookPlugin{"p1", &hookLog{}})
		c.DatabaseHooks.User = loggingHooks("app", &hookLog{})
		c.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
			mu.Lock()
			defer mu.Unlock()
			if kind, ok := op.Attribute(betterauth.AttrHookType).(string); ok && strings.HasPrefix(op.Name, "db ") {
				spans = append(spans, strings.Join([]string{op.Name, kind, op.Attribute(betterauth.AttrDBCollection).(string), op.Attribute(betterauth.AttrContext).(string)}, "|"))
			}
			return ctx, func(betterauth.Outcome) {}
		}
	})
	spans = nil
	sessionUser(t, srv, "traced@test.com")
	want := []string{
		"db create.before user|create.before|user|plugin:p1", "db create.before user|create.before|user|user",
		"db create.after user|create.after|user|plugin:p1", "db create.after user|create.after|user|user",
	}
	if !slices.Equal(spans, want) {
		t.Errorf("spans %q", spans)
	}
}

func TestDatabaseHooksForceID(t *testing.T) {
	t.Parallel()
	const id = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	for _, database := range []string{"sqlite", "postgres"} {
		t.Run(database, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.Options{Database: betterauthtest.Database(database), DisableTestUser: true}.New(t, func(c *betterauth.Config) {
				c.Advanced.IDs = db.UUIDs
				c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error { u.ID = id; return nil }
			})
			browser := srv.Client()
			browser.SignUp(t, betterauthtest.Credentials{Name: "x", Email: "forced@test.com", Password: "password1234"}).Want(t, 200)
			if u, err := srv.Users.Get(t.Context(), id); err != nil || u.Email != "forced@test.com" {
				t.Errorf("user %+v, %v", u, err)
			}
			if s := currentSession(t, browser, ""); s == nil || s.User["id"] != id {
				t.Errorf("session %+v", s)
			}
		})
	}
}

// A hook can look at the row it is about to change, wherever it is stored.
func TestUpdateLoad(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"database":          func(*betterauth.Config) {},
		"secondary storage": func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() },
		"both": func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase, c.Verification.StoreInDatabase = db.NewMemoryKV(), true, true
		},
		"preserved": func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase, c.Session.PreserveInDatabase = db.NewMemoryKV(), true, true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var seen betterauthtest.Recorder[string]
			srv := betterauthtest.New(t, configure, func(c *betterauth.Config) {
				c.DatabaseHooks = betterauth.DatabaseHooks{
					User: betterauth.Hooks[betterauth.User]{BeforeUpdate: func(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
						row, err := u.Load(ctx)
						if err != nil {
							return err
						}
						if again, err := u.Load(ctx); again != row || err != nil {
							t.Error("the row is loaded again", err)
						}
						return seen.Record(ctx, row.Name)
					}},
					Account: betterauth.Hooks[betterauth.Account]{BeforeUpdate: func(ctx context.Context, u *betterauth.Update[betterauth.Account]) error {
						row, err := u.Load(ctx)
						if err != nil {
							return err
						}
						return seen.Record(ctx, row.ProviderID)
					}},
					Session: betterauth.Hooks[betterauth.Session]{BeforeUpdate: func(ctx context.Context, u *betterauth.Update[betterauth.Session]) error {
						row, err := u.Load(ctx)
						if err != nil {
							return err
						}
						return seen.Record(ctx, *row.UserAgent)
					}},
					Verification: betterauth.Hooks[betterauth.Verification]{BeforeUpdate: func(ctx context.Context, u *betterauth.Update[betterauth.Verification]) error {
						row, err := u.Load(ctx)
						if err != nil {
							return err
						}
						return seen.Record(ctx, row.Value)
					}},
				}
			})
			ctx := t.Context()
			u, err := srv.Users.ByEmail(ctx, betterauthtest.TestUser().Email)
			if err != nil {
				t.Fatal(err)
			}
			s, err := srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID, Customize: func(s *betterauth.Session) { s.UserAgent = new("old") }})
			if err != nil {
				t.Fatal(err)
			}
			v := &betterauth.Verification{Identifier: "x", Value: "1", ExpiresAt: time.Now().Add(time.Hour)}
			if err := srv.Verifications.Create(ctx, v); err != nil {
				t.Fatal(err)
			}
			for _, update := range []func() error{
				func() error { _, err := srv.Users.Update(ctx, u.ID, db.Patch{"name": "new"}); return err },
				func() error { return srv.Accounts.SetPassword(ctx, u.ID, "hash") },
				func() error { _, err := srv.Sessions.Update(ctx, s.Token, db.Patch{"userAgent": "new"}); return err },
				func() error { _, err := srv.Verifications.Update(ctx, "x", db.Patch{"value": "2"}); return err },
				func() error { _, err := srv.Verifications.UpdateOne(ctx, v, db.Patch{"value": "3"}); return err },
			} {
				if err := update(); err != nil {
					t.Error(err)
				}
			}
			if got := seen.All(); !slices.Equal(got, []string{betterauthtest.TestUser().Name, "credential", "old", "1", "2"}) {
				t.Errorf("rows %q", got)
			}
			if _, err := srv.Users.Update(ctx, "nobody", db.Patch{"name": "new"}); !errors.Is(err, db.ErrNotFound) {
				t.Error(err)
			}
		})
	}
}
