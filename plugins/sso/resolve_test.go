package sso_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

// resolver is a server whose configured provider leaves the choice of the user to
// decide.
func resolver(t *testing.T, decide func(context.Context, sso.Identity) (sso.Resolution, error), configure ...func(*betterauth.Config)) *server {
	t.Helper()
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(nil)}, ResolveUser: decide}, configure...)
	s.idp.SetUser(object{"sub": "42", "email": "directory@example.com", "email_verified": true, "name": "Directory Employee"})
	return s
}

// employee stores a user.
func (s *server) employee(t *testing.T, email string) *betterauth.User {
	t.Helper()
	image := "https://directory.example.com/a.png"
	u := &betterauth.User{Email: email, Name: "Provisioned", Image: &image}
	if err := s.Users.Create(t.Context(), u, betterauth.ProvisioningSource{Method: "scim"}); err != nil {
		t.Fatal(err)
	}
	return u
}

func TestResolveUser(t *testing.T) {
	t.Parallel()
	var selected string
	var seen betterauthtest.Recorder[sso.Identity]
	var actions []betterauth.ProvisioningAction
	s := resolver(t, func(ctx context.Context, id sso.Identity) (sso.Resolution, error) {
		return sso.Resolution{UserID: selected}, seen.Record(ctx, id)
	}, func(c *betterauth.Config) {
		c.User.Validate = func(_ context.Context, src betterauth.Provisioning) error {
			if src.Method == "sso-oidc" {
				actions = append(actions, src.Action)
			}
			return nil
		}
		c.DatabaseHooks.Account.AfterCreate = func(_ context.Context, a *betterauth.Account) error {
			if a.ProviderID == "corp" {
				return errors.New("a hook after the commit")
			}
			return nil
		}
	})
	u := s.employee(t, "provisioned@example.com")
	selected = u.ID
	browser, target := s.complete(t, object{"providerId": "corp"})
	if target != "/dashboard" || signedIn(t, browser) != "provisioned@example.com" {
		t.Fatalf("ended at %s", target)
	}
	id := seen.Last(t)
	if id.Protocol != "oidc" || id.ProviderID != "corp" || id.Account != (sso.IdentityKey{Issuer: issuer, AccountID: "42"}) || id.Profile.Email != "directory@example.com" ||
		id.Claims["sub"] != "42" || id.IDTokenClaims["iss"] != issuer || id.Reference.ProviderID != "corp" || id.Reference.Source != (sso.ReferenceSource{Type: "configured"}) || len(id.Reference.Fingerprint) != 43 {
		t.Errorf("identity %+v", id)
	}
	// The same person with another address is still the same person.
	s.idp.SetUser(object{"sub": "42", "email": "changed@example.com"})
	if browser, _ := s.complete(t, object{"providerId": "corp"}); signedIn(t, browser) != "provisioned@example.com" {
		t.Errorf("signed in as %q", signedIn(t, browser))
	}
	if seen.Len() != 2 {
		t.Errorf("%d resolutions", seen.Len())
	}
	if !slices.Equal(actions, []betterauth.ProvisioningAction{betterauth.ActionLinkAccount, betterauth.ActionSignIn}) {
		t.Errorf("actions %v", actions)
	}
	got, err := s.Users.Get(t.Context(), u.ID)
	if err != nil || got.Name != "Provisioned" || got.EmailVerified || *got.Image != *u.Image {
		t.Errorf("user %+v, error %v", got, err)
	}
	if n := s.count[betterauth.Account](t, db.Eq("userId", u.ID)); n != 1 {
		t.Errorf("%d accounts", n)
	}
}

func TestResolveUserProfile(t *testing.T) {
	t.Parallel()
	for _, update := range []bool{false, true} {
		var selected string
		s := resolver(t, func(context.Context, sso.Identity) (sso.Resolution, error) {
			return sso.Resolution{UserID: selected, UpdateUserInfo: update}, nil
		})
		// The address is the same, which would usually confirm it.
		u := s.employee(t, map[bool]string{false: "directory@example.com", true: "old@example.com"}[update])
		selected = u.ID
		if _, target := s.complete(t, object{"providerId": "corp"}); target != "/dashboard" {
			t.Fatalf("ended at %s", target)
		}
		got, err := s.Users.Get(t.Context(), u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]string{false: "Provisioned", true: "Directory Employee"}[update]; got.Name != want || got.Email != "directory@example.com" || got.EmailVerified {
			t.Errorf("update %v: user %+v", update, got)
		}
	}
}

func TestResolveUserConflicts(t *testing.T) {
	t.Parallel()
	selected := "missing"
	s := resolver(t, func(context.Context, sso.Identity) (sso.Resolution, error) {
		return sso.Resolution{UserID: selected}, nil
	})
	want := func(t *testing.T, code string) {
		t.Helper()
		browser, target := s.complete(t, object{"providerId": "corp"})
		if got, _ := failure(t, target); got != code || signedIn(t, browser) != "" {
			t.Errorf("ended at %s, want %q", target, code)
		}
	}
	want(t, "user_not_found")
	owner, other := s.employee(t, "owner@example.com"), s.employee(t, "other@example.com")
	if err := s.Accounts.Create(t.Context(), &betterauth.Account{UserID: owner.ID, ProviderID: "corp", AccountID: "42"}); err != nil {
		t.Fatal(err)
	}
	selected = other.ID
	want(t, "account_ownership_conflict")
}

// TestResolveUserHooks covers hooks that move what the resolver has decided.
func TestResolveUserHooks(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		session, choose bool
		code            string
	}{
		"account, user chosen":   {false, true, "account_hook_binding_conflict"},
		"session, user chosen":   {true, true, "session_hook_user_conflict"},
		"session, user as usual": {true, false, "session_hook_user_conflict"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var selected, other string
			s := resolver(t, func(context.Context, sso.Identity) (sso.Resolution, error) {
				if !c.choose {
					return sso.Resolution{}, nil
				}
				return sso.Resolution{UserID: selected}, nil
			}, func(b *betterauth.Config) {
				b.DatabaseHooks.Account.BeforeCreate = func(_ context.Context, a *betterauth.Account) error {
					if other != "" && !c.session {
						a.UserID = other
					}
					return nil
				}
				b.DatabaseHooks.Session.BeforeCreate = func(_ context.Context, s *betterauth.Session) error {
					if other != "" && c.session {
						s.UserID = other
					}
					return nil
				}
			})
			a, b := s.employee(t, "a@example.com"), s.employee(t, "b@example.com")
			selected, other = a.ID, b.ID
			browser, target := s.complete(t, object{"providerId": "corp"})
			if got, _ := failure(t, target); got != c.code || signedIn(t, browser) != "" {
				t.Errorf("ended at %s", target)
			}
			if n := s.count[betterauth.Account](t, db.Eq("providerId", "corp")); n != 0 {
				t.Errorf("%d accounts", n)
			}
		})
	}
}

func TestResolveUserRollsBack(t *testing.T) {
	t.Parallel()
	var s *server
	var marker string
	refuse, mails := false, 0
	s = resolver(t, func(ctx context.Context, _ sso.Identity) (sso.Resolution, error) {
		_, err := s.Users.Update(ctx, marker, db.Patch{"name": "must roll back"})
		return sso.Resolution{}, err
	}, func(c *betterauth.Config) {
		c.EmailVerification.Send = func(context.Context, betterauth.VerificationMail) error { mails++; return nil }
		c.EmailVerification.SendOnSignUp = betterauth.On
		c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error {
			if refuse {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
	})
	marker = s.employee(t, "marker@example.com").ID
	refuse, mails = true, 0
	_, target := s.complete(t, object{"providerId": "corp"})
	if code, _ := failure(t, target); code != "unable to create session" {
		t.Errorf("ended at %s", target)
	}
	u, err := s.Users.Get(t.Context(), marker)
	if err != nil || u.Name != "Provisioned" || mails != 0 {
		t.Errorf("user %+v, %d mails, error %v", u, mails, err)
	}
	if n := s.count[betterauth.User](t, db.Eq("email", "directory@example.com")); n != 0 {
		t.Error("the user was created")
	}
	refuse = false
	if _, target := s.complete(t, object{"providerId": "corp"}); target != "/welcome" || mails != 1 {
		t.Errorf("ended at %s, %d mails", target, mails)
	}
}

func TestResolveUserRefusals(t *testing.T) {
	t.Parallel()
	secret := "the-secret-of-the-user"
	for name, c := range map[string]struct {
		decision    sso.Resolution
		err         error
		code, text  string
		logged      string
		createsUser bool
	}{
		"refusal":                {decision: sso.Resolution{Refusal: &sso.Refusal{Code: "NOT_PROVISIONED", Message: "Ask your administrator"}}, code: "NOT_PROVISIONED", text: "Ask your administrator"},
		"error":                  {err: errors.New(secret), code: "SSO_USER_RESOLUTION_FAILED", text: "Unable to resolve the SSO user", logged: "SSO user resolution failed"},
		"refusal and a user":     {decision: sso.Resolution{UserID: secret, Refusal: &sso.Refusal{Code: "X"}}, code: "SSO_USER_RESOLUTION_FAILED", text: "Unable to resolve the SSO user", logged: "SSO user resolver returned an invalid decision"},
		"refusal without a code": {decision: sso.Resolution{Refusal: &sso.Refusal{Message: secret}}, code: "SSO_USER_RESOLUTION_FAILED", text: "Unable to resolve the SSO user", logged: "SSO user resolver returned an invalid decision"},
		"nothing":                {createsUser: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			s := resolver(t, func(context.Context, sso.Identity) (sso.Resolution, error) { return c.decision, c.err }, func(b *betterauth.Config) {
				b.Logger = slog.New(slog.NewTextHandler(&log, nil))
			})
			browser, target := s.complete(t, object{"providerId": "corp"})
			if c.createsUser {
				if signedIn(t, browser) != "directory@example.com" {
					t.Errorf("ended at %s", target)
				}
				return
			}
			wantFailure(t, target, c.code, c.text)
			if signedIn(t, browser) != "" || !strings.Contains(log.String(), c.logged) || strings.Contains(log.String(), secret) {
				t.Errorf("log %s", &log)
			}
		})
	}
}

// TestResolveUserNeeds covers what has to be there before the resolver runs.
func TestResolveUserNeeds(t *testing.T) {
	t.Parallel()
	secondary := func(stored, preserved bool) func(*betterauth.Config) {
		return func(c *betterauth.Config) {
			c.SecondaryStorage = db.NewMemoryKV()
			c.Session.StoreInDatabase, c.Session.PreserveInDatabase = stored, preserved
		}
	}
	for name, c := range map[string]struct {
		configure func(*betterauth.Config)
		edit      func(*server)
		code      string
		text      string
	}{
		"no ID token": {edit: func(s *server) {
			s.idp.EditTokens = func(res map[string]any) { delete(res, "id_token") }
		}, code: "invalid_provider", text: "id_token_required_for_user_resolution"},
		"two subjects": {edit: func(s *server) {
			s.idp.EditUserInfo = func(c map[string]any) { c["sub"] = "other" }
		}, code: "invalid_provider", text: "id_token_userinfo_subject_mismatch"},
		"no transactions": {configure: func(c *betterauth.Config) {
			pool, err := sql.Open("sqlite", ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pool.Close() })
			c.Database = sqlite.New(pool, sqlite.Options{DisableTransactions: true})
		}, code: "SSO_USER_RESOLUTION_REQUIRES_NATIVE_TRANSACTIONS", text: "SSO user resolution requires a database adapter with native transaction support"},
		"sessions only in secondary storage":  {configure: secondary(false, false), code: "SSO_USER_RESOLUTION_REQUIRES_DATABASE_SESSIONS", text: "SSO user resolution requires database-backed sessions with database fallback"},
		"ended sessions stay in the database": {configure: secondary(true, true), code: "SSO_USER_RESOLUTION_REQUIRES_DATABASE_SESSIONS", text: "SSO user resolution requires database-backed sessions with database fallback"},
		"sessions in both":                    {configure: secondary(true, false)},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			if c.configure == nil {
				c.configure = func(*betterauth.Config) {}
			}
			s := resolver(t, func(context.Context, sso.Identity) (sso.Resolution, error) { calls++; return sso.Resolution{}, nil }, c.configure)
			if c.edit != nil {
				c.edit(s)
			}
			_, target := s.complete(t, object{"providerId": "corp"})
			if c.code == "" {
				if target != "/welcome" || calls != 1 {
					t.Errorf("ended at %s after %d calls", target, calls)
				}
				return
			}
			if wantFailure(t, target, c.code, c.text); calls != 0 {
				t.Errorf("%d calls", calls)
			}
		})
	}
}

// brokenKV fails to store the list of the sessions of a user, once it is broken.
type brokenKV struct {
	db.KV
	broken *bool
}

func (b brokenKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if *b.broken && strings.HasPrefix(key, "active-sessions-") {
		return errors.New("secondary storage is down")
	}
	return b.KV.Set(ctx, key, value, ttl)
}

func TestResolveUserWithBrokenSecondaryStorage(t *testing.T) {
	t.Parallel()
	broken := false
	s := resolver(t, func(context.Context, sso.Identity) (sso.Resolution, error) { return sso.Resolution{}, nil }, func(c *betterauth.Config) {
		c.SecondaryStorage = brokenKV{db.NewMemoryKV(), &broken}
		c.Session.StoreInDatabase = true
	})
	broken = true
	browser, target := s.complete(t, object{"providerId": "corp"})
	// The session is committed, so the browser gets its cookie.
	if target != "/welcome" || browser.Cookie("better-auth.session_token") == "" {
		t.Errorf("ended at %s with the cookies %v", target, browser.CookieNames())
	}
	if n := s.count[betterauth.Session](t); n != 2 {
		t.Errorf("%d sessions", n)
	}
}

// TestProviderChangesDuringSignIn covers a provider that changes after it was
// asked for the user and before the account is linked.
func TestProviderChangesDuringSignIn(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*testing.T, *server){
		"another row": func(t *testing.T, s *server) {
			p := s.provider(t, "corp")
			if _, err := s.DB().Delete[sso.Provider](t.Context(), db.Eq("id", p.ID)); err != nil {
				t.Error(err)
			}
			p.ID = ""
			if err := s.DB().Insert(t.Context(), p); err != nil {
				t.Error(err)
			}
		},
		"deleted": func(t *testing.T, s *server) {
			if _, err := s.DB().Delete[sso.Provider](t.Context(), db.Eq("providerId", "corp")); err != nil {
				t.Error(err)
			}
		},
		"another domain": func(t *testing.T, s *server) { s.change(t, "corp", db.Patch{"domain": "evil.example.com"}) },
		"another issuer": func(t *testing.T, s *server) { s.change(t, "corp", db.Patch{"issuer": "https://evil.example.com"}) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			s := start(t, sso.Config{ResolveUser: func(context.Context, sso.Identity) (sso.Resolution, error) { calls++; return sso.Resolution{}, nil }})
			s.register(t, oidc(nil, nil))
			s.idp.EditIDToken = func(map[string]any) { change(t, s) }
			browser, target := s.complete(t, object{"providerId": "corp"})
			wantFailure(t, target, "SSO_PROVIDER_CHANGED", "SSO provider changed while account linking was in progress")
			if n := s.count[betterauth.Account](t, db.Eq("providerId", "corp")); n != 0 || calls != 0 || signedIn(t, browser) != "" {
				t.Errorf("%d accounts, %d resolutions", n, calls)
			}
		})
	}
	t.Run("the secret", func(t *testing.T) {
		t.Parallel()
		s := start(t, sso.Config{})
		s.register(t, oidc(nil, nil))
		s.idp.EditIDToken = func(map[string]any) {
			c := strings.Replace(*s.provider(t, "corp").OIDCConfig, "corp-secret", "rotated", 1)
			s.change(t, "corp", db.Patch{"oidcConfig": c})
		}
		if _, target := s.complete(t, object{"providerId": "corp"}); target != "/welcome" {
			t.Errorf("ended at %s", target)
		}
	})
}

// TestSubjectCase covers identifiers that only differ in case, which are
// different people (OpenID Connect Core 2).
func TestSubjectCase(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(nil)}})
	for _, sub := range []string{"CaseSensitive", "casesensitive"} {
		s.idp.SetUser(object{"sub": sub, "email": sub + "-" + map[bool]string{true: "a", false: "b"}[sub[0] == 'C'] + "@example.com"})
		if _, target := s.complete(t, object{"providerId": "corp"}); target != "/welcome" {
			t.Errorf("%s ends at %s", sub, target)
		}
	}
	if n := s.count[betterauth.Account](t, db.Eq("providerId", "corp")); n != 2 {
		t.Errorf("%d accounts", n)
	}
}

// aborting is a database that lets a transaction conflict when it is about to be
// committed, as MongoDB may do.
type aborting struct {
	db.Migrator
	next *bool // abort the next one
}

type abortingOpener struct {
	db.Opener
	next *bool
}

func (o abortingOpener) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	if err != nil {
		return nil, err
	}
	return aborting{d.(db.Migrator), o.next}, nil
}

func (a aborting) Begin(ctx context.Context) (db.Tx, error) {
	tx, err := a.Migrator.Begin(ctx)
	if err != nil || !*a.next {
		return tx, err
	}
	*a.next = false
	return abortedTx{tx}, nil
}

type abortedTx struct{ db.Tx }

func (t abortedTx) Commit(ctx context.Context) error {
	return errors.Join(db.ErrTxConflict, t.Rollback(ctx))
}

// A sign-in whose transaction runs twice has its effects once.
func TestRepeatedTransaction(t *testing.T) {
	t.Parallel()
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	abort, mails, attempts, kv := false, 0, 0, &namedKV{MemoryKV: db.NewMemoryKV()}
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(nil)}, ResolveUser: func(context.Context, sso.Identity) (sso.Resolution, error) {
		attempts++
		return sso.Resolution{}, nil
	}}, func(c *betterauth.Config) {
		c.Database = abortingOpener{sqlite.New(pool, sqlite.Options{}), &abort}
		c.EmailVerification.Send = func(context.Context, betterauth.VerificationMail) error { mails++; return nil }
		c.EmailVerification.SendOnSignUp = betterauth.On
		c.SecondaryStorage, c.Session.StoreInDatabase = kv, true
	})
	mails, kv.names, abort = 0, nil, true
	browser, target := s.complete(t, object{"providerId": "corp"})
	if target != "/welcome" || signedIn(t, browser) != "ada@example.com" || attempts != 2 || mails != 1 {
		t.Errorf("ended at %s after %d attempts with %d mails", target, attempts, mails)
	}
	u, _ := s.externalUser(t, "corp")
	sessions, err := s.DB().Find[betterauth.Session](t.Context(), db.Eq("userId", u.ID))
	if err != nil || len(sessions) != 1 {
		t.Fatalf("sessions %+v, error %v", sessions, err)
	}
	cached := slices.DeleteFunc(slices.Compact(kv.names), func(name string) bool {
		return strings.HasPrefix(name, "active-sessions-") || strings.HasPrefix(name, "verification:")
	})
	if !slices.Equal(cached, []string{sessions[0].Token}) {
		t.Errorf("cached %v, want only the session %s", cached, sessions[0].Token)
	}
}

// namedKV remembers what was stored.
type namedKV struct {
	*db.MemoryKV
	names []string
}

func (kv *namedKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	kv.names = append(kv.names, key)
	return kv.MemoryKV.Set(ctx, key, value, ttl)
}
