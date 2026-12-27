package betterauth_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// The tables as other releases create them. Releases 1.7.0 to 1.7.2 required an
// issuer for accounts.
const (
	compatUser         = `create table "user" ("id" text not null primary key, "name" text not null, "email" text not null unique, "emailVerified" integer not null, "image" text, "createdAt" date not null, "updatedAt" date not null);`
	compatSession      = `create table "session" ("id" text not null primary key, "expiresAt" date not null, "token" text not null unique, "createdAt" date not null, "updatedAt" date not null, "ipAddress" text, "userAgent" text, "userId" text not null references "user" ("id") on delete cascade);`
	compatVerification = `create table "verification" ("id" text not null primary key, "identifier" text not null, "value" text not null, "expiresAt" date not null, "createdAt" date not null, "updatedAt" date not null);`
	compatAccountRest  = `"accountId" text not null, "providerId" text not null, "userId" text not null references "user" ("id") on delete cascade, "accessToken" text, "refreshToken" text, "idToken" text, "accessTokenExpiresAt" date, "refreshTokenExpiresAt" date, "scope" text, "password" text, "createdAt" date not null, "updatedAt" date not null);`
	compatAccount      = `create table "account" ("id" text not null primary key, ` + compatAccountRest
	compatIssuer       = `create table "account" ("id" text not null primary key, "issuer" text not null, ` + compatAccountRest
	compatOldAccount   = `insert into "user" values ('u1', 'Employee', 'old@example.com', 0, null, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');
		insert into "account" values ('a1', 'https://idp.example.com', 'subject', 'google', 'u1', null, null, null, null, null, null, null, '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z');`
)

func compatServer(t *testing.T, ddl string, configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *sql.DB) {
	t.Helper()
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	pool.SetMaxOpenConns(1)
	if ddl != "" {
		if _, err := pool.ExecContext(t.Context(), ddl); err != nil {
			t.Fatal(err)
		}
	}
	configure = append([]func(*betterauth.Config){func(c *betterauth.Config) { c.Database = sqlite.New(pool, sqlite.Options{}) }}, configure...)
	return betterauthtest.Options{DisableMigration: true, DisableTestUser: true}.New(t, configure...), pool
}

var compatPerson = betterauthtest.Credentials{Name: "Employee", Email: "new@example.com", Password: "password1234"}

func TestSchemaOfOtherReleases(t *testing.T) {
	t.Parallel()
	signUpAndLink := func(t *testing.T, srv *betterauthtest.Instance) {
		t.Helper()
		browser := srv.Client()
		browser.SignUp(t, compatPerson).Want(t, http.StatusOK)
		userID := currentSession(t, browser, "").User["id"].(string)
		acc := &betterauth.Account{ProviderID: "google", AccountID: "new-subject", UserID: userID}
		if err := srv.Accounts.Create(t.Context(), acc); err != nil {
			t.Fatal(err)
		}
		if got, err := srv.Accounts.ByKey(t.Context(), betterauth.AccountKey{ProviderID: "google", AccountID: "new-subject"}); err != nil || got.ID != acc.ID {
			t.Errorf("account %+v, %v", got, err)
		}
	}
	t.Run("needs no migration", func(t *testing.T) {
		t.Parallel()
		srv, pool := compatServer(t, compatUser+compatSession+compatAccount+compatVerification)
		m, err := srv.PlanMigration(t.Context())
		if err != nil || len(m.Unsafe) != 0 || len(m.Problems) != 0 || slices.ContainsFunc(m.Statements, func(s string) bool { return !strings.Contains(strings.ToLower(s), "index") }) {
			t.Errorf("plan %+v, %v", m, err)
		}
		signUpAndLink(t, srv)
		var n int
		if err := pool.QueryRowContext(t.Context(), `select count(*) from pragma_table_info('account') where name = 'issuer'`).Scan(&n); err != nil || n != 0 {
			t.Errorf("issuer columns: %d, %v", n, err)
		}
	})
	t.Run("required issuer", func(t *testing.T) {
		t.Parallel()
		srv, pool := compatServer(t, compatUser+compatSession+compatIssuer+compatVerification+compatOldAccount)
		if acc, err := srv.Accounts.ByKey(t.Context(), betterauth.AccountKey{ProviderID: "google", AccountID: "subject"}); err != nil || acc.ID != "a1" || acc.UserID != "u1" {
			t.Errorf("old account %+v, %v", acc, err)
		}
		m, err := srv.PlanMigration(t.Context())
		if err != nil || len(m.Problems) != 1 || !strings.Contains(m.Problems[0], "issuer") || !strings.Contains(m.Problems[0], "account") {
			t.Errorf("plan %+v, %v", m, err)
		}
		// Reads fail as well, before anything is written.
		for range 2 {
			body := map[string]any{"name": compatPerson.Name, "email": compatPerson.Email, "password": compatPerson.Password}
			srv.Client().Post(t, "/sign-up/email", body).Want(t, http.StatusInternalServerError)
			srv.Client().Get(t, "/get-session").Want(t, http.StatusInternalServerError)
			_, err := srv.API.GetSession.Call(t.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(http.Header{}))
			mismatch, ok := errors.AsType[*db.SchemaMismatchError](err)
			if !ok || len(mismatch.Findings) != 1 || mismatch.Findings[0].Problem != db.UnexpectedRequiredColumn || mismatch.Findings[0].Table != "account" || mismatch.Findings[0].Column != "issuer" {
				t.Fatalf("error %v", err)
			}
		}
		var users int
		if err := pool.QueryRowContext(t.Context(), `select count(*) from "user"`).Scan(&users); err != nil || users != 1 {
			t.Errorf("%d users, %v", users, err)
		}
	})
	t.Run("required issuer without the check", func(t *testing.T) {
		t.Parallel()
		srv, _ := compatServer(t, compatUser+compatSession+compatIssuer+compatVerification, func(c *betterauth.Config) { c.Advanced.DisableSchemaCheck = true })
		if r := srv.Client().Get(t, "/get-session").Want(t, http.StatusOK); string(r.Body) != "null" {
			t.Errorf("body %s", r.Body)
		}
		u := sessionUser(t, srv, "unchecked@example.com")
		err := srv.Accounts.Create(t.Context(), &betterauth.Account{ProviderID: "google", AccountID: "1", UserID: u.ID})
		if _, ok := errors.AsType[*db.SchemaMismatchError](err); ok || err == nil || !strings.Contains(err.Error(), "NOT NULL") {
			t.Errorf("error %v", err)
		}
	})
	t.Run("plural names", func(t *testing.T) {
		t.Parallel()
		ddl := compatUser + compatSession + compatAccount + compatVerification
		for _, table := range []string{"user", "session", "account", "verification"} {
			ddl = strings.ReplaceAll(ddl, `"`+table+`"`, `"`+table+`s"`)
		}
		srv, _ := compatServer(t, ddl, func(c *betterauth.Config) { c.Advanced.PluralTables = true })
		signUpAndLink(t, srv)
	})
	t.Run("snake case", func(t *testing.T) {
		t.Parallel()
		ddl := compatUser + compatSession + compatAccount + compatVerification
		for camel, snake := range map[string]string{
			"emailVerified": "email_verified", "createdAt": "created_at", "updatedAt": "updated_at", "expiresAt": "expires_at", "ipAddress": "ip_address",
			"userAgent": "user_agent", "userId": "user_id", "accountId": "account_id", "providerId": "provider_id", "accessToken": "access_token",
			"refreshToken": "refresh_token", "idToken": "id_token", "accessTokenExpiresAt": "access_token_expires_at", "refreshTokenExpiresAt": "refresh_token_expires_at",
		} {
			ddl = strings.ReplaceAll(ddl, `"`+camel+`"`, `"`+snake+`"`)
		}
		srv, _ := compatServer(t, ddl, func(c *betterauth.Config) { c.Advanced.SnakeCase = true })
		signUpAndLink(t, srv)
	})
	t.Run("migrated at runtime", func(t *testing.T) {
		t.Parallel()
		srv, _ := compatServer(t, "")
		srv.Client().Get(t, "/get-session").Want(t, http.StatusInternalServerError)
		m, err := srv.PlanMigration(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(t.Context()); err != nil {
			t.Fatal(err)
		}
		signUpAndLink(t, srv)
	})
	t.Run("inside a transaction of the caller", func(t *testing.T) {
		t.Parallel()
		// The only connection is taken, so looking at the schema would wait for
		// ever.
		srv, _ := compatServer(t, compatUser+compatSession+compatAccount+compatVerification)
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		err := srv.DB().InTx(ctx, func(ctx context.Context) error {
			_, err := srv.API.SignUpEmail.Call(ctx, betterauth.SignUpEmailInput{Name: compatPerson.Name, Email: compatPerson.Email, Password: compatPerson.Password})
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := srv.Users.ByEmail(t.Context(), compatPerson.Email); err != nil {
			t.Error(err)
		}
	})
}

func TestCustomNames(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.User.Table = db.TableOptions{Name: "people", Columns: map[string]string{"email": "email_address"}}
		c.Session.Table = db.TableOptions{Name: "logins", Columns: map[string]string{"userId": "person", "token": "secret_token"}}
		c.Account.Table = db.TableOptions{Name: "identities", Columns: map[string]string{"providerId": "provider_alias", "accountId": "provider_subject"}}
		c.Verification.Table = db.TableOptions{Name: "proofs", Columns: map[string]string{"identifier": "subject"}}
	})
	browser := srv.Client()
	browser.SignUp(t, compatPerson).Want(t, http.StatusOK)
	s := currentSession(t, browser, "")
	if s == nil || s.User["email"] != compatPerson.Email {
		t.Fatalf("session %+v", s)
	}
	if n, err := srv.DB().Count[betterauth.Account](t.Context()); err != nil || n != 2 {
		t.Errorf("%d accounts, %v", n, err)
	}
	account := srv.Schema().Table("account")
	if account.Column("providerId").Physical() != "provider_alias" || account.Column("accountId").Physical() != "provider_subject" || account.Column("issuer") != nil || len(account.Indexes) != 1 || account.Indexes[0].Name != "identities_provider_subject_idx" {
		t.Errorf("table %+v", account)
	}
	userID := s.User["id"].(string)
	if acc, err := srv.Accounts.ByKey(t.Context(), betterauth.AccountKey{ProviderID: "credential", AccountID: userID}); err != nil || acc.UserID != userID {
		t.Errorf("account %+v, %v", acc, err)
	}
	addVerification(t, srv, "custom", "x", time.Minute)
	v, err := srv.Verifications.Take(t.Context(), "custom")
	wantVerification(t, v, err, "x")
	browser.Post(t, "/revoke-sessions", nil).Want(t, http.StatusOK)
	if currentSession(t, browser, "") != nil {
		t.Error("still signed in")
	}
}

func TestAdditionalFields(t *testing.T) {
	t.Parallel()
	for _, store := range sessionStores {
		t.Run(store.name, func(t *testing.T) {
			t.Parallel()
			tomorrow := func() any { return time.Now().Add(24 * time.Hour) }
			srv, _ := store.server(t, func(c *betterauth.Config) {
				c.User.Table.Extra = []*db.Column{
					{Name: "newField", Kind: db.KindString, Default: func() any { return "test" }},
					{Name: "dateField", Kind: db.KindTime, Nullable: true, Default: tomorrow},
					{Name: "missing", Kind: db.KindString, Nullable: true},
				}
				c.Session.Table.Extra = []*db.Column{
					{Name: "withDefault", Kind: db.KindString, Default: func() any { return "default-value" }},
					{Name: "fromHook", Kind: db.KindString},
				}
				c.DatabaseHooks.Session.BeforeCreate = func(_ context.Context, s *betterauth.Session) error { s.Extra["fromHook"] = "hook"; return nil }
			})
			browser := srv.Client()
			body := map[string]any{"name": "x", "email": "fields@test.com", "password": "password1234"}
			browser.Post(t, "/sign-up/email", body).Want(t, http.StatusOK)
			s := currentSession(t, browser, "")
			if s.Session["withDefault"] != "default-value" || s.Session["fromHook"] != "hook" || s.User["newField"] != "test" {
				t.Errorf("session %+v", s)
			}
			if x, ok := s.User["missing"]; !ok || x != nil {
				t.Errorf("a column without a value: %v, %v", x, ok)
			}
			if at, err := time.Parse(time.RFC3339, s.User["dateField"].(string)); err != nil || time.Until(at) < 23*time.Hour {
				t.Errorf("date %v, %v", s.User["dateField"], err)
			}
			body["email"], body["newField"], body["dateField"] = "given@test.com", "given", "2030-01-02T04:04:05.678+01:00"
			browser.Post(t, "/sign-up/email", body).Want(t, http.StatusOK)
			if got := currentSession(t, browser, "").User; got["newField"] != "given" || got["dateField"] != "2030-01-02T03:04:05.678Z" {
				t.Errorf("given values %v", got)
			}
			browser.Post(t, "/update-user", map[string]any{"newField": "updated"}).Want(t, http.StatusOK)
			if got := currentSession(t, browser, "").User["newField"]; got != "updated" {
				t.Errorf("updated value %v", got)
			}
		})
	}
	t.Run("hooks can set columns", func(t *testing.T) {
		t.Parallel()
		column := []*db.Column{{Name: "source", Kind: db.KindString, Nullable: true}}
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			c.User.Table.Extra, c.Account.Table.Extra = column, column
			c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error { u.Extra["source"] = "hook"; return nil }
			c.DatabaseHooks.Account.BeforeCreate = func(_ context.Context, a *betterauth.Account) error { a.Extra["source"] = "hook"; return nil }
		})
		u, acc := &betterauth.User{Name: "x", Email: "hook@test.com"}, &betterauth.Account{ProviderID: "google", AccountID: "1"}
		if err := srv.Users.CreateWithAccount(t.Context(), u, acc, sessionTestSource); err != nil {
			t.Fatal(err)
		}
		if u.Extra["source"] != "hook" || acc.Extra["source"] != "hook" {
			t.Errorf("user %v, account %v", u.Extra, acc.Extra)
		}
	})
}
