package sso_test

import (
	"context"
	"database/sql"
	"fmt"
	"os"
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

// loose is a SQLite database that takes "ø" for "o" and "đ" for "d", as the
// default collation of MySQL 8 (utf8mb4_0900_ai_ci) does. Unicode does not
// decompose these letters, so no normal form reveals that they are equal.
type loose struct{ db.Migrator }

var strokes = strings.NewReplacer("ø", "o", "đ", "d")

func looseDatabase(t *testing.T) func(*betterauth.Config) {
	t.Helper()
	if os.Getenv("BETTERAUTH_TEST_DB") == "mysql" {
		return nil // the real thing
	}
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	return func(c *betterauth.Config) {
		c.Database = looseOpener{sqlite.New(pool, sqlite.Options{DisableTransactions: true})}
	}
}

type looseOpener struct{ db.Opener }

func (o looseOpener) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	if err != nil {
		return nil, err
	}
	return loose{d.(db.Migrator)}, nil
}

func (loose) where(where []db.Cond) []db.Cond {
	where = slices.Clone(where)
	for i := range where {
		c := &where[i]
		if s, ok := c.Value.(string); ok && c.Op == db.OpEq && c.Column.Name == "providerId" {
			plain := strokes.Replace(s)
			c.Op, c.Value = db.OpIn, []any{plain, strings.ReplaceAll(plain, "o", "ø"), strings.ReplaceAll(plain, "d", "đ")}
		}
	}
	return where
}

func (l loose) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	c := *q
	c.Where = l.where(q.Where)
	return l.Migrator.Select(ctx, &c)
}

func (l loose) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	c := *q
	c.Where = l.where(q.Where)
	return l.Migrator.Delete(ctx, &c)
}

// TestDeleteKeepsAccountsOfOthers covers an id that the database takes for that
// of other accounts. Deleting the provider must not delete all passwords.
func TestDeleteKeepsAccountsOfOthers(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{}, looseDatabase(t))
	mallory := s.user(t, "mallory@evil.example.com")
	mallory.Post(t, "/sso/register", oidc(nil, object{"providerId": "cređential"})).Want(t, 200)
	mallory.Post(t, "/sso/delete-provider", object{"providerId": "cređential"}).Want(t, 200)
	if n := s.count[betterauth.Account](t); n != 2 {
		t.Errorf("%d accounts are left, want the passwords of both users", n)
	}
	s.Client().SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password).Want(t, 200)
}

// TestResponseURLNamesProviderExactly covers a response at the URL of an id that
// the database takes for that of the provider. Whoever registered the provider
// could otherwise sign in to accounts of the id in the URL, such as "google".
func TestResponseURLNamesProviderExactly(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{SAML: sso.SAMLOptions{AllowIDPInitiated: true}}, looseDatabase(t))
	victim := s.google(t, "victim@example.com", true)
	if signedIn(t, victim) != "victim@example.com" {
		t.Fatal("the victim has no Google account")
	}
	account, err := s.DB().First[betterauth.Account](t.Context(), db.Eq("accountId", "google-victim@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	s.user(t, "mallory@evil.example.com").Post(t, "/sso/register", s.samlInput(nil, object{"providerId": "gøøgle", "domain": "evil.example.com"})).Want(t, 200)
	f := s.unsolicited("google")
	a := f.answer()
	a.NameID = account.AccountID
	browser, r := f.post(t, a)
	if who := signedIn(t, browser); who != "" {
		t.Errorf("signed in as %s, sent to %s", who, r.Location())
	}
}

// TestLongDomains sends names with many labels and long lists. Anybody can do
// that, and the work once grew with the square of the length.
func TestLongDomains(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	s.register(t, oidc(nil, nil))
	var list strings.Builder
	for i := range 40_000 {
		fmt.Fprintf(&list, "x%d.com,", i)
	}
	long := strings.TrimSuffix(list.String(), ",")
	begin := time.Now()
	for name, in := range map[string]object{
		"email":  {"email": "ada@" + long},
		"domain": {"domain": long},
		"label":  {"domain": strings.Repeat("x", 1000)},
		"labels": {"domain": strings.Repeat("x.", 40_000) + "com"},
	} {
		if r := s.Client().Post(t, "/sign-in/sso", merge(in, object{"callbackURL": "/"})); r.Status != 404 {
			t.Errorf("%s: answered with %d %s", name, r.Status, r.Body)
		}
	}
	if took := time.Since(begin); took > 10*time.Second {
		t.Errorf("took %s", took)
	}
	// A name below the domain of a provider belongs to it, however long it is.
	signIn(t, s.Client(), object{"domain": strings.Repeat("x.", 200) + "example.com"})
}

// TestOneCallbackPerFlow covers a provider with the id of a social one, which the
// configuration can have. A flow ends only where it was meant to.
func TestOneCallbackPerFlow(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){"database": nil, "cookie": func(c *betterauth.Config) { c.Account.StoreStateInCookie = true }} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) { p.ID = "google" })}}, configure)
			browser := s.Client()
			state := query(t, signIn(t, browser, object{"providerId": "google"})).Get("state")
			if got := browser.Get(t, "/callback/google?code=x&state="+state).Want(t, 302).Location(); !strings.Contains(got, "error=state_mismatch") {
				t.Errorf("the social callback leads to %s", got)
			}

			social := browser.Post(t, "/sign-in/social", object{"provider": "google", "callbackURL": "/welcome", "errorCallbackURL": "/failed"}).Want(t, 200).Decode[betterauth.SignInSocialResult](t).URL
			state = query(t, social).Get("state")
			got := browser.Get(t, "/sso/callback/google?code=x&state="+state).Want(t, 302).Location()
			wantFailure(t, got, "invalid_state", "missing_sso_provider_reference")
		})
	}
}
