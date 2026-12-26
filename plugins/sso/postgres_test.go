package sso_test

import (
	"context"
	"crypto/rand"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

// pgServer is a server on PostgreSQL, where transactions really run at the same
// time.
type pgServer struct {
	*server
	pool *pgxpool.Pool
}

func onPostgres(t *testing.T, c sso.Config) *pgServer {
	t.Helper()
	dsn := os.Getenv("BETTERAUTH_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("BETTERAUTH_TEST_POSTGRES is not set, see scripts/testdb.sh")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := "ba_test_" + strings.ToLower(rand.Text())
	config.ConnConfig.RuntimeParams["search_path"], config.ConnConfig.RuntimeParams["application_name"] = name, name
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.WithoutCancel(t.Context()), "DROP SCHEMA "+name+" CASCADE"); err != nil {
			t.Error(err)
		}
		pool.Close()
	})
	if _, err := pool.Exec(t.Context(), "CREATE SCHEMA "+name); err != nil {
		t.Fatal(err)
	}
	return &pgServer{start(t, c, func(b *betterauth.Config) { b.Database = postgres.New(pool, postgres.Options{}) }), pool}
}

// waitForLock returns when a connection of the server waits for another one.
func (s *pgServer) waitForLock(t *testing.T) {
	t.Helper()
	for range 500 {
		waits := false
		err := s.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE application_name = current_setting('application_name') AND wait_event_type = 'Lock')`).Scan(&waits)
		if err != nil {
			t.Fatal(err)
		}
		if waits {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("nothing waits for a lock")
}

// TestReplacedDuringMutation covers a provider that is replaced by one with the
// same id while its owner changes it. The owner has no access to the new one.
func TestReplacedDuringMutation(t *testing.T) {
	t.Parallel()
	for path, in := range map[string]object{
		"/sso/update-provider": {"providerId": "corp", "domain": "evil.example.com"},
		"/sso/delete-provider": {"providerId": "corp"},
	} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			s := onPostgres(t, sso.Config{})
			owner := s.register(t, oidc(nil, nil))
			victim := s.employee(t, "victim@example.com")
			reply := make(chan *betterauthtest.Reply, 1)
			err := s.DB().InTx(t.Context(), func(ctx context.Context) error {
				p := s.provider(t, "corp")
				if _, err := s.DB().Delete[sso.Provider](ctx, db.Eq("id", p.ID)); err != nil {
					return err
				}
				p.ID, p.UserID = "", victim.ID
				if err := s.DB().Insert(ctx, p); err != nil {
					return err
				}
				if err := s.Accounts.Create(ctx, &betterauth.Account{UserID: victim.ID, ProviderID: "corp", AccountID: "x"}); err != nil {
					return err
				}
				go func() { reply <- owner.Post(t, path, in) }()
				s.waitForLock(t)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			(<-reply).Want(t, 404)
			if p := s.provider(t, "corp"); p.UserID != victim.ID || p.Domain != "example.com" {
				t.Errorf("provider %+v", p)
			}
			if n := s.count[betterauth.Account](t, db.Eq("providerId", "corp")); n != 1 {
				t.Errorf("%d accounts", n)
			}
		})
	}
}

// TestDeleteDuringSignIn covers a deletion that arrives while an account is
// linked. The account must not outlive the provider: another one could take the
// id.
func TestDeleteDuringSignIn(t *testing.T) {
	t.Parallel()
	linking, resume := make(chan struct{}), make(chan struct{})
	s := onPostgres(t, sso.Config{ResolveUser: func(context.Context, *sso.Identity) (sso.Resolution, error) {
		close(linking)
		<-resume
		return sso.Resolution{}, nil
	}})
	owner := s.register(t, oidc(nil, nil))
	browser := s.Client()
	target := signIn(t, browser, object{"providerId": "corp"})
	ended := make(chan string, 1)
	go func() { ended <- browser.Follow(t, target).Location() }()
	<-linking
	reply := make(chan *betterauthtest.Reply, 1)
	go func() { reply <- owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"}) }()
	s.waitForLock(t)
	close(resume)
	if got := <-ended; got != "/welcome" {
		t.Errorf("ended at %s", got)
	}
	(<-reply).Want(t, 200)
	if n := s.count[betterauth.Account](t, db.Eq("providerId", "corp")); n != 0 {
		t.Errorf("%d accounts", n)
	}
}

// TestSignInDuringDelete covers the opposite order.
func TestSignInDuringDelete(t *testing.T) {
	t.Parallel()
	deleting, resume := make(chan struct{}), make(chan struct{})
	s := onPostgres(t, sso.Config{GuardMutation: func(context.Context, *sso.Mutation) error {
		close(deleting)
		<-resume
		return nil
	}})
	owner := s.register(t, oidc(nil, nil))
	browser := s.Client()
	target := signIn(t, browser, object{"providerId": "corp"})
	reply := make(chan *betterauthtest.Reply, 1)
	go func() { reply <- owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"}) }()
	<-deleting
	ended := make(chan string, 1)
	go func() { ended <- browser.Follow(t, target).Location() }()
	s.waitForLock(t)
	close(resume)
	(<-reply).Want(t, 200)
	wantFailure(t, <-ended, "SSO_PROVIDER_CHANGED", "SSO provider changed while account linking was in progress")
	if n := s.count[betterauth.Account](t, db.Eq("providerId", "corp")); n != 0 || signedIn(t, browser) != "" {
		t.Errorf("%d accounts", n)
	}
}
