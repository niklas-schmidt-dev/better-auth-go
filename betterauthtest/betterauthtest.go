// Package betterauthtest runs a complete auth server inside a test, for
// applications and plugins:
//
//	func TestProfile(t *testing.T) {
//		srv := betterauthtest.New(t, func(c *betterauth.Config) {
//			c.Plugins = append(c.Plugins, organization.New(organization.Config{}))
//		})
//		browser := srv.SignIn(t)
//		browser.Post(t, "/update-user", map[string]any{"name": "Ada"}).Want(t, 200)
//	}
//
// The server has an empty database, a user to sign in with and a fast password
// hasher. Nothing listens on a port and nothing leaves the process: a [Client]
// calls the handler directly, and outgoing requests end in a [Network] with fake
// identity providers. That makes tests parallel and usable in a
// testing/synctest bubble.
package betterauthtest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/text/unicode/norm"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// BaseURL is the origin of test servers unless the configuration sets another.
const BaseURL = "http://localhost:3000"

// Secret is the secret of test servers.
const Secret = "better-auth-secret-that-is-long-enough-for-validation-test"

// Credentials are those of a user with a password.
type Credentials struct {
	Name     string
	Email    string
	Password string
}

// TestUser returns the user every server starts with.
func TestUser() Credentials {
	return Credentials{Name: "test user", Email: "test@test.com", Password: "test123456"}
}

// Database is a kind of database for the server in a test.
type Database string

const (
	SQLite   Database = "sqlite" // in memory
	Memory   Database = "memory" // adapters/memory
	Postgres Database = "postgres"
	MySQL    Database = "mysql"
	MSSQL    Database = "mssql"
	MongoDB  Database = "mongodb"
)

// Options changes what New sets up. The zero value is what [New] uses.
type Options struct {
	// Database defaults to the environment variable BETTERAUTH_TEST_DB, then to
	// SQLite. All but SQLite and Memory need the address of a server, with the
	// right to create databases, in BETTERAUTH_TEST_POSTGRES, BETTERAUTH_TEST_MYSQL,
	// BETTERAUTH_TEST_MSSQL or BETTERAUTH_TEST_MONGODB, and the test is skipped
	// without one. Every server gets a database or schema of its own that is
	// dropped after the test. Those of SQL Server are kept and used again.
	//
	// A second server shares the database of a first one with
	// Config{Database: first.Config().Database}.
	Database Database
	// DisableTestUser starts with an empty database. That is also the case if the
	// configuration does not allow signing up with a password.
	DisableTestUser bool
	// DisableMigration does not create the tables.
	DisableMigration bool
}

// Instance is a running server with what a test needs around it.
type Instance struct {
	*betterauth.Auth
	// BaseURL is the public URL including the base path.
	BaseURL string
	// Network answers all requests the server sends.
	Network *Network
	// Google and GitHub are the providers with the ids "google" and "github".
	// Their client id and secret are "test".
	Google *IdentityProvider
	GitHub *IdentityProvider
}

// New starts a server. The functions change its configuration, which has these
// defaults: [BaseURL], [Secret], sign-in with a password, Google and GitHub, no
// rate limit. The server is closed when the test ends.
//
// Setting Config.Database to nil in a function makes the server stateless.
func New(tb testing.TB, configure ...func(*betterauth.Config)) *Instance {
	tb.Helper()
	return Options{}.New(tb, configure...)
}

// New is [New] with options.
func (o Options) New(tb testing.TB, configure ...func(*betterauth.Config)) *Instance {
	tb.Helper()
	srv := &Instance{Network: NewNetwork(), Google: NewGoogle(), GitHub: NewGitHub()}
	srv.Network.Add(srv.Google)
	srv.Network.Add(srv.GitHub)
	cfg := betterauth.Config{
		BaseURL:       BaseURL,
		Secret:        Secret,
		Database:      o.database(tb),
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true, Hasher: Hasher{}},
		Social: []oauth.Provider{
			social.GitHub(social.Config{ClientID: "test", ClientSecret: "test"}),
			social.Google(social.GoogleConfig{ClientID: "test", ClientSecret: "test"}),
		},
		RateLimit:  betterauth.RateLimitConfig{Enabled: betterauth.Off},
		HTTPClient: srv.Network.Client(),
		LookupHost: srv.Network.LookupHost,
		Logger:     slog.New(slog.NewTextHandler(tb.Output(), &slog.HandlerOptions{Level: slog.LevelDebug})),
	}
	for _, f := range configure {
		if f != nil {
			f(&cfg)
		}
	}
	auth, err := betterauth.New(tb.Context(), cfg)
	if err != nil {
		tb.Fatal(err)
	}
	srv.Auth = auth
	tb.Cleanup(func() {
		if err := auth.Close(context.WithoutCancel(tb.Context())); err != nil {
			tb.Error(err)
		}
	})
	srv.BaseURL = baseURL(auth.Config())
	if !o.DisableMigration {
		srv.Migrate(tb)
		if !o.DisableTestUser {
			srv.addTestUser(tb)
		}
	}
	// Repeating a statement after a deadlock takes a fraction of a millisecond.
	// Stored times have none, so a bubble starts at a whole one again.
	if now := time.Now(); now.Nanosecond()%1e6 != 0 {
		time.Sleep(now.Truncate(time.Millisecond).Add(time.Millisecond).Sub(now))
	}
	return srv
}

// Migrate brings the database up to date with the configuration.
func (srv *Instance) Migrate(tb testing.TB) {
	tb.Helper()
	if _, ok := srv.DB().Driver().(db.Migrator); !ok {
		return
	}
	m, err := srv.PlanMigration(tb.Context())
	if err == nil {
		err = m.Apply(tb.Context())
	}
	if err != nil {
		tb.Fatal(err)
	}
}

func (srv *Instance) addTestUser(tb testing.TB) {
	tb.Helper()
	cfg := srv.Config()
	if !cfg.EmailPassword.Enabled || cfg.EmailPassword.DisableSignUp {
		return
	}
	call := betterauth.RawCall{Body: map[string]any{
		"name": TestUser().Name, "email": TestUser().Email, "password": TestUser().Password,
	}}
	if cfg.DynamicBaseURL != nil {
		call.Header = srv.Client().Header()
	}
	res, err := srv.CallByName(tb.Context(), "signUpEmail", call)
	if err != nil {
		tb.Fatalf("sign up the test user: %v", err)
	}
	if res.Status != http.StatusOK {
		tb.Fatalf("sign up the test user: status %d: %s", res.Status, res.Body)
	}
}

// Client returns a new browser without cookies.
func (srv *Instance) Client() *Client { return NewClient(srv.Auth, srv.BaseURL, srv.Network) }

// SignIn returns a new browser in which the test user is signed in.
func (srv *Instance) SignIn(tb testing.TB) *Client {
	tb.Helper()
	c := srv.Client()
	c.SignIn(tb, TestUser().Email, TestUser().Password)
	return c
}

// baseURL returns the URL clients use. For a server with several hosts it is the
// first one, with wildcards filled in.
func baseURL(cfg *betterauth.Config) string {
	origin := cfg.BaseURL
	if d := cfg.DynamicBaseURL; d != nil {
		host := d.AllowedHosts[0]
		if i := slices.IndexFunc(d.AllowedHosts, func(h string) bool { return !strings.ContainsAny(h, "*?") }); i >= 0 {
			host = d.AllowedHosts[i]
		}
		if _, rest, ok := strings.Cut(host, "://"); ok {
			host = rest
		}
		host = strings.NewReplacer("*", "test", "?", "x").Replace(host)
		scheme := d.Protocol
		if scheme != betterauth.HTTPS {
			scheme = betterauth.HTTP
		}
		origin = string(scheme) + "://" + host
	}
	if origin == "" {
		origin = BaseURL
	}
	u, err := url.Parse(origin)
	if err != nil || strings.Trim(u.Path, "/") != "" {
		return strings.TrimRight(origin, "/")
	}
	return strings.TrimRight(origin, "/") + strings.TrimRight(cfg.BasePath, "/")
}

func (o Options) database(tb testing.TB) db.Opener {
	if o.Database != "" {
		return openTestDatabase(tb, o.Database)
	}
	name := Database(os.Getenv("BETTERAUTH_TEST_DB"))
	database := openTestDatabase(tb, name)
	if name == MongoDB {
		return withoutSerialIDs{database, tb}
	}
	return database
}

// Hasher is a password hasher that takes no time and protects nothing.
type Hasher struct{}

// Hash implements betterauth.PasswordHasher.
func (Hasher) Hash(_ context.Context, password string) (string, error) {
	sum := sha256.Sum256([]byte(norm.NFKC.String(password))) // like the real one
	return "$test$sha256$" + hex.EncodeToString(sum[:]), nil
}

// Verify implements betterauth.PasswordHasher.
func (h Hasher) Verify(ctx context.Context, hash, password string) (bool, error) {
	want, err := h.Hash(ctx, password)
	return hash == want, err
}
