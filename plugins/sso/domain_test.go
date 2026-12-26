package sso_test

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

// zone answers TXT queries. A query waits for hold, if that is set.
type zone struct {
	mu      sync.Mutex
	records map[string][]string
	queries []string
	hold    func()
}

func (z *zone) set(name string, records ...string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.records == nil {
		z.records = map[string][]string{}
	}
	z.records[name] = records
}

func (z *zone) lookup(_ context.Context, name string) ([]string, error) {
	z.mu.Lock()
	z.queries = append(z.queries, name)
	records, ok := z.records[name]
	hold := z.hold
	z.mu.Unlock()
	if hold != nil {
		hold()
	}
	if !ok {
		return nil, errors.New("no such host")
	}
	return records, nil
}

// verifying starts a server with domain verification.
func verifying(t *testing.T, z *zone, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	return start(t, sso.Config{DomainVerification: sso.DomainVerification{Enabled: true, LookupTXT: z.lookup}}, configure...)
}

// registerToken registers a provider and returns its token.
func registerToken(t *testing.T, owner *betterauthtest.Client, in object) string {
	t.Helper()
	r := owner.Post(t, "/sso/register", oidc(nil, in)).Want(t, 200).Decode[sso.RegisteredProvider](t)
	if len(r.DomainVerificationToken) != 24 || r.DomainVerified == nil || *r.DomainVerified {
		t.Errorf("registered %+v", r)
	}
	return r.DomainVerificationToken
}

func TestDomainVerification(t *testing.T) {
	t.Parallel()
	const label = "_better-auth-token-corp"
	for name, c := range map[string]struct {
		domain  string
		records map[string][]string // $ stands for the token
		message string              // "" if the proof is enough
		queries []string
	}{
		"token":                {domain: "hello.com", records: map[string][]string{label + ".hello.com": {"$"}}},
		"name and token":       {domain: "hello.com", records: map[string][]string{label + ".hello.com": {label + "=$"}}},
		"among others":         {domain: "hello.com", records: map[string][]string{label + ".hello.com": {"google-site-verification=x", "v=spf1 ~all", " $ "}}},
		"URL as the domain":    {domain: "http://hello.com:8081/x", records: map[string][]string{label + ".hello.com": {"$"}}, queries: []string{label + ".hello.com"}},
		"token as a substring": {domain: "hello.com", records: map[string][]string{label + ".hello.com": {"x$", "$x", "other=$"}}, message: "Unable to verify domain ownership for hello.com. Try again later"},
		"no record":            {domain: "hello.com", message: "Unable to verify domain ownership for hello.com. Try again later"},
		"parent domain":        {domain: "sub.hello.com", records: map[string][]string{label + ".hello.com": {"$"}}, message: "Unable to verify domain ownership for sub.hello.com. Try again later"},
		"all of several":       {domain: "a.com, B.com", records: map[string][]string{label + ".a.com": {"$"}, label + ".b.com": {"$"}}, queries: []string{label + ".a.com", label + ".b.com"}},
		"one of several":       {domain: "https://attacker.com/path,victim.com", records: map[string][]string{label + ".attacker.com": {"$"}}, message: "Unable to verify domain ownership for victim.com. Try again later"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			z := &zone{}
			s := verifying(t, z)
			owner := s.SignIn(t)
			token := registerToken(t, owner, object{"domain": c.domain})
			for name, records := range c.records {
				for i := range records {
					records[i] = strings.ReplaceAll(records[i], "$", token)
				}
				z.set(name, records...)
			}
			r := owner.Post(t, "/sso/verify-domain", object{"providerId": "corp"})
			if c.message != "" {
				if r.WantError(t, 502, sso.ErrDomainVerificationFailed); r.Message() != c.message || s.provider(t, "corp").DomainVerified() {
					t.Errorf("message %q", r.Message())
				}
				return
			}
			if r.Want(t, 204); !s.provider(t, "corp").DomainVerified() {
				t.Error("not verified")
			}
			if c.queries != nil && !slices.Equal(z.queries, c.queries) {
				t.Errorf("queries %q", z.queries)
			}
			owner.Post(t, "/sso/verify-domain", object{"providerId": "corp"}).WantError(t, 409, sso.ErrDomainVerified)
			owner.Post(t, "/sso/request-domain-verification", object{"providerId": "corp"}).WantError(t, 409, sso.ErrDomainVerified)
			// Another domain needs another proof.
			owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "domain": "changed.example.com"}).Want(t, 200)
			if s.provider(t, "corp").DomainVerified() {
				t.Error("the new domain counts as verified")
			}
		})
	}
}

func TestDomainToken(t *testing.T) {
	t.Parallel()
	for name, configure := range map[string]func(*betterauth.Config){
		"database":          func(*betterauth.Config) {},
		"secondary storage": func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				z := &zone{}
				s := verifying(t, z, configure)
				owner := s.SignIn(t)
				token := registerToken(t, owner, nil)
				again := func() string {
					return owner.Post(t, "/sso/request-domain-verification", object{"providerId": "corp"}).Want(t, 201).Decode[sso.DomainToken](t).Token
				}
				if got := again(); got != token {
					t.Errorf("token %q, want the active one", got)
				}
				z.set("_better-auth-token-corp.example.com", token)
				time.Sleep(7*24*time.Hour + time.Second)
				owner = s.SignIn(t)
				owner.Post(t, "/sso/verify-domain", object{"providerId": "corp"}).WantError(t, 404, sso.ErrNoPendingVerification)
				renewed := again()
				if renewed == token || len(renewed) != 24 {
					t.Errorf("token %q after the first one expired", renewed)
				}
				z.set("_better-auth-token-corp.example.com", renewed)
				owner.Post(t, "/sso/verify-domain", object{"providerId": "corp"}).Want(t, 204)
			})
		})
	}
}

func TestDomainVerificationRefusals(t *testing.T) {
	t.Parallel()
	z := &zone{}
	s := verifying(t, z, withOrganizations)
	owner := s.SignIn(t)
	organizationID := s.organization(t, owner, "acme")
	registerToken(t, owner, nil)
	registerToken(t, owner, object{"providerId": "acme", "organizationId": organizationID})
	long := strings.Repeat("a", 45)
	registerToken(t, owner, object{"providerId": long})
	admin, member, eve := s.user(t, "admin@example.com"), s.user(t, "member@example.com"), s.user(t, "eve@example.com")
	s.join(t, organizationID, "admin@example.com", "admin")
	s.join(t, organizationID, "member@example.com", "member")
	for _, path := range []string{"/sso/request-domain-verification", "/sso/verify-domain"} {
		s.Client().Post(t, path, object{"providerId": "corp"}).Want(t, 401)
		owner.Post(t, path, object{"providerId": "unknown"}).Want(t, 404)
		eve.Post(t, path, object{"providerId": "corp"}).Want(t, 403)
		eve.Post(t, path, object{"providerId": "acme"}).Want(t, 403)
		member.Post(t, path, object{"providerId": "acme"}).Want(t, 403)
	}
	admin.Post(t, "/sso/request-domain-verification", object{"providerId": "acme"}).Want(t, 201)
	owner.Post(t, "/sso/verify-domain", object{"providerId": long}).WantError(t, 400, sso.ErrIdentifierTooLong)
	if len(z.queries) != 0 {
		t.Errorf("queries %q", z.queries)
	}

	off := start(t, sso.Config{})
	client := off.register(t, oidc(nil, nil))
	client.Post(t, "/sso/verify-domain", object{"providerId": "corp"}).Want(t, 404)
	client.Post(t, "/sso/request-domain-verification", object{"providerId": "corp"}).Want(t, 404)
}

func TestDomainTokenPrefix(t *testing.T) {
	t.Parallel()
	z := &zone{}
	s := start(t, sso.Config{DomainVerification: sso.DomainVerification{Enabled: true, TokenPrefix: "auth-prefix", LookupTXT: z.lookup}})
	owner := s.SignIn(t)
	z.set("_auth-prefix-corp.example.com", "_auth-prefix-corp="+registerToken(t, owner, nil))
	owner.Post(t, "/sso/verify-domain", object{"providerId": "corp"}).Want(t, 204)
}

// TestDomainVerificationRace covers a provider that changes during the lookup,
// which can take long. The proof is about the domain it had before.
func TestDomainVerificationRace(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		change   func(*testing.T, *betterauthtest.Client)
		conflict bool
	}{
		"another domain": {func(t *testing.T, owner *betterauthtest.Client) {
			owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "domain": "victim.example.com"}).Want(t, 200)
		}, true},
		"deleted": {func(t *testing.T, owner *betterauthtest.Client) {
			owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 200)
		}, true},
		"replaced": {func(t *testing.T, owner *betterauthtest.Client) {
			owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 200)
			owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 200)
		}, true},
		"something else": {func(t *testing.T, owner *betterauthtest.Client) {
			owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "oidcConfig": object{"scopes": []string{"openid"}}}).Want(t, 200)
		}, false},
		"verified by another request": {func(t *testing.T, owner *betterauthtest.Client) {
			owner.Post(t, "/sso/verify-domain", object{"providerId": "corp"}).Want(t, 204)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			z := &zone{}
			s := verifying(t, z)
			owner := s.SignIn(t)
			z.set("_better-auth-token-corp.example.com", registerToken(t, owner, nil))
			z.hold = sync.OnceFunc(func() {
				z.mu.Lock()
				z.hold = nil
				z.mu.Unlock()
				c.change(t, owner)
			})
			r := owner.Post(t, "/sso/verify-domain", object{"providerId": "corp"})
			if !c.conflict {
				if r.Want(t, 204); !s.provider(t, "corp").DomainVerified() {
					t.Error("not verified")
				}
				return
			}
			if r.WantError(t, 409, sso.ErrProviderChanged); r.Message() != "SSO provider changed while domain verification was in progress. Reload the provider and try again" {
				t.Errorf("message %q", r.Message())
			}
			if n := s.count[sso.Provider](t, db.Eq("domainVerified", true)); n != 0 {
				t.Error("the provider counts as verified")
			}
		})
	}
}

// TestDomainTokenNotStored covers hooks that refuse the token. A provider that
// nobody can verify must not stay.
func TestDomainTokenNotStored(t *testing.T) {
	t.Parallel()
	for name, options := range map[string]sqlite.Options{"with transactions": {}, "without transactions": {DisableTransactions: true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			veto, broken := false, false
			s := verifying(t, &zone{}, func(c *betterauth.Config) {
				pool, err := sql.Open("sqlite", ":memory:")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = pool.Close() })
				c.Database = sqlite.New(pool, options)
				c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
					if veto {
						return betterauth.ErrCancelWrite
					}
					return nil
				}
				c.DatabaseHooks.Verification.AfterCreate = func(context.Context, *betterauth.Verification) error {
					if broken {
						return errors.New("after hook failed")
					}
					return nil
				}
			})
			owner := s.SignIn(t)
			veto = true
			if r := owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 500); r.Code() != "FAILED_TO_CREATE_VERIFICATION" {
				t.Errorf("code %q", r.Code())
			}
			if n := s.count[sso.Provider](t); n != 0 {
				t.Errorf("%d providers", n)
			}
			veto = false
			registerToken(t, owner, nil)
			if err := s.Verifications.Delete(t.Context(), "_better-auth-token-corp"); err != nil {
				t.Fatal(err)
			}
			veto = true
			if r := owner.Post(t, "/sso/request-domain-verification", object{"providerId": "corp"}).Want(t, 500); r.Code() != "FAILED_TO_CREATE_VERIFICATION" {
				t.Errorf("code %q", r.Code())
			}
			// Everything is stored if only a hook behind it fails.
			veto, broken = false, true
			owner.Post(t, "/sso/register", oidc(nil, object{"providerId": "other"})).Want(t, 500)
			if _, err := s.Verifications.Get(t.Context(), "_better-auth-token-other"); err != nil || s.provider(t, "other") == nil {
				t.Errorf("token: %v", err)
			}
		})
	}
}

// TestDomainVerificationTurnedOnLater covers providers without the column.
func TestDomainVerificationTurnedOnLater(t *testing.T) {
	t.Parallel()
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	shared := func(c *betterauth.Config) { c.Database = sqlite.New(pool, sqlite.Options{}) }
	before := start(t, sso.Config{}, shared)
	before.register(t, oidc(nil, nil))
	z := &zone{}
	s := &server{}
	p := sso.New(sso.Config{DomainVerification: sso.DomainVerification{Enabled: true, LookupTXT: z.lookup}})
	s.Instance = betterauthtest.Options{DisableTestUser: true}.New(t, shared, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) })
	owner := s.Client()
	owner.SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)
	if r := owner.Post(t, "/sign-in/sso", object{"providerId": "corp", "callbackURL": "/x"}); r.Status != 401 {
		t.Errorf("status %d", r.Status)
	}
	token := owner.Post(t, "/sso/request-domain-verification", object{"providerId": "corp"}).Want(t, 201).Decode[sso.DomainToken](t).Token
	z.set("_better-auth-token-corp.example.com", token)
	owner.Post(t, "/sso/verify-domain", object{"providerId": "corp"}).Want(t, 204)
	if info := owner.Get(t, "/sso/get-provider?providerId=corp").Decode[sso.ProviderInfo](t); !info.DomainVerified {
		t.Error("not verified")
	}
}

// TestDomainTokenLookupFails covers a database that fails in the middle of a
// registration, so that nobody knows whether the token is stored.
func TestDomainTokenLookupFails(t *testing.T) {
	t.Parallel()
	database, configure := newProbe(t)
	veto, broken := false, false
	s := verifying(t, &zone{}, configure, func(c *betterauth.Config) {
		c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error {
			if veto {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
		c.DatabaseHooks.Verification.AfterCreate = func(context.Context, *betterauth.Verification) error {
			if broken {
				return errors.New("after hook failed")
			}
			return nil
		}
	})
	owner := s.SignIn(t)
	*database.selecting = func(table string) error {
		if table == "verification" {
			return errors.New("lookup failed")
		}
		return nil
	}
	veto = true
	if r := owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 500); r.Code() != "FAILED_TO_CREATE_VERIFICATION" {
		t.Errorf("code %q", r.Code())
	}
	veto, broken = false, true
	owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 500)
	*database.selecting, broken = nil, false
	if n := s.count[sso.Provider](t); n != 0 {
		t.Errorf("%d providers", n)
	}
	// The token that was left behind does not vouch for the next provider.
	left, err := s.Verifications.Get(t.Context(), "_better-auth-token-corp")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond) // two values of one millisecond have no order
	token := registerToken(t, owner, nil)
	if now, err := s.Verifications.Get(t.Context(), "_better-auth-token-corp"); err != nil || now.Value != token || left.Value == token {
		t.Errorf("token %q, now stored %+v, left %q, error %v", token, now, left.Value, err)
	}
}
