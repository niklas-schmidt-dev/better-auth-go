package sso_test

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/samltest"
)

const (
	issuer   = "https://idp.example.com"
	entityID = "http://localhost:3000/saml"
	home     = betterauthtest.BaseURL
)

type object = map[string]any

// server is an auth server with the plugin, an OpenID Connect provider at issuer
// and a SAML provider, both trusted.
type server struct {
	*betterauthtest.Instance
	plugin *sso.Plugin
	idp    *betterauthtest.IdentityProvider
	saml   *samltest.IDP
}

func start(t *testing.T, c sso.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	if c.LookupHost == nil {
		c.LookupHost = resolveTo("93.184.216.34")
	}
	s := &server{plugin: sso.New(c), idp: betterauthtest.NewIdentityProvider(issuer), saml: samltest.New()}
	s.idp.SetUser(object{"sub": "idp-user-1", "email": "ada@example.com", "email_verified": true, "name": "Ada Lovelace", "picture": "https://idp.example.com/ada.png"})
	configure = append([]func(*betterauth.Config){func(b *betterauth.Config) {
		b.TrustedOrigins = append(b.TrustedOrigins, issuer, "https://saml.example.com", "https://app.example.com")
		b.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
		b.Plugins = append(b.Plugins, s.plugin)
	}}, configure...)
	s.Instance = betterauthtest.New(t, configure...)
	s.Network.Add(s.idp)
	return s
}

// withOrganizations adds the organization plugin.
func withOrganizations(b *betterauth.Config) {
	b.Plugins = append(b.Plugins, organization.New(organization.Config{}))
}

// merge returns the first object with the members of the others.
func merge(objects ...object) object {
	out := object{}
	for _, o := range objects {
		maps.Copy(out, o)
	}
	return out
}

// given drops members that are nil.
func given(o object) object {
	maps.DeleteFunc(o, func(_ string, v any) bool { return v == nil })
	return o
}

// oidc returns a registration, with changes to the configuration and to the rest.
// nil removes a member.
func oidc(config, changes object) object {
	return given(merge(object{
		"providerId": "corp", "issuer": issuer, "domain": "example.com",
		"oidcConfig": given(merge(object{"clientId": "corp-client", "clientSecret": "corp-secret"}, config)),
	}, changes))
}

// samlInput does the same for SAML.
func (s *server) samlInput(config, changes object) object {
	return given(merge(object{
		"providerId": "saml", "issuer": entityID, "domain": "example.com",
		"samlConfig": given(merge(object{
			"entryPoint": s.saml.SignOnURL, "callbackUrl": "/from-config", "idpMetadata": object{"metadata": s.saml.Metadata()},
			"mapping": object{"email": "email"},
		}, config)),
	}, changes))
}

// register adds a provider as the test user.
func (s *server) register(t *testing.T, in object) *betterauthtest.Client {
	t.Helper()
	owner := s.SignIn(t)
	owner.Post(t, "/sso/register", in).Want(t, 200)
	return owner
}

// user creates a user and returns a browser with its session.
func (s *server) user(t *testing.T, email string) *betterauthtest.Client {
	t.Helper()
	browser := s.Client()
	browser.SignUp(t, betterauthtest.Credentials{Name: "User", Email: email, Password: "password1234"})
	return browser
}

// verify marks the address of a user as verified.
func (s *server) verify(t *testing.T, email string) {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Users.Update(t.Context(), u.ID, db.Patch{"emailVerified": true}); err != nil {
		t.Fatal(err)
	}
}

// organization creates one with the user of the browser as its owner.
func (s *server) organization(t *testing.T, owner *betterauthtest.Client, slug string) string {
	t.Helper()
	return owner.Post(t, "/organization/create", object{"name": slug, "slug": slug}).Want(t, 200).Decode[struct {
		ID string `json:"id"`
	}](t).ID
}

// join makes a user a member.
func (s *server) join(t *testing.T, organizationID, email, role string) {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	m := &organization.Member{OrganizationID: organizationID, UserID: u.ID, Role: role, CreatedAt: u.CreatedAt}
	if err := s.DB().Insert(t.Context(), m); err != nil {
		t.Fatal(err)
	}
}

// signIn starts a flow and returns the URL of the identity provider.
func signIn(t *testing.T, browser *betterauthtest.Client, in object) string {
	t.Helper()
	res := browser.Post(t, "/sign-in/sso", given(merge(object{"callbackURL": "/dashboard", "errorCallbackURL": "/failed", "newUserCallbackURL": "/welcome"}, in))).Want(t, 200).Decode[sso.SignInResult](t)
	if !res.Redirect {
		t.Error("redirect is false")
	}
	return res.URL
}

// provider returns the stored provider.
func (s *server) provider(t *testing.T, id string) *sso.Provider {
	t.Helper()
	p, err := s.DB().First[sso.Provider](t.Context(), db.Eq("providerId", id))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// insert stores an OpenID Connect provider of the test user without the API.
func (s *server) insert(t *testing.T, p *sso.Provider, c *sso.OIDCConfig) {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email)
	if err != nil {
		t.Fatal(err)
	}
	c.AuthorizationEndpoint, c.TokenEndpoint, c.JWKSEndpoint = issuer+"/authorize", issuer+"/token", issuer+"/jwks"
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	p.UserID, p.Issuer, p.Domain, p.OIDCConfig = u.ID, issuer, "example.com", new(string(b))
	if err := s.DB().Insert(t.Context(), p); err != nil {
		t.Fatal(err)
	}
}

// change updates the stored provider without the API.
func (s *server) change(t *testing.T, id string, set db.Patch) {
	t.Helper()
	if _, err := s.DB().Update[sso.Provider](t.Context(), set, db.Eq("providerId", id)); err != nil {
		t.Fatal(err)
	}
}

func (s *server) count[T db.Model](t *testing.T, where ...db.Query) int {
	t.Helper()
	n, err := s.DB().Count[T](t.Context(), where...)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// signedIn returns the address of the user of a browser, or "".
func signedIn(t *testing.T, browser *betterauthtest.Client) string {
	t.Helper()
	s := browser.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.SessionUser](t)
	if s == nil {
		return ""
	}
	return s.User.Email
}

// failure returns the error and description of a redirect.
func failure(t *testing.T, location string) (code, description string) {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("error"), u.Query().Get("error_description")
}

func wantFailure(t *testing.T, location, code, description string) {
	t.Helper()
	if c, d := failure(t, location); c != code || d != description {
		t.Errorf("redirected to %s, want error %q and description %q", location, code, description)
	}
}

func query(t *testing.T, target string) url.Values {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

// decode reads JSON made from v.
func decode[T any](t *testing.T, v any) T {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// noKey is a ResolvePrivateKey that is only there.
func noKey(context.Context, sso.PrivateKeyRequest) (*sso.PrivateKey, error) { return nil, nil }

// resolveTo is a LookupHost with one answer for every name.
func resolveTo(address string) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(address)}, nil
	}
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// probe is a SQLite database that calls a function before it runs a statement
// for a table. An error of the function is that of the statement.
type probe struct {
	db.Migrator
	selecting, inserting *func(table string) error
	// caseless compares strings like the default collations of MySQL and SQL
	// Server.
	caseless bool
}

func newProbe(t *testing.T) (*probe, func(*betterauth.Config)) {
	t.Helper()
	pool, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	p := &probe{selecting: new(func(string) error), inserting: new(func(string) error)}
	return p, func(c *betterauth.Config) {
		c.Database = opened{sqlite.New(pool, sqlite.Options{DisableTransactions: true}), p}
	}
}

type opened struct {
	db.Opener
	p *probe
}

func (o opened) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	if err != nil {
		return nil, err
	}
	o.p.Migrator = d.(db.Migrator)
	return o.p, nil
}

func (p *probe) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	if f := *p.selecting; f != nil {
		if err := f(q.Table.Key); err != nil {
			return nil, err
		}
	}
	if p.caseless {
		c := *q
		c.Where = slices.Clone(q.Where)
		for i := range c.Where {
			switch c.Where[i].Value.(type) {
			case string, []any:
				c.Where[i].Fold = true
			}
		}
		q = &c
	}
	return p.Migrator.Select(ctx, q)
}

func (p *probe) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	if f := *p.inserting; f != nil {
		if err := f(q.Table.Key); err != nil {
			return nil, err
		}
	}
	return p.Migrator.Insert(ctx, q)
}
