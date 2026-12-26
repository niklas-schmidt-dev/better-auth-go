package scim_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

func TestConfig(t *testing.T) {
	t.Parallel()
	credential := func(change func(*scim.Credential)) scim.Config {
		c := scim.Credential{ID: "primary", Token: "token"}
		change(&c)
		return scim.Config{Connections: []scim.Connection{{ID: "a", Credentials: []scim.Credential{c}}}}
	}
	two := func(a, b scim.Connection) scim.Config { return scim.Config{Connections: []scim.Connection{a, b}} }
	valid := []scim.Credential{{ID: "primary", Token: "token"}}
	verify := func(context.Context, string) (*scim.Verification, error) { return nil, nil }
	const secret = "0123456789abcdef0123456789abcdef"
	for name, c := range map[string]struct {
		config scim.Config
		want   string
	}{
		"nothing":               {scim.Config{}, "one of Connections, VerifyToken and Managed is required"},
		"empty id":              {scim.Config{Connections: []scim.Connection{{Credentials: valid}}}, "between 1 and 255 characters"},
		"id with blanks":        {scim.Config{Connections: []scim.Connection{{ID: " a", Credentials: valid}}}, "no blanks around it"},
		"long id":               {scim.Config{Connections: []scim.Connection{{ID: strings.Repeat("a", 256), Credentials: valid}}}, "between 1 and 255 characters"},
		"reserved id":           {scim.Config{Connections: []scim.Connection{{ID: "ba_scim_connection_x", Credentials: valid}}}, "is reserved"},
		"same id":               {two(scim.Connection{ID: "a", Credentials: valid}, scim.Connection{ID: "a", Credentials: []scim.Credential{{ID: "primary", Token: "other"}}}), "the id is not unique"},
		"no credentials":        {scim.Config{Connections: []scim.Connection{{ID: "a"}}}, "Credentials or Config.VerifyToken is required"},
		"domain with blanks":    {scim.Config{Connections: []scim.Connection{{ID: "a", ProvisioningDomainID: "a ", Credentials: valid}}}, "ProvisioningDomainID must have"},
		"empty credential id":   {credential(func(c *scim.Credential) { c.ID = "" }), "the id must have"},
		"empty token":           {credential(func(c *scim.Credential) { c.Token = "" }), "the token is empty"},
		"token with blanks":     {credential(func(c *scim.Credential) { c.Token = "a b" }), "contains blanks"},
		"no scopes":             {credential(func(c *scim.Credential) { c.Scopes = []scim.Scope{} }), "the scopes are empty"},
		"scope twice":           {credential(func(c *scim.Credential) { c.Scopes = []scim.Scope{scim.UsersRead, scim.UsersRead} }), "repeated"},
		"unknown scope":         {credential(func(c *scim.Credential) { c.Scopes = []scim.Scope{"scim.all"} }), "unknown"},
		"same token":            {two(scim.Connection{ID: "a", Credentials: valid}, scim.Connection{ID: "b", Credentials: valid}), "the token is used twice"},
		"same credential id":    {scim.Config{Connections: []scim.Connection{{ID: "a", Credentials: []scim.Credential{{ID: "x", Token: "1"}, {ID: "x", Token: "2"}}}}}, "the id is not unique"},
		"short managed secret":  {scim.Config{Managed: scim.ManagedConfig{Secret: "short"}}, "at least 32 characters"},
		"managed, no secret":    {scim.Config{VerifyToken: verify, Managed: scim.ManagedConfig{MaxActiveCredentials: 3}}, "at least 32 characters"},
		"too many slots":        {scim.Config{Managed: scim.ManagedConfig{Secret: secret, MaxActiveCredentials: 101}}, "between 1 and 100"},
		"negative slots":        {scim.Config{Managed: scim.ManagedConfig{Secret: secret, MaxActiveCredentials: -1}}, "between 1 and 100"},
		"negative interval":     {scim.Config{Managed: scim.ManagedConfig{Secret: secret, LastUsedInterval: -1}}, "must not be negative"},
		"roles without a check": {scim.Config{VerifyToken: verify, Projection: scim.Projection{MapRoles: everyoneIs("x").MapRoles, Reconcile: everyoneIs("x").Reconcile}}, "needs Projection.RoleExists"},
		"roles without effect":  {scim.Config{VerifyToken: verify, Projection: scim.Projection{MapRoles: everyoneIs("x").MapRoles, RoleExists: everyoneIs("x").RoleExists}}, "Projection.Reconcile is required"},

		"only a verifier":                {scim.Config{VerifyToken: verify}, ""},
		"only a catalog":                 {scim.Config{Managed: scim.ManagedConfig{Secret: secret}}, ""},
		"no credentials, but a verifier": {scim.Config{VerifyToken: verify, Connections: []scim.Connection{{ID: "a"}}}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			auth, err := betterauth.New(t.Context(), betterauth.Config{
				BaseURL: "http://localhost:3000", Secret: betterauthtest.Secret, Database: memory.New(), Plugins: []betterauth.Plugin{scim.New(c.config)},
			})
			if err == nil {
				defer auth.Close(context.WithoutCancel(t.Context()))
			}
			if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %s", err, c.want)
			}
			if err != nil && strings.Contains(err.Error(), `"token"`) {
				t.Errorf("the error shows the token: %v", err)
			}
		})
	}
}

func TestAuthentication(t *testing.T) {
	t.Parallel()
	const missing, wrong = "SCIM bearer token is required", "Invalid SCIM bearer token"
	f := start(t, scim.Config{Connections: []scim.Connection{{ID: "workforce", Credentials: []scim.Credential{
		{ID: "new", Token: token}, {ID: "old", Token: "old-token", ExpiresAt: time.Now().Add(time.Hour)}, {ID: "expired", Token: "expired-token", ExpiresAt: time.Now().Add(-time.Second)},
		{ID: "users", Token: "users-token", Scopes: []scim.Scope{scim.UsersRead}}, {ID: "groups", Token: "groups-token", Scopes: []scim.Scope{scim.GroupsRead, scim.GroupsWrite}},
	}}}})
	for name, c := range map[string]struct{ header, detail string }{
		"none":         {"", missing},
		"basic":        {"Basic dXNlcjpwYXNz", missing},
		"without word": {token, missing},
		"empty":        {"Bearer ", missing},
		"wrong":        {"Bearer wrong", wrong},
		"expired":      {"Bearer expired-token", wrong},
		"prefix":       {"Bearer " + token[:5], wrong},
		"with more":    {"Bearer " + token + " x", wrong},
		"in capitals":  {"Bearer " + strings.ToUpper(token), wrong},
		"managed":      {"Bearer ba_scim_credential_a.b", wrong},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, path := range []string{"/Users", "/Groups", "/Users/x"} {
				res := f.client.Get(t, "/scim/v2"+path, betterauthtest.WithHeader("Authorization", c.header))
				wantError(t, res, 401, "", c.detail)
				if got := res.Header.Get("WWW-Authenticate"); got != `Bearer realm="SCIM"` {
					t.Errorf("WWW-Authenticate is %q", got)
				}
			}
		})
	}
	for _, header := range []string{"Bearer " + token, "bearer   " + token, "Bearer old-token"} {
		f.client.Get(t, "/scim/v2/Users", betterauthtest.WithHeader("Authorization", header)).Want(t, 200)
	}
	for _, c := range []struct {
		token, method, path, missing string
		body                         any
	}{
		{"users-token", "GET", "/Users", "", nil},
		{"users-token", "GET", "/Groups", "scim.groups.read", nil},
		{"users-token", "POST", "/Users", "scim.users.write", person("a@example.com")},
		{"users-token", "PATCH", "/Users/x", "scim.users.write", patch()},
		{"users-token", "DELETE", "/Groups/x", "scim.groups.write", nil},
		{"groups-token", "GET", "/Groups", "", nil},
		{"groups-token", "GET", "/Users/x", "scim.users.read", nil},
		{"groups-token", "PUT", "/Users/x", "scim.users.write", person("a@example.com")},
	} {
		res := f.as(c.token).send(t, c.method, c.path, c.body)
		if c.missing == "" {
			res.Want(t, 200)
			continue
		}
		wantError(t, res, 403, "", "The SCIM bearer token is missing the "+c.missing+" scope")
	}
	if n := len(rows[scim.UserRow](t, f)); n != 0 {
		t.Errorf("%d Users", n)
	}
}

func TestCredentialExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := start(t, scim.Config{Connections: []scim.Connection{{ID: "workforce", Credentials: []scim.Credential{{ID: "a", Token: token, ExpiresAt: time.Now().Add(time.Hour)}}}}})
		f.get(t, "/Users")
		time.Sleep(time.Hour)
		f.send(t, "GET", "/Users", nil).Want(t, 401)
	})
}

// verifier answers with what a test has set for a token.
type verifier struct {
	mu      sync.Mutex
	answers map[string]*scim.Verification
	called  func()
}

var errStoreDown = errors.New("the credential store is down")

func (v *verifier) verify(ctx context.Context, token string) (*scim.Verification, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if token == "down" {
		return nil, errStoreDown
	}
	if r, ok := betterauth.RequestFrom(ctx); !ok || r.Header.Get("Authorization") == "" || r.Method == "" {
		return nil, errors.New("the request has no headers")
	}
	if v.called != nil {
		v.called()
	}
	return v.answers[token], nil
}

func (v *verifier) set(token string, a *scim.Verification) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.answers[token] = a
}

func tenant(id, domain string, scopes ...scim.Scope) *scim.Verification {
	if scopes == nil {
		scopes = scim.AllScopes()
	}
	return &scim.Verification{Connection: &scim.Connection{ID: id, ProvisioningDomainID: domain}, CredentialID: "client", Scopes: scopes}
}

func TestVerifyToken(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*fixture, *verifier) {
		v := &verifier{answers: map[string]*scim.Verification{}}
		f := start(t, scim.Config{VerifyToken: v.verify, Connections: []scim.Connection{{ID: "static", ProvisioningDomainID: "home", Credentials: []scim.Credential{{ID: "a", Token: token}}}}}, func(c *betterauth.Config) {
			c.OnError.Handle = func(context.Context, error) {}
		})
		return f, v
	}
	t.Run("tenants", func(t *testing.T) {
		t.Parallel()
		f, v := setup(t)
		v.set("a", tenant("tenant-a", "workspace-a"))
		v.set("b", tenant("tenant-b", "workspace-b"))
		a := f.as("a").create(t, "/Users", person("a@example.com", object{"externalId": "shared"}))
		b := f.as("b").create(t, "/Users", person("b@example.com", object{"externalId": "shared"}))
		if got := names(t, f.as("a").get(t, "/Users"), "id"); len(got) != 1 || got[0] != a {
			t.Errorf("the first tenant sees %v", got)
		}
		wantError(t, f.as("a").send(t, "PATCH", "/Users/"+b, patch(replace("active", false))), 404, "", "SCIM User not found")
		checkMembers(t, f.as("b").get(t, "/Users/"+b), object{"active": true})
		if first, second := row[scim.UserRow](t, f, db.Eq("id", a)), row[scim.UserRow](t, f, db.Eq("id", b)); first.UserID == second.UserID || first.ProvisioningDomainID != "workspace-a" || second.ConnectionID != "tenant-b" {
			t.Errorf("stored as %+v and %+v", first, second)
		}
		if n := len(rows[scim.ConnectionRow](t, f)); n != 2 {
			t.Errorf("%d connections", n)
		}
	})
	t.Run("configured connection", func(t *testing.T) {
		t.Parallel()
		f, v := setup(t)
		v.set("oauth", &scim.Verification{ConnectionID: "static", CredentialID: "client", Scopes: []scim.Scope{scim.UsersRead}, ExpiresAt: time.Now().Add(time.Hour)})
		id := f.create(t, "/Users", person("a@example.com"))
		f.as("oauth").get(t, "/Users/"+id)
		wantError(t, f.as("oauth").send(t, "DELETE", "/Users/"+id, nil), 403, "", "The SCIM bearer token is missing the scim.users.write scope")
		if c := row[scim.ConnectionRow](t, f); c.ProvisioningDomainID != "home" {
			t.Errorf("connection %+v", c)
		}
	})
	t.Run("answers without sense", func(t *testing.T) {
		t.Parallel()
		f, v := setup(t)
		change := func(f func(*scim.Verification)) *scim.Verification {
			a := tenant("tenant", "workspace", scim.UsersRead)
			f(a)
			return a
		}
		for name, a := range map[string]*scim.Verification{
			"nil":                  nil,
			"unknown connection":   {ConnectionID: "nope", CredentialID: "c", Scopes: []scim.Scope{scim.UsersRead}},
			"both":                 change(func(v *scim.Verification) { v.ConnectionID = "static" }),
			"neither":              change(func(v *scim.Verification) { v.Connection = nil }),
			"configured id":        change(func(v *scim.Verification) { v.Connection.ID = "static" }),
			"id of the catalog":    change(func(v *scim.Verification) { v.Connection.ID = "ba_scim_connection_x" }),
			"empty id":             change(func(v *scim.Verification) { v.Connection.ID = "" }),
			"blank id":             change(func(v *scim.Verification) { v.Connection.ID = " x" }),
			"no domain":            change(func(v *scim.Verification) { v.Connection.ProvisioningDomainID = "" }),
			"long domain":          change(func(v *scim.Verification) { v.Connection.ProvisioningDomainID = strings.Repeat("x", 256) }),
			"no credential":        change(func(v *scim.Verification) { v.CredentialID = "" }),
			"no scopes":            change(func(v *scim.Verification) { v.Scopes = nil }),
			"unknown scope":        change(func(v *scim.Verification) { v.Scopes = []scim.Scope{"x"} }),
			"repeated scope":       change(func(v *scim.Verification) { v.Scopes = []scim.Scope{scim.UsersRead, scim.UsersRead} }),
			"expired":              change(func(v *scim.Verification) { v.ExpiresAt = time.Now().Add(-time.Second) }),
			"expires at this time": change(func(v *scim.Verification) { v.ExpiresAt = time.Now() }),
		} {
			v.set("x", a)
			if res := f.as("x").send(t, "GET", "/Users", nil); res.Status != 401 {
				t.Errorf("%s: status %d", name, res.Status)
			}
		}
		v.set("x", tenant("tenant", "workspace", scim.UsersRead))
		wantError(t, f.as("x").send(t, "POST", "/Users", person("a@example.com")), 403, "", "The SCIM bearer token is missing the scim.users.write scope")
		if n := len(rows[scim.ConnectionRow](t, f)) + len(rows[scim.UserRow](t, f)); n != 0 {
			t.Errorf("%d rows were written", n)
		}
	})
	t.Run("revoked", func(t *testing.T) {
		t.Parallel()
		f, v := setup(t)
		v.set("a", tenant("tenant", "workspace"))
		id := f.as("a").create(t, "/Users", person("a@example.com"))
		v.set("a", nil)
		wantError(t, f.as("a").send(t, "GET", "/Users/"+id, nil), 401, "", "Invalid SCIM bearer token")
	})
	t.Run("another domain", func(t *testing.T) {
		t.Parallel()
		f, v := setup(t)
		v.set("a", tenant("tenant", "workspace"))
		f.as("a").get(t, "/Users")
		v.set("a", tenant("tenant", "elsewhere"))
		wantError(t, f.as("a").send(t, "GET", "/Users", nil), 409, "", "The connection provisioningDomainId changed after the connection was first used")
		if c := row[scim.ConnectionRow](t, f); c.ProvisioningDomainID != "workspace" {
			t.Errorf("connection %+v", c)
		}
	})
	t.Run("failure", func(t *testing.T) {
		t.Parallel()
		f, _ := setup(t)
		res := f.as("down").send(t, "GET", "/Users", nil).Want(t, 500)
		if res.Header.Get("WWW-Authenticate") != "" || strings.Contains(string(res.Body), errStoreDown.Error()) {
			t.Errorf("got %v %s", res.Header, res.Body)
		}
	})
	t.Run("static credentials first", func(t *testing.T) {
		t.Parallel()
		f, v := setup(t)
		v.called = func() { t.Error("the application was asked for a static token") }
		f.get(t, "/Users")
		if res := f.as("ba_scim_credential_x.y").send(t, "GET", "/Users", nil); res.Status != 401 {
			t.Errorf("a token of the catalog: %d", res.Status)
		}
	})
	t.Run("retired", func(t *testing.T) {
		t.Parallel()
		f, v := setup(t)
		v.set("a", tenant("tenant", "workspace"))
		f.as("a").get(t, "/Users")
		if _, err := f.scim.API.Decommission.Call(t.Context(), scim.DecommissionInput{ConnectionID: "tenant"}); err != nil {
			t.Fatal(err)
		}
		wantError(t, f.as("a").send(t, "GET", "/Users", nil), 401, "", "SCIM connection is decommissioned")
	})
	t.Run("retired while the application answers", func(t *testing.T) {
		t.Parallel()
		f, v := setup(t)
		v.set("a", tenant("tenant", "workspace"))
		v.called = func() {
			if _, err := f.scim.API.Decommission.Call(t.Context(), scim.DecommissionInput{ConnectionID: "tenant", ProvisioningDomainID: "workspace"}); err != nil {
				t.Error(err)
			}
		}
		f.as("a").send(t, "GET", "/Users", nil).Want(t, 401)
		if c := row[scim.ConnectionRow](t, f); c.Status != scim.Complete {
			t.Errorf("connection %+v", c)
		}
	})
}

// The first requests of a connection may come at once.
func TestFirstRequests(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"memory", "postgres"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := startWith(t, betterauthtest.Options{Database: betterauthtest.Database(name), DisableTestUser: true}, configure(scim.Config{}))
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					if res := f.as(token).send(t, "GET", "/Users", nil); res.Status != 200 {
						t.Errorf("status %d: %s", res.Status, res.Body)
					}
				})
			}
			wg.Wait()
			row[scim.ConnectionRow](t, f)
		})
	}
}

// The domain of a connection is fixed, whatever the configuration says later.
func TestDomainChanges(t *testing.T) {
	t.Parallel()
	database := memory.New()
	server := func(domain string) *fixture {
		return start(t, scim.Config{Connections: []scim.Connection{{ID: "workforce", ProvisioningDomainID: domain, Credentials: []scim.Credential{{ID: "a", Token: token}}}}}, func(c *betterauth.Config) { c.Database = database })
	}
	before := server("original")
	user, group := before.create(t, "/Users", person("a@example.com")), before.create(t, "/Groups", team("Team"))
	after := server("drifted")
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/Users/" + user, nil}, {"GET", "/Groups/" + group, nil}, {"GET", "/Users", nil}, {"POST", "/Users", person("b@example.com")}, {"POST", "/Groups", team("Other")},
	} {
		wantError(t, after.send(t, c.method, c.path, c.body), 409, "", "The connection provisioningDomainId changed after the connection was first used")
	}
	if u, g, c := row[scim.UserRow](t, after), row[scim.GroupRow](t, after), row[scim.ConnectionRow](t, after); u.ProvisioningDomainID != "original" || g.ProvisioningDomainID != "original" || c.ProvisioningDomainID != "original" {
		t.Errorf("stored domains %s, %s, %s", u.ProvisioningDomainID, g.ProvisioningDomainID, c.ProvisioningDomainID)
	}
}

// withoutTransactions is a database that cannot roll back.
type withoutTransactions struct{ db.Opener }

func (o withoutTransactions) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	return plainDriver{d}, err
}

type plainDriver struct{ db.Driver }

func (plainDriver) Begin(context.Context) (db.Tx, error) { return nil, db.ErrNoTransactions }

func TestDatabaseWithoutTransactions(t *testing.T) {
	t.Parallel()
	const detail = "The scim plugin requires a database adapter with native transaction support."
	f := start(t, scim.Config{Managed: scim.ManagedConfig{Secret: "0123456789abcdef0123456789abcdef"}}, func(c *betterauth.Config) { c.Database = withoutTransactions{memory.New()} })
	wantError(t, f.send(t, "GET", "/Users", nil), 501, "", detail)
	wantError(t, f.send(t, "POST", "/Users", person("a@example.com")), 501, "", detail)
	wantError(t, f.client.Do(t, "POST", "/scim/v2/Users", betterauthtest.Raw{ContentType: "text/plain", Data: "x"}), 501, "", detail)
	ctx := t.Context()
	in := scim.CreateUserInput{UserBody: scim.UserBody{Schemas: []string{scim.UserSchema}, UserName: "a@example.com"}}
	_, err := f.scim.API.CreateUser.Call(ctx, in, credentials(token))
	if e, ok := asSCIM(err); !ok || e.Status != http.StatusNotImplemented {
		t.Errorf("CreateUser: %v", err)
	}
	if _, err := f.scim.API.ListConnections.Call(ctx, scim.ListConnectionsInput{ProvisioningDomainID: "x"}); err != nil {
		t.Errorf("reading the catalog: %v", err)
	}
	ref := scim.ConnectionRef{ConnectionID: "ba_scim_connection_x", ProvisioningDomainID: "x"}
	policy := scim.Policy{Scopes: scim.AllScopes(), ExpiresAt: time.Now().Add(time.Hour)}
	for name, call := range map[string]func() error{
		"CreateConnection": func() error {
			_, err := f.scim.API.CreateConnection.Call(ctx, scim.CreateConnectionInput{CreationRequestID: "0123456789abcdef", ProvisioningDomainID: "x", ActorID: "a", Policy: policy})
			return err
		},
		"RotateCredential": func() error {
			_, err := f.scim.API.RotateCredential.Call(ctx, scim.RotateCredentialInput{ConnectionRef: ref, ActorID: "a", Policy: policy})
			return err
		},
		"RevokeCredential": func() error {
			_, err := f.scim.API.RevokeCredential.Call(ctx, scim.RevokeCredentialInput{ConnectionRef: ref, ActorID: "a", CredentialID: "ba_scim_credential_x"})
			return err
		},
		"RetireConnection": func() error {
			_, err := f.scim.API.RetireConnection.Call(ctx, scim.RetireConnectionInput{ConnectionRef: ref, ActorID: "a"})
			return err
		},
		"Decommission": func() error {
			_, err := f.scim.API.Decommission.Call(ctx, scim.DecommissionInput{ConnectionID: "workforce", ProvisioningDomainID: "x"})
			return err
		},
		"Reconcile": func() error {
			_, err := f.scim.API.Reconcile.Call(ctx, scim.ReconcileInput{ProvisioningDomainID: "x"})
			return err
		},
	} {
		if err := call(); !errors.Is(err, scim.ErrNoTransactions) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(rows[scim.ConnectionRow](t, f)) + len(rows[scim.UserRow](t, f)) + len(rows[scim.ManagedConnectionRow](t, f)) + len(rows[betterauth.User](t, f)); n != 0 {
		t.Errorf("%d rows were written", n)
	}
}

// Hooks learn which directory a write comes from.
func TestPrincipal(t *testing.T) {
	t.Parallel()
	var got *scim.Principal
	f := start(t, scim.Config{}, func(c *betterauth.Config) {
		c.DatabaseHooks.User.BeforeCreate = func(ctx context.Context, _ *betterauth.User) error { got, _ = scim.PrincipalFrom(ctx); return nil }
	})
	f.create(t, "/Users", person("a@example.com"))
	if got == nil || got.Kind != scim.StaticBearer || got.ConnectionID != "workforce" || got.CredentialID != "primary" || len(got.Scopes) != 4 {
		t.Errorf("got %+v", got)
	}
	if _, ok := scim.PrincipalFrom(t.Context()); ok {
		t.Error("a principal without a request")
	}
}
