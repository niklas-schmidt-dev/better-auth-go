package scim_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"
	_ "github.com/microsoft/go-mssqldb"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mssql"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mysql"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

// openDatabase returns an empty database of a kind betterauthtest does not know.
func openDatabase(t *testing.T, kind string) db.Opener {
	t.Helper()
	dsn := os.Getenv("BETTERAUTH_TEST_" + strings.ToUpper(kind))
	if dsn == "" {
		t.Skipf("BETTERAUTH_TEST_%s is not set, see scripts/testdb.sh", strings.ToUpper(kind))
	}
	name := "ba_scim_" + strings.ToLower(rand.Text())
	ctx := context.WithoutCancel(t.Context())
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Error(err)
		}
	}
	open := func(driver, dsn string) *sql.DB {
		pool, err := sql.Open(driver, dsn)
		if err != nil {
			t.Fatal(err)
		}
		pool.SetMaxOpenConns(4)
		return pool
	}
	create := func(driver, drop string) {
		admin := open(driver, dsn)
		if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, err := admin.ExecContext(ctx, drop)
			check(err)
			check(admin.Close())
		})
	}
	switch kind {
	case "mysql":
		config, err := mysqldriver.ParseDSN(dsn)
		if err != nil {
			t.Fatal(err)
		}
		create("mysql", "DROP DATABASE "+name)
		config.DBName = name
		pool := open("mysql", config.FormatDSN())
		t.Cleanup(func() { check(pool.Close()) })
		return mysql.New(pool, mysql.Options{})
	case "mssql":
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		create("sqlserver", "ALTER DATABASE "+name+" SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE "+name)
		q := u.Query()
		q.Set("database", name)
		u.RawQuery = q.Encode()
		pool := open("sqlserver", u.String())
		t.Cleanup(func() { check(pool.Close()) })
		return mssql.New(pool, mssql.Options{})
	}
	client, err := mongo.Connect(options.Client().ApplyURI(dsn))
	if err != nil {
		t.Fatal(err)
	}
	database := client.Database(name)
	t.Cleanup(func() {
		check(database.Drop(ctx))
		check(client.Disconnect(ctx))
	})
	return mongodb.New(database, mongodb.Options{})
}

// TestLifecycle sends what directories send over the life of a user, over HTTP and
// to every database, and compares what the application sees.
func TestLifecycle(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		database string
		ids      db.IDs
	}{
		"sqlite": {"sqlite", db.RandomIDs}, "memory": {"memory", db.RandomIDs}, "postgres": {"postgres", db.RandomIDs}, "mysql": {"mysql", db.RandomIDs}, "mssql": {"mssql", db.RandomIDs}, "mongodb": {"mongodb", db.RandomIDs},
		"postgres, serial ids": {"postgres", db.SerialIDs}, "postgres, uuids": {"postgres", db.UUIDs}, "sqlite, serial ids": {"sqlite", db.SerialIDs},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := betterauthtest.Options{DisableTestUser: true}
			var database db.Opener
			switch c.database {
			case "sqlite", "memory", "postgres":
				o.Database = betterauthtest.Database(c.database)
			default:
				database = openDatabase(t, c.database)
			}
			lifecycle(t, o, func(cfg *betterauth.Config) {
				cfg.Advanced.IDs = c.ids
				if database != nil {
					cfg.Database = database
				}
			})
		})
	}
}

func lifecycle(t *testing.T, o betterauthtest.Options, configureAuth func(*betterauth.Config)) {
	var plugin *scim.Plugin
	var auth *betterauth.Auth
	var reject atomic.Bool
	projection := scim.Projection{
		MapRoles: func(_ context.Context, m scim.RoleMapping) ([]string, error) {
			if m.Group.ExternalID == "finance" {
				return []string{"billing-manager"}, nil
			}
			return nil, nil
		},
		RoleExists: func(_ context.Context, q scim.RoleQuery) (bool, error) { return q.Role == "billing-manager", nil },
		Reconcile: func(ctx context.Context, s scim.AccessState) error {
			var role any
			if len(s.Grants) > 0 {
				role = s.Grants[0].Role
			}
			if _, err := auth.Users.Update(ctx, s.UserID, db.Patch{"role": role}); err != nil {
				return err
			}
			if role != nil && reject.Load() {
				return errors.New("no")
			}
			return nil
		},
	}
	f := startWith(t, o, configure(scim.Config{Projection: projection}), configureAuth, quiet, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "role", Kind: db.KindString, Nullable: true}}
	})
	auth, plugin = f.Auth, f.scim
	srv := httptest.NewServer(f)
	defer srv.Close()

	check := func(what string, role any, members int) {
		t.Helper()
		user := row[betterauth.User](t, f)
		if got := user.Extra["role"]; got != role {
			t.Errorf("%s: the role is %v, want %v", what, got, role)
		}
		if m, g := len(rows[scim.MemberRow](t, f)), len(rows[scim.GrantRow](t, f)); m != members || g != map[bool]int{true: 1}[role != nil] {
			t.Errorf("%s: %d members and %d grants", what, m, g)
		}
	}
	const manager = "billing-manager"
	person := person("Riley@example.com", object{"externalId": "dir-1", "displayName": "Riley", "emails": list{object{"value": "riley@example.com", "type": "work", "primary": true}}})
	user := f.create(t, "/Users", person)
	wantError(t, f.send(t, "POST", "/Users", person), 409, "uniqueness", "SCIM User userName already exists")
	if got := f.get(t, "/Users"+filter(`userName eq "RILEY@example.com" and emails[type eq "work"].value eq "riley@EXAMPLE.com"`)); !slices.Equal(names(t, got, "id"), []string{user}) {
		t.Errorf("found %v", got)
	}
	group := f.create(t, "/Groups", with(team("Finance"), object{"externalId": "finance"}))
	path := "/Groups/" + group
	revisions := func() [2]int { return [2]int{row[scim.GroupRow](t, f).Revision, row[scim.SubjectRow](t, f).Revision} }
	before := revisions()
	check("created", nil, 0)

	reject.Store(true)
	wantError(t, f.send(t, "PATCH", path, patch(add("members", refs(user)))), 500, "", "SCIM projection reconciliation failed")
	reject.Store(false)
	check("after a failure", nil, 0)
	if revisions() != before {
		t.Error("the failure has left traces")
	}
	f.patch(t, path, add("members", refs(user)))
	check("member", manager, 1)
	f.patch(t, path, remove(`members[value eq "`+user+`"]`))
	check("removed by Okta", nil, 0)
	f.patch(t, path, add("members", refs(user)))
	f.patch(t, path, object{"op": "Remove", "path": "members", "value": refs(user)})
	check("removed by Entra ID", nil, 0)
	f.patch(t, path, add("members", refs(user)))
	check("member again", manager, 1)
	f.patch(t, "/Users/"+user, object{"op": "replace", "value": object{"active": false}})
	check("inactive", nil, 1)
	f.patch(t, "/Users/"+user, object{"op": "Replace", "path": "active", "value": "True"})
	check("active again", manager, 1)
	f.send(t, "DELETE", "/Users/"+user, nil).Want(t, 204)
	check("deleted", nil, 0)
	checkMembers(t, f.get(t, path), object{"members": list{}})
	back := f.create(t, "/Users", person)
	if back == user && !strings.Contains(t.Name(), "serial") {
		t.Error("the resource has the same id")
	}
	f.send(t, "PUT", path, with(team("Finance", back), object{"externalId": "finance"})).Want(t, 200)
	check("back", manager, 1)
	f.send(t, "DELETE", path, nil).Want(t, 204)
	check("without the Group", nil, 0)
	if res, err := plugin.API.Decommission.Call(t.Context(), scim.DecommissionInput{ConnectionID: "workforce"}); err != nil || res.Status != scim.Complete || res.ReconciledUsers != 1 {
		t.Errorf("retired: %+v, %v", res, err)
	}
	f.send(t, "GET", "/Users", nil).Want(t, 401)
}

// The requests of Okta's SCIM 2.0 test suites.
func TestOkta(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	seeded := f.create(t, "/Users", person("seed@example.com", object{"name": object{"givenName": "Seed", "familyName": "User"}, "emails": list{object{"value": "seed@example.com", "primary": true}}}))
	seen := func(t *testing.T, u object) {
		t.Helper()
		name := u["name"].(object)
		if u["id"] != seeded || name["givenName"] != "Seed" || name["familyName"] != "User" || u["userName"] != "seed@example.com" || u["active"] != true || u["emails"].(list)[0].(object)["value"] != "seed@example.com" {
			t.Errorf("got %v", u)
		}
	}
	riley := person("Riley.Okta@example.com", object{
		"name": object{"givenName": "Riley", "familyName": "Okta"}, "emails": list{object{"value": "riley@example.com", "type": "work", "primary": true}},
		"displayName": "Riley Okta", "title": "Engineer", "phoneNumbers": list{object{"value": "415.123.4567"}}, "password": "N3verSt0red!", "groups": list{}, "active": true, "locale": "en-US",
	})
	var id string
	steps := []struct {
		name string
		do   func(t *testing.T)
	}{
		{"users", func(t *testing.T) {
			got := f.get(t, "/Users?count=1&startIndex=1")
			if !equal(got["schemas"], list{"urn:ietf:params:scim:api:messages:2.0:ListResponse"}) || got["itemsPerPage"] != 1.0 || got["startIndex"] != 1.0 || got["totalResults"] != 1.0 {
				t.Errorf("got %v", got)
			}
			seen(t, got["Resources"].(list)[0].(object))
		}},
		{"user by id", func(t *testing.T) { seen(t, f.get(t, "/Users/"+seeded)) }},
		{"unknown name", func(t *testing.T) {
			for _, name := range []string{"nonexistent@example.invalid", "riley.okta@example.com"} {
				if got := f.get(t, "/Users"+filter(`userName eq "`+name+`"`)); got["totalResults"] != 0.0 || len(got["Resources"].(list)) != 0 {
					t.Errorf("got %v", got)
				}
			}
		}},
		{"unknown id", func(t *testing.T) {
			wantError(t, f.send(t, "GET", "/Users/00000000000000000000", nil), 404, "", "SCIM User not found")
		}},
		{"create", func(t *testing.T) {
			got := f.send(t, "POST", "/Users", riley).Want(t, 201).Decode[object](t)
			id = got["id"].(string)
			checkMembers(t, got, object{"active": true, "userName": "Riley.Okta@example.com", "password": nil, "groups": nil, "title": "Engineer"})
		}},
		{"created", func(t *testing.T) {
			checkMembers(t, f.get(t, "/Users/"+id), object{"userName": "Riley.Okta@example.com"})
		}},
		{"create again", func(t *testing.T) { f.send(t, "POST", "/Users", riley).Want(t, 409) }},
		{"letter case", func(t *testing.T) {
			if got := f.get(t, "/Users"+filter(`userName eq "RILEY.OKTA@EXAMPLE.COM"`)); !slices.Equal(names(t, got, "userName"), []string{"Riley.Okta@example.com"}) {
				t.Errorf("got %v", got)
			}
		}},
		{"groups", func(t *testing.T) {
			if got := f.get(t, "/Groups"); got["totalResults"] != 0.0 || !equal(got["Resources"], list{}) {
				t.Errorf("got %v", got)
			}
		}},
		{"unauthorized", func(t *testing.T) {
			f.as("").send(t, "GET", "/Users"+filter(`userName eq "x"`), nil).Want(t, 401)
			f.client.Get(t, "/scim/v2/Users", betterauthtest.WithHeader("Authorization", "Basic dXNlcjpwYXNz")).Want(t, 401)
		}},
		{"read, change and write", func(t *testing.T) {
			u := f.get(t, "/Users/"+id)
			u["name"].(object)["givenName"] = "Rileyupdate"
			got := f.send(t, "PUT", "/Users/"+id, u).Want(t, 200).Decode[object](t)
			delete(u, "meta")
			delete(got, "meta")
			if !equal(got, u) {
				t.Errorf("got  %v\nwant %v", got, u)
			}
		}},
		{"deactivate, activate, deactivate", func(t *testing.T) {
			for _, active := range []bool{false, true, false} {
				checkMembers(t, f.patch(t, "/Users/"+id, object{"op": "replace", "value": object{"active": active}}), object{"active": active})
			}
		}},
	}
	for _, s := range steps {
		if !t.Run(s.name, s.do) {
			break
		}
	}
	// Assigned again, after the user was renamed.
	first := f.create(t, "/Users", person("casey.before@example.com", object{"externalId": "00ujl29u0le5T6Aj10h7"}))
	f.patch(t, "/Users/"+first, object{"op": "replace", "value": object{"active": false}})
	res := f.send(t, "POST", "/Users", person("casey.after@example.com", object{"externalId": "00ujl29u0le5T6Aj10h7"})).Want(t, 201)
	if res.Header.Get("Location") != f.BaseURL+"/scim/v2/Users/"+first {
		t.Errorf("Location is %s", res.Header.Get("Location"))
	}
	f.send(t, "POST", "/Users", person("casey.third@example.com", object{"externalId": "00ujl29u0le5T6Aj10h7"})).Want(t, 409)
}

// Google suspends and deletes users independently of each other.
func TestGoogle(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	active, suspended := f.create(t, "/Users", person("active@example.com")), f.create(t, "/Users", person("suspended@example.com"))
	group := f.create(t, "/Groups", team("Team", active, suspended))
	f.send(t, "DELETE", "/Users/"+active, nil).Want(t, 204)
	f.patch(t, "/Users/"+suspended, object{"op": "replace", "value": object{"active": false}})
	if members := memberIDs(f.get(t, "/Groups/"+group)); !slices.Equal(members, []string{suspended}) {
		t.Errorf("members %v", members)
	}
	f.send(t, "DELETE", "/Users/"+suspended, nil).Want(t, 204)
	f.send(t, "GET", "/Users/"+suspended, nil).Want(t, 404)
	checkMembers(t, f.get(t, "/Groups/"+group), object{"members": list{}})
	schema := f.get(t, "/Schemas/"+url.PathEscape(scim.UserSchema))
	if schema["id"] != scim.UserSchema || len(schema["attributes"].(list)) != 14 {
		t.Errorf("schema %v", schema["id"])
	}
}
