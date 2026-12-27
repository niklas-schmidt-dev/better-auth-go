package organization_test

import (
	"context"
	"crypto/rand"
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	_ "github.com/microsoft/go-mssqldb"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mssql"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mysql"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// database is one kind of database for tests of what depends on it.
type database struct {
	name    string
	options betterauthtest.Options
	open    func(t *testing.T) db.Opener // instead of that of options
	// transactions is false if the database cannot roll back.
	transactions bool
}

func (d database) configure(t *testing.T) func(*betterauth.Config) {
	if d.open == nil {
		return nil
	}
	o := d.open(t)
	return func(c *betterauth.Config) { c.Database = o }
}

var databases = []database{
	{name: "sqlite", options: betterauthtest.Options{Database: "sqlite"}, transactions: true},
	{name: "memory", options: betterauthtest.Options{Database: "memory"}, transactions: true},
	{name: "postgres", options: betterauthtest.Options{Database: "postgres"}, transactions: true},
	{name: "mysql", open: func(t *testing.T) db.Opener { return mysql.New(newMySQL(t), mysql.Options{}) }, transactions: true},
	{name: "mysql without transactions", open: func(t *testing.T) db.Opener { return mysql.New(newMySQL(t), mysql.Options{DisableTransactions: true}) }},
	{name: "mssql", open: func(t *testing.T) db.Opener { return mssql.New(newMSSQL(t), mssql.Options{}) }, transactions: true},
	{name: "mongodb", open: func(t *testing.T) db.Opener { return mongodb.New(newMongo(t), mongodb.Options{}) }, transactions: true},
}

func variable(t *testing.T, name string) string {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		t.Skip(name + " is not set, see scripts/testdb.sh")
	}
	return v
}

func newMySQL(t *testing.T) *sql.DB {
	t.Helper()
	config, err := mysqldriver.ParseDSN(variable(t, "BETTERAUTH_TEST_MYSQL"))
	if err != nil {
		t.Fatal(err)
	}
	open := func(c *mysqldriver.Config) *sql.DB {
		connector, err := mysqldriver.NewConnector(c)
		if err != nil {
			t.Fatal(err)
		}
		pool := sql.OpenDB(connector)
		pool.SetMaxOpenConns(6)
		t.Cleanup(func() { pool.Close() })
		return pool
	}
	admin, name := open(config), "ba_test_"+strings.ToLower(rand.Text())
	if _, err := admin.ExecContext(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.WithoutCancel(t.Context()), "DROP DATABASE "+name); err != nil {
			t.Error(err)
		}
	})
	config = config.Clone()
	config.DBName = name
	return open(config)
}

func newMongo(t *testing.T) *mongo.Database {
	t.Helper()
	client, err := mongo.Connect(options.Client().ApplyURI(variable(t, "BETTERAUTH_TEST_MONGODB")))
	if err != nil {
		t.Fatal(err)
	}
	d := client.Database("ba_test_" + strings.ToLower(rand.Text()))
	t.Cleanup(func() {
		ctx := context.WithoutCancel(t.Context())
		if err := d.Drop(ctx); err != nil {
			t.Error(err)
		}
		if err := client.Disconnect(ctx); err != nil {
			t.Error(err)
		}
	})
	return d
}

func newMSSQL(t *testing.T) *sql.DB {
	t.Helper()
	dsn := variable(t, "BETTERAUTH_TEST_MSSQL")
	open := func(dsn string) *sql.DB {
		pool, err := sql.Open("sqlserver", dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pool.Close() })
		return pool
	}
	admin, name := open(dsn), "ba_test_"+strings.ToLower(rand.Text())
	if _, err := admin.ExecContext(t.Context(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.WithoutCancel(t.Context()), "ALTER DATABASE "+name+" SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE "+name); err != nil {
			t.Error(err)
		}
	})
	return open(strings.Replace(dsn, "database=master", "database="+name, 1))
}

// Users can be gone in a database without foreign keys. Their memberships are not
// shown, but count for a limit like the others.
func TestMembersWithUsers(t *testing.T) {
	t.Parallel()
	c := organization.Config{Tables: organization.Tables{Member: db.TableOptions{Extra: []*db.Column{
		{Name: "title", Kind: db.KindString, Nullable: true, ReadOnly: true},
		{Name: "note", Kind: db.KindString, Nullable: true, ReadOnly: true, Hidden: true},
	}}}}
	onDatabases(t, c, func(t *testing.T, a *app, d database) {
		o := a.create(t, a.owner, "acme")
		other := a.create(t, a.person(t, "other@example.com"), "other")
		var gone []string
		for i := range 7 {
			p := a.person(t, "user"+strconv.Itoa(i)+"@example.com")
			a.insert(t, &organization.Member{OrganizationID: o.ID, UserID: p.ID, Role: "member" + strconv.Itoa(i), CreatedAt: time.Now(), Extra: db.Values{"title": "t" + strconv.Itoa(i), "note": "secret"}})
			if i%3 == 1 {
				gone = append(gone, p.ID)
			}
		}
		if _, err := a.DB().Delete[betterauth.User](t.Context(), db.In("id", gone)); err != nil {
			t.Fatal(err)
		}
		if left := a.count[organization.Member](t, db.In("userId", gone)); d.name == "mongodb" && left != len(gone) {
			t.Fatalf("%d memberships without a user, the test needs %d", left, len(gone))
		}
		want := func(q ...db.Query) (list []string) {
			t.Helper()
			members, err := a.DB().Find[organization.Member](t.Context(), append(q, db.Eq("organizationId", o.ID))...)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range members {
				if u, err := a.Users.Get(t.Context(), m.UserID); err == nil {
					list = append(list, fmt.Sprint(m.ID, m.Role, m.Extra["title"], u.ID, u.Name, u.Email))
				}
			}
			return list
		}
		got := func(members []organization.MemberWithUser) (list []string) {
			t.Helper()
			for _, m := range members {
				if _, ok := m.Extra["note"]; ok {
					t.Errorf("a hidden column is shown: %+v", m)
				}
				list = append(list, fmt.Sprint(m.ID, m.Role, m.Extra["title"], m.User.ID, m.User.Name, m.User.Email))
			}
			return list
		}
		full := func(limit int) []string {
			t.Helper()
			return got(call(t, a.org.API.GetFull, a.owner, organization.GetFullInput{MembersLimit: bind.Number(limit)}).Members)
		}
		equal(t, "full organization", full(0), want())
		for limit := range 9 {
			if limit > 0 {
				equal(t, fmt.Sprint("full organization, limit ", limit), full(limit), want(db.Limit(limit)))
			}
			in := organization.ListMembersInput{Limit: 3, Offset: bind.Number(limit), SortBy: "role", SortDirection: "desc"}
			equal(t, fmt.Sprint("sorted list, offset ", limit), got(call(t, a.org.API.ListMembers, a.owner, in).Members), want(db.OrderByDesc("role"), db.Limit(3), db.Offset(limit)))
		}
		in := organization.ListMembersInput{FilterField: "role", FilterOperator: "in", FilterValue: []any{"member1", "member2", "member3"}, SortBy: "role"}
		equal(t, "filtered list", got(call(t, a.org.API.ListMembers, a.owner, in).Members), want(db.In("role", []string{"member1", "member2", "member3"}), db.OrderBy("role")))

		// An organization that is gone, or of somebody else, for a user who is in others.
		refused(t, a.org.API.Get, a.owner, organization.GetInput{OrganizationID: other.ID}, http.StatusForbidden, organization.ErrUserNotMember)
		refused(t, a.org.API.Get, a.owner, organization.GetInput{OrganizationSlug: "unknown"}, http.StatusBadRequest, organization.ErrOrganizationNotFound)
		if got := call(t, a.org.API.Get, a.owner, organization.GetInput{OrganizationSlug: "acme"}); got.ID != o.ID {
			t.Errorf("got %+v", got)
		}
	})
}

// Reading an organization takes one query for it together with the membership.
func TestReadStatements(t *testing.T) {
	t.Parallel()
	most := []int32{2, 5}
	for _, name := range []betterauthtest.Database{"sqlite", "postgres", "mysql", "mssql", "mongodb"} {
		t.Run(string(name), func(t *testing.T) {
			t.Parallel()
			var statements atomic.Int32
			a := startOn(t, betterauthtest.Options{Database: name}, organization.Config{}, func(c *betterauth.Config) {
				c.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
					if op.Attribute(betterauth.AttrDBOperation) != nil {
						statements.Add(1)
					}
					return ctx, func(betterauth.Outcome) {}
				}
			})
			a.create(t, a.owner, "acme")
			for i, path := range []string{"get-organization", "get-full-organization"} {
				statements.Store(0)
				a.owner.Get(t, "/organization/"+path).Want(t, http.StatusOK)
				if n := statements.Load(); n > most[i] { // with the session
					t.Errorf("%s takes %d statements, want %d", path, n, most[i])
				}
			}
		})
	}
}
