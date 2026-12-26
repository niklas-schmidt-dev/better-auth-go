package scim_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

func traced(t testing.TB, c scim.Config, change ...func(*betterauth.Config)) (*fixture, *tracer) {
	t.Helper()
	o := &tracer{Opener: memory.New()}
	return start(t, c, append(change, func(c *betterauth.Config) { c.Database = o })...), o
}

// Another request takes a name or address between the check and the write.
func TestTakenMeanwhile(t *testing.T) {
	t.Parallel()
	const userTaken, emailTaken, groupTaken = "SCIM User userName already exists", "A Better Auth User already uses this email", "SCIM Group displayName already exists"
	anyOf := func(details ...string) []string { return details }
	compete := func(t *testing.T, f *fixture) {
		f.create(t, "/Users", person("grace@example.com", object{"emails": list{object{"value": "grace@elsewhere.example"}}}))
	}
	group := func(t *testing.T, f *fixture) { f.create(t, "/Groups", team("Finance")) }
	account := func(t *testing.T, f *fixture) { f.user(t, "grace@example.com") }
	for name, c := range map[string]struct {
		op, table string
		compete   func(t *testing.T, f *fixture)
		send      func(t *testing.T, f *fixture, user, group string) *betterauthtest.Reply
		details   []string
	}{
		"create a user": {"create", "scimUser", compete, func(t *testing.T, f *fixture, _, _ string) *betterauthtest.Reply {
			return f.send(t, "POST", "/Users", person("Grace@example.com"))
		}, anyOf(userTaken)},
		"revive a user": {"update", "scimUser", compete, func(t *testing.T, f *fixture, _, _ string) *betterauthtest.Reply {
			return f.send(t, "POST", "/Users", person("grace@example.com", object{"externalId": "inactive"}))
		}, anyOf(userTaken)},
		"replace a user": {"update", "scimUser", compete, func(t *testing.T, f *fixture, user, _ string) *betterauthtest.Reply {
			return f.send(t, "PUT", "/Users/"+user, person("grace@example.com"))
		}, anyOf(userTaken)},
		"patch a user": {"update", "scimUser", compete, func(t *testing.T, f *fixture, user, _ string) *betterauthtest.Reply {
			return f.send(t, "PATCH", "/Users/"+user, patch(replace("userName", "grace@example.com")))
		}, anyOf(userTaken)},
		"address by PATCH": {"update", "user", account, func(t *testing.T, f *fixture, user, _ string) *betterauthtest.Reply {
			return f.send(t, "PATCH", "/Users/"+user, patch(replace("emails.value", "grace@example.com")))
		}, anyOf(emailTaken)},
		"address by POST": {"create", "user", account, func(t *testing.T, f *fixture, _, _ string) *betterauthtest.Reply {
			return f.send(t, "POST", "/Users", person("grace@example.com"))
		}, anyOf(emailTaken)},
		"create a group": {"create", "scimGroup", group, func(t *testing.T, f *fixture, _, _ string) *betterauthtest.Reply {
			return f.send(t, "POST", "/Groups", team("FINANCE"))
		}, anyOf(groupTaken)},
		"replace a group": {"update", "scimGroup", group, func(t *testing.T, f *fixture, _, group string) *betterauthtest.Reply {
			return f.send(t, "PUT", "/Groups/"+group, team("Finance"))
		}, anyOf(groupTaken)},
		"patch a group": {"update", "scimGroup", group, func(t *testing.T, f *fixture, _, group string) *betterauthtest.Reply {
			return f.send(t, "PATCH", "/Groups/"+group, patch(replace("displayName", "Finance")))
		}, anyOf(groupTaken)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, trace := traced(t, scim.Config{})
			user, team := f.create(t, "/Users", person("ada@example.com")), f.create(t, "/Groups", team("Team"))
			f.patch(t, "/Users/"+f.create(t, "/Users", person("inactive@example.com", object{"externalId": "inactive"})), replace("active", false))
			trace.set(once(c.op, c.table, func(context.Context) error {
				trace.set(nil)
				c.compete(t, f)
				return nil
			}))
			wantError(t, c.send(t, f, user, team), 409, "uniqueness", c.details[0])
		})
	}
}

// Any other failure stays what it is.
func TestOtherFailures(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		op, table, method, path string
		body                    func(ids map[string]string) (path string, body any)
	}{
		"create a group": {"create", "scimGroup", "POST", "", func(map[string]string) (string, any) { return "/Groups", team("New") }},
		"replace a user": {"update", "scimUser", "PUT", "", func(ids map[string]string) (string, any) { return "/Users/" + ids["user"], person("new@example.com") }},
		"patch a group": {"update", "scimGroup", "PATCH", "", func(ids map[string]string) (string, any) {
			return "/Groups/" + ids["group"], patch(replace("displayName", "New"))
		}},
		"patch a user with the address of one": {"update", "scimUser", "PATCH", "", func(ids map[string]string) (string, any) {
			return "/Users/" + ids["linked"], patch(replace("emails.value", "taken@example.com"))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, trace := traced(t, scim.Config{Identity: scim.Identity{Resolve: links}}, quiet)
			f.user(t, "taken@example.com")
			owner := f.user(t, "owner@example.com")
			ids := map[string]string{
				"user": f.create(t, "/Users", person("ada@example.com")), "group": f.create(t, "/Groups", team("Team")),
				"linked": f.create(t, "/Users", person("l@example.com", object{"externalId": "preserve:" + owner.ID})),
			}
			trace.set(func(_ context.Context, op, table string) error {
				if op == c.op && table == c.table {
					return errStoreDown
				}
				return nil
			})
			path, body := c.body(ids)
			if res := f.send(t, c.method, path, body).Want(t, 500); len(res.Body) != 0 {
				t.Errorf("body %s", res.Body)
			}
		})
	}
}

// Another request changes the User before this one has locked it.
func TestChangedMeanwhile(t *testing.T) {
	t.Parallel()
	t.Run("both changes count", func(t *testing.T) {
		t.Parallel()
		f, trace := traced(t, scim.Config{})
		path := "/Users/" + f.create(t, "/Users", person("a@example.com", object{"displayName": "Old"}))
		trace.set(once("update", "scimSubject", func(context.Context) error {
			trace.set(nil)
			f.patch(t, path, replace("active", false))
			return nil
		}))
		f.patch(t, path, replace("displayName", "New"))
		checkMembers(t, f.get(t, path), object{"displayName": "New", "active": false})
	})
	t.Run("deletion sees the latest state", func(t *testing.T) {
		t.Parallel()
		f, trace := traced(t, scim.Config{})
		id := f.create(t, "/Users", person("a@example.com", object{"externalId": "old"}))
		f.create(t, "/Groups", team("Team", id))
		trace.set(once("update", "scimGroup", func(context.Context) error {
			trace.set(nil)
			f.patch(t, "/Users/"+id, replace("externalId", "new"))
			return nil
		}))
		f.send(t, "DELETE", "/Users/"+id, nil).Want(t, 204)
		if b := row[scim.TombstoneRow](t, f); b.ExternalID != "new" {
			t.Errorf("tombstone %+v", b)
		}
	})
	t.Run("deletion sees new memberships", func(t *testing.T) {
		t.Parallel()
		f, trace := traced(t, scim.Config{})
		id := f.create(t, "/Users", person("a@example.com"))
		first, second := f.create(t, "/Groups", team("First", id)), f.create(t, "/Groups", team("Second"))
		if _, err := f.DB().UpdateAll[scim.GroupRow](t.Context(), db.Patch{"updatedAt": epoch}, db.Everything()); err != nil {
			t.Fatal(err)
		}
		trace.set(once("update", "scimSubject", func(context.Context) error {
			trace.set(nil)
			f.patch(t, "/Groups/"+second, add("members", refs(id)))
			return nil
		}))
		f.send(t, "DELETE", "/Users/"+id, nil).Want(t, 204)
		if n := len(rows[scim.MemberRow](t, f)); n != 0 {
			t.Errorf("%d members", n)
		}
		for _, id := range []string{first, second} {
			if g := row[scim.GroupRow](t, f, db.Eq("id", id)); g.UpdatedAt.Equal(epoch) {
				t.Errorf("%s does not show the change", g.DisplayName)
			}
		}
	})
	t.Run("too often", func(t *testing.T) {
		t.Parallel()
		f, trace := traced(t, scim.Config{})
		id, group := f.create(t, "/Users", person("a@example.com")), f.create(t, "/Groups", team("Team"))
		trace.set(func(_ context.Context, op, table string) error {
			if op == "update" && (table == "scimSubject" || table == "scimGroup") {
				return db.ErrNotFound // the guard never matches
			}
			return nil
		})
		wantError(t, f.send(t, "PATCH", "/Users/"+id, patch(replace("active", false))), 409, "", "The SCIM identity changed concurrently; retry the request")
		wantError(t, f.send(t, "PATCH", "/Groups/"+group, patch(add("members", refs(id)))), 409, "", "The SCIM Group changed concurrently; retry the request")
	})
}

// Groups are locked before users, users in the order of their ids and connections
// last, by every request. Otherwise two of them could wait for each other.
func TestLockOrder(t *testing.T) {
	t.Parallel()
	f, trace := traced(t, scim.Config{Projection: everyoneIs("member")})
	a, b := f.create(t, "/Users", person("a@example.com")), f.create(t, "/Users", person("b@example.com"))
	group := f.create(t, "/Groups", team("Team", a))
	f.create(t, "/Groups", team("Other", a, b))
	for _, c := range []struct {
		name, method, path string
		body               any
		want               []string
	}{
		{"change of members", "PATCH", "/Groups/" + group, patch(add("members", refs(b)), remove(`members[value eq "`+a+`"]`)), []string{"update scimGroup", "update scimSubject", "update scimSubject", "delete scimGroupMember", "create scimGroupMember", "update scimGroup", "create scimProjectionGrant", "delete scimProjectionGrant", "update scimConnectionBinding"}},
		{"deletion of a user", "DELETE", "/Users/" + b, nil, []string{"update scimGroup", "update scimGroup", "update scimSubject", "delete scimGroupMember", "update scimGroup", "delete scimProjectionGrant", "delete scimUser", "update scimSubject", "delete session", "update scimConnectionBinding"}},
	} {
		var order []string
		trace.set(func(_ context.Context, op, table string) error {
			if op != "find" && op != "count" {
				order = append(order, op+" "+table)
			}
			return nil
		})
		status := 200
		if c.method == "DELETE" {
			status = 204
		}
		f.send(t, c.method, c.path, c.body).Want(t, status)
		trace.set(nil)
		if !slices.Equal(order, c.want) {
			t.Errorf("%s\ngot  %v\nwant %v", c.name, order, c.want)
		}
	}
}

// onDatabases runs a test on databases that work differently: optimistic
// snapshots, and locks.
func onDatabases(t *testing.T, c scim.Config, test func(t *testing.T, f *fixture)) {
	for _, name := range []string{"memory", "postgres"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, startWith(t, betterauthtest.Options{Database: betterauthtest.Database(name), DisableTestUser: true}, configure(c)))
		})
	}
}

// atOnce sends requests at the same time and returns how many got each status.
func atOnce(n int, send func(i int) *betterauthtest.Reply) map[int]int {
	var wg sync.WaitGroup
	var mu sync.Mutex
	statuses := map[int]int{}
	for i := range n {
		wg.Go(func() {
			res := send(i)
			mu.Lock()
			defer mu.Unlock()
			statuses[res.Status]++
		})
	}
	wg.Wait()
	return statuses
}

func TestSameNameAtOnce(t *testing.T) {
	t.Parallel()
	onDatabases(t, scim.Config{}, func(t *testing.T, f *fixture) {
		const n = 8
		if got := atOnce(n, func(int) *betterauthtest.Reply { return f.as(token).send(t, "POST", "/Users", person("a@example.com")) }); got[201] != 1 || got[409] != n-1 {
			t.Errorf("users: %v", got)
		}
		if got := atOnce(n, func(int) *betterauthtest.Reply { return f.as(token).send(t, "POST", "/Groups", team("Team")) }); got[201] != 1 || got[409] != n-1 {
			t.Errorf("groups: %v", got)
		}
		row[scim.UserRow](t, f)
		row[scim.GroupRow](t, f)
		row[betterauth.User](t, f)
		row[scim.SubjectRow](t, f)
	})
}

// Directories repeat a request that was answered with 409 because of a conflict.
func untilDone(t testing.TB, send func() *betterauthtest.Reply) {
	for range 50 {
		res := send()
		if res.Status == http.StatusConflict {
			continue
		}
		if res.Status >= 300 {
			t.Errorf("status %d: %s", res.Status, res.Body)
		}
		return
	}
	t.Error("the conflict does not go away")
}

func TestPatchesAtOnce(t *testing.T) {
	t.Parallel()
	attributes := []string{"title", "userType", "locale", "timezone", "preferredLanguage", "displayName"}
	onDatabases(t, scim.Config{}, func(t *testing.T, f *fixture) {
		path := "/Users/" + f.create(t, "/Users", person("a@example.com"))
		var wg sync.WaitGroup
		for _, name := range attributes {
			wg.Go(func() {
				untilDone(t, func() *betterauthtest.Reply { return f.as(token).send(t, "PATCH", path, patch(replace(name, name))) })
			})
		}
		wg.Wait()
		got := f.get(t, path)
		for _, name := range attributes {
			if got[name] != name {
				t.Errorf("%s is %v", name, got[name])
			}
		}
	})
}

// Members and roles agree in the end, whatever happens at the same time.
func TestMembersAtOnce(t *testing.T) {
	t.Parallel()
	onDatabases(t, scim.Config{Projection: everyoneIs("member")}, func(t *testing.T, f *fixture) {
		const n = 4
		users, groups := make([]string, n), make([]string, n)
		for i := range n {
			users[i] = f.create(t, "/Users", person(fmt.Sprintf("u%d@example.com", i)))
			groups[i] = f.create(t, "/Groups", team(fmt.Sprintf("Group %d", i)))
		}
		var wg sync.WaitGroup
		var removed atomic.Int32
		for i := range n {
			for j := range n {
				wg.Go(func() {
					untilDone(t, func() *betterauthtest.Reply {
						return f.as(token).send(t, "PATCH", "/Groups/"+groups[i], patch(add("members", refs(users[j]))))
					})
					if i == j {
						untilDone(t, func() *betterauthtest.Reply {
							return f.as(token).send(t, "PATCH", "/Groups/"+groups[i], patch(remove(`members[value eq "`+users[j]+`"]`)))
						})
						removed.Add(1)
					}
				})
			}
		}
		wg.Wait()
		members, grants := rows[scim.MemberRow](t, f), rows[scim.GrantRow](t, f)
		if len(members) != n*n-n || len(grants) != len(members) {
			t.Fatalf("%d members and %d grants", len(members), len(grants))
		}
		for _, m := range members {
			if !slices.ContainsFunc(grants, func(g scim.GrantRow) bool { return g.SourceID == m.GroupID && g.SCIMUserID == m.SCIMUserID }) {
				t.Errorf("no grant for %+v", m)
			}
		}
	})
}

func TestFirstLinksAtOnce(t *testing.T) {
	t.Parallel()
	var user atomic.Value
	resolve := func(context.Context, scim.ResolveInput) (*scim.Link, error) {
		return &scim.Link{UserID: user.Load().(string), Profile: scim.PreserveProfile}, nil
	}
	t.Run("between the lookup and the write", func(t *testing.T) {
		t.Parallel()
		var id string
		f, trace := traced(t, scim.Config{Identity: scim.Identity{Resolve: func(context.Context, scim.ResolveInput) (*scim.Link, error) { return &scim.Link{UserID: id}, nil }}})
		id = f.user(t, "a@example.com").ID
		trace.set(once("create", "scimSubject", func(context.Context) error {
			trace.set(nil)
			f.as(otherToken).create(t, "/Users", person("other@example.com"))
			return nil
		}))
		f.create(t, "/Users", person("first@example.com"))
		if s, n := row[scim.SubjectRow](t, f), len(rows[scim.UserRow](t, f)); s.UserID != id || n != 2 {
			t.Errorf("subject %+v, %d Users", s, n)
		}
	})
	t.Run("postgres", func(t *testing.T) {
		t.Parallel()
		connections := make([]scim.Connection, 6)
		for i := range connections {
			connections[i] = scim.Connection{ID: fmt.Sprint("c", i), Credentials: []scim.Credential{{ID: "a", Token: fmt.Sprint("token-", i)}}}
		}
		f := startWith(t, betterauthtest.Options{Database: "postgres", DisableTestUser: true}, scim.Config{Connections: connections, Identity: scim.Identity{Resolve: resolve}})
		user.Store(f.user(t, "a@example.com").ID)
		var wg sync.WaitGroup
		for i := range connections {
			wg.Go(func() {
				untilDone(t, func() *betterauthtest.Reply {
					return f.as(fmt.Sprint("token-", i)).send(t, "POST", "/Users", person("x@example.com"))
				})
			})
		}
		wg.Wait()
		row[scim.SubjectRow](t, f)
		if n := len(rows[scim.UserRow](t, f)); n != len(connections) {
			t.Errorf("%d Users", n)
		}
	})
}
