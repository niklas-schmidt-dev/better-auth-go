package scim_test

import (
	"context"
	"fmt"
	"slices"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

// fill stores users with a User each and returns the ids of the Users.
func (f *fixture) fill(t testing.TB, n int) []string {
	t.Helper()
	ids := f.domain(t, "workforce", "workforce", n)
	for i := range ids {
		ids[i] = "scim-" + ids[i]
	}
	return ids
}

// group stores a Group with members.
func (f *fixture) group(t testing.TB, name string, members ...string) string {
	t.Helper()
	id := "group-" + name
	insert(t, f, &scim.GroupRow{ID: id, ConnectionID: "workforce", ProvisioningDomainID: "workforce", DisplayName: name, DisplayNameKey: name, OrderKey: name, CreatedAt: epoch, UpdatedAt: epoch})
	for _, m := range members {
		insert(t, f, &scim.MemberRow{ID: name + m, ConnectionID: "workforce", GroupID: id, SCIMUserID: m, Key: name + m, CreatedAt: epoch})
	}
	return id
}

func adminsOnly() scim.Projection {
	p := everyoneIs("admin")
	p.MapRoles = func(_ context.Context, m scim.RoleMapping) ([]string, error) {
		if m.Group.DisplayName >= "admin" && m.Group.DisplayName < "adminz" {
			return []string{"admin"}, nil
		}
		return nil, nil
	}
	return p
}

// No read stops at the default limit of the database layer.
func TestLargeGroups(t *testing.T) {
	t.Parallel()
	for _, limit := range []int{0, 10} { // 0 is the default, 100
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			t.Parallel()
			f, _ := traced(t, scim.Config{Projection: adminsOnly()}, func(c *betterauth.Config) { c.Advanced.DefaultFindLimit = limit })
			ids := f.fill(t, 150)
			grants := func() int { return len(rows[scim.GrantRow](t, f)) }
			members := func(id string) int { return len(f.get(t, "/Groups/"+id)["members"].(list)) }

			id := f.create(t, "/Groups", team("admins", ids...))
			if members(id) != 150 || grants() != 150 {
				t.Errorf("created with %d members, %d grants", members(id), grants())
			}
			f.send(t, "PUT", "/Groups/"+id, team("admins", ids[:20]...)).Want(t, 200)
			if members(id) != 20 || grants() != 20 {
				t.Errorf("replaced with %d members, %d grants", members(id), grants())
			}
			f.patch(t, "/Groups/"+id, add("members", refs(ids[20:]...)))
			f.patch(t, "/Groups/"+id, replace("members", refs(ids[:5]...)))
			if members(id) != 5 || grants() != 5 {
				t.Errorf("patched to %d members, %d grants", members(id), grants())
			}
			f.patch(t, "/Groups/"+id, add("members", refs(ids...)))
			if got := f.get(t, "/Groups")["Resources"].(list)[0].(object)["members"].(list); len(got) != 150 {
				t.Errorf("%d members in the list", len(got))
			}
			f.patch(t, "/Groups/"+id, object{"op": "remove", "path": "members", "value": refs(ids...)})
			if members(id) != 0 || grants() != 0 {
				t.Errorf("emptied to %d members, %d grants", members(id), grants())
			}
			f.create(t, "/Groups", team("others", ids...))
			f.create(t, "/Groups", team("more", ids...))
			f.patch(t, "/Groups/"+id, add("members", refs(ids...)))
			if grants() != 150 {
				t.Errorf("%d grants for members of three Groups", grants())
			}
			f.send(t, "DELETE", "/Groups/"+id, nil).Want(t, 204)
			if grants() != 0 {
				t.Errorf("%d grants without the Group", grants())
			}
		})
	}
}

func TestUserInManyGroups(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ groups, limit, maxValues int }{
		"beyond the default limit": {102, 0, 0},
		"beyond a low limit":       {12, 10, 0},
		"beyond the bound values":  {1001, 0, 999},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, trace := traced(t, scim.Config{Projection: adminsOnly()}, func(c2 *betterauth.Config) { c2.Advanced.DefaultFindLimit = c.limit })
			trace.maxValues = c.maxValues
			f.get(t, "/Users")
			user := f.fill(t, 1)[0]
			for i := range c.groups {
				f.group(t, fmt.Sprintf("admin%04d", i), user)
			}
			grants := func() int { return len(rows[scim.GrantRow](t, f)) }
			for _, active := range []bool{false, true} {
				f.patch(t, "/Users/"+user, replace("active", active))
				if want := map[bool]int{true: c.groups}[active]; grants() != want {
					t.Errorf("active %t: %d grants, want %d", active, grants(), want)
				}
			}
			f.send(t, "DELETE", "/Users/"+user, nil).Want(t, 204)
			if n := len(rows[scim.GroupRow](t, f, db.Eq("updatedAt", epoch))); n != 0 || grants() != 0 || len(rows[scim.MemberRow](t, f)) != 0 {
				t.Errorf("%d Groups do not show the change, %d grants", n, grants())
			}
		})
	}
}

// Roles add up over all connections of the domain that know the user.
func TestUserOfManyConnections(t *testing.T) {
	t.Parallel()
	const connections = 1001
	f, trace := traced(t, scim.Config{Projection: adminsOnly()})
	trace.maxValues = 999
	f.get(t, "/Users")
	id := f.fill(t, 1)[0]
	source := row[scim.UserRow](t, f)
	last := ""
	for i := range connections - 1 {
		u := source
		last = fmt.Sprintf("connection-%04d", i)
		u.ID, u.ConnectionID, u.ConnectionUserKey, u.UserNameKey, u.OrderKey = "scim-"+last, last, last, last, last
		insert(t, f, &u)
	}
	insert(t, f, &scim.GroupRow{ID: "elsewhere", ConnectionID: last, ProvisioningDomainID: "workforce", DisplayName: "admins elsewhere", DisplayNameKey: "elsewhere", OrderKey: "elsewhere", CreatedAt: epoch, UpdatedAt: epoch})
	insert(t, f, &scim.MemberRow{ID: "elsewhere", ConnectionID: last, GroupID: "elsewhere", SCIMUserID: "scim-" + last, Key: "elsewhere", CreatedAt: epoch})
	want := func(all, mine int) {
		t.Helper()
		if a, m := len(rows[scim.GrantRow](t, f)), len(rows[scim.GrantRow](t, f, db.Eq("scimUserId", id))); a != all || m != mine {
			t.Errorf("%d grants, %d of them through this connection, want %d and %d", a, m, all, mine)
		}
	}
	f.create(t, "/Groups", team("admins", id))
	f.create(t, "/Groups", team("admins, too", id))
	want(3, 2)
	f.patch(t, "/Users/"+id, replace("active", false))
	want(1, 0)
	f.patch(t, "/Users/"+id, replace("active", true))
	want(3, 2)
}

func TestLargestGroup(t *testing.T) {
	t.Parallel()
	f, trace := traced(t, scim.Config{Projection: adminsOnly()})
	trace.maxValues = 999
	f.get(t, "/Users")
	ids := f.fill(t, 1001)
	const detail = "Groups cannot contain more than 1000 direct members"
	const inBody = "[body.members] Too big: expected array to have <=1000 items"

	wantError(t, f.send(t, "POST", "/Groups", team("admins", ids...)), 400, "invalidValue", inBody)
	if n := len(rows[scim.GroupRow](t, f)); n != 0 {
		t.Errorf("%d Groups", n)
	}
	id := f.create(t, "/Groups", team("admins", ids[:1000]...))
	count := func() (int, int) { return len(rows[scim.MemberRow](t, f)), len(rows[scim.GrantRow](t, f)) }
	check := func(what string, want int) {
		t.Helper()
		if members, grants := count(); members != want || grants != want {
			t.Errorf("%s: %d members and %d grants, want %d", what, members, grants, want)
		}
	}
	check("created", 1000)
	wantError(t, f.send(t, "PUT", "/Groups/"+id, team("new", ids...)), 400, "invalidValue", inBody)
	wantError(t, f.send(t, "PATCH", "/Groups/"+id, patch(add("members", refs(ids[1000])))), 400, "invalidValue", detail)
	wantError(t, f.send(t, "PATCH", "/Groups/"+id, patch(add("members", refs(ids...)))), 400, "invalidValue", detail)
	wantError(t, f.send(t, "PATCH", "/Groups/"+id, patch(replace("displayName", "new"), add("members", refs(ids[1000])))), 400, "invalidValue", detail)
	f.patch(t, "/Groups/"+id, add("members", refs(ids[1000])), remove(`members[value eq "`+ids[0]+`"]`))
	checkMembers(t, f.get(t, "/Groups/"+id+"?attributes=displayName"), object{"displayName": "admins"})
	check("after the refused requests", 1000)
	f.send(t, "PUT", "/Groups/"+id, team("admins", ids[:600]...)).Want(t, 200)
	check("replaced", 600)
	f.patch(t, "/Groups/"+id, replace("members", refs(ids[500:]...)))
	check("patched", 501)
	f.patch(t, "/Groups/"+id, remove("members"))
	check("emptied", 0)
}

// The last place goes to one of two requests.
func TestLastPlaceInAGroup(t *testing.T) {
	t.Parallel()
	f, trace := traced(t, scim.Config{})
	f.get(t, "/Users")
	ids := f.fill(t, 1001)
	group := f.group(t, "team", ids[:999]...)
	trace.set(once("update", "scimGroup", func(context.Context) error {
		trace.set(nil)
		f.patch(t, "/Groups/"+group, add("members", refs(ids[999])))
		return nil
	}))
	wantError(t, f.send(t, "PATCH", "/Groups/"+group, patch(add("members", refs(ids[1000])))), 400, "invalidValue", "Groups cannot contain more than 1000 direct members")
	if n := len(rows[scim.MemberRow](t, f)); n != 1000 {
		t.Errorf("%d members", n)
	}
}

// Rows that no request can have written are not shown, but they can be repaired.
func TestGroupThatIsTooLarge(t *testing.T) {
	t.Parallel()
	const detail = "Persisted SCIM Group membership exceeds the server limit"
	f, _ := traced(t, scim.Config{}, quiet)
	f.get(t, "/Users")
	ids := f.fill(t, 1001)
	first, second := f.group(t, "first", ids...), f.group(t, "second", ids...)
	wantError(t, f.send(t, "GET", "/Groups/"+first, nil), 500, "", detail)
	wantError(t, f.send(t, "GET", "/Groups", nil), 500, "", detail)
	f.get(t, "/Groups?excludedAttributes=members")
	if got := f.patch(t, "/Groups/"+first, remove("members")); len(got["members"].(list)) != 0 {
		t.Error("the Group is not empty")
	}
	f.send(t, "DELETE", "/Groups/"+second, nil).Want(t, 204)
	if n := len(rows[scim.MemberRow](t, f)); n != 0 {
		t.Errorf("%d members", n)
	}
}

func TestPages(t *testing.T) {
	t.Parallel()
	f, _ := traced(t, scim.Config{})
	f.get(t, "/Users")
	f.fill(t, 103)
	for query, want := range map[string]struct {
		start float64
		first string
		n     int
	}{
		"":                       {1, "user-000", 100},
		"?count=1000":            {1, "user-000", 100},
		"?startIndex=0&count=2":  {1, "user-000", 2},
		"?startIndex=-5&count=2": {1, "user-000", 2},
		"?startIndex=101":        {101, "user-100", 3},
		"?count=-1":              {1, "", 0},
		"?startIndex=200":        {200, "", 0},
	} {
		got := f.get(t, "/Users"+query)
		page := names(t, got, "userName")
		if got["startIndex"] != want.start || got["itemsPerPage"] != float64(want.n) || len(page) != want.n || got["totalResults"] != 103.0 || want.n > 0 && page[0] != want.first {
			t.Errorf("%q: %v from %v, %d items", query, got["totalResults"], got["startIndex"], len(page))
		}
	}
}

// Lists read their pages with a fixed number of queries.
func TestQueriesOfLists(t *testing.T) {
	t.Parallel()
	f, trace := traced(t, scim.Config{})
	ids := f.fill(t, 30)
	for i := range 20 {
		f.group(t, fmt.Sprintf("group%02d", i), ids[i:i+10]...)
	}
	f.get(t, "/Users")
	for path, want := range map[string][]string{
		"/Groups?count=20": {"find scimConnectionBinding", "count scimGroup", "find scimGroup", "find scimGroupMember", "find scimUser"},
		"/Groups?count=20&excludedAttributes=members": {"find scimConnectionBinding", "count scimGroup", "find scimGroup"},
		"/Groups?attributes=displayName":              {"find scimConnectionBinding", "count scimGroup", "find scimGroup"},
		"/Users":                                      {"find scimConnectionBinding", "count scimUser", "find scimUser"},
		"/Users?count=0":                              {"find scimConnectionBinding", "count scimUser"},
	} {
		var queries []string
		trace.set(func(_ context.Context, op, table string) error { queries = append(queries, op+" "+table); return nil })
		f.get(t, path)
		trace.set(nil)
		if !slices.Equal(queries, want) {
			t.Errorf("%s: %v, want %v", path, queries, want)
		}
	}
}

// Only the Users whose membership changes are reconciled.
func TestOnlyChangedMembers(t *testing.T) {
	t.Parallel()
	app := &recorder{}
	f, trace := traced(t, scim.Config{Projection: scim.Projection{Reconcile: app.reconcile}})
	f.get(t, "/Users")
	ids := f.fill(t, 20)
	group := f.group(t, "team", ids[:18]...)
	reads := 0
	trace.set(func(_ context.Context, op, table string) error {
		if op == "find" && table == "scimGroupMember" {
			reads++
		}
		return nil
	})
	f.send(t, "PATCH", "/Groups/"+group+"?attributes=displayName", patch(add("members", refs(ids[17], ids[18])), remove(`members[value eq "`+ids[0]+`"]`))).Want(t, 200)
	trace.set(nil)
	if got := app.users(); !slices.Equal(got, []string{"user-000", "user-018"}) || reads != 1 {
		t.Errorf("reconciled %v, read the members %d times", got, reads)
	}
	f.patch(t, "/Groups/"+group, replace("displayName", "renamed"))
	if got := app.users(); len(got) != 18 {
		t.Errorf("a new name concerns %d users", len(got))
	}
}

func BenchmarkListUsers(b *testing.B) {
	f, _ := traced(b, scim.Config{})
	f.fill(b, 100)
	client := f.as(token)
	b.ReportAllocs()
	for b.Loop() {
		client.send(b, "GET", "/Users", nil).Want(b, 200)
	}
}
