package scim_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

func memberIDs(group object) (ids []string) {
	for _, m := range group["members"].(list) {
		ids = append(ids, m.(object)["value"].(string))
	}
	return sorted(ids)
}

func TestCreateGroup(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	id := f.create(t, "/Users", person("ada@example.com", object{"displayName": "Ada"}))
	res := f.send(t, "POST", "/Groups", object{"schemas": list{scim.GroupSchema}, "displayName": " Engineers ", "externalId": "g1", "members": list{object{"value": id, "type": "user", "display": "ignored"}, object{"value": id}}}).Want(t, 201)
	got := res.Decode[object](t)
	stored := row[scim.GroupRow](t, f)
	location := f.BaseURL + "/scim/v2/Groups/" + stored.ID
	want := object{
		"schemas": list{scim.GroupSchema}, "id": stored.ID, "externalId": "g1", "displayName": "Engineers",
		"members": list{object{"value": id, "$ref": f.BaseURL + "/scim/v2/Users/" + id, "display": "Ada", "type": "User"}},
		"meta":    object{"resourceType": "Group", "created": stored.CreatedAt, "lastModified": stored.CreatedAt, "location": location},
	}
	if !equal(got, want) || !equal(f.get(t, "/Groups/"+stored.ID), want) || res.Header.Get("Location") != location || res.Header.Get("Content-Location") != location {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if m := row[scim.MemberRow](t, f); m.ConnectionID != "workforce" || m.GroupID != stored.ID || m.SCIMUserID != id {
		t.Errorf("stored as %+v", m)
	}
	if n := len(rows[scim.GrantRow](t, f)); n != 0 {
		t.Errorf("%d grants without a projection", n)
	}
}

func TestGroupsOfConnections(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	other := f.as(otherToken)
	mine, foreign := f.create(t, "/Users", person("a@example.com")), other.create(t, "/Users", person("b@example.com"))
	group, foreignGroup := f.create(t, "/Groups", team("Team", mine)), other.create(t, "/Groups", team("Team", foreign))
	if got := f.get(t, "/Groups"); !slices.Equal(names(t, got, "id"), []string{group}) || got["totalResults"] != 1.0 {
		t.Errorf("got %v", got)
	}
	wantError(t, f.send(t, "GET", "/Groups/"+foreignGroup, nil), 404, "", "SCIM Group not found")
	wantError(t, f.send(t, "DELETE", "/Groups/"+foreignGroup, nil), 404, "", "SCIM Group not found")

	// A member of another connection fails everything the request asks for.
	const detail = "One or more Group members are invalid"
	wantError(t, f.send(t, "POST", "/Groups", team("New", mine, foreign)), 400, "invalidValue", detail)
	wantError(t, f.send(t, "PUT", "/Groups/"+group, team("New", foreign)), 400, "invalidValue", detail)
	wantError(t, f.send(t, "PATCH", "/Groups/"+group, patch(remove("members"), add("members", refs(foreign)))), 400, "invalidValue", detail)
	wantError(t, f.send(t, "PATCH", "/Groups/"+group, patch(add("members", refs(foreign)))), 400, "invalidValue", detail)
	wantError(t, f.send(t, "PATCH", "/Groups/"+group, patch(replace("displayName", "New"), add("members", refs(foreign)))), 400, "invalidValue", detail)
	if got := f.get(t, "/Groups/"+group); got["displayName"] != "Team" || !slices.Equal(memberIDs(got), []string{mine}) {
		t.Errorf("got %v", got)
	}
	if n := len(rows[scim.GroupRow](t, f)); n != 2 {
		t.Errorf("%d groups", n)
	}
}

func TestReplaceGroup(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	a, b, c := f.create(t, "/Users", person("a@example.com")), f.create(t, "/Users", person("b@example.com")), f.create(t, "/Users", person("c@example.com"))
	id := f.create(t, "/Groups", with(team("Team", a, b), object{"externalId": "g"}))
	kept := row[scim.MemberRow](t, f, db.Eq("scimUserId", b))
	got := f.send(t, "PUT", "/Groups/"+id, team("Renamed", b, c)).Want(t, 200).Decode[object](t)
	checkMembers(t, got, object{"id": id, "displayName": "Renamed", "externalId": nil})
	if ids := memberIDs(got); !slices.Equal(ids, sorted([]string{b, c})) || !equal(f.get(t, "/Groups/"+id), got) {
		t.Errorf("members %v", ids)
	}
	if after := row[scim.MemberRow](t, f, db.Eq("scimUserId", b)); !equal(after, kept) {
		t.Errorf("a member that stays was written again: %+v", after)
	}
	wantError(t, f.send(t, "PUT", "/Groups/unknown", team("x")), 404, "", "SCIM Group not found")
}

func TestDeleteGroup(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	user := f.create(t, "/Users", person("a@example.com"))
	id, other := f.create(t, "/Groups", team("Team", user)), f.create(t, "/Groups", team("Other", user))
	if res := f.send(t, "DELETE", "/Groups/"+id, nil).Want(t, 204); len(res.Body) != 0 {
		t.Errorf("body %s", res.Body)
	}
	wantError(t, f.send(t, "GET", "/Groups/"+id, nil), 404, "", "SCIM Group not found")
	wantError(t, f.send(t, "DELETE", "/Groups/"+id, nil), 404, "", "SCIM Group not found")
	f.get(t, "/Users/"+user)
	if m := row[scim.MemberRow](t, f); m.GroupID != other {
		t.Errorf("the other group has lost its member: %+v", m)
	}
}

func TestPatchGroup(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	a, b, c := f.create(t, "/Users", person("a@example.com")), f.create(t, "/Users", person("b@example.com")), f.create(t, "/Users", person("c@example.com"))
	f.create(t, "/Groups", with(team("Taken"), object{"externalId": "taken"}))
	byID := func(id string) string { return `members[value eq "` + id + `"]` }
	for name, tc := range map[string]struct {
		operations []object
		members    []string // of a and b
		want       object
	}{
		// What Okta sends.
		"Okta, in order": {[]object{add("members", refs(c)), remove(byID(a)), add("members", refs(a, c)), remove(byID(b))}, []string{a, c}, nil},
		"Okta, replace":  {[]object{replace("members", refs(c))}, []string{c}, nil},
		"Okta, rename":   {[]object{{"op": "replace", "value": object{"id": "self", "displayName": "Okta"}}}, []string{a, b}, object{"displayName": "Okta"}},
		// What Microsoft Entra ID sends.
		"Entra, remove":      {[]object{{"op": "Remove", "path": "members", "value": refs(a)}}, []string{b}, nil},
		"Entra, remove some": {[]object{{"op": "Remove", "path": "members", "value": refs(a, c)}}, []string{b}, nil},
		"Entra, in a list":   {[]object{{"op": "Replace", "path": "displayName", "value": list{"Entra"}}, {"op": "Replace", "path": "externalId", "value": list{"ext"}}}, []string{a, b}, object{"displayName": "Entra", "externalId": "ext"}},
		"Entra, nothing":     {[]object{}, []string{a, b}, object{"displayName": "Team"}},

		"remove all":              {[]object{remove("members")}, nil, nil},
		"remove all, then add":    {[]object{remove("members"), add("members", refs(c))}, []string{c}, nil},
		"spaced selector":         {[]object{remove(`Members [ VALUE  eq "` + a + `" ]`)}, []string{b}, nil},
		"with core schema":        {[]object{add(scim.GroupSchema+":members", refs(c)), replace(scim.GroupSchema+":displayName", "New")}, []string{a, b, c}, object{"displayName": "New"}},
		"attributes only":         {[]object{replace("displayName", "New"), remove("externalId")}, []string{a, b}, object{"displayName": "New", "externalId": nil}},
		"without a path":          {[]object{{"op": "add", "value": object{"members": refs(c), "externalId": "x"}}}, []string{a, b, c}, object{"externalId": "x"}},
		"replace without a path":  {[]object{{"op": "replace", "value": object{"members": refs(c)}}}, []string{c}, nil},
		"null":                    {[]object{{"op": "Replace", "value": object{"externalId": nil}}, {"op": "Replace", "path": "members", "value": nil}}, nil, object{"externalId": nil}},
		"null for the server":     {[]object{{"op": "Replace", "value": object{"schemas": nil, "meta": nil, "displayName": "Platform"}}}, []string{a, b}, object{"displayName": "Platform"}},
		"known and unknown users": {[]object{add("members", refs(a)), remove(byID("unknown"))}, []string{a, b}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			id := f.create(t, "/Groups", with(team("Team", a, b), object{"externalId": "g"}))
			for _, o := range tc.operations {
				if v, ok := o["value"].(object); ok && v["id"] == "self" {
					v["id"] = id
				}
			}
			got := f.patch(t, "/Groups/"+id, tc.operations...)
			if ids := memberIDs(got); !slices.Equal(ids, sorted(tc.members)) {
				t.Errorf("members %v, want %v", ids, sorted(tc.members))
			}
			checkMembers(t, got, tc.want)
			if stored := f.get(t, "/Groups/"+id); !equal(memberIDs(stored), memberIDs(got)) || stored["displayName"] != got["displayName"] {
				t.Errorf("GET returns %v", stored)
			}
			f.send(t, "DELETE", "/Groups/"+id, nil).Want(t, 204)
		})
	}

	id := f.create(t, "/Groups", with(team("Team", a, b), object{"externalId": "g"}))
	stored := row[scim.GroupRow](t, f, db.Eq("id", id))
	for name, c := range map[string]struct {
		status      int
		typ, detail string
		operations  []object
	}{
		"remove without a path": {400, "noTarget", "A pathless remove operation has no target", []object{{"op": "remove"}}},
		"another id":            {400, "mutability", "A Group PATCH cannot change id", []object{{"op": "replace", "value": object{"id": "x"}}}},
		"id by path":            {400, "mutability", "id is read-only", []object{replace("id", "x")}},
		"remove the name":       {400, "mutability", "displayName is required and cannot be removed", []object{remove("displayName")}},
		"null for the name":     {400, "mutability", "displayName is required and cannot be removed", []object{replace("displayName", nil)}},
		"members as object":     {400, "invalidValue", "members must be an array", []object{add("members", object{"value": a})}},
		"nested group":          {400, "invalidValue", "Group members must reference a SCIM User", []object{add("members", list{object{"value": a, "type": "Group"}})}},
		"unknown path":          {400, "invalidPath", "Unsupported Group PATCH path", []object{remove("members"), add("description", "x")}},
		"taken name":            {409, "uniqueness", "SCIM Group displayName already exists", []object{replace("displayName", "TAKEN")}},
		"taken external id":     {409, "uniqueness", "SCIM Group externalId already exists", []object{replace("externalId", "taken")}},
	} {
		t.Run(name, func(t *testing.T) {
			wantError(t, f.send(t, http.MethodPatch, "/Groups/"+id, patch(c.operations...)), c.status, c.typ, c.detail)
		})
	}
	// Neither those nor operations that change nothing touch the time.
	f.patch(t, "/Groups/"+id)
	f.patch(t, "/Groups/"+id, add("members", refs(a)))
	f.patch(t, "/Groups/"+id, replace("displayName", "Team"), replace("members", refs(b, a)))
	after := row[scim.GroupRow](t, f, db.Eq("id", id))
	if after.Revision = stored.Revision; !equal(after, stored) || len(rows[scim.MemberRow](t, f, db.Eq("groupId", id))) != 2 {
		t.Errorf("got  %+v\nwant %+v", after, stored)
	}
}

func TestGroupNames(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	id := f.create(t, "/Groups", with(team("Engineers"), object{"externalId": "g1"}))
	other := f.create(t, "/Groups", team("Sales"))
	const name, external = "SCIM Group displayName already exists", "SCIM Group externalId already exists"
	wantError(t, f.send(t, "POST", "/Groups", team("ENGINEERS")), 409, "uniqueness", name)
	wantError(t, f.send(t, "POST", "/Groups", with(team("x"), object{"externalId": "g1"})), 409, "uniqueness", external)
	wantError(t, f.send(t, "PUT", "/Groups/"+other, team("engineers")), 409, "uniqueness", name)
	wantError(t, f.send(t, "PUT", "/Groups/"+other, with(team("Sales"), object{"externalId": "g1"})), 409, "uniqueness", external)
	f.send(t, "PUT", "/Groups/"+id, with(team("ENGINEERS"), object{"externalId": "g1"})).Want(t, 200)
	f.create(t, "/Groups", with(team("x"), object{"externalId": "G1"}))
	f.as(otherToken).create(t, "/Groups", with(team("Engineers"), object{"externalId": "g1"}))
}

func TestListGroups(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	user := f.create(t, "/Users", person("a@example.com"))
	for _, name := range []string{"One", "Two \"quoted\" and more", "Three"} {
		f.create(t, "/Groups", with(team(name, user), object{"externalId": "ext-" + name}))
	}
	if got := f.get(t, "/Groups"); !slices.Equal(names(t, got, "displayName"), []string{"One", "Two \"quoted\" and more", "Three"}) || got["totalResults"] != 3.0 {
		t.Errorf("got %v", got)
	}
	for query, want := range map[string][]string{
		"?startIndex=2&count=1&excludedAttributes=members":           {"Two \"quoted\" and more"},
		filter(`displayName eq "two \"QUOTED\" and more"`):           {"Two \"quoted\" and more"},
		filter(`externalId eq "ext-Three"`):                          {"Three"},
		filter(`displayName eq "One" and externalId eq "ext-Three"`): nil,
		filter(scim.GroupSchema + `:displayName eq "one"`):           {"One"},
	} {
		if got := f.get(t, "/Groups"+query); !slices.Equal(names(t, got, "displayName"), want) {
			t.Errorf("%s: %v", query, got)
		}
	}
	wantError(t, f.send(t, "GET", "/Groups"+filter(`members.value eq "x"`), nil), 400, "invalidFilter", "filter attribute members.value is not supported for Group")
}

// Deleting a user of the application takes the provisioned resources along, also
// where the database has no foreign keys.
// TestMemberColumns makes sure that reading Groups does not load everything about
// their members.
func TestMemberColumns(t *testing.T) {
	t.Parallel()
	f, trace := traced(t, scim.Config{})
	id := f.create(t, "/Users", person("ada@example.com", object{"displayName": "Ada"}))
	group := f.create(t, "/Groups", team("Engineers", id))
	for _, path := range []string{"/Groups/" + group, "/Groups"} {
		trace.selected = nil
		if got := f.send(t, "GET", path, nil).Want(t, 200); !strings.Contains(string(got.Body), `"display":"Ada"`) {
			t.Errorf("%s: %s", path, got.Body)
		}
		if columns := sorted(trace.selected["scimUser"]); !slices.Equal(columns, []string{"displayName", "id"}) {
			t.Errorf("%s reads %v", path, columns)
		}
	}
}

func TestUserIsDeleted(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{Projection: everyoneIs("member")})
	id := f.create(t, "/Users", person("a@example.com", object{"externalId": "x"}))
	group := f.create(t, "/Groups", team("Team", id))
	user := row[betterauth.User](t, f)
	if err := f.Users.Delete(t.Context(), user.ID); err != nil {
		t.Fatal(err)
	}
	if n := len(rows[scim.UserRow](t, f)) + len(rows[scim.MemberRow](t, f)) + len(rows[scim.GrantRow](t, f)) + len(rows[scim.SubjectRow](t, f)); n != 0 {
		t.Errorf("%d rows are left", n)
	}
	checkMembers(t, f.get(t, "/Groups/"+group), object{"members": list{}})
	f.create(t, "/Users", person("a@example.com", object{"externalId": "x"}))
}
