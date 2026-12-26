package organization_test

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

func TestParseRoles(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ in, want []string }{
		{[]string{"admin, owner"}, []string{"admin", "owner"}},
		{[]string{" admin ,owner "}, []string{"admin", "owner"}},
		{[]string{"member"}, []string{"member"}},
		{[]string{"admin", " owner "}, []string{"admin", "owner"}},
		{[]string{"admin, member", "owner"}, []string{"admin", "member", "owner"}},
		{[]string{""}, nil},
		{[]string{" , ,"}, nil},
		{[]string{"", "admin", " "}, []string{"admin"}},
		{nil, nil},
	} {
		equal(t, "roles", organization.ParseRoles(tt.in...), tt.want)
	}
	for _, tt := range []struct {
		in   []string
		want string
	}{{[]string{"admin, owner"}, "admin,owner"}, {[]string{"admin", " owner"}, "admin,owner"}, {[]string{"member"}, "member"}, {nil, ""}} {
		if got := organization.JoinRoles(tt.in...); got != tt.want {
			t.Errorf("JoinRoles(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	if m := (&organization.Member{Role: "member, admin"}); !m.HasRole("admin") || m.HasRole("owner", "mem") {
		t.Error("HasRole is wrong")
	}
}

func TestAddMember(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	o := a.create(t, a.owner, "acme")
	bob := a.person(t, "bob@example.com")
	in := organization.AddMemberInput{UserID: bob.ID, OrganizationID: o.ID, Role: []string{"admin", "member"}}

	if m := call(t, a.org.API.AddMember, nil, in); m.Role != "admin,member" || m.UserID != bob.ID || m.OrganizationID != o.ID {
		t.Errorf("added %+v", m)
	}
	refused(t, a.org.API.AddMember, nil, in, http.StatusBadRequest, organization.ErrAlreadyMember)
	carol := a.person(t, "carol@example.com")
	// The session of the caller supplies the organization.
	if m := call(t, a.org.API.AddMember, a.owner, organization.AddMemberInput{UserID: carol.ID, Role: []string{"admin"}}); m.OrganizationID != o.ID || m.Role != "admin" {
		t.Errorf("added %+v", m)
	}
	refused(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: carol.ID, Role: []string{"admin"}}, http.StatusBadRequest, organization.ErrNoActiveOrganization)
	refused(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: "unknown", OrganizationID: o.ID, Role: []string{"admin"}}, http.StatusBadRequest, betterauth.ErrUserNotFound)
	refused(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: carol.ID, OrganizationID: "unknown", Role: []string{"admin"}}, http.StatusBadRequest, organization.ErrOrganizationNotFound)
	refused(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: carol.ID, OrganizationID: o.ID, TeamID: "x", Role: []string{"admin"}}, http.StatusBadRequest, nil)

	a.owner.Post(t, "/organization/add-member", map[string]any{"userId": carol.ID, "organizationId": o.ID, "role": "owner"}).Want(t, http.StatusNotFound)
	if e, ok := a.Endpoint("addMember"); !ok || e.Describe().Path != "" {
		t.Error("addMember has a route")
	}
}

func TestRemoveMember(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	o := a.create(t, a.owner, "acme")
	bob, carol, dave := a.person(t, "bob@example.com"), a.person(t, "carol@example.com"), a.person(t, "dave@example.com")
	a.join(t, o.ID, bob, "admin")
	carolMember := a.join(t, o.ID, carol, "member")
	a.join(t, o.ID, dave, "admin")
	remove := func(member string) organization.RemoveMemberInput {
		return organization.RemoveMemberInput{MemberIDOrEmail: member}
	}

	refused(t, a.org.API.RemoveMember, carol, remove("bob@example.com"), http.StatusUnauthorized, organization.ErrNotAllowedToDeleteMember)
	refused(t, a.org.API.RemoveMember, bob, remove(o.Members[0].ID), http.StatusBadRequest, organization.ErrOnlyOwnerCannotLeave)
	refused(t, a.org.API.RemoveMember, a.owner, remove("unknown"), http.StatusBadRequest, organization.ErrMemberNotFound)
	refused(t, a.org.API.RemoveMember, a.owner, remove("unknown@example.com"), http.StatusBadRequest, organization.ErrMemberNotFound)
	if got := call(t, a.org.API.RemoveMember, bob, remove(carolMember.ID)); got.Member.ID != carolMember.ID || got.Member.User != nil {
		t.Errorf("removed %+v", got)
	}
	if got := call(t, a.org.API.RemoveMember, a.owner, remove("BOB@example.com")); got.Member.User == nil || got.Member.User.Email != bob.Email {
		t.Errorf("removed %+v", got)
	}
	refused(t, a.org.API.ActiveMember, bob, betterauth.None{}, http.StatusBadRequest, organization.ErrMemberNotFound)
	call(t, a.org.API.RemoveMember, dave, remove("dave@example.com"))
	if id, _ := a.active(t, dave); id != "" {
		t.Error("the organization is still active after removing oneself")
	}
	if n := a.count[organization.Member](t); n != 1 {
		t.Errorf("%d members", n)
	}

	t.Run("the last owner", func(t *testing.T) {
		refused(t, a.org.API.RemoveMember, a.owner, remove(o.Members[0].ID), http.StatusBadRequest, organization.ErrOnlyOwnerCannotLeave)
		call(t, a.org.API.UpdateMemberRole, a.owner, organization.UpdateMemberRoleInput{MemberID: o.Members[0].ID, Role: []string{"owner", "admin"}})
		refused(t, a.org.API.RemoveMember, a.owner, remove(o.Members[0].ID), http.StatusBadRequest, organization.ErrOnlyOwnerCannotLeave)
		refused(t, a.org.API.Leave, a.owner, organization.LeaveInput{OrganizationID: o.ID}, http.StatusBadRequest, organization.ErrOnlyOwnerCannotLeave)
		second := a.join(t, o.ID, carol, "owner")
		call(t, a.org.API.RemoveMember, a.owner, remove(second.ID))
		a.join(t, o.ID, carol, "owner")
		call(t, a.org.API.Leave, a.owner, organization.LeaveInput{OrganizationID: o.ID})
	})
	t.Run("a member of another organization", func(t *testing.T) {
		other := a.create(t, bob, "other")
		m := a.join(t, other.ID, dave, "member")
		refused(t, a.org.API.RemoveMember, carol, remove(m.ID), http.StatusBadRequest, organization.ErrMemberNotFound)
		refused(t, a.org.API.UpdateMemberRole, carol, organization.UpdateMemberRoleInput{MemberID: m.ID, Role: []string{"admin"}}, http.StatusForbidden, organization.ErrNotAllowedToUpdateMember)
	})
}

func TestLeaveOrganization(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	o := a.create(t, a.owner, "acme")
	bob := a.person(t, "bob@example.com")
	a.join(t, o.ID, bob, "admin")
	in := organization.LeaveInput{OrganizationID: o.ID}
	if got := call(t, a.org.API.Leave, bob, in); got.UserID != bob.ID || got.User.Email != bob.Email {
		t.Errorf("left %+v", got)
	}
	if id, _ := a.active(t, bob); id != "" {
		t.Error("the organization is still active")
	}
	refused(t, a.org.API.Leave, bob, in, http.StatusBadRequest, organization.ErrMemberNotFound)
}

func TestUpdateMemberRole(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (*app, *organization.CreateResult, map[string]*person, map[string]string) {
		a := start(t, organization.Config{})
		o := a.create(t, a.owner, "acme")
		people, members := map[string]*person{"owner": a.owner}, map[string]string{"owner": o.Members[0].ID}
		for _, role := range []string{"admin", "member"} {
			people[role] = a.person(t, role+"@example.com")
			members[role] = a.join(t, o.ID, people[role], role).ID
		}
		return a, o, people, members
	}
	for _, tt := range []struct {
		name, by, member string
		roles            []string
		want             string // or the error
		status           int
		err              *betterauth.Error
	}{
		{"an owner", "owner", "member", []string{"admin"}, "admin", 0, nil},
		{"an admin", "admin", "member", []string{"admin"}, "admin", 0, nil},
		{"several roles", "owner", "member", []string{"member", "admin"}, "member,admin", 0, nil},
		{"a list in one", "owner", "member", []string{"member, admin"}, "member,admin", 0, nil},
		{"the own role", "owner", "owner", []string{"owner", "admin"}, "owner,admin", 0, nil},
		{"an owner by an admin", "admin", "owner", []string{"admin"}, "owner", 403, organization.ErrNotAllowedToUpdateMember},
		{"to an owner by an admin", "admin", "admin", []string{"admin", "owner"}, "admin", 403, organization.ErrNotAllowedToUpdateMember},
		{"to an owner hidden in a list", "admin", "admin", []string{"admin,owner"}, "admin", 403, organization.ErrNotAllowedToUpdateMember},
		{"by a member", "member", "admin", []string{"member"}, "admin", 403, organization.ErrNotAllowedToUpdateMember},
		{"the last owner", "owner", "owner", []string{"admin"}, "owner", 400, organization.ErrOwnerRequired},
		{"an unknown role", "owner", "member", []string{"superadmin"}, "member", 400, organization.ErrRoleNotFound},
		{"no role", "owner", "member", []string{}, "member", 400, nil},
		{"an empty role", "owner", "member", []string{""}, "member", 400, nil},
		{"only commas", "owner", "member", []string{","}, "member", 400, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			a, _, people, members := setup(t)
			in := organization.UpdateMemberRoleInput{MemberID: members[tt.member], Role: tt.roles}
			if tt.status == 0 {
				if got := call(t, a.org.API.UpdateMemberRole, people[tt.by], in); got.Role != tt.want {
					t.Errorf("role %q, want %q", got.Role, tt.want)
				}
			} else {
				err := refused(t, a.org.API.UpdateMemberRole, people[tt.by], in, tt.status, tt.err)
				if tt.err == organization.ErrRoleNotFound && err.Message != "ROLE_NOT_FOUND: superadmin" {
					t.Errorf("message %q", err.Message)
				}
			}
			if got := a.first[organization.Member](t, db.Eq("id", members[tt.member])); got.Role != tt.want {
				t.Errorf("stored role %q, want %q", got.Role, tt.want)
			}
		})
	}
	t.Run("one of two owners", func(t *testing.T) {
		t.Parallel()
		a, _, people, members := setup(t)
		call(t, a.org.API.UpdateMemberRole, people["owner"], organization.UpdateMemberRoleInput{MemberID: members["admin"], Role: []string{"owner"}})
		call(t, a.org.API.UpdateMemberRole, people["owner"], organization.UpdateMemberRoleInput{MemberID: members["owner"], Role: []string{"admin"}})
	})
	t.Run("not found", func(t *testing.T) {
		t.Parallel()
		a, _, people, members := setup(t)
		refused(t, a.org.API.UpdateMemberRole, people["owner"], organization.UpdateMemberRoleInput{MemberID: "unknown", Role: []string{"admin"}}, 400, organization.ErrMemberNotFound)
		outsider := a.person(t, "outsider@example.com")
		refused(t, a.org.API.UpdateMemberRole, outsider, organization.UpdateMemberRoleInput{MemberID: members["member"], Role: []string{"admin"}}, 400, organization.ErrNoActiveOrganization)
	})
}

func TestCustomRoles(t *testing.T) {
	t.Parallel()
	const custom access.Permission = "custom:custom"
	control := access.New(custom)
	a := start(t, organization.Config{Control: control, Roles: access.Roles{"custom": control.MustRole(custom), "owner": organization.OwnerRole()}})
	o := a.create(t, a.owner, "org")
	bob := a.person(t, "bob@example.com")
	// Without a role there are no permissions, not those of the default role.
	m := a.join(t, o.ID, bob)
	if m.Role != "" || a.can(t, bob, access.Request(organization.RoleRead)) {
		t.Errorf("role %q", m.Role)
	}
	update := func(member string, roles ...string) string {
		return call(t, a.org.API.UpdateMemberRole, a.owner, organization.UpdateMemberRoleInput{MemberID: member, Role: roles}).Role
	}
	update(m.ID, "custom", "owner")
	if !a.can(t, bob, access.Request(custom)) {
		t.Error("the custom role grants nothing")
	}
	update(o.Members[0].ID, "owner", "custom")
	if !a.can(t, a.owner, access.Request(custom)) {
		t.Error("the owner did not get the custom role")
	}
	if got := update(o.Members[0].ID, "custom"); got != "custom" {
		t.Errorf("role %q", got)
	}
	// The built-in names stay valid but grant nothing unless configured.
	carol := a.person(t, "carol@example.com")
	a.join(t, o.ID, carol, "admin")
	if a.can(t, carol, access.Request(organization.InvitationCreate)) {
		t.Error("a role that the configuration replaced still grants permissions")
	}
}

func TestHasPermission(t *testing.T) {
	t.Parallel()
	const (
		createProject access.Permission = "project:create"
		readProject   access.Permission = "project:read"
		deleteProject access.Permission = "project:delete"
		readSales     access.Permission = "sales:read"
		deleteSales   access.Permission = "sales:delete"
	)
	control := access.New(organization.Statements(), createProject, readProject, deleteProject, readSales, deleteSales)
	a := start(t, organization.Config{Control: control, Roles: access.Roles{
		"owner":  control.MustRole(control),
		"admin":  control.MustRole(organization.AdminRole(), createProject, readProject, readSales),
		"member": control.MustRole(organization.MemberRole(), readProject, readSales),
	}})
	o := a.create(t, a.owner, "acme")
	admin := a.person(t, "admin@example.com")
	a.join(t, o.ID, admin, "admin")
	for _, tt := range []struct {
		by    *person
		check access.Requested
		want  bool
	}{
		{a.owner, access.Request(organization.MemberUpdate), true},
		{a.owner, access.Request(organization.MemberUpdate, organization.InvitationCreate), true},
		{a.owner, access.Request(createProject), true},
		{admin, access.Request(createProject), true},
		{admin, access.Request(deleteProject), false},
		{admin, access.Request(readProject, deleteSales), false},
		{admin, access.Request(access.Statements{"unknown": {"x"}}), false},
		{admin, access.Request(), false},
		{a.owner, access.Requested{Legacy: &access.LegacyPermissions{Permission: access.Of(createProject)}}, false},
	} {
		if got := a.can(t, tt.by, tt.check); got != tt.want {
			t.Errorf("%s may %+v: %t", tt.by.Email, tt.check.Permissions, got)
		}
	}
	outsider := a.person(t, "outsider@example.com")
	in := organization.HasPermissionInput{Requested: access.Request(createProject)}
	refused(t, a.org.API.HasPermission, outsider, in, http.StatusBadRequest, organization.ErrNoActiveOrganization)
	in.OrganizationID = o.ID
	refused(t, a.org.API.HasPermission, outsider, in, http.StatusUnauthorized, organization.ErrUserNotMember)
	a.owner.Post(t, "/organization/has-permission", map[string]any{"permissions": map[string]any{}, "permission": map[string]any{}}).WantError(t, 400, betterauth.ErrValidationError)
}

func TestListMembers(t *testing.T) {
	t.Parallel()
	for _, d := range []string{"sqlite", "postgres"} {
		t.Run(d, func(t *testing.T) {
			t.Parallel()
			a := startOn(t, betterauthtest.Options{Database: betterauthtest.Database(d)}, organization.Config{})
			o := a.create(t, a.owner, "acme")
			second := a.create(t, a.owner, "second")
			call(t, a.org.API.SetActive, a.owner, setActive(o.ID))
			for i := range 10 {
				u := a.insert(t, &betterauth.User{Name: "user", Email: "user" + strconv.Itoa(i) + "@example.com"})
				call(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: u.ID, OrganizationID: o.ID, Role: []string{"member"}})
			}
			recent := time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
			for _, tt := range []struct {
				name        string
				in          organization.ListMembersInput
				page, total int
			}{
				{"all", organization.ListMembersInput{}, 11, 11},
				{"by slug", organization.ListMembersInput{OrganizationSlug: "second"}, 1, 1},
				{"by id", organization.ListMembersInput{OrganizationID: second.ID}, 1, 1},
				{"limit", organization.ListMembersInput{Limit: 5}, 5, 11},
				{"offset", organization.ListMembersInput{Offset: 5}, 6, 11},
				{"after a time", organization.ListMembersInput{FilterField: "createdAt", FilterOperator: "gt", FilterValue: recent}, 11, 11},
				{"equal", organization.ListMembersInput{FilterField: "role", FilterValue: "owner"}, 1, 1},
				{"not equal", organization.ListMembersInput{FilterField: "role", FilterOperator: "ne", FilterValue: "owner"}, 10, 10},
				{"in", organization.ListMembersInput{FilterField: "role", FilterOperator: "in", FilterValue: []string{"member", "owner"}}, 11, 11},
				{"in with one", organization.ListMembersInput{FilterField: "role", FilterOperator: "in", FilterValue: "owner"}, 1, 1},
				{"not in", organization.ListMembersInput{FilterField: "role", FilterOperator: "not_in", FilterValue: []string{"owner"}}, 10, 10},
				{"starts with", organization.ListMembersInput{FilterField: "role", FilterOperator: "starts_with", FilterValue: "mem"}, 10, 10},
				{"contains", organization.ListMembersInput{FilterField: "role", FilterOperator: "contains", FilterValue: "wne"}, 1, 1},
				{"nobody", organization.ListMembersInput{FilterField: "role", FilterValue: "admin"}, 0, 0},
			} {
				t.Run(tt.name, func(t *testing.T) {
					got := call(t, a.org.API.ListMembers, a.owner, tt.in)
					if len(got.Members) != tt.page || got.Total != tt.total || slices.ContainsFunc(got.Members, func(m organization.MemberWithUser) bool { return m.User == nil || m.User.ID != m.UserID }) {
						t.Errorf("%d of %d members, want %d of %d", len(got.Members), got.Total, tt.page, tt.total)
					}
				})
			}
			t.Run("numbers as text", func(t *testing.T) {
				for query, want := range map[string]int{"limit=5": 5, "limit=x": 11, "limit=-1": 11, "limit=0": 11, "offset=5": 6, "offset=x": 11} {
					if got := a.owner.Get(t, "/organization/list-members?"+query).Want(t, 200).Decode[organization.ListMembersResult](t); len(got.Members) != want || got.Total != 11 {
						t.Errorf("%s: %d of %d members, want %d", query, len(got.Members), got.Total, want)
					}
				}
			})
			t.Run("sorted", func(t *testing.T) {
				all := call(t, a.org.API.ListMembers, a.owner, organization.ListMembersInput{}).Members
				oldest, newest := all[1].ID, all[len(all)-2].ID
				a.set[organization.Member](t, db.Patch{"createdAt": time.Now().Add(-30 * 24 * time.Hour)}, db.Eq("id", oldest))
				a.set[organization.Member](t, db.Patch{"createdAt": time.Now().Add(30 * 24 * time.Hour)}, db.Eq("id", newest))
				up := call(t, a.org.API.ListMembers, a.owner, organization.ListMembersInput{SortBy: "createdAt", SortDirection: "asc"}).Members
				down := call(t, a.org.API.ListMembers, a.owner, organization.ListMembersInput{SortBy: "createdAt", SortDirection: "desc"}).Members
				if up[0].ID != oldest || up[len(up)-1].ID != newest || down[0].ID != newest || down[len(down)-1].ID != oldest {
					t.Error("the order is wrong")
				}
			})
			t.Run("refused", func(t *testing.T) {
				outsider := a.person(t, "outsider@example.com")
				refused(t, a.org.API.ListMembers, outsider, organization.ListMembersInput{OrganizationID: o.ID}, http.StatusForbidden, organization.ErrNotMember)
				refused(t, a.org.API.ListMembers, outsider, organization.ListMembersInput{}, http.StatusBadRequest, organization.ErrNoActiveOrganization)
				for _, in := range []organization.ListMembersInput{
					{SortBy: "nope"}, {FilterField: "nope", FilterValue: "x"}, {FilterField: "createdAt", FilterValue: "x"}, {FilterField: "createdAt", FilterOperator: "contains", FilterValue: "x"},
				} {
					refused(t, a.org.API.ListMembers, a.owner, in, http.StatusBadRequest, nil)
				}
			})
		})
	}
}

func TestManyMembers(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{MaxMembers: 500})
	o := a.create(t, a.owner, "large")
	for i := range 110 {
		u := a.insert(t, &betterauth.User{Name: "user", Email: "user" + strconv.Itoa(i) + "@example.com"})
		a.insert(t, &organization.Member{UserID: u.ID, OrganizationID: o.ID, Role: "member", CreatedAt: time.Now()})
	}
	got := call(t, a.org.API.ListMembers, a.owner, organization.ListMembersInput{})
	if len(got.Members) != 111 || got.Total != 111 {
		t.Errorf("%d of %d members", len(got.Members), got.Total)
	}
}

func TestActiveMember(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	refused(t, a.org.API.ActiveMember, a.owner, betterauth.None{}, http.StatusBadRequest, organization.ErrNoActiveOrganization)
	refused(t, a.org.API.ActiveMemberRole, a.owner, organization.ActiveMemberRoleInput{}, http.StatusBadRequest, organization.ErrNoActiveOrganization)
	o := a.create(t, a.owner, "acme")
	bob := a.person(t, "bob@example.com")
	a.join(t, o.ID, bob, "member")
	if m := call(t, a.org.API.ActiveMember, a.owner, betterauth.None{}); m.Role != "owner" || m.User.Email != a.owner.Email {
		t.Errorf("member %+v", m)
	}
	role := func(in organization.ActiveMemberRoleInput) string {
		return call(t, a.org.API.ActiveMemberRole, a.owner, in).Role
	}
	if role(organization.ActiveMemberRoleInput{}) != "owner" || role(organization.ActiveMemberRoleInput{UserID: bob.ID}) != "member" || role(organization.ActiveMemberRoleInput{OrganizationSlug: "acme"}) != "owner" {
		t.Error("a role is wrong")
	}
	refused(t, a.org.API.ActiveMemberRole, a.owner, organization.ActiveMemberRoleInput{UserID: "unknown"}, http.StatusForbidden, organization.ErrNotMember)
	refused(t, a.org.API.ActiveMemberRole, a.person(t, "outsider@example.com"), organization.ActiveMemberRoleInput{OrganizationID: o.ID}, http.StatusForbidden, organization.ErrNotMember)
}

func TestDeletedUser(t *testing.T) {
	t.Parallel()
	for _, database := range databases {
		t.Run(database.name, func(t *testing.T) {
			t.Parallel()
			a := startOn(t, database.options, organization.Config{Teams: organization.Teams{Enabled: true, MaxMembers: 2}}, database.configure(t))
			o := a.create(t, a.owner, "acme")
			team := a.first[organization.Team](t)
			add := func(email string) *person {
				p := a.person(t, email)
				a.join(t, o.ID, p, "admin")
				call(t, a.org.API.AddTeamMember, a.owner, organization.TeamMemberInput{TeamID: team.ID, UserID: p.ID})
				return p
			}
			bob := add("bob@example.com")
			a.invite(t, bob, "carol@example.com", nil, "member")
			if err := a.Users.Delete(context.Background(), bob.ID); err != nil {
				t.Fatal(err)
			}
			if a.count[organization.Member](t) != 1 || a.count[organization.TeamMember](t) != 1 || a.count[organization.Invitation](t) != 0 {
				t.Error("rows of the deleted user are left")
			}
			add("dave@example.com") // takes the free seat
		})
	}
}
