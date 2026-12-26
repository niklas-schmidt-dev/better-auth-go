package organization_test

import (
	"context"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

type dynamicApp struct {
	*app
	admin, member *person
	memberID      string
	organization  string
}

func startDynamic(t *testing.T, change func(*organization.Config), configure ...func(*betterauth.Config)) *dynamicApp {
	t.Helper()
	everything := access.Statements{"project": {"create", "read", "update", "delete"}, "sales": {"create", "read", "update", "delete"}}
	control := access.New(organization.DefaultControl, everything)
	c := organization.Config{
		Control:      control,
		DynamicRoles: organization.DynamicRoles{Enabled: true},
		Roles: access.Roles{
			"owner":  control.MustRole(control),
			"admin":  control.MustRole(organization.AdminRole, access.Statements{"project": {"create", "read", "delete", "update"}, "sales": {"create", "read"}}),
			"member": control.MustRole(organization.MemberRole, access.Statements{"project": {"read"}, "sales": {"read"}}),
		},
	}
	if change != nil {
		change(&c)
	}
	a := &dynamicApp{app: start(t, c, configure...)}
	a.organization = a.create(t, a.owner, "acme").ID
	a.admin, a.member = a.person(t, "admin@example.com"), a.person(t, "member@example.com")
	a.join(t, a.organization, a.admin, "admin")
	a.memberID = a.join(t, a.organization, a.member, "member").ID
	return a
}

func (a *dynamicApp) role(t testing.TB, name string, permission access.Statements) *organization.DynamicRole {
	t.Helper()
	return &call(t, a.org.API.CreateRole, a.owner, organization.CreateRoleInput{Role: name, Permission: permission}).RoleData
}

func (a *dynamicApp) give(t testing.TB, roles ...string) {
	t.Helper()
	call(t, a.org.API.UpdateMemberRole, a.owner, organization.UpdateMemberRoleInput{MemberID: a.memberID, Role: roles})
}

func may(resource, action string) organization.PermissionCheck {
	return organization.Permissions(access.Statements{resource: {action}})
}

func TestDynamicRoles(t *testing.T) {
	t.Parallel()
	a := startDynamic(t, nil)
	create := access.Statements{"project": {"create"}}
	created := call(t, a.org.API.CreateRole, a.owner, organization.CreateRoleInput{Role: "Test", Permission: create})
	if !created.Success || created.RoleData.Name != "test" || !reflect.DeepEqual(created.RoleData.Permission, create) || !reflect.DeepEqual(created.Statements, create) {
		t.Errorf("created %+v", created)
	}
	a.give(t, "test")
	if a.can(t, a.member, may("project", "delete")) || !a.can(t, a.member, may("project", "create")) {
		t.Error("the new role does not work")
	}
	refused(t, a.org.API.ListRoles, a.member, organization.ListRolesInput{}, http.StatusForbidden, organization.ErrNotAllowedToListRoles)
	refused(t, a.org.API.GetRole, a.member, organization.GetRoleInput{RoleRef: organization.RoleNamed("test")}, http.StatusForbidden, organization.ErrNotAllowedToReadRole)
	a.give(t, "member")

	t.Run("list and get", func(t *testing.T) {
		permission := access.Statements{"project": {"create"}, "ac": {"read", "update", "create", "delete"}}
		role := a.role(t, "list-test-role", permission)
		found := false
		for _, r := range call(t, a.org.API.ListRoles, a.member, organization.ListRolesInput{}) {
			found = found || r.Name == "list-test-role" && reflect.DeepEqual(r.Permission, permission)
		}
		if !found {
			t.Error("the role is not in the list")
		}
		for _, ref := range []organization.RoleRef{organization.RoleWithID(role.ID), organization.RoleNamed(role.Name)} {
			got := call(t, a.org.API.GetRole, a.member, organization.GetRoleInput{OrganizationID: a.organization, RoleRef: ref})
			if got.ID != role.ID || got.Name != role.Name || !reflect.DeepEqual(got.Permission, permission) {
				t.Errorf("got %+v", got)
			}
		}
		refused(t, a.org.API.GetRole, a.member, organization.GetRoleInput{RoleRef: organization.RoleNamed("unknown")}, http.StatusBadRequest, organization.ErrRoleNotFound)
	})
	t.Run("update", func(t *testing.T) {
		role := a.role(t, "update-role", create)
		more := access.Statements{"project": {"create", "delete"}}
		got := call(t, a.org.API.UpdateRole, a.owner, organization.UpdateRoleInput{RoleRef: organization.RoleWithID(role.ID), Data: organization.RoleUpdate{Permission: more}})
		if got.RoleData.Name != role.Name || !reflect.DeepEqual(got.RoleData.Permission, more) {
			t.Errorf("updated %+v", got)
		}
		got = call(t, a.org.API.UpdateRole, a.owner, organization.UpdateRoleInput{RoleRef: organization.RoleNamed(role.Name), Data: organization.RoleUpdate{RoleName: "Updated"}})
		stored := call(t, a.org.API.GetRole, a.owner, organization.GetRoleInput{RoleRef: organization.RoleNamed("updated")})
		if got.RoleData.Name != "updated" || stored.ID != role.ID || !reflect.DeepEqual(stored.Permission, more) {
			t.Errorf("updated %+v, stored %+v", got, stored)
		}
		refused(t, a.org.API.UpdateRole, a.member, organization.UpdateRoleInput{RoleRef: organization.RoleWithID(role.ID), Data: organization.RoleUpdate{RoleName: "hijacked", Permission: access.Statements{"ac": {"create"}}}},
			http.StatusForbidden, organization.ErrNotAllowedToUpdateRole)
		if stored := a.first[organization.DynamicRole](t, db.Eq("id", role.ID)); stored.Name != "updated" || !reflect.DeepEqual(stored.Permission, more) {
			t.Errorf("stored %+v", stored)
		}
		call(t, a.org.API.UpdateRole, a.admin, organization.UpdateRoleInput{RoleRef: organization.RoleWithID(role.ID), Data: organization.RoleUpdate{RoleName: "by-admin"}})
	})
	t.Run("delete", func(t *testing.T) {
		byID, byName := a.role(t, "by-id", create), a.role(t, "by-name", create)
		refused(t, a.org.API.DeleteRole, a.member, organization.DeleteRoleInput{RoleRef: organization.RoleWithID(byID.ID)}, http.StatusForbidden, organization.ErrNotAllowedToDeleteRole)
		for _, ref := range []organization.RoleRef{organization.RoleWithID(byID.ID), organization.RoleNamed(byName.Name)} {
			call(t, a.org.API.DeleteRole, a.owner, organization.DeleteRoleInput{RoleRef: ref})
			refused(t, a.org.API.DeleteRole, a.owner, organization.DeleteRoleInput{RoleRef: ref}, http.StatusBadRequest, organization.ErrRoleNotFound)
		}
		refused(t, a.org.API.DeleteRole, a.owner, organization.DeleteRoleInput{RoleRef: organization.RoleNamed("admin")}, http.StatusBadRequest, organization.ErrPredefinedRole)
	})
	t.Run("delete while assigned", func(t *testing.T) {
		one := a.role(t, "assigned", create)
		a.role(t, "assigned-too", create)
		for _, roles := range [][]string{{"assigned"}, {"member", "assigned"}} {
			a.give(t, roles...)
			refused(t, a.org.API.DeleteRole, a.owner, organization.DeleteRoleInput{RoleRef: organization.RoleWithID(one.ID)}, http.StatusBadRequest, organization.ErrRoleAssigned)
		}
		a.give(t, "assigned-too") // contains the name, but is another role
		call(t, a.org.API.DeleteRole, a.owner, organization.DeleteRoleInput{RoleRef: organization.RoleWithID(one.ID)})
		a.give(t, "member")
	})
	t.Run("no hint about roles", func(t *testing.T) {
		a.role(t, "hidden", create)
		var messages []string
		for _, role := range []string{"hidden", "missing"} {
			in := organization.UpdateMemberRoleInput{MemberID: a.memberID, Role: []string{role}}
			messages = append(messages, refused(t, a.org.API.UpdateMemberRole, a.member, in, http.StatusForbidden, organization.ErrNotAllowedToUpdateMember).Message)
		}
		if messages[0] != messages[1] {
			t.Errorf("messages %q", messages)
		}
	})
	t.Run("another organization", func(t *testing.T) {
		other := a.create(t, a.owner, "other")
		refused(t, a.org.API.ListRoles, a.member, organization.ListRolesInput{OrganizationID: other.ID}, http.StatusForbidden, organization.ErrNotMember)
		refused(t, a.org.API.GetRole, a.owner, organization.GetRoleInput{OrganizationID: other.ID, RoleRef: organization.RoleNamed("test")}, http.StatusBadRequest, organization.ErrRoleNotFound)
		refused(t, a.org.API.UpdateMemberRole, a.owner, organization.UpdateMemberRoleInput{MemberID: other.Members[0].ID, Role: []string{"owner", "test"}}, http.StatusBadRequest, organization.ErrRoleNotFound)
	})
}

func TestCreateRoleRefused(t *testing.T) {
	t.Parallel()
	a := startDynamic(t, nil)
	in := func(name string, permission access.Statements) organization.CreateRoleInput {
		return organization.CreateRoleInput{Role: name, Permission: permission}
	}
	read := access.Statements{"project": {"read"}}
	refused(t, a.org.API.CreateRole, a.member, in("mine", read), http.StatusForbidden, organization.ErrNotAllowedToCreateRole)
	err := refused(t, a.org.API.CreateRole, a.admin, in("too-much", access.Statements{"sales": {"create", "delete", "create", "update", "read"}}), http.StatusForbidden, organization.ErrNotAllowedToCreateRole)
	if !reflect.DeepEqual(err.Extra["missingPermissions"], []string{"sales:delete", "sales:update"}) {
		t.Errorf("missing permissions: %v", err.Extra)
	}
	refused(t, a.org.API.CreateRole, a.owner, in("strange", access.Statements{"unknown": {"read"}}), http.StatusBadRequest, organization.ErrInvalidResource)
	refused(t, a.org.API.CreateRole, a.owner, in("strange", access.Statements{"project": {"explode"}}), http.StatusForbidden, organization.ErrNotAllowedToCreateRole)

	for _, name := range []string{"auditor,owner", ",owner", "owner,", ",", " ", ""} {
		refused(t, a.org.API.CreateRole, a.owner, in(name, read), http.StatusBadRequest, organization.ErrInvalidRoleName)
	}
	for _, name := range []string{"admin", " owner", "owner ", "\tOwner\n"} {
		refused(t, a.org.API.CreateRole, a.owner, in(name, read), http.StatusBadRequest, organization.ErrRoleNameTaken)
	}
	role := a.role(t, "  Padded ", read)
	if stored := call(t, a.org.API.GetRole, a.owner, organization.GetRoleInput{RoleRef: organization.RoleNamed("padded")}); stored.ID != role.ID || role.Name != "padded" {
		t.Errorf("stored as %q", stored.Name)
	}
	for _, name := range []string{"padded", " PADDED "} {
		refused(t, a.org.API.CreateRole, a.owner, in(name, read), http.StatusBadRequest, organization.ErrRoleNameTaken)
	}
	rename := func(name string) organization.UpdateRoleInput {
		return organization.UpdateRoleInput{RoleRef: organization.RoleWithID(role.ID), Data: organization.RoleUpdate{RoleName: name}}
	}
	refused(t, a.org.API.UpdateRole, a.owner, rename("padded,owner"), http.StatusBadRequest, organization.ErrInvalidRoleName)
	refused(t, a.org.API.UpdateRole, a.owner, rename(" owner "), http.StatusBadRequest, organization.ErrRoleNameTaken)
	if stored := a.first[organization.DynamicRole](t); stored.Name != "padded" {
		t.Errorf("renamed to %q", stored.Name)
	}
}

func TestDynamicRoleLimit(t *testing.T) {
	t.Parallel()
	for name, limit := range map[string]organization.DynamicRoles{
		"number":   {Enabled: true, Max: 1},
		"function": {Enabled: true, Limit: func(context.Context, string) (int, error) { return 1, nil }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := startDynamic(t, func(c *organization.Config) { c.DynamicRoles = limit })
			a.role(t, "one", access.Statements{})
			refused(t, a.org.API.CreateRole, a.owner, organization.CreateRoleInput{Role: "two", Permission: access.Statements{}}, http.StatusBadRequest, organization.ErrTooManyRoles)
		})
	}
	t.Run("without a control", func(t *testing.T) {
		t.Parallel()
		a := start(t, organization.Config{DynamicRoles: organization.DynamicRoles{Enabled: true}})
		a.create(t, a.owner, "acme")
		refused(t, a.org.API.CreateRole, a.owner, organization.CreateRoleInput{Role: "x", Permission: access.Statements{}}, http.StatusNotImplemented, organization.ErrMissingControl)
	})
}

// A stored role with the name of a configured one adds to it.
func TestDynamicRoleMerge(t *testing.T) {
	t.Parallel()
	const createSales, deleteSales access.Permission = "sales:create", "sales:delete"
	a := start(t, organization.Config{Control: access.New(organization.DefaultControl, createSales, deleteSales), DynamicRoles: organization.DynamicRoles{Enabled: true}})
	o := a.create(t, a.owner, "acme")
	for _, permission := range []access.Statements{access.Of(createSales, deleteSales), {"organization": {"update"}}} {
		role := a.insert(t, &organization.DynamicRole{OrganizationID: o.ID, Name: "owner", Permission: permission})
		_, sales := permission["sales"]
		if a.can(t, a.owner, organization.Permissions(deleteSales)) != sales {
			t.Error("the permissions of the database do not count")
		}
		if !a.can(t, a.owner, organization.Permissions(organization.CanDeleteOrganization)) || !a.can(t, a.owner, organization.Permissions(organization.CanUpdateOrganization)) {
			t.Error("the permissions of the configuration are gone")
		}
		if _, err := a.DB().Delete[organization.DynamicRole](t.Context(), db.Eq("id", role.ID)); err != nil {
			t.Fatal(err)
		}
	}
}

// Roles are read once per request and never kept for the next one.
func TestDynamicRolesAreFresh(t *testing.T) {
	t.Parallel()
	var reads atomic.Int32
	trace := func(c *betterauth.Config) {
		c.Trace = func(ctx context.Context, op betterauth.Operation) (context.Context, func(betterauth.Outcome)) {
			if op.Attribute(betterauth.AttrDBCollection) == "organizationRole" && op.Attribute(betterauth.AttrDBOperation) == "findMany" {
				reads.Add(1)
			}
			return ctx, func(betterauth.Outcome) {}
		}
	}
	a := startDynamic(t, nil, trace)
	role := a.role(t, "editor", access.Statements{"project": {"update"}, "ac": {"create", "read"}})
	a.give(t, "editor")
	if !a.can(t, a.member, may("project", "update")) {
		t.Error("the role grants nothing")
	}
	reads.Store(0)
	in := organization.CreateRoleInput{Role: "junior", Permission: access.Statements{"project": {"update"}, "ac": {"read"}}}
	call(t, a.org.API.CreateRole, a.member, in)
	if n := reads.Load(); n != 1 {
		t.Errorf("checking three permissions has read the roles %d times", n)
	}
	a.set[organization.DynamicRole](t, db.Patch{"permission": access.Statements{"project": {"read"}}}, db.Eq("id", role.ID))
	if a.can(t, a.member, may("project", "update")) || !a.can(t, a.member, may("project", "read")) {
		t.Error("the old permissions are still in use")
	}

	// Two servers with one configuration but different databases.
	b := startDynamic(t, nil)
	b.role(t, "editor", access.Statements{"project": {"create"}})
	b.give(t, "editor")
	if !b.can(t, b.member, may("project", "create")) || a.can(t, a.member, may("project", "create")) {
		t.Error("the servers share roles")
	}
}
