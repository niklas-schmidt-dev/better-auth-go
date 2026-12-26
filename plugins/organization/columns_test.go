package organization_test

import (
	"net/http"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// customTables renames all tables and adds columns to each: one that input must
// have, one it may have, one that no response shows and one the server sets.
func customTables() organization.Tables {
	table := func(name string, columns map[string]string, required bool) db.TableOptions {
		return db.TableOptions{Name: name, Columns: columns, Extra: []*db.Column{
			{Name: "required", DBName: "required_col", Kind: db.KindString, Nullable: !required},
			{Name: "count", DBName: "count_col", Kind: db.KindInt, Nullable: true},
			{Name: "secret", Kind: db.KindString, Nullable: true, Hidden: true},
			{Name: "origin", Kind: db.KindString, ReadOnly: true, Default: func() any { return "server" }},
		}}
	}
	return organization.Tables{
		Organization:         table("teams_of_people", map[string]string{"slug": "handle"}, true),
		Member:               table("teamMembers", map[string]string{"userId": "user_id"}, false),
		Invitation:           table("invites", nil, true),
		Team:                 table("squads", nil, true),
		DynamicRole:          table("rights", map[string]string{"role": "title"}, true),
		TeamMember:           db.TableOptions{Name: "squad_members"},
		ActiveOrganizationID: "org_id",
		ActiveTeamID:         "squad_id",
	}
}

var fields = map[string]any{"required": "hey", "count": 3, "secret": "value"}

func TestAdditionalColumns(t *testing.T) {
	t.Parallel()
	for _, d := range []string{"sqlite", "memory", "postgres"} {
		t.Run(d, func(t *testing.T) {
			t.Parallel()
			a := startOn(t, betterauthtest.Options{Database: betterauthtest.Database(d)}, organization.Config{
				Tables: customTables(), Teams: organization.Teams{Enabled: true, NoDefaultTeam: true},
				DynamicRoles: organization.DynamicRoles{Enabled: true}, Control: organization.DefaultControl,
			})
			// shown checks a response and stored a row.
			shown := func(what string, v db.Values) {
				t.Helper()
				if _, ok := v["secret"]; ok || v["required"] != "hey" || v["count"] != int64(3) || v["origin"] != "server" {
					t.Errorf("%s: %v", what, v)
				}
			}
			stored := func(what string, v db.Values) {
				t.Helper()
				if v["secret"] != "value" || v["required"] != "hey" {
					t.Errorf("the row of %s: %v", what, v)
				}
			}
			o := call(t, a.org.API.CreateOrganization, a.owner, organization.CreateOrganizationInput{Name: "Acme", Slug: "acme", Extra: fields})
			shown("the new organization", o.Extra)
			stored("the organization", a.first[organization.Organization](t).Extra)
			shown("get-organization", call(t, a.org.API.GetOrganization, a.owner, organization.GetOrganizationInput{}).Extra)
			shown("get-organization by slug", call(t, a.org.API.GetOrganization, a.owner, organization.GetOrganizationInput{OrganizationSlug: "acme"}).Extra)
			shown("set-active", call(t, a.org.API.SetActiveOrganization, a.owner, setActive(o.ID)).Extra)
			shown("list", call(t, a.org.API.ListOrganizations, a.owner, betterauth.None{})[0].Extra)

			bob := a.person(t, "bob@example.com")
			m := call(t, a.org.API.AddMember, nil, organization.AddMemberInput{UserID: bob.ID, OrganizationID: o.ID, Role: []string{"member"}, Extra: fields})
			shown("the new member", m.Extra)
			stored("the member", a.first[organization.Member](t, db.Eq("id", m.ID)).Extra)
			call(t, a.org.API.SetActiveOrganization, bob, setActive(o.ID))
			active := call(t, a.org.API.GetActiveMember, bob, betterauth.None{})
			shown("the active member", active.Extra)
			if active.User.Email != bob.Email || active.User.Name != bob.Email || active.User.Image != nil {
				t.Errorf("the user of the active member: %+v", active.User)
			}
			members := call(t, a.org.API.ListMembers, a.owner, organization.ListMembersInput{FilterField: "count", FilterValue: "3"})
			if members.Total != 1 {
				t.Fatalf("%d members with that count", members.Total)
			}
			shown("list-members", members.Members[0].Extra)
			for _, in := range []organization.ListMembersInput{{FilterField: "secret", FilterValue: "value"}, {SortBy: "secret"}} {
				refused(t, a.org.API.ListMembers, a.owner, in, http.StatusBadRequest, nil)
			}

			i := call(t, a.org.API.CreateInvitation, a.owner, organization.CreateInvitationInput{Email: "carol@example.com", Role: []string{"member"}, Extra: fields})
			shown("the new invitation", i.Extra)
			stored("the invitation", a.first[organization.Invitation](t).Extra)
			shown("list-invitations", call(t, a.org.API.ListInvitations, a.owner, organization.ListInvitationsInput{})[0].Extra)
			carol := a.verified(t, "carol@example.com")
			shown("get-invitation", call(t, a.org.API.GetInvitation, carol, organization.GetInvitationInput{ID: i.ID}).Extra)
			shown("list-user-invitations", call(t, a.org.API.ListUserInvitations, carol, organization.ListUserInvitationsInput{})[0].Extra)

			team := call(t, a.org.API.CreateTeam, a.owner, organization.CreateTeamInput{Name: "Team", Extra: fields})
			shown("the new team", team.Extra)
			stored("the team", a.first[organization.Team](t).Extra)
			shown("list-teams", call(t, a.org.API.ListOrganizationTeams, a.owner, organization.ListOrganizationTeamsInput{})[0].Extra)

			full := call(t, a.org.API.GetFullOrganization, a.owner, organization.GetFullOrganizationInput{})
			shown("the full organization", full.Extra)
			shown("its invitation", full.Invitations[0].Extra)
			shown("its team", full.Teams[0].Extra)
			for _, member := range full.Members {
				if member.UserID == bob.ID {
					shown("its member", member.Extra)
				}
			}
			accepted := call(t, a.org.API.AcceptInvitation, carol, answer(i))
			shown("the accepted invitation", accepted.Invitation.Extra)
			if v, ok := accepted.Member.Extra["required"]; !ok || v != nil {
				t.Errorf("a member without the values: %v", accepted.Member.Extra)
			}
			shown("the removed member", call(t, a.org.API.RemoveMember, a.owner, organization.RemoveMemberInput{MemberIDOrEmail: bob.Email}).Member.Extra)

			changes := map[string]any{"required": "hey2", "secret": "new"}
			updated := call(t, a.org.API.UpdateOrganization, a.owner, organization.UpdateOrganizationInput{Data: organization.OrganizationUpdate{Extra: changes}})
			if _, ok := updated.Extra["secret"]; ok || updated.Extra["required"] != "hey2" || a.first[organization.Organization](t).Extra["secret"] != "new" {
				t.Errorf("the updated organization: %v", updated.Extra)
			}
			team = call(t, a.org.API.UpdateTeam, a.owner, organization.UpdateTeamInput{TeamID: team.ID, Data: organization.TeamUpdate{Extra: changes}})
			if _, ok := team.Extra["secret"]; ok || team.Extra["required"] != "hey2" || team.Name != "Team" {
				t.Errorf("the updated team: %+v", team)
			}

			role := call(t, a.org.API.CreateRole, a.owner, organization.CreateRoleInput{
				Role: "auditor", Permission: access.Of(organization.CanReadRoles), AdditionalFields: organization.AdditionalFields{Extra: fields},
			}).RoleData
			shown("the new role", role.Extra)
			shown("get-role", call(t, a.org.API.GetRole, a.owner, organization.GetRoleInput{RoleRef: organization.RoleNamed("auditor")}).Extra)
			shown("list-roles", call(t, a.org.API.ListRoles, a.owner, organization.ListRolesInput{})[0].Extra)
			changed := call(t, a.org.API.UpdateRole, a.owner, organization.UpdateRoleInput{RoleRef: organization.RoleWithID(role.ID), Data: organization.RoleUpdate{Extra: map[string]any{"count": 4}}}).RoleData
			if changed.Extra["count"] != int64(4) || changed.Extra["required"] != "hey" || changed.Name != "auditor" {
				t.Errorf("the updated role: %+v", changed)
			}
		})
	}
}

func TestInvalidColumns(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{Tables: customTables()})
	create := func(values map[string]any) *betterauthtest.Reply {
		body := map[string]any{"name": "Acme", "slug": "acme"}
		for name, v := range values {
			body[name] = v
		}
		return a.owner.Post(t, "/organization/create", body)
	}
	for _, tt := range []struct {
		values map[string]any
		want   string
	}{
		{nil, "[body.required] Invalid input: expected string, received undefined"},
		{map[string]any{"required": 5, "count": "x"}, "[body.required] Invalid input: expected string, received number; [body.count] Invalid input: expected number, received string"},
		{map[string]any{"required": "a", "slug": ""}, "[body.slug] Too small: expected string to have >=1 characters"},
	} {
		if r := create(tt.values).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError); r.Message() != tt.want {
			t.Errorf("%v: %q", tt.values, r.Message())
		}
	}
	// What only the server sets and what does not exist is dropped.
	body := create(map[string]any{"required": "a", "origin": "client", "unknown": true}).Want(t, 200).Decode[map[string]any](t)
	if _, ok := body["unknown"]; ok || body["origin"] != "server" {
		t.Errorf("created %v", body)
	}
}

func TestSchema(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{Tables: customTables(), Teams: organization.Teams{Enabled: true}, DynamicRoles: organization.DynamicRoles{Enabled: true}})
	position := map[string]int{}
	for i, table := range a.Schema() {
		position[table.Key] = i
	}
	for _, key := range []string{"organizationRole", "member", "invitation", "team"} {
		if position["organization"] >= position[key] {
			t.Errorf("%s is created before the organization it refers to", key)
		}
	}
	session := a.Schema().Table("session")
	for name, physical := range map[string]string{"activeOrganizationId": "org_id", "activeTeamId": "squad_id"} {
		if c := session.Column(name); c == nil || c.Physical() != physical || !c.Nullable || !c.ReadOnly || c.Kind != db.KindString {
			t.Errorf("session column %s is %+v", name, c)
		}
	}
	if table := a.Schema().Table("member"); table.Name != "teamMembers" || table.Column("userId").Physical() != "user_id" {
		t.Errorf("members are stored in %s", table.Name)
	}
	_, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{a.org}})
	if err == nil {
		t.Error("a second server accepts the plugin of the first")
	}
	call(t, a.org.API.CheckOrganizationSlug, a.owner, organization.CheckOrganizationSlugInput{Slug: "x"}) // still works
	extra := []*db.Column{{Name: "x", Kind: db.KindString, Nullable: true}}
	_, err = betterauth.New(t.Context(), betterauth.Config{
		BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret,
		Plugins: []betterauth.Plugin{organization.New(organization.Config{Tables: organization.Tables{TeamMember: db.TableOptions{Extra: extra}}})},
	})
	if err == nil || !strings.Contains(err.Error(), "TeamMember") {
		t.Errorf("additional columns for team members: %v", err)
	}
}

// Metadata of other programs may be anything. It must not break lists.
func TestMalformedMetadata(t *testing.T) {
	t.Parallel()
	a := start(t, organization.Config{})
	o := a.create(t, a.owner, "acme")
	table := a.Schema().Table("organization")
	metadata := *table.Column("metadata")
	metadata.Encode = nil
	_, _, err := a.DB().Driver().Update(t.Context(), &db.Update{Table: table, Set: []db.Assign{{Column: &metadata, Value: `["a list"]`}}, Where: []db.Cond{{Column: table.Column("id"), Op: db.OpEq, Value: o.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := call(t, a.org.API.ListOrganizations, a.owner, betterauth.None{}); len(got) != 1 || got[0].Metadata != nil {
		t.Errorf("organizations %+v", got)
	}
}
