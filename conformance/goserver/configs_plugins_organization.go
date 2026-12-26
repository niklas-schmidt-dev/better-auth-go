package main

import (
	"context"
	"maps"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// The configurations "organization*" of ../reference/configs/plugins.ts.
func init() {
	register("organization", func(env *Environment) betterauth.Config {
		return withPlugins(env, organization.New(organization.Config{SendInvitation: sendInvitation(env)}))
	})
	register("organization-full", func(env *Environment) betterauth.Config {
		return withPlugins(env, organization.New(fullOrganization(env)))
	})
	register("organization-limits", func(env *Environment) betterauth.Config {
		return withPlugins(env, organization.New(organization.Config{
			SendInvitation:           sendInvitation(env),
			AllowCreation:            func(_ context.Context, u *betterauth.User) (bool, error) { return u.Name != "Mallory", nil },
			MaxOrganizations:         2,
			MaxMembers:               2,
			MaxInvitations:           2,
			InvitationExpiresIn:      time.Hour,
			CreatorRole:              "admin",
			ReplaceInvitations:       true,
			RequireEmailVerification: betterauth.On,
			DisableDeletion:          true,
			Tables: organization.Tables{
				Organization: db.TableOptions{Name: "company", Extra: []*db.Column{{Name: "region", Kind: db.KindString}}},
				Member:       db.TableOptions{Extra: []*db.Column{{Name: "title", Kind: db.KindString, Nullable: true}}},
			},
		}))
	})
	register("organization-columns", func(env *Environment) betterauth.Config {
		full := fullOrganization(env)
		c := withPlugins(env, organization.New(organization.Config{
			Control: full.Control, Roles: full.Roles, SendInvitation: full.SendInvitation,
			Teams:        organization.Teams{Enabled: true, DisableDefaultTeam: true, AllowRemovingAll: true},
			DynamicRoles: organization.DynamicRoles{Enabled: true},
			Tables: organization.Tables{
				ActiveOrganizationID: "active_org", ActiveTeamID: "active_team",
				Organization: columns("company", "org", "name", "title"),
				Member:       columns("employee", "member", "userId", "user_id"),
				Invitation:   columns("invite", "invite", "inviterId", "inviter_id"),
				Team:         columns("squad", "team", "", ""),
				TeamMember:   db.TableOptions{Name: "squad_member", Columns: map[string]string{"membershipKey": "membership_key"}},
				DynamicRole:  columns("company_role", "role", "permission", "grants"),
			},
		}))
		c.Advanced.IDs = db.UUIDs
		return c
	})
}

// columns renames a table and one column, and adds three with a prefix.
func columns(table, prefix, column, physical string) db.TableOptions {
	o := db.TableOptions{Name: table, Extra: []*db.Column{
		{Name: prefix + "Code", Kind: db.KindString, Nullable: prefix == "member"},
		{Name: prefix + "Seats", Kind: db.KindInt, Nullable: true},
		constant(&db.Column{Name: prefix + "Origin", Kind: db.KindString, ReadOnly: true}, "server"),
	}}
	if column != "" {
		o.Columns = map[string]string{column: physical}
	}
	return o
}

func sendInvitation(env *Environment) func(context.Context, organization.InvitationMail) error {
	return func(_ context.Context, m organization.InvitationMail) error {
		env.Send("invitation", Message{"id": m.ID, "to": m.Email, "role": m.Role, "organization": m.Organization.Slug, "inviter": m.Inviter.Email})
		return nil
	}
}

const (
	createProject access.Permission = "project:create"
	shareProject  access.Permission = "project:share"
	deleteProject access.Permission = "project:delete"
)

func fullOrganization(env *Environment) organization.Config {
	control := access.New(organization.Statements(), createProject, shareProject, deleteProject)
	return organization.Config{
		Control: control,
		Roles: access.Roles{
			"owner":  control.MustRole(control),
			"admin":  control.MustRole(organization.AdminRole(), createProject, shareProject),
			"member": control.MustRole(organization.MemberRole(), createProject),
		},
		Teams:          organization.Teams{Enabled: true, Max: 3, MaxMembers: 2},
		DynamicRoles:   organization.DynamicRoles{Enabled: true, Max: 2},
		SendInvitation: sendInvitation(env),
		Hooks: organization.Hooks{
			BeforeCreateOrganization: func(_ context.Context, e *organization.OrganizationEvent) error {
				if e.Organization.Slug == "forbidden" {
					return &betterauth.Error{Status: http.StatusBadRequest, Code: "RESERVED", Message: "This slug is reserved"}
				}
				metadata := organization.Metadata{"hooked": true}
				maps.Copy(metadata, e.Organization.Metadata)
				metadata["hooked"] = true
				e.Organization.Metadata = metadata
				return nil
			},
			AfterCreateOrganization: organizationHook(env, "organization-created"),
			AfterUpdateOrganization: organizationHook(env, "organization-updated"),
			AfterDeleteOrganization: organizationHook(env, "organization-deleted"),
			AfterAddMember:          memberHook(env, "member-added"),
			AfterRemoveMember:       memberHook(env, "member-removed"),
			AfterUpdateMemberRole: func(ctx context.Context, e *organization.MemberRoleEvent) error {
				return memberHook(env, "role-updated")(ctx, &e.MemberEvent)
			},
			AfterCreateInvitation: invitationHook(env, "invitation-created"),
			AfterAcceptInvitation: invitationHook(env, "invitation-accepted"),
			AfterRejectInvitation: invitationHook(env, "invitation-rejected"),
			AfterCancelInvitation: invitationHook(env, "invitation-cancelled"),
			AfterCreateTeam:       teamHook(env, "team-created"),
			AfterDeleteTeam:       teamHook(env, "team-deleted"),
		},
	}
}

func organizationHook(env *Environment, kind string) organization.Hook[organization.OrganizationEvent] {
	return func(_ context.Context, e *organization.OrganizationEvent) error {
		m := Message{"organization": e.Organization.Slug, "user": e.User.Email}
		if e.Member != nil {
			m["member"] = e.Member.Role
		}
		env.Send(kind, m)
		return nil
	}
}

func memberHook(env *Environment, kind string) organization.Hook[organization.MemberEvent] {
	return func(_ context.Context, e *organization.MemberEvent) error {
		env.Send(kind, Message{"organization": e.Organization.Slug, "user": e.User.Email, "member": e.Member.Role})
		return nil
	}
}

func invitationHook(env *Environment, kind string) organization.Hook[organization.InvitationEvent] {
	return func(_ context.Context, e *organization.InvitationEvent) error {
		m := Message{"organization": e.Organization.Slug, "email": e.Invitation.Email}
		// The hooks for inviters call the user inviter and cancelledBy instead.
		if kind == "invitation-accepted" || kind == "invitation-rejected" {
			m["user"] = e.User.Email
		}
		if e.Member != nil {
			m["member"] = e.Member.Role
		}
		env.Send(kind, m)
		return nil
	}
}

func teamHook(env *Environment, kind string) organization.Hook[organization.TeamEvent] {
	return func(_ context.Context, e *organization.TeamEvent) error {
		m := Message{"organization": e.Organization.Slug, "team": e.Team.Name}
		if e.User != nil {
			m["user"] = e.User.Email
		}
		env.Send(kind, m)
		return nil
	}
}
