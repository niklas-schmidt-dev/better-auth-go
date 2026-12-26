package organization

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Hook reacts to an event E.
type Hook[E any] func(ctx context.Context, e *E) error

// Hooks run around the operations of the plugin.
//
// A before hook may change what the event holds as "may be changed", and stops
// the operation with an error. Nothing is written until all of them have run,
// except when an organization is created: BeforeAddMember and BeforeCreateTeam
// then run in the transaction that ctx carries, which an error rolls back.
//
// An after hook runs once the operation is committed. Its error reaches the
// client, but undoes nothing.
//
// The request is available from [betterauth.RequestFrom].
type Hooks struct {
	BeforeCreateOrganization Hook[OrganizationEvent] // Organization may be changed, including its ID
	AfterCreateOrganization  Hook[OrganizationEvent]
	BeforeUpdateOrganization Hook[OrganizationUpdateEvent] // Update may be changed
	AfterUpdateOrganization  Hook[OrganizationEvent]
	BeforeDeleteOrganization Hook[OrganizationEvent]
	AfterDeleteOrganization  Hook[OrganizationEvent]

	BeforeAddMember        Hook[MemberEvent] // Member may be changed
	AfterAddMember         Hook[MemberEvent]
	BeforeRemoveMember     Hook[MemberEvent]
	AfterRemoveMember      Hook[MemberEvent]
	BeforeUpdateMemberRole Hook[MemberRoleEvent] // NewRole may be changed
	AfterUpdateMemberRole  Hook[MemberRoleEvent]

	BeforeCreateInvitation Hook[InvitationEvent] // Invitation may be changed, including its ID
	AfterCreateInvitation  Hook[InvitationEvent]
	BeforeAcceptInvitation Hook[InvitationEvent]
	AfterAcceptInvitation  Hook[InvitationEvent]
	BeforeRejectInvitation Hook[InvitationEvent]
	AfterRejectInvitation  Hook[InvitationEvent]
	BeforeCancelInvitation Hook[InvitationEvent]
	AfterCancelInvitation  Hook[InvitationEvent]

	BeforeCreateTeam       Hook[TeamEvent] // Team may be changed, including its ID
	AfterCreateTeam        Hook[TeamEvent]
	BeforeUpdateTeam       Hook[TeamUpdateEvent] // Update may be changed
	AfterUpdateTeam        Hook[TeamEvent]
	BeforeDeleteTeam       Hook[TeamEvent]
	AfterDeleteTeam        Hook[TeamEvent]
	BeforeAddTeamMember    Hook[TeamMemberEvent]
	AfterAddTeamMember     Hook[TeamMemberEvent]
	BeforeRemoveTeamMember Hook[TeamMemberEvent]
	AfterRemoveTeamMember  Hook[TeamMemberEvent]
}

// OrganizationEvent is about an organization.
type OrganizationEvent struct {
	Organization *Organization
	// User created, updated or deleted it.
	User *betterauth.User
	// Member is the membership of User. It is nil before the organization exists
	// and when it is deleted.
	Member *Member
}

// OrganizationUpdateEvent announces the update of an organization.
type OrganizationUpdateEvent struct {
	OrganizationID string
	Update         *OrganizationUpdate
	User           *betterauth.User
	Member         *Member
}

// MemberEvent is about the membership of User.
type MemberEvent struct {
	Member       *Member
	User         *betterauth.User
	Organization *Organization
}

// MemberRoleEvent is about a new role for User.
type MemberRoleEvent struct {
	MemberEvent
	PreviousRole string
	// NewRole is a list of names in the form of [JoinRoles].
	NewRole string
}

// InvitationEvent is about an invitation.
type InvitationEvent struct {
	Invitation   *Invitation
	Organization *Organization
	// User is the one who acts: the inviter for a new or canceled invitation, the
	// recipient for an accepted or rejected one.
	User *betterauth.User
	// Member is the new membership after an invitation was accepted.
	Member *Member
}

// TeamEvent is about a team.
type TeamEvent struct {
	Team         *Team
	Organization *Organization
	// User is nil if the application acts without a session.
	User *betterauth.User
}

// TeamUpdateEvent announces the update of a team.
type TeamUpdateEvent struct {
	TeamEvent
	Update *TeamUpdate
}

// TeamMemberEvent is about the membership of User in a team.
type TeamMemberEvent struct {
	TeamMember   *TeamMember
	Team         *Team
	User         *betterauth.User
	Organization *Organization
}

// AddHooks registers further hooks, for plugins that build on this one. They run
// after those of the configuration. Call it in Plugin.Register or earlier.
func (p *Plugin) AddHooks(h Hooks) { p.hooks = append(p.hooks, h) }

// before runs the hooks that pick selects.
func (p *Plugin) before[E any](ctx context.Context, e *E, pick func(*Hooks) Hook[E]) error {
	for i := range p.hooks {
		if hook := pick(&p.hooks[i]); hook != nil {
			if err := hook(ctx, e); err != nil {
				return err
			}
		}
	}
	return nil
}

// after runs the hooks once the transaction of ctx, if any, has committed.
func (p *Plugin) after[E any](ctx context.Context, e *E, pick func(*Hooks) Hook[E]) error {
	for i := range p.hooks {
		if hook := pick(&p.hooks[i]); hook != nil {
			if err := db.AfterCommit(ctx, func(ctx context.Context) error { return hook(ctx, e) }); err != nil {
				return err
			}
		}
	}
	return nil
}
