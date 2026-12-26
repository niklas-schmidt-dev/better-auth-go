package organization

import (
	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// API holds the endpoints. Most act for the user whose headers a call passes:
//
//	member, err := org.API.ActiveMember.Call(ctx, betterauth.None{}, betterauth.WithRequest(r))
type API struct {
	Create *betterauth.Endpoint[CreateInput, CreateResult]
	Update *betterauth.Endpoint[UpdateInput, OrganizationResult]
	Delete *betterauth.Endpoint[DeleteInput, Organization]
	// SetActive, Get and GetFull return nil if there is no organization to return.
	SetActive *betterauth.Endpoint[SetActiveInput, *Organization]
	Get       *betterauth.Endpoint[GetInput, *Organization]
	GetFull   *betterauth.Endpoint[GetFullInput, *FullOrganization]
	List      *betterauth.Endpoint[betterauth.None, []Organization]
	CheckSlug *betterauth.Endpoint[CheckSlugInput, betterauth.StatusResult]

	CreateInvitation *betterauth.Endpoint[CreateInvitationInput, Invitation]
	// CancelInvitation returns nil if the invitation has just been deleted.
	CancelInvitation    *betterauth.Endpoint[InvitationInput, *Invitation]
	AcceptInvitation    *betterauth.Endpoint[InvitationInput, InvitationAnswer]
	RejectInvitation    *betterauth.Endpoint[InvitationInput, InvitationAnswer]
	GetInvitation       *betterauth.Endpoint[GetInvitationInput, InvitationDetails]
	ListInvitations     *betterauth.Endpoint[ListInvitationsInput, []Invitation]
	ListUserInvitations *betterauth.Endpoint[ListUserInvitationsInput, []UserInvitation]

	// AddMember is only callable from Go and checks no permission.
	AddMember        *betterauth.Endpoint[AddMemberInput, Member]
	RemoveMember     *betterauth.Endpoint[RemoveMemberInput, RemoveMemberResult]
	UpdateMemberRole *betterauth.Endpoint[UpdateMemberRoleInput, Member]
	Leave            *betterauth.Endpoint[LeaveInput, MemberWithUser]
	ListMembers      *betterauth.Endpoint[ListMembersInput, ListMembersResult]
	ActiveMember     *betterauth.Endpoint[betterauth.None, MemberWithUser]
	ActiveMemberRole *betterauth.Endpoint[ActiveMemberRoleInput, MemberRoleResult]
	HasPermission    *betterauth.Endpoint[HasPermissionInput, access.Answer]

	// Registered with Teams.Enabled.

	CreateTeam *betterauth.Endpoint[CreateTeamInput, Team]
	UpdateTeam *betterauth.Endpoint[UpdateTeamInput, Team]
	DeleteTeam *betterauth.Endpoint[DeleteTeamInput, MessageResult]
	ListTeams  *betterauth.Endpoint[ListTeamsInput, []Team]
	// SetActiveTeam returns nil if no team is active then.
	SetActiveTeam    *betterauth.Endpoint[SetActiveTeamInput, *Team]
	ListUserTeams    *betterauth.Endpoint[ListUserTeamsInput, []Team]
	ListTeamMembers  *betterauth.Endpoint[ListTeamMembersInput, []TeamMember]
	AddTeamMember    *betterauth.Endpoint[TeamMemberInput, TeamMember]
	RemoveTeamMember *betterauth.Endpoint[TeamMemberInput, MessageResult]

	// Registered with DynamicRoles.Enabled.

	CreateRole *betterauth.Endpoint[CreateRoleInput, CreateRoleResult]
	UpdateRole *betterauth.Endpoint[UpdateRoleInput, UpdateRoleResult]
	DeleteRole *betterauth.Endpoint[DeleteRoleInput, betterauth.SuccessResult]
	GetRole    *betterauth.Endpoint[GetRoleInput, DynamicRole]
	ListRoles  *betterauth.Endpoint[ListRolesInput, []DynamicRole]
}
