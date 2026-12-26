package organization

import betterauth "github.com/niklas-schmidt-dev/better-auth-go"

// API holds the endpoints. Most act for the user whose headers a call passes:
//
//	member, err := org.GetActiveMember.Call(ctx, betterauth.None{}, betterauth.WithRequest(r))
type API struct {
	CreateOrganization    *betterauth.Endpoint[CreateOrganizationInput, *CreateOrganizationResult]
	UpdateOrganization    *betterauth.Endpoint[UpdateOrganizationInput, *OrganizationResult]
	DeleteOrganization    *betterauth.Endpoint[DeleteOrganizationInput, *Organization]
	SetActiveOrganization *betterauth.Endpoint[SetActiveOrganizationInput, *Organization]
	GetOrganization       *betterauth.Endpoint[GetOrganizationInput, *Organization]
	GetFullOrganization   *betterauth.Endpoint[GetFullOrganizationInput, *FullOrganization]
	ListOrganizations     *betterauth.Endpoint[betterauth.None, []Organization]
	CheckOrganizationSlug *betterauth.Endpoint[CheckOrganizationSlugInput, *betterauth.StatusResult]

	CreateInvitation    *betterauth.Endpoint[CreateInvitationInput, *Invitation]
	CancelInvitation    *betterauth.Endpoint[InvitationInput, *Invitation]
	AcceptInvitation    *betterauth.Endpoint[InvitationInput, *InvitationAnswer]
	RejectInvitation    *betterauth.Endpoint[InvitationInput, *InvitationAnswer]
	GetInvitation       *betterauth.Endpoint[GetInvitationInput, *InvitationDetails]
	ListInvitations     *betterauth.Endpoint[ListInvitationsInput, []Invitation]
	ListUserInvitations *betterauth.Endpoint[ListUserInvitationsInput, []UserInvitation]

	// AddMember is only callable from Go and checks no permission.
	AddMember           *betterauth.Endpoint[AddMemberInput, *Member]
	RemoveMember        *betterauth.Endpoint[RemoveMemberInput, *RemoveMemberResult]
	UpdateMemberRole    *betterauth.Endpoint[UpdateMemberRoleInput, *Member]
	LeaveOrganization   *betterauth.Endpoint[LeaveOrganizationInput, *MemberWithUser]
	ListMembers         *betterauth.Endpoint[ListMembersInput, *ListMembersResult]
	GetActiveMember     *betterauth.Endpoint[betterauth.None, *MemberWithUser]
	GetActiveMemberRole *betterauth.Endpoint[GetActiveMemberRoleInput, *MemberRoleResult]
	HasPermission       *betterauth.Endpoint[HasPermissionInput, *HasPermissionResult]

	// Registered with Teams.Enabled.

	CreateTeam            *betterauth.Endpoint[CreateTeamInput, *Team]
	UpdateTeam            *betterauth.Endpoint[UpdateTeamInput, *Team]
	RemoveTeam            *betterauth.Endpoint[RemoveTeamInput, *MessageResult]
	ListOrganizationTeams *betterauth.Endpoint[ListOrganizationTeamsInput, []Team]
	SetActiveTeam         *betterauth.Endpoint[SetActiveTeamInput, *Team]
	ListUserTeams         *betterauth.Endpoint[ListUserTeamsInput, []Team]
	ListTeamMembers       *betterauth.Endpoint[ListTeamMembersInput, []TeamMember]
	AddTeamMember         *betterauth.Endpoint[TeamMemberInput, *TeamMember]
	RemoveTeamMember      *betterauth.Endpoint[TeamMemberInput, *MessageResult]

	// Registered with DynamicRoles.Enabled.

	CreateRole *betterauth.Endpoint[CreateRoleInput, *CreateRoleResult]
	UpdateRole *betterauth.Endpoint[UpdateRoleInput, *UpdateRoleResult]
	DeleteRole *betterauth.Endpoint[DeleteRoleInput, *betterauth.SuccessResult]
	GetRole    *betterauth.Endpoint[GetRoleInput, *DynamicRole]
	ListRoles  *betterauth.Endpoint[ListRolesInput, []DynamicRole]
}
