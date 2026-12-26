package organization

import betterauth "github.com/niklas-schmidt-dev/better-auth-go"

// The error codes of the plugin. Handlers add the status.
var (
	ErrNotAllowedToCreateOrganization = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_ORGANIZATION", "You are not allowed to create a new organization")
	ErrTooManyOrganizations           = betterauth.NewError("YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_ORGANIZATIONS", "You have reached the maximum number of organizations")
	ErrOrganizationAlreadyExists      = betterauth.NewError("ORGANIZATION_ALREADY_EXISTS", "Organization already exists")
	ErrSlugTaken                      = betterauth.NewError("ORGANIZATION_SLUG_ALREADY_TAKEN", "Organization slug already taken")
	ErrOrganizationNotFound           = betterauth.NewError("ORGANIZATION_NOT_FOUND", "Organization not found")
	ErrUserNotMember                  = betterauth.NewError("USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION", "User is not a member of the organization")
	ErrNotAllowedToUpdateOrganization = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_ORGANIZATION", "You are not allowed to update this organization")
	ErrNotAllowedToDeleteOrganization = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_ORGANIZATION", "You are not allowed to delete this organization")
	ErrNoActiveOrganization           = betterauth.NewError("NO_ACTIVE_ORGANIZATION", "No active organization")
	ErrAlreadyMember                  = betterauth.NewError("USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION", "User is already a member of this organization")
	ErrMemberNotFound                 = betterauth.NewError("MEMBER_NOT_FOUND", "Member not found")
	ErrRoleNotFound                   = betterauth.NewError("ROLE_NOT_FOUND", "Role not found")
	ErrNotAllowedToCreateTeam         = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM", "You are not allowed to create a new team")
	ErrTeamAlreadyExists              = betterauth.NewError("TEAM_ALREADY_EXISTS", "Team already exists")
	ErrTeamNotFound                   = betterauth.NewError("TEAM_NOT_FOUND", "Team not found")
	ErrOnlyOwnerCannotLeave           = betterauth.NewError("YOU_CANNOT_LEAVE_THE_ORGANIZATION_AS_THE_ONLY_OWNER", "You cannot leave the organization as the only owner")
	ErrOwnerRequired                  = betterauth.NewError("YOU_CANNOT_LEAVE_THE_ORGANIZATION_WITHOUT_AN_OWNER", "You cannot leave the organization without an owner")
	ErrNotAllowedToDeleteMember       = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_MEMBER", "You are not allowed to delete this member")
	ErrNotAllowedToInvite             = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_INVITE_USERS_TO_THIS_ORGANIZATION", "You are not allowed to invite users to this organization")
	ErrAlreadyInvited                 = betterauth.NewError("USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION", "User is already invited to this organization")
	ErrInvitationNotFound             = betterauth.NewError("INVITATION_NOT_FOUND", "Invitation not found")
	ErrNotTheRecipient                = betterauth.NewError("YOU_ARE_NOT_THE_RECIPIENT_OF_THE_INVITATION", "You are not the recipient of the invitation")
	ErrVerifyEmailToAnswer            = betterauth.NewError("EMAIL_VERIFICATION_REQUIRED_BEFORE_ACCEPTING_OR_REJECTING_INVITATION", "Email verification required before accepting or rejecting invitation")
	ErrVerifyEmailToView              = betterauth.NewError("EMAIL_VERIFICATION_REQUIRED_FOR_INVITATION", "Email verification required to view or list invitations for the session email")
	ErrNotAllowedToCancelInvitation   = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_CANCEL_THIS_INVITATION", "You are not allowed to cancel this invitation")
	ErrNotAllowedToListInvitations    = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_LIST_INVITATIONS", "You are not allowed to list invitations for this organization")
	ErrInviterLeft                    = betterauth.NewError("INVITER_IS_NO_LONGER_A_MEMBER_OF_THE_ORGANIZATION", "Inviter is no longer a member of the organization")
	ErrNotAllowedToInviteRole         = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_INVITE_USER_WITH_THIS_ROLE", "You are not allowed to invite a user with this role")
	ErrFailedToRetrieveInvitation     = betterauth.NewError("FAILED_TO_RETRIEVE_INVITATION", "Failed to retrieve invitation")
	ErrTooManyTeams                   = betterauth.NewError("YOU_HAVE_REACHED_THE_MAXIMUM_NUMBER_OF_TEAMS", "You have reached the maximum number of teams")
	ErrLastTeam                       = betterauth.NewError("UNABLE_TO_REMOVE_LAST_TEAM", "Unable to remove last team")
	ErrNotAllowedToUpdateMember       = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_MEMBER", "You are not allowed to update this member")
	ErrMemberLimitReached             = betterauth.NewError("ORGANIZATION_MEMBERSHIP_LIMIT_REACHED", "Organization membership limit reached")
	ErrNotAllowedToCreateTeams        = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_CREATE_TEAMS_IN_THIS_ORGANIZATION", "You are not allowed to create teams in this organization")
	ErrNotAllowedToDeleteTeams        = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_DELETE_TEAMS_IN_THIS_ORGANIZATION", "You are not allowed to delete teams in this organization")
	ErrNotAllowedToUpdateTeam         = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_UPDATE_THIS_TEAM", "You are not allowed to update this team")
	ErrNotAllowedToDeleteTeam         = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_DELETE_THIS_TEAM", "You are not allowed to delete this team")
	ErrInvitationLimitReached         = betterauth.NewError("INVITATION_LIMIT_REACHED", "Invitation limit reached")
	ErrTeamMemberLimitReached         = betterauth.NewError("TEAM_MEMBER_LIMIT_REACHED", "Team member limit reached")
	ErrUserNotTeamMember              = betterauth.NewError("USER_IS_NOT_A_MEMBER_OF_THE_TEAM", "User is not a member of the team")
	ErrNotAllowedToListTeamMembers    = betterauth.NewError("YOU_CAN_NOT_ACCESS_THE_MEMBERS_OF_THIS_TEAM", "You are not allowed to list the members of this team")
	ErrNoActiveTeam                   = betterauth.NewError("YOU_DO_NOT_HAVE_AN_ACTIVE_TEAM", "You do not have an active team")
	ErrNotAllowedToAddTeamMember      = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_CREATE_A_NEW_TEAM_MEMBER", "You are not allowed to create a new member")
	ErrNotAllowedToRemoveTeamMember   = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_REMOVE_A_TEAM_MEMBER", "You are not allowed to remove a team member")
	ErrNotAllowedToAccess             = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_ACCESS_THIS_ORGANIZATION", "You are not allowed to access this organization as an owner")
	ErrNotMember                      = betterauth.NewError("YOU_ARE_NOT_A_MEMBER_OF_THIS_ORGANIZATION", "You are not a member of this organization")
	ErrMissingControl                 = betterauth.NewError("MISSING_AC_INSTANCE", "Dynamic Access Control requires a pre-defined ac instance on the server auth plugin. Read server logs for more information")
	ErrNoOrganizationForRole          = betterauth.NewError("YOU_MUST_BE_IN_AN_ORGANIZATION_TO_CREATE_A_ROLE", "You must be in an organization to create a role")
	ErrNotAllowedToCreateRole         = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_CREATE_A_ROLE", "You are not allowed to create a role")
	ErrNotAllowedToUpdateRole         = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_UPDATE_A_ROLE", "You are not allowed to update a role")
	ErrNotAllowedToDeleteRole         = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_DELETE_A_ROLE", "You are not allowed to delete a role")
	ErrNotAllowedToReadRole           = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_READ_A_ROLE", "You are not allowed to read a role")
	ErrNotAllowedToListRoles          = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_LIST_A_ROLE", "You are not allowed to list a role")
	ErrNotAllowedToGetRole            = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_GET_A_ROLE", "You are not allowed to get a role")
	ErrTooManyRoles                   = betterauth.NewError("TOO_MANY_ROLES", "This organization has too many roles")
	ErrInvalidResource                = betterauth.NewError("INVALID_RESOURCE", "The provided permission includes an invalid resource")
	ErrRoleNameTaken                  = betterauth.NewError("ROLE_NAME_IS_ALREADY_TAKEN", "That role name is already taken")
	ErrInvalidRoleName                = betterauth.NewError("INVALID_ROLE_NAME", "Role name is invalid")
	ErrPredefinedRole                 = betterauth.NewError("CANNOT_DELETE_A_PRE_DEFINED_ROLE", "Cannot delete a pre-defined role")
	ErrRoleAssigned                   = betterauth.NewError("ROLE_IS_ASSIGNED_TO_MEMBERS", "Cannot delete a role that is assigned to members. Please reassign the members to a different role first")
	ErrInvalidTeamID                  = betterauth.NewError("INVALID_TEAM_ID", "Team id contains a reserved character")
)

// ErrDeletionDisabled is the answer of DeleteOrganization with
// Config.DisableDeletion.
var ErrDeletionDisabled = betterauth.NewError("ORGANIZATION_DELETION_DISABLED", "Organization deletion is disabled")

var errorCodes = []*betterauth.Error{
	ErrNotAllowedToCreateOrganization, ErrTooManyOrganizations, ErrOrganizationAlreadyExists, ErrSlugTaken,
	ErrOrganizationNotFound, ErrUserNotMember, ErrNotAllowedToUpdateOrganization, ErrNotAllowedToDeleteOrganization,
	ErrNoActiveOrganization, ErrAlreadyMember, ErrMemberNotFound, ErrRoleNotFound, ErrNotAllowedToCreateTeam,
	ErrTeamAlreadyExists, ErrTeamNotFound, ErrOnlyOwnerCannotLeave, ErrOwnerRequired, ErrNotAllowedToDeleteMember,
	ErrNotAllowedToInvite, ErrAlreadyInvited, ErrInvitationNotFound, ErrNotTheRecipient, ErrVerifyEmailToAnswer,
	ErrVerifyEmailToView, ErrNotAllowedToCancelInvitation, ErrNotAllowedToListInvitations, ErrInviterLeft,
	ErrNotAllowedToInviteRole, ErrFailedToRetrieveInvitation, ErrTooManyTeams, ErrLastTeam, ErrNotAllowedToUpdateMember,
	ErrMemberLimitReached, ErrNotAllowedToCreateTeams, ErrNotAllowedToDeleteTeams, ErrNotAllowedToUpdateTeam,
	ErrNotAllowedToDeleteTeam, ErrInvitationLimitReached, ErrTeamMemberLimitReached, ErrUserNotTeamMember,
	ErrNotAllowedToListTeamMembers, ErrNoActiveTeam, ErrNotAllowedToAddTeamMember, ErrNotAllowedToRemoveTeamMember,
	ErrNotAllowedToAccess, ErrNotMember, ErrMissingControl, ErrNoOrganizationForRole, ErrNotAllowedToCreateRole,
	ErrNotAllowedToUpdateRole, ErrNotAllowedToDeleteRole, ErrNotAllowedToReadRole, ErrNotAllowedToListRoles,
	ErrNotAllowedToGetRole, ErrTooManyRoles, ErrInvalidResource, ErrRoleNameTaken, ErrInvalidRoleName, ErrPredefinedRole,
	ErrRoleAssigned, ErrInvalidTeamID,
}
