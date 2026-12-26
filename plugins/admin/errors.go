package admin

import betterauth "github.com/niklas-schmidt-dev/better-auth-go"

// Error codes of the plugin.
var (
	ErrFailedToCreateUser             = betterauth.NewError("FAILED_TO_CREATE_USER", "Failed to create user")
	ErrUserAlreadyExists              = betterauth.NewError("USER_ALREADY_EXISTS", "User already exists.")
	ErrUserAlreadyExistsUseOtherEmail = betterauth.NewError("USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL", "User already exists. Use another email.")
	ErrCannotBanYourself              = betterauth.NewError("YOU_CANNOT_BAN_YOURSELF", "You cannot ban yourself")
	ErrNotAllowedToChangeRole         = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_CHANGE_USERS_ROLE", "You are not allowed to change users role")
	ErrNotAllowedToCreateUsers        = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_CREATE_USERS", "You are not allowed to create users")
	ErrNotAllowedToListUsers          = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_LIST_USERS", "You are not allowed to list users")
	ErrNotAllowedToListSessions       = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_LIST_USERS_SESSIONS", "You are not allowed to list users sessions")
	ErrNotAllowedToBanUsers           = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_BAN_USERS", "You are not allowed to ban users")
	ErrNotAllowedToImpersonateUsers   = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_IMPERSONATE_USERS", "You are not allowed to impersonate users")
	ErrNotAllowedToRevokeSessions     = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_REVOKE_USERS_SESSIONS", "You are not allowed to revoke users sessions")
	ErrNotAllowedToDeleteUsers        = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_DELETE_USERS", "You are not allowed to delete users")
	ErrNotAllowedToSetPassword        = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PASSWORD", "You are not allowed to set users password")
	ErrBannedUser                     = betterauth.NewError("BANNED_USER", "You have been banned from this application")
	ErrNotAllowedToGetUser            = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_GET_USER", "You are not allowed to get user")
	ErrNoDataToUpdate                 = betterauth.NewError("NO_DATA_TO_UPDATE", "No data to update")
	ErrNotAllowedToUpdateUsers        = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_UPDATE_USERS", "You are not allowed to update users")
	ErrCannotRemoveYourself           = betterauth.NewError("YOU_CANNOT_REMOVE_YOURSELF", "You cannot remove yourself")
	ErrUnknownRole                    = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_SET_NON_EXISTENT_VALUE", "You are not allowed to set a non-existent role value")
	ErrCannotImpersonateAdmins        = betterauth.NewError("YOU_CANNOT_IMPERSONATE_ADMINS", "You cannot impersonate admins")
	ErrInvalidRoleType                = betterauth.NewError("INVALID_ROLE_TYPE", "Invalid role type")
	ErrNotAllowedToSetEmail           = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_SET_USERS_EMAIL", "You are not allowed to update users email")
	ErrNotAllowedToSetPhoneNumber     = betterauth.NewError("YOU_ARE_NOT_ALLOWED_TO_SET_USERS_PHONE_NUMBER", "You are not allowed to update users phone number")
	ErrPasswordCannotBeUpdated        = betterauth.NewError("PASSWORD_CANNOT_BE_UPDATED_VIA_UPDATE_USER", "Password cannot be updated through update-user. Use the set-user-password endpoint instead")
	ErrUserIDCannotBeUpdated          = betterauth.NewError("USER_ID_CANNOT_BE_UPDATED", "User id cannot be updated")
	errNotImpersonating               = betterauth.StatusError(400, "You are not impersonating anyone")
)

var errorCodes = []*betterauth.Error{
	ErrFailedToCreateUser, ErrUserAlreadyExists, ErrUserAlreadyExistsUseOtherEmail, ErrCannotBanYourself, ErrNotAllowedToChangeRole,
	ErrNotAllowedToCreateUsers, ErrNotAllowedToListUsers, ErrNotAllowedToListSessions, ErrNotAllowedToBanUsers,
	ErrNotAllowedToImpersonateUsers, ErrNotAllowedToRevokeSessions, ErrNotAllowedToDeleteUsers, ErrNotAllowedToSetPassword,
	ErrBannedUser, ErrNotAllowedToGetUser, ErrNoDataToUpdate, ErrNotAllowedToUpdateUsers, ErrCannotRemoveYourself, ErrUnknownRole,
	ErrCannotImpersonateAdmins, ErrInvalidRoleType, ErrNotAllowedToSetEmail, ErrNotAllowedToSetPhoneNumber, ErrPasswordCannotBeUpdated,
	ErrUserIDCannotBeUpdated,
}
