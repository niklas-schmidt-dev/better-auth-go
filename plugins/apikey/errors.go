package apikey

import (
	"errors"
	"math"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// Reasons for refusing a key, returned by [Plugin.Verify]. ErrKeyNotFound also
// means that the key lacks a permission.
var (
	ErrInvalidKey    = betterauth.NewError("INVALID_API_KEY", "Invalid API key.")
	ErrKeyNotFound   = betterauth.NewError("KEY_NOT_FOUND", "API Key not found")
	ErrKeyDisabled   = betterauth.NewError("KEY_DISABLED", "API Key is disabled")
	ErrKeyExpired    = betterauth.NewError("KEY_EXPIRED", "API Key has expired")
	ErrUsageExceeded = betterauth.NewError("USAGE_EXCEEDED", "API Key has reached its usage limit")
	// ErrRateLimited tells when to try again, see [RetryAfter].
	ErrRateLimited = betterauth.NewError("RATE_LIMITED", "Rate limit exceeded.")
)

// Error codes of the endpoints that manage keys.
var (
	ErrInvalidMetadata          = betterauth.NewError("INVALID_METADATA_TYPE", "metadata must be an object or undefined")
	ErrRefillIntervalRequired   = betterauth.NewError("REFILL_AMOUNT_AND_INTERVAL_REQUIRED", "refillAmount is required when refillInterval is provided")
	ErrRefillAmountRequired     = betterauth.NewError("REFILL_INTERVAL_AND_AMOUNT_REQUIRED", "refillInterval is required when refillAmount is provided")
	ErrUserBanned               = betterauth.NewError("USER_BANNED", "User is banned")
	ErrUnauthorizedSession      = betterauth.NewError("UNAUTHORIZED_SESSION", "Unauthorized or invalid session")
	ErrExpiresInTooSmall        = betterauth.NewError("EXPIRES_IN_IS_TOO_SMALL", "The expiresIn is smaller than the predefined minimum value.")
	ErrExpiresInTooLarge        = betterauth.NewError("EXPIRES_IN_IS_TOO_LARGE", "The expiresIn is larger than the predefined maximum value.")
	ErrInvalidPrefixLength      = betterauth.NewError("INVALID_PREFIX_LENGTH", "The prefix length is either too large or too small.")
	ErrInvalidNameLength        = betterauth.NewError("INVALID_NAME_LENGTH", "The name length is either too large or too small.")
	ErrMetadataDisabled         = betterauth.NewError("METADATA_DISABLED", "Metadata is disabled.")
	ErrNoValuesToUpdate         = betterauth.NewError("NO_VALUES_TO_UPDATE", "No values to update.")
	ErrCustomExpirationDisabled = betterauth.NewError("KEY_DISABLED_EXPIRATION", "Custom key expiration values are disabled.")
	ErrInvalidReference         = betterauth.NewError("INVALID_REFERENCE_ID_FROM_API_KEY", "The reference id from the API key is invalid.")
	ErrServerOnlyProperty       = betterauth.NewError("SERVER_ONLY_PROPERTY", "The property you're trying to set can only be set from the server auth instance only.")
	ErrFailedToUpdate           = betterauth.NewError("FAILED_TO_UPDATE_API_KEY", "Failed to update API key")
	ErrNameRequired             = betterauth.NewError("NAME_REQUIRED", "API Key name is required.")
	ErrOrganizationIDRequired   = betterauth.NewError("ORGANIZATION_ID_REQUIRED", "Organization ID is required for organization-owned API keys.")
	ErrNotMember                = betterauth.NewError("USER_NOT_MEMBER_OF_ORGANIZATION", "You are not a member of the organization that owns this API key.")
	ErrInsufficientPermissions  = betterauth.NewError("INSUFFICIENT_API_KEY_PERMISSIONS", "You do not have permission to perform this action on organization API keys.")
	ErrNoDefaultConfiguration   = betterauth.NewError("NO_DEFAULT_API_KEY_CONFIGURATION_FOUND", "No default api-key configuration found.")
	ErrOrganizationsRequired    = betterauth.NewError("ORGANIZATION_PLUGIN_REQUIRED", "Organization plugin is required for organization-owned API keys. Please install and configure the organization plugin.")
)

var errorCodes = []*betterauth.Error{
	ErrInvalidKey, ErrKeyNotFound, ErrKeyDisabled, ErrKeyExpired, ErrUsageExceeded, ErrInvalidMetadata, ErrRefillIntervalRequired,
	ErrRefillAmountRequired, ErrUserBanned, ErrUnauthorizedSession, ErrExpiresInTooSmall, ErrExpiresInTooLarge, ErrInvalidPrefixLength,
	ErrInvalidNameLength, ErrMetadataDisabled, ErrNoValuesToUpdate, ErrCustomExpirationDisabled, ErrInvalidReference,
	ErrServerOnlyProperty, ErrFailedToUpdate, ErrNameRequired, ErrOrganizationIDRequired, ErrNotMember, ErrInsufficientPermissions,
	ErrNoDefaultConfiguration, ErrOrganizationsRequired,
	// Codes that clients know but that no operation returns.
	betterauth.NewError("KEY_NOT_RECOVERABLE", "API Key is not recoverable"),
	betterauth.NewError("INVALID_REMAINING", "The remaining count is either too large or too small."),
	betterauth.NewError("RATE_LIMIT_EXCEEDED", "Rate limit exceeded."),
	betterauth.NewError("INVALID_USER_ID_FROM_API_KEY", "The user id from the API key is invalid."),
	betterauth.NewError("INVALID_API_KEY_GETTER_RETURN_TYPE", "API Key getter returned an invalid key type. Expected string."),
}

// RateLimitDetails is the member "details" of a RATE_LIMITED error.
type RateLimitDetails struct {
	// TryAgainIn is in milliseconds.
	TryAgainIn int64 `json:"tryAgainIn"`
}

func rateLimited(wait time.Duration) *betterauth.Error {
	ms := int64(math.Ceil(float64(wait) / float64(time.Millisecond)))
	return ErrRateLimited.WithExtra("details", RateLimitDetails{TryAgainIn: ms})
}

// RetryAfter returns how long to wait after an [ErrRateLimited].
func RetryAfter(err error) (time.Duration, bool) {
	e, ok := errors.AsType[*betterauth.Error](err)
	if !ok {
		return 0, false
	}
	details, ok := e.Extra["details"].(RateLimitDetails)
	return time.Duration(details.TryAgainIn) * time.Millisecond, ok
}
