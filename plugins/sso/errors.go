package sso

import (
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/saml"
)

// Errors with a code. Others only have a message, as in the TypeScript server.
var (
	ErrProviderChanged          = newError(http.StatusConflict, "SSO_PROVIDER_CHANGED", "SSO provider changed while account linking was in progress")
	ErrMutationRejected         = newError(http.StatusConflict, "SSO_PROVIDER_MUTATION_REJECTED", "SSO provider mutation is not allowed")
	ErrMutationNeedsTransaction = newError(http.StatusNotImplemented, "SSO_PROVIDER_MUTATION_GUARD_REQUIRES_NATIVE_TRANSACTIONS", "SSO provider mutation guards require a database adapter with native transaction support")

	ErrResolutionFailed           = newError(http.StatusInternalServerError, "SSO_USER_RESOLUTION_FAILED", "Unable to resolve the SSO user")
	ErrResolutionNeedsTransaction = newError(http.StatusNotImplemented, "SSO_USER_RESOLUTION_REQUIRES_NATIVE_TRANSACTIONS", "SSO user resolution requires a database adapter with native transaction support")
	ErrResolutionNeedsSessions    = newError(http.StatusNotImplemented, "SSO_USER_RESOLUTION_REQUIRES_DATABASE_SESSIONS", "SSO user resolution requires database-backed sessions with database fallback")

	ErrMappingFailed   = newError(http.StatusInternalServerError, "SSO_PROFILE_MAPPING_FAILED", "Unable to map the SSO profile")
	ErrMissingUserInfo = newError(http.StatusBadRequest, "MISSING_USER_INFO", "Unable to extract user ID or email from SAML response. Map an email attribute, or create a placeholder with `mapProfileToUser`.")

	ErrDomainVerified           = newError(http.StatusConflict, "DOMAIN_VERIFIED", "Domain has already been verified")
	ErrIdentifierTooLong        = newError(http.StatusBadRequest, "IDENTIFIER_TOO_LONG", "Verification identifier exceeds the DNS label limit of 63 characters")
	ErrNoPendingVerification    = newError(http.StatusNotFound, "NO_PENDING_VERIFICATION", "No pending domain verification exists")
	ErrInvalidDomain            = newError(http.StatusBadRequest, "INVALID_DOMAIN", "Invalid domain")
	ErrDomainVerificationFailed = newError(http.StatusBadGateway, "DOMAIN_VERIFICATION_FAILED", "Unable to verify domain ownership. Try again later")

	ErrSingleLogoutDisabled   = newError(http.StatusBadRequest, "SINGLE_LOGOUT_NOT_ENABLED", "Single Logout is not enabled")
	ErrInvalidLogoutResponse  = newError(http.StatusBadRequest, "INVALID_LOGOUT_RESPONSE", "Invalid LogoutResponse")
	ErrInvalidLogoutRequest   = newError(http.StatusBadRequest, "INVALID_LOGOUT_REQUEST", "Invalid LogoutRequest")
	ErrSingleLogoutNotOffered = newError(http.StatusBadRequest, "IDP_SLO_NOT_SUPPORTED", "IdP does not support Single Logout Service")
	ErrSAMLProviderNotFound   = newError(http.StatusNotFound, "SAML_PROVIDER_NOT_FOUND", "SAML provider not found")
	ErrCertificateMissing     = newError(http.StatusBadRequest, "CERT_SOURCE_MISSING", "samlConfig requires either a signing certificate (cert or idpMetadata.cert) or an idpMetadata.metadata XML document.")
	ErrInvalidSPMetadata      = newError(http.StatusBadRequest, "SAML_INVALID_SP_METADATA", "Invalid SAML service provider metadata")
	ErrSPMetadataMismatch     = newError(http.StatusBadRequest, "SAML_SP_METADATA_ASSERTION_SIGNATURE_MISMATCH", "SAML service provider metadata must require signed assertions")
)

var errVerificationCanceled = betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)

func newError(status int, code, message string) *betterauth.Error {
	return betterauth.NewError(code, message).WithStatus(status)
}

func badRequest(message string) *betterauth.Error {
	return betterauth.StatusError(http.StatusBadRequest, message)
}

// samlError makes the refusal of a message an answer for the client.
func samlError(err error) error {
	if e, ok := errors.AsType[*saml.Error](err); ok {
		return newError(http.StatusBadRequest, e.Code, e.Message)
	}
	return err
}
