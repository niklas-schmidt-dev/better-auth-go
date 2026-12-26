package stripe

import (
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// The error codes of the plugin.
var (
	ErrUnauthorized                = betterauth.NewError("UNAUTHORIZED", "Unauthorized access")
	ErrInvalidRequestBody          = betterauth.NewError("INVALID_REQUEST_BODY", "Invalid request body")
	ErrSubscriptionNotFound        = betterauth.NewError("SUBSCRIPTION_NOT_FOUND", "Subscription not found")
	ErrPlanNotFound                = betterauth.NewError("SUBSCRIPTION_PLAN_NOT_FOUND", "Subscription plan not found")
	ErrAlreadySubscribed           = betterauth.NewError("ALREADY_SUBSCRIBED_PLAN", "You're already subscribed to this plan")
	ErrReferenceNotAllowed         = betterauth.NewError("REFERENCE_ID_NOT_ALLOWED", "Reference id is not allowed")
	ErrCustomerNotFound            = betterauth.NewError("CUSTOMER_NOT_FOUND", "Stripe customer not found for this user")
	ErrCustomerNotCreated          = betterauth.NewError("UNABLE_TO_CREATE_CUSTOMER", "Unable to create customer")
	ErrPortalNotCreated            = betterauth.NewError("UNABLE_TO_CREATE_BILLING_PORTAL", "Unable to create billing portal session")
	ErrSignatureNotFound           = betterauth.NewError("STRIPE_SIGNATURE_NOT_FOUND", "Stripe signature not found")
	ErrWebhookSecretNotFound       = betterauth.NewError("STRIPE_WEBHOOK_SECRET_NOT_FOUND", "Stripe webhook secret not found")
	ErrWebhook                     = betterauth.NewError("STRIPE_WEBHOOK_ERROR", "Stripe webhook error")
	ErrInvalidEvent                = betterauth.NewError("FAILED_TO_CONSTRUCT_STRIPE_EVENT", "Failed to construct Stripe event")
	ErrPlansNotFetched             = betterauth.NewError("FAILED_TO_FETCH_PLANS", "Failed to fetch plans")
	ErrEmailVerificationRequired   = betterauth.NewError("EMAIL_VERIFICATION_REQUIRED", "Email verification is required before you can subscribe to a plan")
	ErrSubscriptionNotActive       = betterauth.NewError("SUBSCRIPTION_NOT_ACTIVE", "Subscription is not active")
	ErrNotScheduledForCancellation = betterauth.NewError("SUBSCRIPTION_NOT_SCHEDULED_FOR_CANCELLATION", "Subscription is not scheduled for cancellation")
	ErrNoPendingChange             = betterauth.NewError("SUBSCRIPTION_NOT_PENDING_CHANGE", "Subscription has no pending cancellation or scheduled plan change")
	ErrOrganizationNotFound        = betterauth.NewError("ORGANIZATION_NOT_FOUND", "Organization not found")
	ErrOrganizationsNotEnabled     = betterauth.NewError("ORGANIZATION_SUBSCRIPTION_NOT_ENABLED", "Organization subscription is not enabled")
	ErrAuthorizeReferenceRequired  = betterauth.NewError("AUTHORIZE_REFERENCE_REQUIRED", "Organization subscriptions require authorizeReference callback to be configured")
	ErrOrganizationHasSubscription = betterauth.NewError("ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION", "Cannot delete organization with active subscription")
	ErrReferenceRequired           = betterauth.NewError("ORGANIZATION_REFERENCE_ID_REQUIRED", "Reference ID is required. Provide referenceId or set activeOrganizationId in session")
)

var errorCodes = []*betterauth.Error{
	ErrUnauthorized, ErrInvalidRequestBody, ErrSubscriptionNotFound, ErrPlanNotFound, ErrAlreadySubscribed, ErrReferenceNotAllowed,
	ErrCustomerNotFound, ErrCustomerNotCreated, ErrPortalNotCreated, ErrSignatureNotFound, ErrWebhookSecretNotFound, ErrWebhook,
	ErrInvalidEvent, ErrPlansNotFetched, ErrEmailVerificationRequired, ErrSubscriptionNotActive, ErrNotScheduledForCancellation,
	ErrNoPendingChange, ErrOrganizationNotFound, ErrOrganizationsNotEnabled, ErrAuthorizeReferenceRequired, ErrOrganizationHasSubscription,
	ErrReferenceRequired,
}

func badRequest(e *betterauth.Error) error { return e.WithStatus(http.StatusBadRequest) }

// refusal passes Stripe's reason for refusing a request on to the client, who can
// often do something about it. What went wrong with the connection stays in the
// log.
func refusal(err error) error {
	e := &betterauth.Error{Status: http.StatusBadRequest, Message: "An error occurred with our connection to Stripe.", Err: err}
	if refused, ok := errors.AsType[*stripeapi.Error](err); ok {
		e.Code, e.Message = refused.Code, refused.Error()
	}
	return e
}
