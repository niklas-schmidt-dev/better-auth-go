package stripe

import (
	"context"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// Action is what a user wants to do for a reference.
type Action string

// The actions, one per endpoint.
const (
	ActionUpgrade       Action = "upgrade-subscription"
	ActionList          Action = "list-subscription"
	ActionCancel        Action = "cancel-subscription"
	ActionRestore       Action = "restore-subscription"
	ActionBillingPortal Action = "billing-portal"
)

// CustomerType says who pays for a subscription.
type CustomerType string

const (
	// UserCustomer is the signed-in user, also for a subscription with another
	// reference id. It is the default.
	UserCustomer CustomerType = "user"
	// OrganizationCustomer is an organization. The reference id is its id and
	// defaults to that of the active organization.
	OrganizationCustomer CustomerType = "organization"
)

// Reference is a request to act for somebody else.
type Reference struct {
	Action Action
	// ID is the reference id of the subscription.
	ID string
	// CustomerType is OrganizationCustomer if ID is meant as an organization.
	CustomerType CustomerType
	User         *betterauth.User
	Session      *betterauth.Session
}

type referenceKey struct{}

// subject is who the endpoint acts for, as authorize has found out. Handlers must
// not look at the input again: it may name somebody else in another place.
func subject(r *betterauth.Request) Reference {
	ref, _ := r.Value(referenceKey{}).(Reference)
	return ref
}

// authorize is middleware that finds out who a request is for and whether the
// user may act for them. It needs session middleware in front.
func (p *Plugin) authorize(action Action) betterauth.Middleware {
	return func(ctx context.Context, r *betterauth.Request) error {
		s := r.Session()
		ref := Reference{Action: action, User: &s.User, Session: &s.Session, CustomerType: UserCustomer}
		customer, err := given(r, "customerType")
		if err != nil {
			return err
		}
		if ref.ID, err = given(r, "referenceId"); err != nil {
			return err
		}
		allow := p.config.Subscriptions.AuthorizeReference
		if customer == string(OrganizationCustomer) {
			ref.CustomerType = OrganizationCustomer
			switch {
			case !p.config.Organizations.Enabled:
				return badRequest(ErrOrganizationsNotEnabled)
			case allow == nil:
				p.auth.Logger().ErrorContext(ctx, "organizations can only subscribe with Subscriptions.AuthorizeReference")
				return badRequest(ErrAuthorizeReferenceRequired)
			}
			if ref.ID == "" {
				ref.ID = organization.ActiveOrganizationID(ref.Session)
			}
			if ref.ID == "" {
				return badRequest(ErrReferenceRequired)
			}
		} else if ref.ID == "" || ref.ID == ref.User.ID {
			ref.ID = ref.User.ID
			r.SetValue(referenceKey{}, ref)
			return nil
		} else if allow == nil {
			p.auth.Logger().ErrorContext(ctx, "a referenceId can only be used with Subscriptions.AuthorizeReference")
			return badRequest(ErrReferenceNotAllowed)
		}
		ok, err := allow(ctx, ref)
		if err != nil {
			return err
		}
		if !ok {
			return ErrUnauthorized.With(http.StatusUnauthorized)
		}
		r.SetValue(referenceKey{}, ref)
		return nil
	}
}

// given returns a member of the body or else of the query, which upstream's
// clients may use for either.
func given(r *betterauth.Request, name string) (string, error) {
	if v, _ := r.Body()[name].(string); v != "" {
		return v, nil
	}
	switch v := r.Query[name].(type) {
	case nil:
		return "", nil
	case string:
		return v, nil
	}
	return "", betterauth.ErrValidationError.With(http.StatusBadRequest).WithMessage("[query." + name + "] Invalid input: expected string, received array")
}
