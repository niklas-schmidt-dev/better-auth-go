package stripe

import (
	"context"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

func (p *Plugin) organizationHooks() organization.Hooks {
	member := func(ctx context.Context, e *organization.MemberEvent) error { return p.syncSeats(ctx, e.Organization) }
	return organization.Hooks{
		AfterUpdateOrganization:  p.syncOrganization,
		BeforeDeleteOrganization: p.checkOrganization,
		AfterAddMember:           member,
		AfterRemoveMember:        member,
		AfterAcceptInvitation: func(ctx context.Context, e *organization.InvitationEvent) error {
			return p.syncSeats(ctx, e.Organization)
		},
	}
}

// syncOrganization gives the customer the organization's name.
func (p *Plugin) syncOrganization(ctx context.Context, e *organization.OrganizationEvent) error {
	if e.Organization == nil {
		return nil
	}
	id := OrganizationCustomerID(e.Organization)
	if id == "" {
		return nil
	}
	log := p.Auth().Logger().With("customer", id)
	c, err := p.loadCustomer(ctx, id)
	switch {
	case err != nil:
	case c.Deleted:
		log.WarnContext(ctx, "the Stripe customer of an organization has been deleted, so its name cannot be updated")
	case c.Name != e.Organization.Name:
		_, err = p.client.Post[stripeapi.Customer](ctx, stripeapi.Path("customers", id), stripeapi.Params{"name": e.Organization.Name})
	}
	if err != nil {
		log.ErrorContext(ctx, "could not update the name of a Stripe customer", "error", err)
	}
	return nil
}

// checkOrganization refuses to delete an organization that still pays. It asks
// Stripe, since the local copy may be behind.
func (p *Plugin) checkOrganization(ctx context.Context, e *organization.OrganizationEvent) error {
	id := OrganizationCustomerID(e.Organization)
	if id == "" {
		return nil
	}
	for sub, err := range p.client.List[stripeapi.Subscription](ctx, subscriptions, stripeapi.Params{"customer": id, "status": "all", "limit": 100}) {
		if err != nil {
			return err
		}
		switch Status(sub.Status) {
		case Canceled, Incomplete, IncompleteExpired:
		default:
			return badRequest(ErrOrganizationHasSubscription)
		}
	}
	return nil
}

func (p *Plugin) countMembers(ctx context.Context, organizationID string) (int64, error) {
	n, err := p.Auth().DB().Count[organization.Member](ctx, db.Eq("organizationId", organizationID))
	return int64(n), err
}

// syncSeats makes the quantity of the price per seat that of the members. A
// problem with Stripe must not keep anybody from joining or leaving.
func (p *Plugin) syncSeats(ctx context.Context, o *organization.Organization) error {
	if o == nil || !p.config.Subscriptions.Enabled || OrganizationCustomerID(o) == "" {
		return nil
	}
	if err := p.updateSeats(ctx, o.ID); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "could not update the seats of a subscription", "organization", o.ID, "error", err)
	}
	return nil
}

// maxAttempts bounds how often work is repeated because something else has changed
// the data in the meantime.
const maxAttempts = 10

func (p *Plugin) updateSeats(ctx context.Context, organizationID string) error {
	n, err := p.countMembers(ctx, organizationID)
	if err != nil {
		return err
	}
	row, err := p.activeOrNil(ctx, organizationID)
	if err != nil || row == nil || value(row.StripeSubscriptionID) == "" {
		return err
	}
	plans, err := p.plans(ctx)
	if err != nil {
		return err
	}
	var plan *Plan
	for i := range plans {
		if plans[i].SeatPriceID != "" && plans[i].key() == row.Plan {
			plan = &plans[i]
			break
		}
	}
	if plan == nil {
		return nil
	}
	sub, err := p.loadSubscription(ctx, *row.StripeSubscriptionID)
	if err != nil {
		return err
	}
	// When several members come and go at once, the last request to Stripe may
	// carry an old number. So everybody counts again after their own request.
	for range maxAttempts {
		if !Status(sub.Status).Usable() {
			return nil
		}
		item := stripeapi.Params{"price": plan.SeatPriceID, "quantity": n}
		for i := range sub.Items.Data {
			if seat := &sub.Items.Data[i]; seat.Price.ID == plan.SeatPriceID {
				if seat.Quantity != nil && *seat.Quantity == n {
					return nil
				}
				item = stripeapi.Params{"id": seat.ID, "quantity": n}
				break
			}
		}
		if sub, err = p.changeSubscription(ctx, sub.ID, stripeapi.Params{"items": []stripeapi.Params{item}, "proration_behavior": plan.proration()}); err != nil {
			return err
		}
		if _, err := p.Auth().DB().UpdateAll[Subscription](ctx, db.Patch{"seats": n}, db.Eq("id", row.ID)); err != nil {
			return err
		}
		before := n
		if n, err = p.countMembers(ctx, organizationID); err != nil || n == before {
			return err
		}
	}
	return nil
}
