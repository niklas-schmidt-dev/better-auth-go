package stripe

import (
	"context"
	"net/http"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// CancelSubscriptionInput says which subscription to cancel.
type CancelSubscriptionInput struct {
	ReferenceID string `json:"referenceId,omitzero" check:"optional" doc:"Reference id of the subscription to cancel. Eg: '123'"`
	// SubscriptionID is the id at Stripe. By default it is the active one.
	SubscriptionID  string       `json:"subscriptionId,omitzero" check:"optional" doc:"The Stripe subscription ID to cancel. Eg: 'sub_1ABC2DEF3GHI4JKL'"`
	CustomerType    CustomerType `json:"customerType,omitzero" check:"oneof=user organization,optional" doc:"Customer type for the subscription. Eg: \"user\" or \"organization\""`
	ReturnURL       string       `json:"returnUrl" doc:"URL to take customers to when they click on the billing portal's link to return to your website. Eg: \"/account\""`
	DisableRedirect bool         `json:"disableRedirect,omitzero" default:"false" doc:"Disable redirect after successful subscription cancellation. Eg: true"`
}

// RestoreSubscriptionInput says which subscription to keep after all.
type RestoreSubscriptionInput struct {
	ReferenceID string `json:"referenceId,omitzero" check:"optional" doc:"Reference id of the subscription to restore. Eg: '123'"`
	// SubscriptionID is the id at Stripe. By default it is the active one.
	SubscriptionID string       `json:"subscriptionId,omitzero" check:"optional" doc:"The Stripe subscription ID to restore. Eg: 'sub_1ABC2DEF3GHI4JKL'"`
	CustomerType   CustomerType `json:"customerType,omitzero" check:"oneof=user organization,optional" doc:"Customer type for the subscription. Eg: \"user\" or \"organization\""`
}

// chosen returns the subscription an input names, or the active one.
func (p *Plugin) chosen(ctx context.Context, ref Reference, stripeID string) (*Subscription, error) {
	if stripeID != "" {
		return p.owned(ctx, ref, stripeID)
	}
	return p.activeOrNil(ctx, ref.ID)
}

// live loads a subscription from Stripe. It is nil if it does not exist or has
// ended.
func (p *Plugin) live(ctx context.Context, id string) (*stripeapi.Subscription, error) {
	sub, err := p.loadSubscription(ctx, id)
	switch {
	case stripeapi.IsMissing(err):
		return nil, nil
	case err != nil:
		return nil, refusal(err)
	case !Status(sub.Status).Usable():
		return nil, nil
	}
	return sub, nil
}

// cancel sends the customer to the page of the portal that ends a subscription.
func (p *Plugin) cancel(ctx context.Context, r *betterauth.Request, in *CancelSubscriptionInput) (RedirectResult, error) {
	row, err := p.chosen(ctx, subject(r), in.SubscriptionID)
	if err != nil {
		return RedirectResult{}, err
	}
	if row == nil || value(row.StripeCustomerID) == "" || value(row.StripeSubscriptionID) == "" {
		return RedirectResult{}, badRequest(ErrSubscriptionNotFound)
	}
	sub, err := p.live(ctx, *row.StripeSubscriptionID)
	if err != nil {
		return RedirectResult{}, err
	}
	if sub == nil {
		// The webhook has missed the end. Only this copy is wrong, not others of
		// the same reference.
		if _, err := p.Auth().DB().Delete[Subscription](ctx, db.Eq("id", row.ID)); err != nil {
			return RedirectResult{}, err
		}
		return RedirectResult{}, badRequest(ErrSubscriptionNotFound)
	}
	page, err := p.client.Post[stripeapi.PortalSession](ctx, stripeapi.Path("billing_portal", "sessions"), stripeapi.Params{
		"customer": *row.StripeCustomerID, "return_url": absolute(r, in.ReturnURL),
		"flow_data": stripeapi.Params{
			"type": "subscription_cancel", "subscription_cancel": stripeapi.Params{"subscription": sub.ID},
		},
	})
	if err != nil {
		if strings.Contains(err.Error(), "already set to be canceled") && !row.Ending() {
			if err := p.learnCancellation(ctx, row, sub.ID); err != nil {
				return RedirectResult{}, err
			}
		}
		return RedirectResult{}, refusal(err)
	}
	return RedirectResult{URL: page.URL, Redirect: !in.DisableRedirect}, nil
}

// learnCancellation stores a cancellation the webhook has missed.
func (p *Plugin) learnCancellation(ctx context.Context, row *Subscription, id string) error {
	sub, err := p.loadSubscription(ctx, id)
	if err != nil {
		return err
	}
	return p.update(ctx, row, db.Patch{
		"cancelAtPeriodEnd": sub.CancelAtPeriodEnd, "cancelAt": sub.CancelAt.Time(), "canceledAt": sub.CanceledAt.Time(),
	})
}

// restore withdraws a cancellation or a scheduled change that has not taken
// effect yet, and returns the subscription as Stripe has it.
func (p *Plugin) restore(ctx context.Context, r *betterauth.Request, in *RestoreSubscriptionInput) (stripeapi.Subscription, error) {
	row, err := p.chosen(ctx, subject(r), in.SubscriptionID)
	if err != nil {
		return stripeapi.Subscription{}, err
	}
	switch {
	case row == nil || value(row.StripeCustomerID) == "":
		return stripeapi.Subscription{}, badRequest(ErrSubscriptionNotFound)
	case !row.Status.Usable():
		return stripeapi.Subscription{}, badRequest(ErrSubscriptionNotActive)
	case !row.Ending() && value(row.StripeScheduleID) == "":
		return stripeapi.Subscription{}, badRequest(ErrNoPendingChange)
	case value(row.StripeSubscriptionID) == "":
		return stripeapi.Subscription{}, badRequest(ErrSubscriptionNotFound)
	}
	id := *row.StripeSubscriptionID
	if schedule := value(row.StripeScheduleID); schedule != "" { // which excludes a cancellation
		s, err := p.client.Get[stripeapi.SubscriptionSchedule](ctx, stripeapi.Path("subscription_schedules", schedule), nil)
		if err != nil {
			return stripeapi.Subscription{}, refusal(err)
		}
		if s.Status == "active" {
			if err := p.release(ctx, schedule); err != nil {
				return stripeapi.Subscription{}, refusal(err)
			}
		}
		if err := p.update(ctx, row, db.Patch{"stripeScheduleId": nil}); err != nil {
			return stripeapi.Subscription{}, err
		}
		current, err := p.loadSubscription(ctx, id)
		if err != nil {
			return stripeapi.Subscription{}, err
		}
		return *current, nil
	}

	sub, err := p.live(ctx, id)
	if err != nil {
		return stripeapi.Subscription{}, err
	}
	if sub == nil {
		return stripeapi.Subscription{}, badRequest(ErrSubscriptionNotFound)
	}
	params := stripeapi.Params{} // Stripe takes only one of the two
	if sub.CancelAt != 0 {
		params["cancel_at"] = ""
	} else if sub.CancelAtPeriodEnd {
		params["cancel_at_period_end"] = false
	}
	restored, err := p.changeSubscription(ctx, id, params)
	if err != nil {
		return stripeapi.Subscription{}, refusal(err)
	}
	return *restored, p.update(ctx, row, db.Patch{"cancelAtPeriodEnd": false, "cancelAt": nil, "canceledAt": nil})
}

// ListActiveSubscriptionsInput says whose subscriptions to list.
type ListActiveSubscriptionsInput struct {
	ReferenceID  string       `query:"referenceId" check:"optional" doc:"Reference id of the subscription to list. Eg: '123'"`
	CustomerType CustomerType `query:"customerType" check:"oneof=user organization,optional" doc:"Customer type for the subscription. Eg: \"user\" or \"organization\""`
}

// ActiveSubscription is a subscription with what its plan contains.
type ActiveSubscription struct {
	Subscription
	// Limits is nil and PriceID empty if the plan does not exist any more.
	Limits  map[string]any `json:"limits,omitzero"`
	PriceID string         `json:"priceId,omitzero"`
}

func (p *Plugin) list(ctx context.Context, r *betterauth.Request, _ *ListActiveSubscriptionsInput) ([]ActiveSubscription, error) {
	rows, err := p.Auth().DB().Find[Subscription](ctx, db.Eq("referenceId", subject(r).ID), usable)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	plans, err := p.plans(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ActiveSubscription, len(rows))
	for i := range rows {
		out[i].Subscription = rows[i]
		out[i].Extra = db.Visible(p.columns, rows[i].Extra)
		plan := named(plans, rows[i].Plan)
		if plan == nil {
			continue
		}
		out[i].Limits, out[i].PriceID = plan.Limits, plan.PriceID
		if value(rows[i].BillingInterval) == "year" && plan.AnnualPriceID != "" {
			out[i].PriceID = plan.AnnualPriceID
		}
	}
	return out, nil
}

// SubscriptionSuccessInput is what the payment page of Stripe links to.
type SubscriptionSuccessInput struct {
	CallbackURL       string `query:"callbackURL" check:"optional"`
	CheckoutSessionID string `query:"checkoutSessionId" check:"optional"`
}

// target is the page of the application to go on to.
func (in *SubscriptionSuccessInput) target() string {
	target := in.CallbackURL
	if target == "" {
		target = "/"
	}
	if in.CheckoutSessionID == "" {
		return target
	}
	return strings.ReplaceAll(target, sessionPlaceholder, in.CheckoutSessionID)
}

// success is where customers arrive after they have paid, often before the
// webhook. So it asks Stripe itself, and then sends them to the application.
func (p *Plugin) success(ctx context.Context, r *betterauth.Request, in *SubscriptionSuccessInput) (betterauth.None, error) {
	s, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return betterauth.None{}, err
	}
	if s == nil {
		// Without a session nothing happens, not even the replacement.
		in = &SubscriptionSuccessInput{CallbackURL: in.CallbackURL}
	} else if in.CheckoutSessionID != "" {
		if err := p.activate(ctx, in.CheckoutSessionID); err != nil {
			return betterauth.None{}, err
		}
	}
	return betterauth.None{}, betterauth.Redirect(absolute(r, in.target()))
}

// activate stores the subscription a payment page has led to. The page names the
// local copy in its metadata, which only this server can set. If Stripe does not
// answer it is left to the webhook.
func (p *Plugin) activate(ctx context.Context, sessionID string) error {
	log := p.Auth().Logger().With("checkoutSession", sessionID)
	session, err := p.client.Get[stripeapi.CheckoutSession](ctx, stripeapi.Path("checkout", "sessions", sessionID), nil)
	if err != nil {
		log.ErrorContext(ctx, "could not load a payment page", "error", err)
		return nil
	}
	id := session.Metadata[metaSubscription]
	if id == "" {
		log.WarnContext(ctx, "a payment page does not name a subscription")
		return nil
	}
	row, err := optional(p.Auth().DB().First[Subscription](ctx, db.Eq("id", id)))
	if err != nil {
		return err
	}
	if row == nil {
		log.WarnContext(ctx, "the subscription of a payment page does not exist", "subscription", id)
		return nil
	}
	if row.Status.Usable() || session.Subscription == "" || session.PaymentStatus == "unpaid" {
		return nil
	}
	sub, err := p.loadSubscription(ctx, string(session.Subscription))
	if err != nil {
		log.ErrorContext(ctx, "could not load the subscription of a payment page", "error", err)
		return nil
	}
	item, plan, err := p.resolve(ctx, sub)
	if err != nil {
		return err
	}
	if plan == nil {
		log.WarnContext(ctx, "no plan has the prices of a subscription", "subscription", sub.ID)
		return nil
	}
	set := state(sub, item, plan)
	delete(set, "endedAt")
	if set["seats"] == int64(0) {
		set["seats"] = int64(1)
	}
	_, err = p.replace(ctx, row, set) // if the webhook was faster, it knows more
	return err
}

// CreateBillingPortalInput is a request for the customer portal.
type CreateBillingPortalInput struct {
	Locale          Locale       `json:"locale,omitzero" check:"optional" doc:"The IETF language tag of the locale Customer Portal is displayed in. Eg: 'en', 'ko'. If not provided or set to 'auto', the browser's locale is used."`
	ReferenceID     string       `json:"referenceId,omitzero" check:"optional"`
	CustomerType    CustomerType `json:"customerType,omitzero" check:"oneof=user organization,optional" doc:"Customer type for the subscription. Eg: \"user\" or \"organization\""`
	ReturnURL       string       `json:"returnUrl,omitzero" default:"/"`
	DisableRedirect bool         `json:"disableRedirect,omitzero" default:"false" doc:"Disable redirect after creating billing portal session. Eg: true"`
}

func (p *Plugin) billingPortal(ctx context.Context, r *betterauth.Request, in *CreateBillingPortalInput) (RedirectResult, error) {
	customer, err := p.payer(ctx, subject(r))
	if err != nil {
		return RedirectResult{}, err
	}
	if customer == "" {
		return RedirectResult{}, ErrCustomerNotFound.WithStatus(http.StatusNotFound)
	}
	params := stripeapi.Params{"customer": customer, "return_url": absolute(r, in.ReturnURL)}
	if name, ok := locale(r); ok {
		params["locale"] = name
	}
	page, err := p.client.Post[stripeapi.PortalSession](ctx, stripeapi.Path("billing_portal", "sessions"), params)
	if err != nil {
		return RedirectResult{}, ErrPortalNotCreated.WithStatus(http.StatusInternalServerError).Because(err)
	}
	return RedirectResult{URL: page.URL, Redirect: !in.DisableRedirect}, nil
}

// payer returns the customer whose portal a reference may open, or "". For
// another reference of a user that is still the user, unless they have no
// customer.
func (p *Plugin) payer(ctx context.Context, ref Reference) (string, error) {
	var id string
	if ref.CustomerType == OrganizationCustomer {
		org, err := optional(p.organization(ctx, ref.ID))
		if err != nil {
			return "", err
		}
		if org != nil {
			id = OrganizationCustomerID(org)
		}
	} else {
		var err error
		if id, err = p.customerOf(ctx, ref.User); err != nil {
			return "", err
		}
	}
	if id != "" {
		return id, nil
	}
	row, err := p.activeOrNil(ctx, ref.ID)
	if err != nil || row == nil {
		return "", err
	}
	return value(row.StripeCustomerID), nil
}
