package stripe

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// Locale is the language of a page at Stripe, such as "en". Without one or with
// "auto" the browser decides.
type Locale string

// UnmarshalValue implements bind.Unmarshaler.
func (l *Locale) UnmarshalValue(v any) error {
	s, ok := v.(string)
	if !ok {
		return bind.Invalid("Invalid input")
	}
	*l = Locale(s)
	return nil
}

// JSONSchema implements bind.Schemaer.
func (Locale) JSONSchema() *bind.Schema { return &bind.Schema{} }

// locale returns the language a client asks for and whether it does.
func locale(r *betterauth.Request) (string, bool) {
	s, ok := r.Body()["locale"].(string)
	return s, ok
}

// UpgradeSubscriptionInput is a request for a subscription or another plan.
type UpgradeSubscriptionInput struct {
	Plan   string `json:"plan" doc:"The name of the plan to upgrade to. Eg: \"pro\""`
	Annual bool   `json:"annual,omitzero" check:"optional" doc:"Whether to upgrade to an annual plan. Eg: true"`
	// ReferenceID is who the subscription is for, see [CustomerType].
	ReferenceID string `json:"referenceId,omitzero" check:"optional" doc:"Reference ID for the subscription. Eg: \"org_123\""`
	// SubscriptionID is the id at Stripe of the subscription to change. By default
	// it is the active one.
	SubscriptionID string         `json:"subscriptionId,omitzero" check:"optional" doc:"The Stripe subscription ID to upgrade. Eg: \"sub_1ABC2DEF3GHI4JKL\""`
	CustomerType   CustomerType   `json:"customerType,omitzero" check:"oneof=user organization,optional" doc:"Customer type for the subscription. Eg: \"user\" or \"organization\""`
	Metadata       map[string]any `json:"metadata,omitzero" check:"optional"`
	// Seats is 1 by default. A plan with a SeatPriceID ignores it.
	Seats      int64  `json:"seats,omitzero" check:"int,optional" doc:"Number of seats to upgrade to (if applicable). Eg: 1"`
	Locale     Locale `json:"locale,omitzero" check:"optional" doc:"The locale to display Checkout in. Eg: 'en', 'ko'. If not provided or set to 'auto', the browser's locale is used."`
	SuccessURL string `json:"successUrl,omitzero" default:"/" doc:"Callback URL to redirect back after successful subscription. Eg: \"https://example.com/success\""`
	CancelURL  string `json:"cancelUrl,omitzero" default:"/" doc:"If set, checkout shows a back button and customers will be directed here if they cancel payment. Eg: \"https://example.com/pricing\""`
	// ReturnURL is where the browser goes after a change of an existing
	// subscription.
	ReturnURL string `json:"returnUrl,omitzero" check:"optional" doc:"URL to take customers to when they click on the billing portal’s link to return to your website. Eg: \"https://example.com/dashboard\""`
	// ScheduleAtPeriodEnd keeps the current plan until it has to be paid again.
	ScheduleAtPeriodEnd bool `json:"scheduleAtPeriodEnd,omitzero" default:"false" doc:"Schedule the plan change at the end of the current billing period instead of applying immediately."`
	DisableRedirect     bool `json:"disableRedirect,omitzero" default:"false" doc:"Disable redirect after successful subscription. Eg: true"`
}

// RedirectResult is a page the browser should open.
type RedirectResult struct {
	URL string `json:"url"`
	// Redirect tells the client to go there at once.
	Redirect bool `json:"redirect"`
}

// UpgradeSubscriptionResult is a RedirectResult to a payment page, to the portal
// that confirms the change, or back to the application if it is done.
type UpgradeSubscriptionResult struct {
	RedirectResult
	// Checkout is the payment page for a new subscription, else nil. Clients get
	// its members next to those of RedirectResult.
	Checkout *stripeapi.CheckoutSession `json:"-"`
}

// MarshalJSONTo implements json.MarshalerTo.
func (r UpgradeSubscriptionResult) MarshalJSONTo(enc *jsontext.Encoder) error {
	o := &jsonx.Object{}
	if r.Checkout == nil {
		o.Set("url", r.URL)
	} else if text, err := jsonx.Marshal(r.Checkout); err != nil {
		return err
	} else if err := jsonx.Unmarshal(text, o); err != nil {
		return err
	}
	o.Set("redirect", r.Redirect)
	return o.MarshalJSONTo(enc)
}

// absolute returns a target of the application as a full URL.
func absolute(r *betterauth.Request, target string) string {
	if scheme, _, ok := strings.Cut(target, ":"); ok && isScheme(scheme) {
		return target
	}
	origin := r.BaseURL()
	if u, err := netx.ParseURL(origin); err == nil {
		origin = u.Origin()
	}
	return origin + "/" + strings.TrimPrefix(target, "/")
}

func isScheme(s string) bool {
	for i, c := range []byte(s) {
		switch {
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z':
		case i > 0 && ('0' <= c && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return s != ""
}

// change is a request for a subscription in progress.
type change struct {
	p    *Plugin
	r    *betterauth.Request
	in   *UpgradeSubscriptionInput
	ref  Reference
	plan *Plan

	customer string // id at Stripe
	// current is the usable local subscription and incomplete one that has not
	// been paid yet. At most one of them is set.
	current, incomplete *Subscription
	price               string // id of the new price
	metered             bool
	// seats is the quantity of the price per seat or, without one, 0.
	seats     int64
	autoSeats bool
}

func (p *Plugin) upgrade(ctx context.Context, r *betterauth.Request, in *UpgradeSubscriptionInput) (UpgradeSubscriptionResult, error) {
	c := &change{p: p, r: r, in: in, ref: subject(r)}
	if p.config.Subscriptions.RequireEmailVerification && !c.ref.User.EmailVerified {
		return UpgradeSubscriptionResult{}, badRequest(ErrEmailVerificationRequired)
	}
	plan, err := optional(p.Plan(ctx, in.Plan))
	if err != nil {
		return UpgradeSubscriptionResult{}, err
	}
	if c.plan = plan; plan == nil {
		return UpgradeSubscriptionResult{}, badRequest(ErrPlanNotFound)
	}
	if err := c.findSubscription(ctx); err != nil {
		return UpgradeSubscriptionResult{}, err
	}
	live, item, err := c.findLive(ctx)
	if err != nil {
		return UpgradeSubscriptionResult{}, err
	}
	if err := c.findPrice(ctx); err != nil {
		return UpgradeSubscriptionResult{}, err
	}
	c.autoSeats = plan.SeatPriceID != "" && c.ref.CustomerType == OrganizationCustomer
	if c.autoSeats {
		if c.seats, err = p.countMembers(ctx, c.ref.ID); err != nil {
			return UpgradeSubscriptionResult{}, err
		}
	}
	if c.alreadySubscribed(item) {
		return UpgradeSubscriptionResult{}, badRequest(ErrAlreadySubscribed)
	}
	if live == nil {
		return c.checkout(ctx)
	}
	target, err := c.replacePlan(ctx, live, item)
	if err != nil {
		return UpgradeSubscriptionResult{}, err
	}
	return UpgradeSubscriptionResult{RedirectResult: RedirectResult{URL: target, Redirect: !in.DisableRedirect}}, nil
}

// findSubscription loads the local subscription to change and the customer.
func (c *change) findSubscription(ctx context.Context) error {
	p, conn := c.p, c.p.Auth().DB()
	var chosen *Subscription
	if c.in.SubscriptionID != "" {
		var err error
		if chosen, err = p.owned(ctx, c.ref, c.in.SubscriptionID); err != nil {
			return err
		}
		if chosen == nil {
			return badRequest(ErrSubscriptionNotFound)
		}
		c.customer = value(chosen.StripeCustomerID)
	}
	if c.customer == "" {
		if err := c.findCustomer(ctx); err != nil {
			return err
		}
	}
	if chosen != nil {
		switch {
		case chosen.Status.Usable():
			c.current = chosen
		case chosen.Status == Incomplete:
			c.incomplete = chosen
		}
		return nil
	}
	var err error
	if c.current, err = p.activeOrNil(ctx, c.ref.ID); err != nil || c.current != nil {
		return err
	}
	c.incomplete, err = optional(conn.First[Subscription](ctx, db.Eq("referenceId", c.ref.ID), db.Eq("status", Incomplete)))
	return err
}

// owned returns the subscription with an id at Stripe if it is that of the
// reference, or nil.
func (p *Plugin) owned(ctx context.Context, ref Reference, stripeID string) (*Subscription, error) {
	sub, err := optional(p.Auth().DB().First[Subscription](ctx, db.Eq("stripeSubscriptionId", stripeID)))
	if err != nil || sub == nil || sub.ReferenceID != ref.ID {
		return nil, err
	}
	return sub, nil
}

func (c *change) findCustomer(ctx context.Context) error {
	var err error
	if c.ref.CustomerType == OrganizationCustomer {
		org, err := optional(c.p.organization(ctx, c.ref.ID))
		if err != nil {
			return err
		}
		if org == nil {
			return badRequest(ErrOrganizationNotFound)
		}
		if c.customer = OrganizationCustomerID(org); c.customer != "" {
			return nil
		}
		if c.customer, err = c.p.ensureOrganizationCustomer(ctx, org, c.in.Metadata); err == nil {
			return nil
		}
		return c.noCustomer(ctx, err)
	}
	if c.customer, err = c.p.ensureCustomer(ctx, c.ref.User, c.in.Metadata); err != nil {
		return c.noCustomer(ctx, err)
	}
	return nil
}

func (c *change) noCustomer(ctx context.Context, err error) error {
	c.p.Auth().Logger().ErrorContext(ctx, "could not create a Stripe customer", "error", err)
	return badRequest(ErrCustomerNotCreated)
}

// findLive returns the subscription at Stripe that will be changed and its item
// with the price of the plan. Without one the customer has to pay first.
func (c *change) findLive(ctx context.Context) (*stripeapi.Subscription, *stripeapi.SubscriptionItem, error) {
	want := c.in.SubscriptionID
	if want == "" && c.current != nil {
		want = value(c.current.StripeSubscriptionID)
	}
	for sub, err := range c.p.client.List[stripeapi.Subscription](ctx, subscriptions, stripeapi.Params{"customer": c.customer}) {
		if err != nil {
			return nil, nil, err
		}
		if want == "" {
			break
		}
		if sub.ID == want && Status(sub.Status).Usable() {
			item, _, err := c.p.resolve(ctx, sub)
			return sub, item, err
		}
	}
	return nil, nil, nil
}

// findPrice looks up the price to charge. If Stripe does not know it, the id in
// the plan has to do.
func (c *change) findPrice(ctx context.Context) error {
	id, lookupKey := c.plan.PriceID, c.plan.LookupKey
	if c.in.Annual {
		id, lookupKey = c.plan.AnnualPriceID, c.plan.AnnualLookupKey
	}
	price, err := c.loadPrice(ctx, id, lookupKey)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}
		c.p.Auth().Logger().WarnContext(ctx, "could not load a price from Stripe", "plan", c.plan.Name, "error", err)
	}
	if price != nil {
		id = price.ID
	}
	if id == "" {
		return betterauth.StatusError(http.StatusBadRequest, "Price ID not found for the selected plan")
	}
	c.price, c.metered = id, price.Metered()
	return nil
}

func (c *change) loadPrice(ctx context.Context, id, lookupKey string) (*stripeapi.Price, error) {
	if lookupKey != "" {
		found, err := c.p.client.Get[stripeapi.Page[stripeapi.Price]](ctx, stripeapi.Path("prices"),
			stripeapi.Params{"lookup_keys": []string{lookupKey}, "active": true, "limit": 1})
		if err != nil {
			return nil, err
		}
		if len(found.Data) > 0 {
			return &found.Data[0], nil
		}
	}
	if id == "" {
		return nil, nil
	}
	return c.p.client.Get[stripeapi.Price](ctx, stripeapi.Path("prices", id), nil)
}

// quantity is the number of units of the plan's own price.
func (c *change) quantity() int64 {
	if c.autoSeats || c.in.Seats == 0 {
		return 1
	}
	return c.in.Seats
}

// storedSeats is what the column seats gets.
func (c *change) storedSeats() int64 {
	if c.autoSeats {
		return c.seats
	}
	return c.quantity()
}

// own returns params for an item with the plan's own price.
func (c *change) own(params stripeapi.Params) stripeapi.Params {
	params["price"] = c.price
	if !c.metered {
		params["quantity"] = c.quantity()
	}
	return params
}

func (c *change) alreadySubscribed(item *stripeapi.SubscriptionItem) bool {
	sub := c.current
	return sub != nil && item != nil && sub.Status == Active && sub.Plan == c.in.Plan && item.Price.ID == c.price &&
		(c.autoSeats || sub.Seats != nil && *sub.Seats == c.quantity()) &&
		(sub.PeriodEnd == nil || sub.PeriodEnd.After(time.Now()))
}

// returnURL is where the browser goes when an existing subscription is changed.
func (c *change) returnURL() string {
	if c.in.ReturnURL == "" {
		return absolute(c.r, "/")
	}
	return absolute(c.r, c.in.ReturnURL)
}

func (p *Plugin) update(ctx context.Context, sub *Subscription, set db.Patch) error {
	_, err := p.Auth().DB().UpdateAll[Subscription](ctx, set, db.Eq("id", sub.ID))
	return err
}

// replacePlan moves a paid subscription to the new plan and returns the page
// to go to.
func (c *change) replacePlan(ctx context.Context, live *stripeapi.Subscription, item *stripeapi.SubscriptionItem) (string, error) {
	p := c.p
	row, err := optional(p.Auth().DB().First[Subscription](ctx, db.Eq("stripeSubscriptionId", live.ID)))
	if err != nil {
		return "", err
	}
	if row == nil && c.current != nil {
		row = c.current
		if err := p.update(ctx, row, db.Patch{"stripeSubscriptionId": live.ID}); err != nil {
			return "", err
		}
	}
	if item == nil {
		return "", ErrSubscriptionNotFound.WithStatus(http.StatusNotFound)
	}
	if live.Schedule != "" {
		if err := c.releaseSchedule(ctx, live, row); err != nil {
			return "", err
		}
	}
	var old *Plan
	if c.current != nil {
		if old, err = optional(p.Plan(ctx, c.current.Plan)); err != nil {
			return "", err
		}
	}
	// The former price per seat, if it has to be replaced.
	oldSeat := ""
	if c.autoSeats && old != nil && old.SeatPriceID != c.plan.SeatPriceID {
		oldSeat = old.SeatPriceID
	}
	items := diffLineItems(old, c.plan)
	switch {
	case c.in.ScheduleAtPeriodEnd:
		return c.returnURL(), c.schedule(ctx, live, item.Price.ID, oldSeat, items, row)
	case oldSeat != "" || items.any():
		return c.returnURL(), c.replaceItems(ctx, live, item.Price.ID, oldSeat, items, row)
	}
	return c.confirm(ctx, live, item)
}

// releaseSchedule withdraws an earlier change that has not happened yet. A
// schedule that somebody else has made stays.
func (c *change) releaseSchedule(ctx context.Context, live *stripeapi.Subscription, row *Subscription) error {
	for s, err := range c.p.client.List[stripeapi.SubscriptionSchedule](ctx, schedules, stripeapi.Params{"customer": c.customer}) {
		if err != nil {
			return err
		}
		if string(s.Subscription) != live.ID || s.Status != "active" {
			continue
		}
		if s.Metadata[metaSource] != scheduleSource {
			return nil
		}
		if err := c.p.release(ctx, s.ID); err != nil {
			return err
		}
		if row == nil {
			return nil
		}
		return c.p.update(ctx, row, db.Patch{"stripeScheduleId": nil})
	}
	return nil
}

func (p *Plugin) release(ctx context.Context, scheduleID string) error {
	_, err := p.client.Post[stripeapi.SubscriptionSchedule](ctx, stripeapi.Path("subscription_schedules", scheduleID, "release"), nil)
	return err
}

// schedule keeps everything until the end of the period and lets Stripe change
// the plan then. The webhook learns about it.
func (c *change) schedule(ctx context.Context, live *stripeapi.Subscription, oldPrice, oldSeat string, items *lineItemChanges, row *Subscription) error {
	client := c.p.client
	s, err := client.Post[stripeapi.SubscriptionSchedule](ctx, schedules, stripeapi.Params{"from_subscription": live.ID})
	if err != nil {
		return refusal(err)
	}
	if len(s.Phases) == 0 {
		return betterauth.StatusError(http.StatusBadRequest, "Subscription schedule has no phases")
	}
	phase := s.Phases[0]
	var now, next []stripeapi.Params
	for _, item := range phase.Items {
		price := string(item.Price)
		kept := stripeapi.Params{"price": price, "quantity": item.Quantity}
		now = append(now, kept)
		switch {
		case items.remove(price):
		case oldSeat != "" && price == oldSeat: // also if it is the plan's only price
			next = append(next, stripeapi.Params{"price": c.plan.SeatPriceID, "quantity": c.seats})
		case price == oldPrice:
			next = append(next, c.own(stripeapi.Params{}))
		default:
			next = append(next, kept)
			items.keep(price)
		}
	}
	for _, price := range items.missing() {
		next = append(next, stripeapi.Params{"price": price})
	}
	_, err = client.Post[stripeapi.SubscriptionSchedule](ctx, stripeapi.Path("subscription_schedules", s.ID), stripeapi.Params{
		"metadata":     stripeapi.Params{metaSource: scheduleSource},
		"end_behavior": "release",
		"phases": []stripeapi.Params{
			{"items": now, "start_date": int64(phase.StartDate), "end_date": int64(phase.EndDate)},
			{"items": next, "start_date": int64(phase.EndDate), "proration_behavior": "none"},
		},
	})
	if err != nil {
		return refusal(err)
	}
	if row == nil {
		return nil
	}
	return c.p.update(ctx, row, db.Patch{"stripeScheduleId": s.ID})
}

// replaceItems changes several prices at once, which the portal cannot do.
func (c *change) replaceItems(ctx context.Context, live *stripeapi.Subscription, oldPrice, oldSeat string, items *lineItemChanges, row *Subscription) error {
	var changes []stripeapi.Params
	for _, item := range live.Items.Data {
		switch price := item.Price.ID; {
		case items.remove(price):
			changes = append(changes, stripeapi.Params{"id": item.ID, "deleted": true})
		case oldSeat != "" && price == oldSeat:
			changes = append(changes, stripeapi.Params{"id": item.ID, "price": c.plan.SeatPriceID, "quantity": c.seats})
		case price == oldPrice:
			changes = append(changes, c.own(stripeapi.Params{"id": item.ID}))
		default:
			items.keep(price)
		}
	}
	for _, price := range items.missing() {
		changes = append(changes, stripeapi.Params{"price": price})
	}
	if _, err := c.p.changeSubscription(ctx, live.ID, stripeapi.Params{"items": changes, "proration_behavior": c.plan.proration()}); err != nil {
		return refusal(err)
	}
	if row == nil {
		return nil
	}
	// The webhook corrects the seats of plans without a price per seat, for which
	// this is 0 as in the original.
	return c.p.update(ctx, row, db.Patch{"plan": c.plan.key(), "seats": c.seats})
}

// confirm returns the page of the portal on which the customer agrees to the
// change.
func (c *change) confirm(ctx context.Context, live *stripeapi.Subscription, item *stripeapi.SubscriptionItem) (string, error) {
	next := stripeapi.Params{"id": item.ID, "price": c.price}
	if !c.autoSeats {
		next = c.own(next)
	}
	back := c.returnURL()
	page, err := c.p.client.Post[stripeapi.PortalSession](ctx, stripeapi.Path("billing_portal", "sessions"), stripeapi.Params{
		"customer": c.customer, "return_url": back,
		"flow_data": stripeapi.Params{
			"type":                        "subscription_update_confirm",
			"after_completion":            stripeapi.Params{"type": "redirect", "redirect": stripeapi.Params{"return_url": back}},
			"subscription_update_confirm": stripeapi.Params{"subscription": live.ID, "items": []stripeapi.Params{next}},
		},
	})
	if err != nil {
		return "", refusal(err)
	}
	return page.URL, nil
}

// checkout creates a payment page and the local subscription it is for.
func (c *change) checkout(ctx context.Context) (UpgradeSubscriptionResult, error) {
	p := c.p
	row, err := c.pending(ctx)
	if err != nil {
		return UpgradeSubscriptionResult{}, err
	}
	var custom CheckoutParams
	if f := p.config.Subscriptions.CheckoutParams; f != nil {
		if custom, err = f(ctx, Checkout{User: c.ref.User, Session: c.ref.Session, Plan: c.plan, Subscription: row}); err != nil {
			return UpgradeSubscriptionResult{}, err
		}
	}
	trialed, err := p.hasTrialed(ctx, c.ref.ID)
	if err != nil {
		return UpgradeSubscriptionResult{}, err
	}
	params, err := c.checkoutParams(row, custom.Params, !trialed)
	if err != nil {
		return UpgradeSubscriptionResult{}, err
	}
	session, err := p.client.Post[stripeapi.CheckoutSession](ctx, stripeapi.Path("checkout", "sessions"), params, custom.Options)
	if err != nil {
		return UpgradeSubscriptionResult{}, refusal(err)
	}
	return UpgradeSubscriptionResult{RedirectResult{URL: session.URL, Redirect: !c.in.DisableRedirect}, session}, nil
}

// pending returns the local subscription the customer is about to pay for.
func (c *change) pending(ctx context.Context) (*Subscription, error) {
	conn := c.p.Auth().DB()
	if c.current != nil {
		return c.current, nil
	}
	n := c.storedSeats()
	if c.incomplete != nil {
		sub, err := conn.Update[Subscription](ctx, db.Patch{"plan": c.plan.key(), "seats": n}, db.Eq("id", c.incomplete.ID))
		if err == nil || !errors.Is(err, db.ErrNotFound) {
			return sub, err
		}
	}
	sub := &Subscription{Plan: c.plan.key(), StripeCustomerID: &c.customer, Status: Incomplete, ReferenceID: c.ref.ID, Seats: &n}
	return sub, conn.Insert(ctx, sub)
}

// hasTrialed reports whether a reference has ever had a trial, of any plan.
func (p *Plugin) hasTrialed(ctx context.Context, referenceID string) (bool, error) {
	n, err := p.Auth().DB().Count[Subscription](ctx, db.Eq("referenceId", referenceID),
		db.Or(db.Ne("trialStart", nil), db.Ne("trialEnd", nil), db.Eq("status", Trialing)))
	return n > 0, err
}

func (c *change) checkoutParams(row *Subscription, custom stripeapi.Params, trial bool) (stripeapi.Params, error) {
	own := stripeapi.Params{metaUser: c.ref.User.ID, metaSubscription: row.ID, metaReference: c.ref.ID}
	update := stripeapi.Params{"address": "auto"}
	if c.ref.CustomerType == UserCustomer {
		update["name"] = "auto"
	}
	data := stripeapi.Params{}
	if trial && c.plan.Trial.Days > 0 {
		data["trial_period_days"] = c.plan.Trial.Days
	}
	for name, v := range custom.Nested("subscription_data") {
		data[name] = v
	}
	data["metadata"] = metadata(own, c.in.Metadata, custom.Nested("subscription_data").Nested("metadata"))

	var items []stripeapi.Params
	if !c.autoSeats || c.plan.SeatPriceID != c.plan.PriceID {
		items = append(items, c.own(stripeapi.Params{}))
	}
	if c.autoSeats {
		items = append(items, stripeapi.Params{"price": c.plan.SeatPriceID, "quantity": c.seats})
	}
	for i := range c.plan.LineItems {
		items = append(items, c.plan.LineItems[i].params())
	}

	out := stripeapi.Params{
		"mode":            "subscription",
		"customer":        c.customer,
		"customer_update": update,
		// Stripe fills in the last parameter. The page behind this URL does not
		// have to wait for the webhook, see Plugin.success.
		"success_url": c.r.BaseURL() + "/subscription/success?callbackURL=" + netx.EscapeComponent(c.in.SuccessURL) +
			"&checkoutSessionId=" + sessionPlaceholder,
		"cancel_url":          absolute(c.r, c.in.CancelURL),
		"line_items":          items,
		"client_reference_id": c.ref.ID,
		"subscription_data":   data,
		"metadata":            metadata(own, c.in.Metadata, custom.Nested("metadata")),
	}
	for name, v := range custom {
		switch name {
		case "customer_email": // belongs to a page without a customer
		case "customer_update":
			if v != nil {
				out[name] = v
			}
		default:
			if _, ok := out[name]; !ok {
				out[name] = v
			}
		}
	}
	if name, ok := locale(c.r); ok {
		out["locale"] = name
	}
	return out, nil
}

// sessionPlaceholder is replaced by Stripe with the id of the payment page.
const sessionPlaceholder = "{CHECKOUT_SESSION_ID}"
