package stripe

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// webhook receives events. Problems while storing one are logged and answered
// with success, as the original does, unless Config.RetryFailedEvents is set. An
// error of OnEvent always asks for a repetition.
func (p *Plugin) webhook(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (betterauth.SuccessResult, error) {
	var done betterauth.SuccessResult
	payload, err := p.payload(r)
	if err != nil {
		return done, ErrInvalidRequestBody.WithStatus(http.StatusBadRequest).Because(err)
	}
	signature := r.Header.Get(stripeapi.SignatureHeader)
	switch {
	case len(payload) == 0:
		return done, badRequest(ErrInvalidRequestBody)
	case signature == "":
		return done, badRequest(ErrSignatureNotFound)
	case p.config.WebhookSecret == "":
		return done, ErrWebhookSecretNotFound.WithStatus(http.StatusInternalServerError)
	}
	e, err := stripeapi.ParseEvent(payload, signature, p.config.WebhookSecret)
	if err != nil {
		p.Auth().Logger().WarnContext(ctx, "refused a request to the Stripe webhook", "error", err)
		return done, badRequest(ErrInvalidEvent)
	}
	if err := p.handle(ctx, e); err != nil {
		p.logFailure(ctx, e, err)
		if _, final := errors.AsType[*finalError](err); !final && p.config.RetryFailedEvents {
			return done, badRequest(ErrWebhook)
		}
	}
	if f := p.config.OnEvent; f != nil {
		if err := f(ctx, e); err != nil {
			p.Auth().Logger().ErrorContext(ctx, "OnEvent failed", "event", e.ID, "type", e.Type, "error", err)
			return done, badRequest(ErrWebhook)
		}
	}
	return betterauth.SuccessResult{Success: true}, nil
}

// payload returns the body of a request, also if the endpoint is called from a
// handler of the application, which has not read it.
func (p *Plugin) payload(r *betterauth.Request) ([]byte, error) {
	if raw := r.RawBody(); raw != nil || r.HTTP == nil || r.HTTP.Body == nil {
		return raw, nil
	}
	body := r.HTTP.Body
	if limit := p.Auth().Config().Advanced.MaxBodyBytes; limit >= 0 {
		body = http.MaxBytesReader(nil, body, limit)
	}
	return io.ReadAll(body)
}

func (p *Plugin) logFailure(ctx context.Context, e *stripeapi.Event, err error) {
	p.Auth().Logger().ErrorContext(ctx, "could not handle a Stripe event", "event", e.ID, "type", e.Type, "error", err)
}

func (p *Plugin) handle(ctx context.Context, e *stripeapi.Event) error {
	if !p.config.Subscriptions.Enabled {
		return nil
	}
	switch e.Type {
	case "checkout.session.completed":
		session := &stripeapi.CheckoutSession{}
		if err := jsonx.Unmarshal(e.Data.Object, session); err != nil {
			return &finalError{err}
		}
		return p.completed(ctx, e, session)
	case "customer.subscription.created":
		return p.created(ctx, e)
	case "customer.subscription.updated":
		return p.updated(ctx, e, false)
	case "customer.subscription.deleted":
		return p.deleted(ctx, e)
	}
	return nil
}

// finalError is one that does not go away when the event comes again: that of a
// function of the application, which runs once the event has been stored, or of an
// event that cannot be read.
type finalError struct{ error }

func (e *finalError) Unwrap() error { return e.error }

func call(ctx context.Context, f func(context.Context, SubscriptionEvent) error, e SubscriptionEvent) error {
	if f == nil {
		return nil
	}
	if err := f(ctx, e); err != nil {
		return &finalError{err}
	}
	return nil
}

// ignore notes that a subscription is none of the plugin's.
func (p *Plugin) ignore(ctx context.Context, sub *stripeapi.Subscription, reason string) {
	p.Auth().Logger().WarnContext(ctx, "ignored a Stripe subscription: "+reason, "subscription", sub.ID, "customer", string(sub.Customer))
}

const noPlan = "no plan has its prices"

// state returns the columns that follow from a subscription at Stripe. Without an
// item they are those that do not depend on prices.
func state(sub *stripeapi.Subscription, item *stripeapi.SubscriptionItem, plan *Plan) db.Patch {
	set := db.Patch{
		"status":            Status(sub.Status),
		"cancelAtPeriodEnd": sub.CancelAtPeriodEnd,
		"cancelAt":          sub.CancelAt.Time(),
		"canceledAt":        sub.CanceledAt.Time(),
		"endedAt":           sub.EndedAt.Time(),
	}
	if sub.TrialStart != 0 && sub.TrialEnd != 0 { // a past trial has to stay known
		set["trialStart"], set["trialEnd"] = sub.TrialStart.Time(), sub.TrialEnd.Time()
	}
	if item == nil {
		return set
	}
	set["stripeSubscriptionId"] = sub.ID
	set["periodStart"], set["periodEnd"] = item.CurrentPeriodStart.Time(), item.CurrentPeriodEnd.Time()
	if r := item.Price.Recurring; r != nil {
		set["billingInterval"] = r.Interval
	}
	if plan != nil {
		set["plan"] = plan.key()
	}
	if plan != nil || item.Quantity != nil {
		set["seats"] = seats(sub, item, plan)
	}
	return set
}

// columns is the inverse of state.
func (s *Subscription) columns() db.Patch {
	return db.Patch{
		"status": s.Status, "cancelAtPeriodEnd": s.CancelAtPeriodEnd, "cancelAt": s.CancelAt, "canceledAt": s.CanceledAt,
		"endedAt": s.EndedAt, "trialStart": s.TrialStart, "trialEnd": s.TrialEnd, "stripeSubscriptionId": s.StripeSubscriptionID,
		"periodStart": s.PeriodStart, "periodEnd": s.PeriodEnd, "billingInterval": s.BillingInterval, "plan": s.Plan,
		"seats": s.Seats, "stripeScheduleId": s.StripeScheduleID,
	}
}

// replace stores the columns of set unless one of them has changed since row was
// read. The result is nil then, and also if the row is gone.
func (p *Plugin) replace(ctx context.Context, row *Subscription, set db.Patch) (*Subscription, error) {
	where := []db.Query{db.Eq("id", row.ID)}
	former := row.columns()
	for name := range set {
		if former[name] == false {
			where = append(where, db.Or(db.Eq(name, false), db.Eq(name, nil)))
			continue
		}
		where = append(where, db.Eq(name, former[name]))
	}
	return optional(p.Auth().DB().Update[Subscription](ctx, set, where...))
}

var errContention = errors.New("the subscription keeps changing")

// completed handles the end of a payment page. The event does not contain the
// subscription, so what it stores is as new as it can be.
func (p *Plugin) completed(ctx context.Context, e *stripeapi.Event, session *stripeapi.CheckoutSession) error {
	if session.Mode != "subscription" {
		return nil
	}
	id, referenceID := session.Metadata[metaSubscription], session.ClientReferenceID
	if referenceID == "" {
		referenceID = session.Metadata[metaReference]
	}
	for range maxAttempts {
		row, err := optional(p.Auth().DB().First[Subscription](ctx, db.Eq("id", id)))
		if err != nil {
			return err
		}
		sub, err := p.loadSubscription(ctx, string(session.Subscription))
		if err != nil {
			return err
		}
		item, plan, err := p.resolve(ctx, sub)
		if err != nil {
			return err
		}
		if plan == nil {
			p.ignore(ctx, sub, noPlan)
			return nil
		}
		if id == "" || referenceID == "" {
			return nil // not a page of this plugin
		}
		if row == nil {
			// Deleted while the customer was paying. The application has to know
			// about the payment nevertheless.
			row = &Subscription{ID: id, ReferenceID: referenceID, Plan: plan.key(), Status: Status(sub.Status), StripeSubscriptionID: &sub.ID}
		} else if row, err = p.replace(ctx, row, state(sub, item, plan)); err != nil {
			return err
		} else if row == nil {
			continue // another event was faster, so what Stripe said may be old
		}
		event := SubscriptionEvent{Event: e, Subscription: row, Stripe: sub, Plan: plan}
		if sub.TrialStart != 0 && sub.TrialEnd != 0 {
			if err := call(ctx, plan.Trial.OnStart, event); err != nil {
				return err
			}
		}
		return call(ctx, p.config.Subscriptions.OnComplete, event)
	}
	return errContention
}

// find returns the local copy of a subscription. Those that began on a payment
// page name it, others have to be known already.
func (p *Plugin) find(ctx context.Context, sub *stripeapi.Subscription) (*Subscription, error) {
	where := db.Eq("stripeSubscriptionId", sub.ID)
	if id := sub.Metadata[metaSubscription]; id != "" {
		where = db.Eq("id", id)
	}
	return optional(p.Auth().DB().First[Subscription](ctx, where))
}

// created handles a subscription that may have begun outside of the application.
func (p *Plugin) created(ctx context.Context, e *stripeapi.Event) error {
	sub, _, err := e.Subscription()
	if err != nil {
		return &finalError{err}
	}
	row, plan, err := p.adopt(ctx, sub)
	if err != nil {
		return err
	}
	if row != nil {
		err := call(ctx, p.config.Subscriptions.OnCreate, SubscriptionEvent{Event: e, Subscription: row, Stripe: sub, Plan: plan})
		if err != nil {
			p.logFailure(ctx, e, err) // what follows has to be stored nevertheless
		}
	} else if !p.config.RetryFailedEvents || !late(e) {
		return nil
	} else if known, err := p.find(ctx, sub); known == nil || err != nil {
		return err
	} // else it may be a repetition, since something failed once the row was stored
	missed, err := optional(p.Auth().Verifications.Take(ctx, missedPrefix+sub.ID))
	if err != nil {
		return err
	}
	if missed != nil || late(e) {
		return p.updated(ctx, e, true)
	}
	return nil
}

// adopt stores a subscription that is not known yet, for whoever has its
// customer. The result is nil if there is nothing to do.
func (p *Plugin) adopt(ctx context.Context, sub *stripeapi.Subscription) (*Subscription, *Plan, error) {
	release, err := p.creating.Acquire(ctx, sub.ID)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	if known, err := p.find(ctx, sub); err != nil || known != nil {
		return nil, nil, err
	}
	customer := string(sub.Customer)
	owner := ""
	if customer != "" {
		if owner, err = p.owner(ctx, customer); err != nil {
			return nil, nil, err
		}
	}
	if owner == "" {
		p.ignore(ctx, sub, "nobody has its customer")
		return nil, nil, nil
	}
	item, plan, err := p.resolve(ctx, sub)
	if err != nil {
		return nil, nil, err
	}
	if plan == nil {
		p.ignore(ctx, sub, noPlan)
		return nil, nil, nil
	}
	n := seats(sub, item, plan)
	// The end of the subscription is left to the first update, which calls OnCancel.
	row := &Subscription{
		Plan: plan.key(), ReferenceID: owner, StripeCustomerID: &customer, StripeSubscriptionID: &sub.ID, Status: Status(sub.Status),
		PeriodStart: item.CurrentPeriodStart.Time(), PeriodEnd: item.CurrentPeriodEnd.Time(), Seats: &n,
	}
	if sub.TrialStart != 0 && sub.TrialEnd != 0 {
		row.TrialStart, row.TrialEnd = sub.TrialStart.Time(), sub.TrialEnd.Time()
	}
	if r := item.Price.Recurring; r != nil {
		row.BillingInterval = &r.Interval
	}
	if first, err := p.insertOnce(ctx, row); err != nil || !first {
		return nil, nil, err
	}
	return row, plan, nil
}

// insertOnce stores a new row and reports whether this caller did. The same
// event can reach two servers at once, so the id follows from the subscription.
// Ids that others choose only leave the lock within this process.
func (p *Plugin) insertOnce(ctx context.Context, row *Subscription) (bool, error) {
	conn, ids := p.Auth().DB(), p.Auth().Config().Advanced.IDs
	if !ids.Random() && !ids.UUID() {
		return true, conn.Insert(ctx, row)
	}
	digest := sha256.Sum256([]byte("stripe subscription " + *row.StripeSubscriptionID))
	id, err := conn.DeterministicID[Subscription](digest[:24]) // as long as a random one
	if err != nil {
		return false, err
	}
	row.ID = id
	err = conn.InsertWithID(ctx, row)
	if !errors.Is(err, db.ErrUnique) {
		return err == nil, err
	}
	known, err := optional(conn.First[Subscription](ctx, db.Eq("stripeSubscriptionId", *row.StripeSubscriptionID)))
	if err != nil || known != nil {
		return false, err
	}
	// The row with this id has moved on to another subscription.
	return true, conn.Insert(ctx, row)
}

// owner returns the id of the user or organization with a customer, or "".
func (p *Plugin) owner(ctx context.Context, customer string) (string, error) {
	conn, has := p.Auth().DB(), db.Eq(customerColumn, customer)
	var orgs []organization.Organization
	var err error
	if p.config.Organizations.Enabled {
		if orgs, err = conn.Find[organization.Organization](ctx, has, db.Limit(2)); err != nil {
			return "", err
		}
	}
	users, err := conn.Find[betterauth.User](ctx, has, db.Limit(2))
	if err != nil {
		return "", err
	}
	switch {
	case len(orgs)+len(users) == 0:
		return "", nil
	case len(orgs)+len(users) > 1:
	case len(orgs) == 1:
		return orgs[0].ID, nil
	default:
		return users[0].ID, nil
	}
	// Several have it, so the one that Stripe knows as the owner decides.
	c, err := p.loadCustomer(ctx, customer)
	if err != nil {
		return "", err
	}
	id := ""
	switch CustomerType(c.Metadata[metaCustomer]) {
	case UserCustomer:
		id = c.Metadata[metaUser]
		_, err = conn.First[betterauth.User](ctx, has, db.Eq("id", id))
	case OrganizationCustomer:
		if !p.config.Organizations.Enabled {
			return "", nil
		}
		id = c.Metadata[metaOrganization]
		_, err = conn.First[organization.Organization](ctx, has, db.Eq("id", id))
	}
	if errors.Is(err, db.ErrNotFound) {
		return "", nil
	}
	return id, err
}

// Stripe sends events in parallel and repeats failed ones for days, so an old
// one can arrive after a newer one. Two things give it away: its age, and that
// the stored copy is neither what the event says the subscription was before nor
// what it is now. The current state is then loaded from Stripe instead.

// late reports whether an event is older than the first attempts to deliver it.
func late(e *stripeapi.Event) bool {
	created := e.Created.Time()
	return created != nil && time.Since(*created) > time.Minute
}

// overtaken reports whether something else has changed the row since the event.
func overtaken(row *Subscription, before, now db.Patch) bool {
	stored := row.columns()
	if plain(stored["stripeSubscriptionId"]) != plain(now["stripeSubscriptionId"]) {
		return false // it is not a copy of this subscription yet
	}
	for name, v := range now {
		if have := plain(stored[name]); have != plain(v) && have != plain(before[name]) {
			return true
		}
	}
	return false
}

// plain returns a column value in a form that can be compared.
func plain(v any) any {
	switch v := v.(type) {
	case *time.Time:
		if v != nil {
			return v.UnixMilli()
		}
	case *string:
		if v != nil {
			return *v
		}
	case *int64:
		if v != nil {
			return *v
		}
	default:
		return v
	}
	return nil
}

// missedPrefix begins the identifier of the note that an update came before the
// subscription was known.
const missedPrefix = "stripe-missed-update:"

// updated stores a change of a subscription. With reload it does not trust the
// state in the event.
func (p *Plugin) updated(ctx context.Context, e *stripeapi.Event, reload bool) error {
	sub, before, err := e.Subscription()
	if err != nil {
		return &finalError{err}
	}
	reload = reload || late(e)
	for range maxAttempts {
		if reload {
			current, err := p.loadSubscription(ctx, sub.ID)
			if err != nil && p.config.RetryFailedEvents {
				return err
			}
			if err != nil {
				p.Auth().Logger().ErrorContext(ctx, "could not load the current state of a subscription, so an old event may win", "subscription", sub.ID, "error", err)
			} else {
				sub = current
			}
			before = nil
		}
		item, plan, err := p.resolve(ctx, sub)
		if err != nil {
			return err
		}
		if item == nil {
			p.ignore(ctx, sub, noPlan)
			return nil
		}
		row, err := p.findUpdated(ctx, sub, plan)
		if err != nil || row == nil {
			return err
		}
		set := state(sub, item, plan)
		set["stripeScheduleId"] = nullable(string(sub.Schedule))
		if before != nil {
			formerItem, formerPlan, err := p.resolve(ctx, before)
			if err != nil {
				return err
			}
			former := state(before, formerItem, formerPlan)
			former["stripeScheduleId"] = nullable(string(before.Schedule))
			if reload = overtaken(row, former, set); reload {
				continue
			}
		}
		stored, err := p.replace(ctx, row, set)
		if err != nil {
			return err
		}
		if stored == nil {
			reload = true
			continue
		}
		return p.announce(ctx, row, SubscriptionEvent{Event: e, Subscription: stored, Stripe: sub, Plan: plan})
	}
	return errContention
}

// announce calls the functions of the application for a change of row.
func (p *Plugin) announce(ctx context.Context, row *Subscription, event SubscriptionEvent) error {
	c, status := &p.config.Subscriptions, event.Subscription.Status
	if status == Active && ending(event.Stripe) && !row.Ending() {
		if err := call(ctx, c.OnCancel, event); err != nil {
			return err
		}
	}
	if err := call(ctx, c.OnUpdate, event); err != nil {
		return err
	}
	if event.Plan == nil || row.Status != Trialing {
		return nil
	}
	switch status {
	case Active:
		return call(ctx, event.Plan.Trial.OnEnd, event)
	case IncompleteExpired:
		return call(ctx, event.Plan.Trial.OnExpire, event)
	}
	return nil
}

// findUpdated returns the local copy of a subscription that has changed, or nil.
// If none is known as such it takes that of the same customer, since the payment
// page may not have been reported yet.
func (p *Plugin) findUpdated(ctx context.Context, sub *stripeapi.Subscription, plan *Plan) (*Subscription, error) {
	row, err := p.find(ctx, sub)
	if err != nil || row != nil {
		return row, err
	}
	customer := string(sub.Customer)
	if customer == "" {
		p.ignore(ctx, sub, "it has no customer")
		return nil, nil
	}
	rows, err := p.Auth().DB().Find[Subscription](ctx, db.Eq("stripeCustomerId", customer))
	if err != nil {
		return nil, err
	}
	for i := range rows {
		// A subscription without a plan is not the plugin's. It must not take the
		// place of one that is.
		if (len(rows) == 1 || rows[i].Status.Usable()) && (plan != nil || value(rows[i].StripeSubscriptionID) == "") {
			return &rows[i], nil
		}
	}
	if len(rows) > 0 {
		p.ignore(ctx, sub, "it is none of those the customer has here")
		return nil, nil
	}
	owner, err := p.owner(ctx, customer)
	if err != nil {
		return nil, err
	}
	if owner == "" {
		p.ignore(ctx, sub, "nobody has its customer")
		return nil, nil
	}
	// Its creation has not been reported yet. When it is, that event is old.
	p.ignore(ctx, sub, "it has changed before it was known")
	note := &betterauth.Verification{Identifier: missedPrefix + sub.ID, Value: sub.ID, ExpiresAt: time.Now().Add(missedFor)}
	if _, err := p.Auth().Verifications.CreateOrGet(ctx, note); err != nil {
		return nil, err
	}
	return p.find(ctx, sub) // in case that happened while the note was written
}

// missedFor is how long Stripe tries to deliver an event.
const missedFor = 3 * 24 * time.Hour

// deleted handles the end of a subscription, after which it never changes.
func (p *Plugin) deleted(ctx context.Context, e *stripeapi.Event) error {
	sub, _, err := e.Subscription()
	if err != nil {
		return &finalError{err}
	}
	conn := p.Auth().DB()
	row, err := optional(conn.First[Subscription](ctx, db.Eq("stripeSubscriptionId", sub.ID)))
	if err != nil {
		return err
	}
	if row != nil {
		set := state(sub, nil, nil)
		set["status"], set["stripeScheduleId"] = Canceled, nil
		if row, err = optional(conn.Update[Subscription](ctx, set, db.Eq("id", row.ID))); err != nil {
			return err
		}
	}
	if row == nil {
		p.ignore(ctx, sub, "it was not known when it ended")
		return nil
	}
	plan, err := optional(p.Plan(ctx, row.Plan))
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "could not load the plan of a subscription that has ended", "subscription", sub.ID, "error", err)
	}
	return call(ctx, p.config.Subscriptions.OnDelete, SubscriptionEvent{Event: e, Subscription: row, Stripe: sub, Plan: plan})
}
