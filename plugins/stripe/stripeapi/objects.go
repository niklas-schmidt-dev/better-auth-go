package stripeapi

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Object is an object with an id, for [Client.List].
type Object interface{ ObjectID() string }

// Page is a part of a list.
type Page[T any] struct {
	Data    []T  `json:"data"`
	HasMore bool `json:"has_more"`
}

// ID is a reference to another object. Stripe sends the id or, if the request
// expands it, the object.
type ID string

// UnmarshalJSONFrom implements json.UnmarshalerFrom.
func (id *ID) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	*id = ""
	switch dec.PeekKind() {
	case 'n':
		return dec.SkipValue()
	case '{':
		var object struct {
			ID string `json:"id"`
		}
		err := json.UnmarshalDecode(dec, &object)
		*id = ID(object.ID)
		return err
	}
	return json.UnmarshalDecode(dec, (*string)(id))
}

// Time is a point in time in seconds since 1970, or 0 for none.
type Time int64

// Time returns nil for none.
func (t Time) Time() *time.Time {
	if t == 0 {
		return nil
	}
	v := time.Unix(int64(t), 0).UTC()
	return &v
}

// Customer is somebody who pays.
type Customer struct {
	ID       string            `json:"id"`
	Email    string            `json:"email"`
	Name     string            `json:"name"`
	Metadata map[string]string `json:"metadata"`
	// Deleted is set if the customer has been deleted. Only its id remains.
	Deleted bool `json:"deleted"`
	// Raw is the object as Stripe sent it.
	Raw jsontext.Value `json:"-"`
}

// ObjectID implements Object.
func (c Customer) ObjectID() string { return c.ID }

// UnmarshalJSONFrom implements json.UnmarshalerFrom.
func (c *Customer) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	type plain Customer
	return unmarshalRaw(dec, (*plain)(c), &c.Raw)
}

// MarshalJSONTo implements json.MarshalerTo. It writes Raw if there is one.
func (c Customer) MarshalJSONTo(enc *jsontext.Encoder) error {
	type plain Customer
	return marshalRaw(enc, plain(c), c.Raw)
}

// Price is what a unit of a product costs.
type Price struct {
	ID string `json:"id"`
	// LookupKey is a name for the price that can move to another one.
	LookupKey string     `json:"lookup_key"`
	Recurring *Recurring `json:"recurring"`
}

// ObjectID implements Object.
func (p Price) ObjectID() string { return p.ID }

// Recurring says how often a price is due.
type Recurring struct {
	Interval string `json:"interval"` // "day", "week", "month" or "year"
	// UsageType is "metered" for a price by usage, else "licensed".
	UsageType string `json:"usage_type"`
}

// Metered reports whether a price is by usage. It then takes no quantity.
func (p *Price) Metered() bool {
	return p != nil && p.Recurring != nil && p.Recurring.UsageType == "metered"
}

// Subscription is a subscription as Stripe has it.
type Subscription struct {
	ID       string                 `json:"id"`
	Customer ID                     `json:"customer"`
	Status   string                 `json:"status"`
	Items    Page[SubscriptionItem] `json:"items"`
	// CancelAtPeriodEnd and CancelAt announce the end of the subscription,
	// CanceledAt is when that was decided, and EndedAt when it happened.
	CancelAtPeriodEnd   bool                 `json:"cancel_at_period_end"`
	CancelAt            Time                 `json:"cancel_at"`
	CanceledAt          Time                 `json:"canceled_at"`
	CancellationDetails *CancellationDetails `json:"cancellation_details"`
	EndedAt             Time                 `json:"ended_at"`
	TrialStart          Time                 `json:"trial_start"`
	TrialEnd            Time                 `json:"trial_end"`
	// Schedule is the schedule that will change the subscription, or empty.
	Schedule ID                `json:"schedule"`
	Metadata map[string]string `json:"metadata"`
	// Raw is the object as Stripe sent it.
	Raw jsontext.Value `json:"-"`
}

// ObjectID implements Object.
func (s Subscription) ObjectID() string { return s.ID }

// UnmarshalJSONFrom implements json.UnmarshalerFrom.
func (s *Subscription) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	type plain Subscription
	return unmarshalRaw(dec, (*plain)(s), &s.Raw)
}

// MarshalJSONTo implements json.MarshalerTo. It writes Raw if there is one.
func (s Subscription) MarshalJSONTo(enc *jsontext.Encoder) error {
	type plain Subscription
	return marshalRaw(enc, plain(s), s.Raw)
}

// SubscriptionItem is a price within a subscription.
type SubscriptionItem struct {
	ID    string `json:"id"`
	Price Price  `json:"price"`
	// Quantity is nil for a price by usage.
	Quantity           *int64 `json:"quantity"`
	CurrentPeriodStart Time   `json:"current_period_start"`
	CurrentPeriodEnd   Time   `json:"current_period_end"`
}

// CancellationDetails is why a subscription ends.
type CancellationDetails struct {
	Reason   string `json:"reason"`
	Comment  string `json:"comment"`
	Feedback string `json:"feedback"`
}

// CheckoutSession is a payment page.
type CheckoutSession struct {
	ID string `json:"id"`
	// URL is the page, or empty for an embedded one.
	URL               string            `json:"url"`
	Mode              string            `json:"mode"`
	PaymentStatus     string            `json:"payment_status"` // "paid", "unpaid" or "no_payment_required"
	ClientReferenceID string            `json:"client_reference_id"`
	Subscription      ID                `json:"subscription"`
	Metadata          map[string]string `json:"metadata"`
	// Raw is the object as Stripe sent it.
	Raw jsontext.Value `json:"-"`
}

// ObjectID implements Object.
func (s CheckoutSession) ObjectID() string { return s.ID }

// UnmarshalJSONFrom implements json.UnmarshalerFrom.
func (s *CheckoutSession) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	type plain CheckoutSession
	return unmarshalRaw(dec, (*plain)(s), &s.Raw)
}

// MarshalJSONTo implements json.MarshalerTo. It writes Raw if there is one.
func (s CheckoutSession) MarshalJSONTo(enc *jsontext.Encoder) error {
	type plain CheckoutSession
	return marshalRaw(enc, plain(s), s.Raw)
}

// PortalSession is a page on which a customer manages subscriptions.
type PortalSession struct {
	URL string `json:"url"`
}

// SubscriptionSchedule changes a subscription at later times.
type SubscriptionSchedule struct {
	ID           string            `json:"id"`
	Status       string            `json:"status"`
	Subscription ID                `json:"subscription"`
	Metadata     map[string]string `json:"metadata"`
	Phases       []SchedulePhase   `json:"phases"`
}

// ObjectID implements Object.
func (s SubscriptionSchedule) ObjectID() string { return s.ID }

// SchedulePhase is what a subscription contains for some time.
type SchedulePhase struct {
	StartDate Time                `json:"start_date"`
	EndDate   Time                `json:"end_date"`
	Items     []SchedulePhaseItem `json:"items"`
}

// SchedulePhaseItem is a price within a phase.
type SchedulePhaseItem struct {
	Price    ID     `json:"price"`
	Quantity *int64 `json:"quantity"`
}

// Event is a message to a webhook. Get one with [ParseEvent].
type Event struct {
	ID string `json:"id"`
	// Type is what happened, such as "customer.subscription.updated".
	Type    string `json:"type"`
	Created Time   `json:"created"`
	Data    struct {
		// Object is what the event is about at the time it was created.
		Object jsontext.Value `json:"object"`
		// PreviousAttributes holds the former values of members that changed.
		PreviousAttributes jsontext.Value `json:"previous_attributes"`
	} `json:"data"`
	// Raw is the event as Stripe sent it.
	Raw jsontext.Value `json:"-"`
}

// Subscription returns the subscription of an event of the type
// customer.subscription.* and, if the event says what has changed, how it was
// before. Otherwise before is nil.
func (e *Event) Subscription() (now, before *Subscription, err error) {
	now = &Subscription{}
	if err := jsonx.Unmarshal(e.Data.Object, now); err != nil {
		return nil, nil, fmt.Errorf("stripeapi: event %s: %w", e.ID, err)
	}
	if e.Data.PreviousAttributes.Kind() != '{' {
		return now, nil, nil
	}
	type plain Subscription // whose members survive unless the second text has them
	former := &plain{}
	err = errors.Join(jsonx.Unmarshal(e.Data.Object, former), jsonx.Unmarshal(e.Data.PreviousAttributes, former))
	if err != nil {
		return nil, nil, fmt.Errorf("stripeapi: event %s: %w", e.ID, err)
	}
	return now, (*Subscription)(former), nil
}

// unmarshalRaw decodes the next value into v and keeps its text.
func unmarshalRaw[T any](dec *jsontext.Decoder, v *T, raw *jsontext.Value) error {
	text, err := dec.ReadValue()
	if err != nil {
		return err
	}
	text = slices.Clone(text)
	*v = *new(T)
	if err := json.Unmarshal(text, v, dec.Options()); err != nil {
		return err
	}
	*raw = text
	return nil
}

func marshalRaw[T any](enc *jsontext.Encoder, v T, raw jsontext.Value) error {
	if raw != nil {
		return enc.WriteValue(raw)
	}
	return json.MarshalEncode(enc, v)
}
