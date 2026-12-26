package stripe

import (
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// Status is the state of a subscription. Stripe may add others.
type Status string

// The states of a subscription.
const (
	Active            Status = "active"
	Trialing          Status = "trialing"
	Incomplete        Status = "incomplete" // the customer has not paid yet
	IncompleteExpired Status = "incomplete_expired"
	PastDue           Status = "past_due"
	Paused            Status = "paused"
	Unpaid            Status = "unpaid"
	Canceled          Status = "canceled"
)

// Usable reports whether the customer may use the plan: the subscription is
// active or in its trial.
func (s Status) Usable() bool { return s == Active || s == Trialing }

// Subscription is the local copy of a subscription. Webhooks keep it up to date.
type Subscription struct {
	ID string `db:"id" json:"id"`
	// Plan is the name of the plan in lower case.
	Plan string `db:"plan" json:"plan"`
	// ReferenceID says who the subscription is for: a user, an organization or
	// whatever else the application allows. It is not unique, since a canceled
	// subscription stays.
	ReferenceID      string  `db:"referenceId,readonly" json:"referenceId"`
	StripeCustomerID *string `db:"stripeCustomerId,readonly" json:"stripeCustomerId"`
	// StripeSubscriptionID is nil until the customer has paid.
	StripeSubscriptionID *string    `db:"stripeSubscriptionId,readonly" json:"stripeSubscriptionId"`
	Status               Status     `db:"status,readonly,default=incomplete" json:"status"`
	PeriodStart          *time.Time `db:"periodStart" json:"periodStart"`
	PeriodEnd            *time.Time `db:"periodEnd" json:"periodEnd"`
	TrialStart           *time.Time `db:"trialStart" json:"trialStart"`
	TrialEnd             *time.Time `db:"trialEnd" json:"trialEnd"`
	// CancelAtPeriodEnd and CancelAt announce the end of the subscription.
	// CanceledAt is when the customer decided that, EndedAt when it happened.
	CancelAtPeriodEnd bool       `db:"cancelAtPeriodEnd,null,default=false" json:"cancelAtPeriodEnd"`
	CancelAt          *time.Time `db:"cancelAt" json:"cancelAt"`
	CanceledAt        *time.Time `db:"canceledAt" json:"canceledAt"`
	EndedAt           *time.Time `db:"endedAt" json:"endedAt"`
	Seats             *int64     `db:"seats" json:"seats"`
	// BillingInterval is "day", "week", "month" or "year".
	BillingInterval *string `db:"billingInterval" json:"billingInterval"`
	// StripeScheduleID is set while a change of the plan is scheduled.
	StripeScheduleID *string   `db:"stripeScheduleId,readonly" json:"stripeScheduleId"`
	Extra            db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Subscription) TableKey() string { return "subscription" }

// Ending reports whether the end of the subscription is decided.
func (s *Subscription) Ending() bool { return s.CancelAtPeriodEnd || s.CancelAt != nil }

func ending(s *stripeapi.Subscription) bool { return s.CancelAtPeriodEnd || s.CancelAt != 0 }

const customerColumn = "stripeCustomerId"

// CustomerID returns the id of a user's Stripe customer, or "".
func CustomerID(u *betterauth.User) string { return text(u.Extra[customerColumn]) }

// OrganizationCustomerID returns the id of an organization's Stripe customer, or
// "".
func OrganizationCustomerID(o *organization.Organization) string {
	return text(o.Extra[customerColumn])
}

func text(v any) string { s, _ := v.(string); return s }

func value[T any](p *T) T {
	if p == nil {
		return *new(T)
	}
	return *p
}

// nullable returns nil for "".
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
