package stripe_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// watched returns the options with functions that write into the journal.
func watched(j *journal, plans ...stripe.Plan) stripe.Subscriptions {
	on := func(name string) func(context.Context, stripe.SubscriptionEvent) error {
		return func(ctx context.Context, e stripe.SubscriptionEvent) error {
			if _, ok := betterauth.RequestFrom(ctx); !ok {
				return errors.New("no request")
			}
			return j.Record(ctx, entry{name, e})
		}
	}
	for i := range plans {
		plans[i].Trial.OnStart, plans[i].Trial.OnEnd, plans[i].Trial.OnExpire = on("trial start"), on("trial end"), on("trial expire")
	}
	return stripe.Subscriptions{
		Enabled: true, Plans: plans,
		OnComplete: on("complete"), OnCreate: on("create"), OnUpdate: on("update"), OnCancel: on("cancel"), OnDelete: on("delete"),
	}
}

func TestWebhookRefuses(t *testing.T) {
	t.Parallel()
	var j journal
	var events betterauthtest.Recorder[*stripeapi.Event]
	a := start(t, stripe.Config{Subscriptions: watched(&j, starter), OnEvent: events.Record})
	body, err := json.Marshal(updated(subscription("sub", "cus", item("si", "price_starter", 1))))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(secret string, at time.Time) string { return stripeapi.SignPayload(body, secret, at) }
	for _, test := range []struct {
		name, body, signature string
		want                  *betterauth.Error
	}{
		{"no body", "", sign(secret, time.Now()), stripe.ErrInvalidRequestBody},
		{"no signature", string(body), "", stripe.ErrSignatureNotFound},
		{"not a signature", string(body), "test_signature", stripe.ErrInvalidEvent},
		{"another secret", string(body), sign("whsec_other", time.Now()), stripe.ErrInvalidEvent},
		{"another body", string(body) + " ", sign(secret, time.Now()), stripe.ErrInvalidEvent},
		{"an old signature", string(body), sign(secret, time.Now().Add(-6*time.Minute)), stripe.ErrInvalidEvent},
		{"no event", "null", stripeapi.SignPayload([]byte("null"), secret, time.Now()), stripe.ErrInvalidEvent},
		{"no JSON", "x", stripeapi.SignPayload([]byte("x"), secret, time.Now()), stripe.ErrInvalidEvent},
	} {
		var options []betterauthtest.RequestOption
		if test.signature != "" {
			options = append(options, betterauthtest.WithHeader("Stripe-Signature", test.signature))
		}
		res := a.Client().Post(t, "/stripe/webhook", betterauthtest.Raw{ContentType: "application/json", Data: test.body}, options...)
		if res.Status != http.StatusBadRequest || res.Code() != test.want.Code {
			t.Errorf("%s: the answer is %d %s", test.name, res.Status, res.Body)
		}
	}
	if j.Len() != 0 || events.Len() != 0 {
		t.Error("a function ran for a refused request")
	}
}

func TestWebhookWithoutSecret(t *testing.T) {
	t.Parallel()
	for value, want := range map[string]*betterauth.Error{"": stripe.ErrWebhookSecretNotFound, " ": stripe.ErrInvalidEvent} {
		a := betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) {
			c.Plugins = append(c.Plugins, stripe.New(stripe.Config{Client: client(newFake()), WebhookSecret: value}))
		})
		res := a.Client().Post(t, "/stripe/webhook", betterauthtest.Raw{Data: "{}"}, betterauthtest.WithHeader("Stripe-Signature", stripeapi.SignPayload([]byte("{}"), value, time.Now())))
		if res.Code() != want.Code || (res.Status == http.StatusInternalServerError) != (value == "") {
			t.Errorf("with the secret %q the answer is %d %s", value, res.Status, res.Body)
		}
	}
}

func TestOnEvent(t *testing.T) {
	t.Parallel()
	var events betterauthtest.Recorder[*stripeapi.Event]
	a := start(t, stripe.Config{OnEvent: events.Record}) // also without subscriptions
	a.accept(t, event("invoice.paid", object{"id": "in_1", "amount": 5}))
	if e := events.Last(t); e.Type != "invoice.paid" || e.ID != "evt_invoice.paid" || !strings.Contains(string(e.Data.Object), `"amount":5`) || len(e.Raw) == 0 {
		t.Errorf("the function got %+v", e)
	}
	a.accept(t, updated(subscription("sub", "cus")))
	if events.Len() != 2 {
		t.Error("the function did not run for an event about a subscription")
	}
	events.Fail(errors.New("busy"))
	a.deliver(t, event("invoice.paid", object{})).WantError(t, http.StatusBadRequest, stripe.ErrWebhook)
}

// An application may have the webhook at another address.
func TestWebhookElsewhere(t *testing.T) {
	t.Parallel()
	var events betterauthtest.Recorder[*stripeapi.Event]
	a := start(t, stripe.Config{OnEvent: events.Record})
	body := []byte(`{"id":"evt_1","type":"invoice.paid","data":{"object":{}}}`)
	send := func(signature string) error {
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/hooks/stripe", strings.NewReader(string(body)))
		req.Header.Set("Stripe-Signature", signature)
		_, err := a.billing.API.Webhook.Call(t.Context(), betterauth.None{}, betterauth.WithRequest(req))
		return err
	}
	if err := send(stripeapi.SignPayload(body, secret, time.Now())); err != nil || events.Len() != 1 {
		t.Errorf("the event is refused: %v", err)
	}
	wantError(t, send("t=1,v1=00"), http.StatusBadRequest, stripe.ErrInvalidEvent)
	for limit, want := range map[int64]*betterauth.Error{-1: nil, 10: stripe.ErrInvalidRequestBody, 1000: nil} {
		a := start(t, stripe.Config{}, func(c *betterauth.Config) { c.Advanced.MaxBodyBytes = limit })
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/hooks/stripe", strings.NewReader(string(body)))
		req.Header.Set("Stripe-Signature", stripeapi.SignPayload(body, secret, time.Now()))
		_, err := a.billing.API.Webhook.Call(t.Context(), betterauth.None{}, betterauth.WithRequest(req))
		if want == nil && err != nil {
			t.Errorf("a limit of %d bytes: %v", limit, err)
		} else if want != nil {
			wantError(t, err, http.StatusBadRequest, want)
		}
	}
	_, err := a.billing.API.Webhook.Call(t.Context(), betterauth.None{})
	wantError(t, err, http.StatusBadRequest, stripe.ErrInvalidRequestBody)
}

func session(change object) object {
	return with(object{"id": "cs_1", "object": "checkout.session", "mode": "subscription", "subscription": "sub_new", "metadata": object{}}, change)
}

func TestCheckoutCompleted(t *testing.T) {
	t.Parallel()
	const day = 24 * 60 * 60
	begin := time.Now().Unix()
	for name, test := range map[string]struct {
		sub     object
		session func(id string) object
		want    []string // functions
	}{
		"by metadata": {object{}, func(id string) object { return object{"metadata": object{"subscriptionId": id, "referenceId": "x"}} }, []string{"complete"}},
		"by reference": {object{}, func(id string) object {
			return object{"client_reference_id": "x", "metadata": object{"subscriptionId": id}}
		}, []string{"complete"}},
		"trial": {object{"status": "trialing", "trial_start": begin, "trial_end": begin + 14*day}, func(id string) object {
			return object{"client_reference_id": "x", "metadata": object{"subscriptionId": id}}
		}, []string{"trial start", "complete"}},
		"end": {object{"cancel_at": begin + day, "canceled_at": begin, "cancel_at_period_end": true}, func(id string) object {
			return object{"client_reference_id": "x", "metadata": object{"subscriptionId": id}}
		}, []string{"complete"}},
		"payment":           {object{}, func(string) object { return object{"mode": "payment", "subscription": nil} }, nil},
		"setup":             {object{}, func(string) object { return object{"mode": "setup", "subscription": nil} }, nil},
		"foreign":           {object{}, func(string) object { return object{} }, nil},
		"without reference": {object{}, func(id string) object { return object{"metadata": object{"subscriptionId": id}} }, nil},
		"unknown price": {object{"items": object{"data": []object{item("a", "price_x", 1), item("b", "price_y", 1)}}}, func(id string) object {
			return object{"client_reference_id": "x", "metadata": object{"subscriptionId": id}}
		}, nil},
		"missing": {object{}, func(id string) object {
			return object{"subscription": "sub_gone", "client_reference_id": "x", "metadata": object{"subscriptionId": id}}
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var j journal
			a := start(t, stripe.Config{Subscriptions: watched(&j, starter)})
			row := a.row(t, "x", "starter", stripe.Incomplete, "cus", "")
			sub := a.stripe.add(with(subscription("sub_new", "cus", item("si", "price_starter", 4)), test.sub))
			s := session(test.session(row.ID))
			a.accept(t, event("checkout.session.completed", s))
			equal(t, "functions", j.names(), test.want...)
			got := a.stored(t, row.ID)
			if s["mode"] != "subscription" && len(a.stripe.calls("GET", "subscriptions/sub_new")) != 0 {
				t.Error("the subscription of another kind of page was loaded")
			}
			if test.want == nil {
				if got.Status != stripe.Incomplete {
					t.Errorf("the subscription is %+v", got)
				}
				return
			}
			number := func(name string) *time.Time {
				switch v := sub[name].(type) {
				case int64:
					return at(v)
				}
				return nil
			}
			first := sub["items"].(object)["data"].([]object)[0]
			wantTime(t, "periodStart", got.PeriodStart, at(first["current_period_start"].(int64)))
			wantTime(t, "periodEnd", got.PeriodEnd, at(first["current_period_end"].(int64)))
			wantTime(t, "trialStart", got.TrialStart, number("trial_start"))
			wantTime(t, "trialEnd", got.TrialEnd, number("trial_end"))
			wantTime(t, "cancelAt", got.CancelAt, number("cancel_at"))
			wantTime(t, "canceledAt", got.CanceledAt, number("canceled_at"))
			if string(got.Status) != sub["status"] || got.CancelAtPeriodEnd != sub["cancel_at_period_end"] || *got.StripeSubscriptionID != "sub_new" || *got.Seats != 4 || *got.BillingInterval != "month" {
				t.Errorf("the subscription is %+v", got)
			}
			if e := j.Last(t).event; e.Event.Type != "checkout.session.completed" || e.Subscription.ID != row.ID || e.Subscription.Status != got.Status || e.Stripe.ID != "sub_new" || e.Plan.Name != "starter" {
				t.Errorf("the function got %+v", e)
			}
		})
	}
}

// The customer has paid, even if the application has deleted the subscription.
func TestCheckoutOfDeletedSubscription(t *testing.T) {
	t.Parallel()
	var j journal
	a := start(t, stripe.Config{Subscriptions: watched(&j, starter)})
	a.stripe.add(subscription("sub_new", "cus", item("si", "price_starter", 1)))
	a.accept(t, event("checkout.session.completed", session(object{"client_reference_id": "x", "metadata": object{"subscriptionId": "gone"}})))
	if e := j.Last(t); e.name != "complete" || e.event.Subscription.ID != "gone" || e.event.Subscription.ReferenceID != "x" || e.event.Subscription.Status != stripe.Active {
		t.Errorf("the function got %+v", e)
	}
	if len(a.rows(t)) != 0 {
		t.Error("the subscription is back")
	}
}

func TestSubscriptionCreated(t *testing.T) {
	t.Parallel()
	limited := starter
	limited.Limits = map[string]any{"projects": 5}
	for name, test := range map[string]struct {
		sub  object
		want *stripe.Subscription // or nil
	}{
		"by the month": {object{}, &stripe.Subscription{Plan: "starter", Status: stripe.Active, Seats: ptr(int64(2)), BillingInterval: ptr("month")}},
		"by the year": {object{"items": object{"data": []object{item("si", "price_annual", 1)}}},
			&stripe.Subscription{Plan: "yearly", Status: stripe.Active, Seats: ptr(int64(1)), BillingInterval: ptr("year")}},
		"trial": {object{"status": "trialing", "trial_start": 1_700_000_000, "trial_end": 1_701_000_000},
			&stripe.Subscription{Plan: "starter", Status: stripe.Trialing, Seats: ptr(int64(2)), BillingInterval: ptr("month"), TrialStart: at(1_700_000_000), TrialEnd: at(1_701_000_000)}},
		"by usage": {object{"items": object{"data": []object{item("si", "price_starter", -1)}}},
			&stripe.Subscription{Plan: "starter", Status: stripe.Active, Seats: ptr(int64(1)), BillingInterval: ptr("month")}},
		"metadata of a deleted one": {object{"metadata": object{"subscriptionId": "gone"}},
			&stripe.Subscription{Plan: "starter", Status: stripe.Active, Seats: ptr(int64(2)), BillingInterval: ptr("month")}},
		"unknown customer":  {object{"customer": "cus_nobody"}, nil},
		"without customer":  {object{"customer": nil}, nil},
		"unknown price":     {object{"items": object{"data": []object{item("si", "price_unknown", 1)}}}, nil},
		"without any price": {object{"items": nil}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var j journal
			a := start(t, stripe.Config{Subscriptions: watched(&j, limited, stripe.Plan{Name: "Yearly", PriceID: "price_x", AnnualPriceID: "price_annual"})})
			p := a.customer(t, "ada@example.com", "cus_ada")
			a.accept(t, event("customer.subscription.created", with(subscription("sub_new", "cus_ada", item("si", "price_starter", 2)), test.sub)))
			rows := a.rows(t)
			if test.want == nil {
				if len(rows) != 0 || j.Len() != 0 {
					t.Errorf("there are the subscriptions %+v", rows)
				}
				return
			}
			if len(rows) != 1 {
				t.Fatalf("there are %d subscriptions", len(rows))
			}
			got := rows[0]
			if got.Plan != test.want.Plan || got.Status != test.want.Status || *got.Seats != *test.want.Seats || *got.BillingInterval != *test.want.BillingInterval ||
				got.ReferenceID != p.ID || *got.StripeCustomerID != "cus_ada" || *got.StripeSubscriptionID != "sub_new" || got.PeriodStart == nil || got.PeriodEnd == nil {
				t.Errorf("the subscription is %+v", got)
			}
			wantTime(t, "trialStart", got.TrialStart, test.want.TrialStart)
			wantTime(t, "trialEnd", got.TrialEnd, test.want.TrialEnd)
			if e := j.Last(t); e.name != "create" || j.Len() != 1 || e.event.Subscription.ID != got.ID || e.event.Stripe.ID != "sub_new" || !strings.EqualFold(e.event.Plan.Name, got.Plan) {
				t.Errorf("the function got %+v", e)
			}
			a.accept(t, event("customer.subscription.created", with(subscription("sub_new", "cus_ada", item("si", "price_starter", 2)), test.sub)))
			if len(a.rows(t)) != 1 || j.Len() != 1 {
				t.Error("the repeated event has an effect")
			}
		})
	}
}

// A subscription from a payment page already has a copy.
func TestCreatedFromCheckout(t *testing.T) {
	t.Parallel()
	var j journal
	a := start(t, stripe.Config{Subscriptions: watched(&j, starter)})
	p := a.customer(t, "ada@example.com", "cus_ada")
	p.upgrade(t, object{"plan": "starter"})
	row := a.rows(t)[0]
	a.accept(t, event("customer.subscription.created", with(subscription("sub_new", "cus_ada", item("si", "price_starter", 1)), object{"metadata": object{"subscriptionId": row.ID}})))
	if rows := a.rows(t); len(rows) != 1 || rows[0].Status != stripe.Incomplete || j.Len() != 0 {
		t.Errorf("there are the subscriptions %+v", rows)
	}
}

func TestOwnerOfSharedCustomer(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		users, orgs int
		// customer returns what Stripe says about it.
		customer func(users, orgs []string) any
		want     string // "user 0", "organization 0" or ""
		asked    bool
	}{
		"one user":         {1, 0, func(_, _ []string) any { return refuse{500, "", "Stripe is unavailable"} }, "user 0", false},
		"one organization": {0, 1, func(_, _ []string) any { return refuse{500, "", "Stripe is unavailable"} }, "organization 0", false},
		"two users": {2, 0, func(users, _ []string) any {
			return object{"id": "cus", "metadata": object{"customerType": "user", "userId": users[1]}}
		}, "user 1", true},
		"user and organization": {1, 1, func(users, _ []string) any {
			return object{"id": "cus", "metadata": object{"customerType": "user", "userId": users[0]}}
		}, "user 0", true},
		"organization and user": {1, 1, func(_, orgs []string) any {
			return object{"id": "cus", "metadata": object{"customerType": "organization", "organizationId": orgs[0]}}
		}, "organization 0", true},
		"no owner": {2, 0, func(_, _ []string) any { return object{"id": "cus", "metadata": object{}} }, "", true},
		"no type":  {2, 0, func(users, _ []string) any { return object{"id": "cus", "metadata": object{"userId": users[0]}} }, "", true},
		"another owner": {2, 0, func(_, _ []string) any {
			return object{"id": "cus", "metadata": object{"customerType": "user", "userId": "x"}}
		}, "", true},
		"deleted customer": {2, 0, func(_, _ []string) any { return object{"id": "cus", "deleted": true} }, "", true},
		"unavailable":      {2, 0, func(_, _ []string) any { return refuse{500, "", "down"} }, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			subs := subscriptions(starter)
			a := start(t, stripe.Config{Subscriptions: subs, Organizations: stripe.Organizations{Enabled: true}})
			owners := map[string]string{}
			var users, orgs []string
			for i, email := range []string{"a@example.com", "b@example.com"}[:test.users] {
				id := a.person(t, email).ID
				a.set[betterauth.User](t, id, db.Patch{"stripeCustomerId": "cus"})
				users = append(users, id)
				owners[[]string{"user 0", "user 1"}[i]] = id
			}
			for range test.orgs {
				o := betterauthtest.Add(t, a.Auth, &organization.Organization{Name: "o", Slug: "o", CreatedAt: time.Now(), Extra: db.Values{"stripeCustomerId": "cus"}})
				orgs = append(orgs, o.ID)
				owners["organization 0"] = o.ID
			}
			a.stripe.answerWith(func(r request) any {
				if r.is("GET", "customers/cus") {
					return test.customer(users, orgs)
				}
				return nil
			})
			a.accept(t, event("customer.subscription.created", subscription("sub", "cus", item("si", "price_starter", 5))))
			got := ""
			if rows := a.rows(t); len(rows) == 1 {
				got = rows[0].ReferenceID
			}
			if got != owners[test.want] {
				t.Errorf("the subscription is that of %q, want %s", got, test.want)
			}
			if asked := len(a.stripe.calls("GET", "customers/cus")) > 0; asked != test.asked {
				t.Errorf("Stripe was asked for the customer: %t", asked)
			}
		})
	}
}

func TestSubscriptionUpdated(t *testing.T) {
	t.Parallel()
	const day = 24 * 60 * 60
	begin := time.Now().Unix()
	for name, test := range map[string]struct {
		before func(*stripe.Subscription)
		sub    object
		want   []string // functions
		check  func(t *testing.T, s *stripe.Subscription)
	}{
		"seats": {nil, object{"items": object{"data": []object{item("si", "price_starter", 5)}}}, []string{"update"}, func(t *testing.T, s *stripe.Subscription) {
			if *s.Seats != 5 || s.Plan != "starter" {
				t.Errorf("%d seats of %s", *s.Seats, s.Plan)
			}
		}},
		"plan": {nil, object{"items": object{"data": []object{item("si", "price_premium", 10)}}}, []string{"update"}, func(t *testing.T, s *stripe.Subscription) {
			if *s.Seats != 10 || s.Plan != "premium" {
				t.Errorf("%d seats of %s", *s.Seats, s.Plan)
			}
		}},
		"lookup key": {nil, object{"items": object{"data": []object{item("si_x", "price_x", 7), with(item("si", "price_y", 2), object{"price": price("price_y", "premium_yearly")})}}},
			[]string{"update"}, func(t *testing.T, s *stripe.Subscription) {
				if *s.Seats != 2 || s.Plan != "premium" {
					t.Errorf("%d seats of %s", *s.Seats, s.Plan)
				}
			}},
		"unknown price": {nil, object{"status": "past_due", "items": object{"data": []object{item("si", "price_x", 3)}}}, []string{"update"}, func(t *testing.T, s *stripe.Subscription) {
			if s.Status != stripe.PastDue || s.Plan != "starter" || *s.Seats != 3 {
				t.Errorf("the subscription is %+v", s)
			}
		}},
		"cancel at the end": {nil, object{"cancel_at_period_end": true, "canceled_at": begin, "cancellation_details": object{"reason": "cancellation_requested", "comment": "too much"}},
			[]string{"cancel", "update"}, func(t *testing.T, s *stripe.Subscription) {
				if !s.CancelAtPeriodEnd || s.CancelAt != nil || s.EndedAt != nil || s.Status != stripe.Active {
					t.Errorf("the subscription is %+v", s)
				}
				wantTime(t, "canceledAt", s.CanceledAt, at(begin))
			}},
		"cancel at a date": {nil, object{"cancel_at": begin + day, "canceled_at": begin}, []string{"cancel", "update"}, func(t *testing.T, s *stripe.Subscription) {
			if s.CancelAtPeriodEnd {
				t.Error("cancelAtPeriodEnd is set")
			}
			wantTime(t, "cancelAt", s.CancelAt, at(begin+day))
		}},
		"already canceled":  {func(s *stripe.Subscription) { s.CancelAtPeriodEnd = true }, object{"cancel_at_period_end": true}, []string{"update"}, nil},
		"cancel in a trial": {nil, object{"status": "trialing", "cancel_at_period_end": true}, []string{"update"}, nil},
		"restored": {func(s *stripe.Subscription) {
			s.CancelAtPeriodEnd, s.CanceledAt, s.CancelAt = true, at(begin), at(begin+day)
		}, object{}, []string{"update"}, func(t *testing.T, s *stripe.Subscription) {
			if s.Ending() || s.CanceledAt != nil {
				t.Errorf("the subscription is %+v", s)
			}
		}},
		"trial becomes active": {func(s *stripe.Subscription) { s.Status = stripe.Trialing }, object{"trial_start": begin - 7*day, "trial_end": begin}, []string{"update", "trial end"}, func(t *testing.T, s *stripe.Subscription) {
			wantTime(t, "trialStart", s.TrialStart, at(begin-7*day))
			wantTime(t, "trialEnd", s.TrialEnd, at(begin))
		}},
		"trial expires": {func(s *stripe.Subscription) { s.Status = stripe.Trialing }, object{"status": "incomplete_expired"}, []string{"update", "trial expire"}, nil},
		"trial stays known": {func(s *stripe.Subscription) { s.TrialStart = at(begin) }, object{}, []string{"update"}, func(t *testing.T, s *stripe.Subscription) {
			wantTime(t, "trialStart", s.TrialStart, at(begin))
		}},
		"schedule": {nil, object{"schedule": "sched_1"}, []string{"update"}, func(t *testing.T, s *stripe.Subscription) {
			if s.StripeScheduleID == nil || *s.StripeScheduleID != "sched_1" {
				t.Errorf("the schedule is %v", s.StripeScheduleID)
			}
		}},
		"expanded schedule": {nil, object{"schedule": object{"id": "sched_2"}}, []string{"update"}, func(t *testing.T, s *stripe.Subscription) {
			if s.StripeScheduleID == nil || *s.StripeScheduleID != "sched_2" {
				t.Errorf("the schedule is %v", s.StripeScheduleID)
			}
		}},
		"no schedule": {func(s *stripe.Subscription) { s.StripeScheduleID = ptr("sched_old") }, object{"schedule": nil}, []string{"update"}, func(t *testing.T, s *stripe.Subscription) {
			if s.StripeScheduleID != nil {
				t.Errorf("the schedule is %s", *s.StripeScheduleID)
			}
		}},
		"without any price": {nil, object{"items": object{"data": []object{}}, "status": "past_due"}, nil, func(t *testing.T, s *stripe.Subscription) {
			if s.Status != stripe.Active {
				t.Errorf("the subscription is %s", s.Status)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var j journal
			byKey := premium
			byKey.LookupKey, byKey.AnnualLookupKey = "premium_monthly", "premium_yearly"
			a := start(t, stripe.Config{Subscriptions: watched(&j, starter, byKey)})
			row := a.row(t, "x", "starter", stripe.Active, "cus", "sub", func(s *stripe.Subscription) {
				s.Seats = ptr(int64(1))
				if test.before != nil {
					test.before(s)
				}
			})
			a.accept(t, updated(with(subscription("sub", "cus", item("si", "price_starter", 1)), test.sub)))
			equal(t, "functions", j.names(), test.want...)
			stored := a.stored(t, row.ID)
			if test.check != nil {
				test.check(t, stored)
			}
			for _, e := range j.All() { // they get the row after the change
				if e.event.Subscription.ID != row.ID || e.event.Subscription.Status != stored.Status || e.event.Subscription.Ending() != stored.Ending() || e.event.Stripe.ID != "sub" {
					t.Errorf("%s got %+v", e.name, e.event.Subscription)
				}
				if e.name == "cancel" && name == "cancel at the end" && e.event.Stripe.CancellationDetails.Reason != "cancellation_requested" {
					t.Errorf("the details are %+v", e.event.Stripe.CancellationDetails)
				}
			}
			a.stripe.silent(t)
		})
	}
}

// find is by metadata, by id and then by customer.
func TestUpdatedSubscriptionIsFound(t *testing.T) {
	t.Parallel()
	type copies = []struct {
		status stripe.Status
		id     string
	}
	for name, test := range map[string]struct {
		rows     copies
		metadata int // index of the row it names, or -1
		price    string
		want     int
	}{
		"by id":                             {copies{{stripe.Active, "sub_other"}, {stripe.PastDue, "sub"}}, -1, "price_starter", 1},
		"by metadata":                       {copies{{stripe.Active, "sub"}, {stripe.Incomplete, ""}}, 1, "price_starter", 1},
		"only one of the customer":          {copies{{stripe.Incomplete, ""}}, -1, "price_starter", 0},
		"only one, for something else":      {copies{{stripe.Active, "sub_other"}}, -1, "price_x", -1},
		"active one of the customer":        {copies{{stripe.Canceled, "sub_1"}, {stripe.Active, "sub_2"}}, -1, "price_starter", 1},
		"several, but none active":          {copies{{stripe.Canceled, "sub_1"}, {stripe.PastDue, "sub_2"}}, -1, "price_starter", -1},
		"none, and nobody has the customer": {nil, -1, "price_starter", -1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var j journal
			log := &logs{}
			a := start(t, stripe.Config{Subscriptions: watched(&j, starter)}, func(c *betterauth.Config) { c.Logger = log.logger() })
			var ids []string
			for _, c := range test.rows {
				ids = append(ids, a.row(t, "x", "starter", c.status, "cus", c.id).ID)
			}
			sub := subscription("sub", "cus", item("si", test.price, 9))
			if test.metadata >= 0 {
				sub["metadata"] = object{"subscriptionId": ids[test.metadata]}
			}
			a.accept(t, updated(sub))
			for i, id := range ids {
				got := a.stored(t, id)
				if changed := got.Seats != nil; changed != (i == test.want) {
					t.Errorf("the subscription %d has changed: %t", i, changed)
				} else if changed && *got.StripeSubscriptionID != "sub" {
					t.Errorf("it is a copy of %s", *got.StripeSubscriptionID)
				}
			}
			if log.contains("level=WARN") != (test.want < 0) || log.contains("level=ERROR") {
				t.Errorf("the log is %s", log.text.String())
			}
			if (j.Len() == 0) != (test.want < 0) {
				t.Errorf("the functions %v ran", j.names())
			}
		})
	}
}

func TestSubscriptionDeleted(t *testing.T) {
	t.Parallel()
	var j journal
	a := start(t, stripe.Config{Subscriptions: watched(&j, starter)})
	now := time.Now().Unix()
	row := a.row(t, "x", "starter", stripe.Active, "cus", "sub", func(s *stripe.Subscription) {
		s.StripeScheduleID, s.CancelAtPeriodEnd, s.CanceledAt = ptr("sched"), true, at(now-1000)
	})
	other := a.row(t, "x", "starter", stripe.Active, "cus", "sub_other")
	gone := object{"id": "sub", "customer": "cus", "status": "canceled", "cancel_at_period_end": true, "canceled_at": now - 1000, "ended_at": now, "trial_start": 1_700_000_000, "trial_end": 1_701_000_000}
	a.accept(t, event("customer.subscription.deleted", gone))
	got := a.stored(t, row.ID)
	if got.Status != stripe.Canceled || !got.CancelAtPeriodEnd || got.StripeScheduleID != nil || got.CancelAt != nil {
		t.Errorf("the subscription is %+v", got)
	}
	wantTime(t, "endedAt", got.EndedAt, at(now))
	wantTime(t, "canceledAt", got.CanceledAt, at(now-1000))
	wantTime(t, "trialStart", got.TrialStart, at(1_700_000_000))
	wantTime(t, "trialEnd", got.TrialEnd, at(1_701_000_000))
	if e := j.Last(t); e.name != "delete" || e.event.Subscription.Status != stripe.Canceled || e.event.Stripe.ID != "sub" || e.event.Plan == nil {
		t.Errorf("the function got %+v", e)
	}
	a.accept(t, event("customer.subscription.deleted", with(gone, object{"id": "sub_unknown"})))
	if j.Len() != 1 || a.stored(t, other.ID).Status != stripe.Active {
		t.Error("an unknown subscription has ended another one")
	}
}

// Failures of the plugin and of functions are logged. Stripe must not repeat
// events that will never succeed.
func TestWebhookSurvivesFailures(t *testing.T) {
	t.Parallel()
	var j journal
	j.Fail(errors.New("Event processing failed"))
	a := start(t, stripe.Config{Subscriptions: watched(&j, starter)})
	row := a.row(t, "x", "starter", stripe.Active, "cus", "sub")
	sub := a.stripe.add(subscription("sub", "cus", item("si", "price_starter", 2)))
	a.accept(t, updated(with(sub, object{"cancel_at_period_end": true})))
	equal(t, "functions", j.names(), "cancel") // the error skips the others
	if !a.stored(t, row.ID).CancelAtPeriodEnd {
		t.Error("the change is lost")
	}
	completed := event("checkout.session.completed", session(object{"subscription": "sub", "client_reference_id": "x", "metadata": object{"subscriptionId": row.ID}}))
	a.accept(t, completed)
	a.stripe.answerWith(func(request) any { return refuse{500, "", "Stripe API error"} })
	a.accept(t, completed)
	a.accept(t, event("customer.subscription.updated", object{"id": 5}))
	a.accept(t, event("customer.subscription.created", object{"items": "x"}))
	a.accept(t, event("customer.subscription.deleted", object{"metadata": 1}))
	a.accept(t, event("checkout.session.completed", object{"mode": 1}))
}

// failingDriver refuses statements on some tables while broken holds their keys.
type failingDriver struct {
	db.Driver
	broken *atomic.Pointer[[]string]
}

var errDown = errors.New("connection refused")

func (d failingDriver) check(t *db.Table) error {
	if tables := d.broken.Load(); tables != nil && slices.Contains(*tables, t.Key) {
		return errDown
	}
	return nil
}

func (d failingDriver) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	if err := d.check(q.Table); err != nil {
		return nil, err
	}
	return d.Driver.Insert(ctx, q)
}

func (d failingDriver) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	if err := d.check(q.Table); err != nil {
		return nil, 0, err
	}
	return d.Driver.Update(ctx, q)
}

func (d failingDriver) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	if err := d.check(q.Table); err != nil {
		return nil, 0, err
	}
	return d.Driver.Delete(ctx, q)
}

// Begin keeps statements out of transactions, which are of no concern here.
func (d failingDriver) Begin(context.Context) (db.Tx, error) { return nil, db.ErrNoTransactions }

type failingDatabase struct {
	db.Opener
	broken *atomic.Pointer[[]string]
}

func (o failingDatabase) Open(ctx context.Context, opts db.OpenOptions) (db.Driver, error) {
	d, err := o.Opener.Open(ctx, opts)
	return failingDriver{d, o.broken}, err
}

// The database fails while Stripe reports a change. Stripe sends the event again if
// the webhook asks for it.
func TestRetryFailedEvents(t *testing.T) {
	t.Parallel()
	ending := object{"cancel_at_period_end": true, "canceled_at": 1_700_000_000}
	for name, tt := range map[string]struct {
		broken []string
		rows   bool // there is a copy of the subscription already
		// event gets the current state at Stripe and the id of the row.
		event     func(current object, id string) object
		functions []string
		check     func(s *stripe.Subscription) bool
	}{
		"payment page": {[]string{"subscription"}, true, func(_ object, id string) object {
			return event("checkout.session.completed", session(object{"subscription": "sub", "client_reference_id": "x", "metadata": object{"subscriptionId": id}}))
		}, []string{"complete"}, func(s *stripe.Subscription) bool { return s.CancelAtPeriodEnd }},
		"created": {[]string{"subscription"}, false, func(current object, _ string) object {
			return event("customer.subscription.created", with(current, object{"status": "incomplete", "cancel_at_period_end": false}))
		}, []string{"create", "cancel", "update"}, func(s *stripe.Subscription) bool { return s.CancelAtPeriodEnd }},
		// The row is stored, but the note that an update came before it stays.
		"created, second step": {[]string{"verification"}, false, func(current object, _ string) object {
			return event("customer.subscription.created", with(current, object{"status": "incomplete", "cancel_at_period_end": false}))
		}, []string{"create", "cancel", "update"}, func(s *stripe.Subscription) bool { return s.CancelAtPeriodEnd }},
		"updated": {[]string{"subscription"}, true, func(current object, _ string) object {
			return changed(current, object{"cancel_at_period_end": false, "canceled_at": nil})
		}, []string{"cancel", "update"}, func(s *stripe.Subscription) bool { return s.CancelAtPeriodEnd && s.Status == stripe.Active }},
		"deleted": {[]string{"subscription"}, true, func(current object, _ string) object {
			return event("customer.subscription.deleted", with(current, object{"status": "canceled", "ended_at": 1_700_000_000}))
		}, []string{"delete"}, func(s *stripe.Subscription) bool { return s.Status == stripe.Canceled && s.EndedAt != nil }},
	} {
		for _, retry := range []bool{true, false} {
			t.Run(fmt.Sprint(name, ", retry ", retry), func(t *testing.T) {
				t.Parallel()
				var j journal
				var events betterauthtest.Recorder[*stripeapi.Event]
				broken := new(atomic.Pointer[[]string])
				// The wrapped driver has no migrations, and this database needs none.
				a := startOn(t, betterauthtest.Options{DisableTestUser: true, Database: "memory"}, stripe.Config{Subscriptions: watched(&j, starter), OnEvent: events.Record, RetryFailedEvents: retry},
					func(c *betterauth.Config) { c.Database = failingDatabase{c.Database, broken} })
				a.customer(t, "ada@example.com", "cus")
				id := ""
				if tt.rows {
					id = a.row(t, "x", "starter", stripe.Active, "cus", "sub").ID
				}
				current := a.stripe.add(with(subscription("sub", "cus", item("si", "price_starter", 1)), ending))
				e := tt.event(current, id)
				if slices.Contains(tt.broken, "verification") {
					a.accept(t, changed(current, object{"status": "incomplete"}))
					events.Reset()
				}
				broken.Store(&tt.broken)
				first := a.deliver(t, e)
				broken.Store(nil)
				if !retry {
					if first.Status != http.StatusOK || events.Len() != 1 {
						t.Errorf("the answer is %d %s, OnEvent ran %d times", first.Status, first.Body, events.Len())
					}
					return
				}
				first.WantError(t, http.StatusBadRequest, stripe.ErrWebhook)
				if events.Len() != 0 {
					t.Error("OnEvent ran for an event that will come again")
				}
				a.accept(t, sent(e, time.Now().Add(-time.Hour)))
				rows := a.rows(t)
				if len(rows) != 1 || !tt.check(&rows[0]) {
					t.Errorf("there are the subscriptions %+v", rows)
				}
				equal(t, "functions", j.names(), tt.functions...)
				if events.Len() != 1 {
					t.Errorf("OnEvent ran %d times", events.Len())
				}
				if n, err := a.DB().Count[betterauth.Verification](t.Context()); err != nil || n != 0 {
					t.Errorf("%d notes are left (%v)", n, err)
				}
			})
		}
	}
	// A repetition is only of use if it can succeed.
	t.Run("other errors", func(t *testing.T) {
		t.Parallel()
		var j journal
		j.Fail(errors.New("Event processing failed"))
		a := start(t, stripe.Config{Subscriptions: watched(&j, starter), RetryFailedEvents: true})
		row := a.row(t, "x", "starter", stripe.Active, "cus", "sub")
		sub := a.stripe.add(subscription("sub", "cus", item("si", "price_starter", 2)))
		a.accept(t, updated(with(sub, object{"cancel_at_period_end": true})))
		if !a.stored(t, row.ID).CancelAtPeriodEnd {
			t.Error("the change is lost")
		}
		for _, kind := range []string{"customer.subscription.updated", "customer.subscription.created", "customer.subscription.deleted"} {
			a.accept(t, event(kind, object{"id": 5}))
		}
		a.accept(t, event("checkout.session.completed", object{"mode": 1}))
		a.accept(t, updated(subscription("unknown", "nobody", item("si", "price_starter", 1))))
	})
	// An old event must not win because Stripe cannot say what is true now.
	t.Run("Stripe does not answer", func(t *testing.T) {
		t.Parallel()
		a := start(t, stripe.Config{Subscriptions: subscriptions(starter), RetryFailedEvents: true})
		row := a.row(t, "x", "starter", stripe.Active, "cus", "sub")
		current := a.stripe.add(subscription("sub", "cus", item("si", "price_starter", 1)))
		old := sent(changed(with(current, ending), object{"cancel_at_period_end": false, "canceled_at": nil}), time.Now().Add(-time.Hour))
		a.stripe.answerWith(func(request) any { return refuse{500, "", "down"} })
		a.deliver(t, old).WantError(t, http.StatusBadRequest, stripe.ErrWebhook)
		a.stripe.answerWith(nil)
		a.accept(t, old)
		if a.stored(t, row.ID).CancelAtPeriodEnd {
			t.Error("the old event has won")
		}
	})
}

// The application decides how it goes on, but not whether the state is stored.
func TestOnCreateFails(t *testing.T) {
	t.Parallel()
	c := subscriptions(starter)
	c.OnCreate = func(context.Context, stripe.SubscriptionEvent) error { return errors.New("busy") }
	a := start(t, stripe.Config{Subscriptions: c})
	a.customer(t, "ada@example.com", "cus")
	current := a.stripe.add(subscription("sub", "cus", item("si", "price_starter", 1)))
	a.accept(t, changed(current, object{"status": "incomplete"}))
	a.accept(t, event("customer.subscription.created", with(current, object{"status": "incomplete"})))
	if rows := a.rows(t); len(rows) != 1 || rows[0].Status != stripe.Active {
		t.Errorf("there are the subscriptions %+v", rows)
	}
}
