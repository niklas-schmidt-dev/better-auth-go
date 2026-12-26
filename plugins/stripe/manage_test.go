package stripe_test

import (
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
)

func TestCancel(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	p, row := subscribed(t, a, "starter", item("si", "price_starter", 1))
	if got := string(p.Post(t, "/subscription/cancel", object{"returnUrl": "/account"}).Want(t, http.StatusOK).Body); got != `{"url":"https://billing.stripe.com/p/session","redirect":true}` {
		t.Errorf("the answer is %s", got)
	}
	want := url.Values{
		"customer": {"cus_ada"}, "return_url": {"http://localhost:3000/account"}, "flow_data[type]": {"subscription_cancel"},
		"flow_data[subscription_cancel][subscription]": {"sub_ada"},
	}
	if form := a.stripe.call(t, "POST", "billing_portal/sessions"); form.Encode() != want.Encode() {
		t.Errorf("the page is created with %s", form.Encode())
	}
	if a.stored(t, row.ID).Status != stripe.Active {
		t.Error("the subscription has ended before the customer has confirmed")
	}
	p.Post(t, "/subscription/cancel", object{}).Want(t, http.StatusBadRequest)
	p.Post(t, "/subscription/cancel", object{"returnUrl": "https://evil.example"}).WantError(t, http.StatusForbidden, betterauth.ErrInvalidCallbackURL)
	res := p.Post(t, "/subscription/cancel", object{"returnUrl": "myapp://billing", "disableRedirect": true})
	res.WantError(t, http.StatusForbidden, betterauth.ErrInvalidCallbackURL) // not a trusted origin here
}

func TestCancelRefuses(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		customer, id string
		stripe       any // instead of the subscription
		gone         bool
	}{
		"without a customer":     {"", "sub_ada", nil, false},
		"before the payment":     {"cus_ada", "", nil, false},
		"unknown to Stripe":      {"cus_ada", "sub_ada", missing("subscription", "sub_ada"), true},
		"ended without an event": {"cus_ada", "sub_ada", object{"id": "sub_ada", "status": "canceled"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
			p := a.customer(t, "ada@example.com", "cus_ada")
			row := a.row(t, p.ID, "starter", stripe.Active, test.customer, test.id)
			history := a.row(t, p.ID, "premium", stripe.Canceled, "cus_ada", "sub_history")
			a.stripe.answerWith(func(r request) any {
				if r.is("GET", "subscriptions/sub_ada") {
					return test.stripe
				}
				return nil
			})
			p.Post(t, "/subscription/cancel", object{"returnUrl": "/"}).WantError(t, http.StatusBadRequest, stripe.ErrSubscriptionNotFound)
			if gone := a.stored(t, row.ID) == nil; gone != test.gone || a.stored(t, history.ID) == nil {
				t.Errorf("the subscription is gone: %t", gone)
			}
		})
	}
	t.Run("Stripe is down", func(t *testing.T) {
		t.Parallel()
		a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
		p, row := subscribed(t, a, "starter", item("si", "price_starter", 1))
		a.stripe.answerWith(func(request) any { return refuse{500, "", "down"} })
		if res := p.Post(t, "/subscription/cancel", object{"returnUrl": "/"}).Want(t, http.StatusBadRequest); string(res.Body) != `{"message":"down"}` {
			t.Errorf("the answer is %s", res.Body)
		}
		if a.stored(t, row.ID) == nil {
			t.Error("the subscription is gone")
		}
	})
}

// The webhook may have missed that the customer has canceled at Stripe.
func TestCancelLearnsCancellation(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	p, row := subscribed(t, a, "starter", item("si", "price_starter", 1))
	a.stripe.add(with(subscription("sub_ada", "cus_ada", item("si", "price_starter", 1)), object{"cancel_at": 1_900_000_000, "canceled_at": 1_700_000_000}))
	a.stripe.answerWith(func(r request) any {
		if r.is("POST", "billing_portal/sessions") {
			return refuse{400, "", "This subscription is already set to be canceled"}
		}
		return nil
	})
	p.Post(t, "/subscription/cancel", object{"returnUrl": "/account"}).Want(t, http.StatusBadRequest)
	stored := a.stored(t, row.ID)
	wantTime(t, "cancelAt", stored.CancelAt, at(1_900_000_000))
	wantTime(t, "canceledAt", stored.CanceledAt, at(1_700_000_000))
	if stored.CancelAtPeriodEnd {
		t.Error("cancelAtPeriodEnd is set")
	}
	a.stripe.reset()
	p.Post(t, "/subscription/cancel", object{"returnUrl": "/account"}).Want(t, http.StatusBadRequest)
	if n := len(a.stripe.calls("GET", "subscriptions/sub_ada")); n != 1 {
		t.Errorf("a known cancellation is loaded again: %d requests", n)
	}
}

func TestRestore(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		atStripe object
		row      func(*stripe.Subscription)
		want     string // the request
	}{
		"at the end of the period": {object{"cancel_at_period_end": true}, func(s *stripe.Subscription) { s.CancelAtPeriodEnd = true }, "cancel_at_period_end=false"},
		"at a date":                {object{"cancel_at": 1_900_000_000}, func(s *stripe.Subscription) { s.CancelAt = at(1_900_000_000) }, "cancel_at="},
		"both":                     {object{"cancel_at": 1_900_000_000, "cancel_at_period_end": true}, func(s *stripe.Subscription) { s.CancelAtPeriodEnd = true }, "cancel_at="},
		"already restored":         {object{}, func(s *stripe.Subscription) { s.CancelAtPeriodEnd = true }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
			p := a.customer(t, "ada@example.com", "cus_ada")
			other := a.row(t, p.ID, "starter", stripe.Active, "cus_ada", "sub_other", func(s *stripe.Subscription) { s.CancelAtPeriodEnd = true })
			a.stripe.add(with(subscription("sub_ada", "cus_ada", item("si", "price_starter", 1)), test.atStripe))
			row := a.row(t, p.ID, "starter", stripe.Active, "cus_ada", "sub_ada", func(s *stripe.Subscription) { test.row(s); s.CanceledAt = at(1_700_000_000) })
			got := p.Post(t, "/subscription/restore", object{"subscriptionId": "sub_ada"}).Want(t, http.StatusOK).Decode[object](t)
			if got["id"] != "sub_ada" || got["object"] != "subscription" || got["cancel_at"] != nil {
				t.Errorf("the answer is %v", got)
			}
			if form := a.stripe.call(t, "POST", "subscriptions/sub_ada"); form.Encode() != test.want {
				t.Errorf("the request is %s, want %s", form.Encode(), test.want)
			}
			if s := a.stored(t, row.ID); s.CancelAtPeriodEnd || s.CancelAt != nil || s.CanceledAt != nil {
				t.Errorf("the subscription is %+v", s)
			}
			if !a.stored(t, other.ID).CancelAtPeriodEnd {
				t.Error("another subscription was restored")
			}
		})
	}
}

func TestRestoreScheduledChange(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"active", "released"} {
		a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
		p, row := subscribed(t, a, "starter", item("si", "price_starter", 1))
		a.stripe.schedule("sched", "sub_ada", status, object{})
		a.set[stripe.Subscription](t, row.ID, db.Patch{"stripeScheduleId": "sched"})
		if got := p.Post(t, "/subscription/restore", object{}).Want(t, http.StatusOK).Decode[object](t); got["id"] != "sub_ada" {
			t.Errorf("the answer is %v", got)
		}
		if n := len(a.stripe.calls("POST", "subscription_schedules/sched/release")); (n == 1) != (status == "active") {
			t.Errorf("a schedule that is %s was released %d times", status, n)
		}
		if len(a.stripe.calls("POST", "subscriptions/sub_ada")) != 0 || a.stored(t, row.ID).StripeScheduleID != nil {
			t.Errorf("the subscription is %+v", a.stored(t, row.ID))
		}
	}
}

func TestRestoreRefuses(t *testing.T) {
	t.Parallel()
	canceling := func(s *stripe.Subscription) { s.CancelAtPeriodEnd = true }
	for name, test := range map[string]struct {
		status       stripe.Status
		customer, id string
		change       func(*stripe.Subscription)
		in           object
		want         *betterauth.Error
	}{
		"nothing to restore":     {stripe.Active, "cus_ada", "sub_ada", func(*stripe.Subscription) {}, object{}, stripe.ErrNoPendingChange},
		"ended":                  {stripe.Canceled, "cus_ada", "sub_ada", canceling, object{"subscriptionId": "sub_ada"}, stripe.ErrSubscriptionNotActive},
		"none is active":         {stripe.Canceled, "cus_ada", "sub_ada", canceling, object{}, stripe.ErrSubscriptionNotFound},
		"without a customer":     {stripe.Active, "", "sub_ada", canceling, object{}, stripe.ErrSubscriptionNotFound},
		"without an id":          {stripe.Active, "cus_ada", "", canceling, object{}, stripe.ErrSubscriptionNotFound},
		"schedule without an id": {stripe.Active, "cus_ada", "", func(s *stripe.Subscription) { s.StripeScheduleID = ptr("sched") }, object{}, stripe.ErrSubscriptionNotFound},
		"unknown to Stripe":      {stripe.Active, "cus_ada", "sub_gone", canceling, object{}, stripe.ErrSubscriptionNotFound},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
			p := a.customer(t, "ada@example.com", "cus_ada")
			a.row(t, p.ID, "starter", test.status, test.customer, test.id, test.change)
			p.Post(t, "/subscription/restore", test.in).WantError(t, http.StatusBadRequest, test.want)
			a.stripe.silent(t)
		})
	}
}

func TestList(t *testing.T) {
	t.Parallel()
	limits := map[string]any{
		"maxUsers": 100.0, "features": []any{"analytics", "api"}, "rateLimit": map[string]any{"requests": 1000.0, "window": 3600.0},
		"quotas": map[string]any{"storage": 50.0, "bandwidth": []any{100.0, "GB"}},
	}
	a := start(t, stripe.Config{Subscriptions: subscriptions(
		stripe.Plan{Name: "Starter", PriceID: "price_month", AnnualPriceID: "price_year", Limits: limits}, premium, stripe.Plan{Name: "key", LookupKey: "key"},
	)}, func(c *betterauth.Config) { c.Advanced.DefaultFindLimit = 5 })
	p, other := a.customer(t, "ada@example.com", "cus_ada"), a.person(t, "bob@example.com")
	if got := string(p.Get(t, "/subscription/list").Want(t, http.StatusOK).Body); got != "[]" {
		t.Errorf("without subscriptions the list is %s", got)
	}
	every := func(interval string) func(*stripe.Subscription) {
		return func(s *stripe.Subscription) { s.BillingInterval = &interval }
	}
	for _, id := range []string{"c1", "c2", "c3", "c4", "c5"} { // more than a query returns
		a.row(t, p.ID, "starter", stripe.Canceled, "cus_ada", id)
	}
	a.row(t, p.ID, "starter", stripe.Incomplete, "cus_ada", "")
	a.row(t, other.ID, "starter", stripe.Active, "cus_bob", "sub_bob")
	a.row(t, p.ID, "starter", stripe.Active, "cus_ada", "month", every("month"))
	a.row(t, p.ID, "starter", stripe.Trialing, "cus_ada", "year", every("year"))
	a.row(t, p.ID, "premium", stripe.Active, "cus_ada", "premium", every("year"))
	a.row(t, p.ID, "key", stripe.Active, "cus_ada", "key")
	a.row(t, p.ID, "former", stripe.Active, "cus_ada", "former")

	list := p.Get(t, "/subscription/list").Want(t, http.StatusOK).Decode[[]object](t)
	prices := map[any]any{}
	for _, sub := range list {
		id := sub["stripeSubscriptionId"]
		prices[id] = sub["priceId"]
		if sub["referenceId"] != p.ID {
			t.Errorf("the list contains %v", sub)
		}
		if got, ok := sub["limits"]; ok != (sub["plan"] == "starter") || ok && !reflect.DeepEqual(got, any(limits)) {
			t.Errorf("the limits of %v are %v", id, got)
		}
		if id == "year" && sub["billingInterval"] != "year" {
			t.Errorf("the interval is %v", sub["billingInterval"])
		}
	}
	if want := map[any]any{"month": "price_month", "year": "price_year", "premium": "price_premium", "key": nil, "former": nil}; !reflect.DeepEqual(prices, want) {
		t.Errorf("the prices are %v, want %v", prices, want)
	}
	members := slices.Sorted(func(yield func(string) bool) {
		for name := range list[slices.IndexFunc(list, func(o object) bool { return o["stripeSubscriptionId"] == "month" })] {
			if !yield(name) {
				return
			}
		}
	})
	equal(t, "members", members, "billingInterval", "cancelAt", "cancelAtPeriodEnd", "canceledAt", "endedAt", "id", "limits", "periodEnd", "periodStart",
		"plan", "priceId", "referenceId", "seats", "status", "stripeCustomerId", "stripeScheduleId", "stripeSubscriptionId", "trialEnd", "trialStart")
}

func TestColumns(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter), Tables: stripe.Tables{UserCustomerID: "stripe_customer", Subscription: db.TableOptions{
		Name: "plan_subscription", Columns: map[string]string{"plan": "plan_name"},
		Extra: []*db.Column{{Name: "note", Kind: db.KindString, Nullable: true}, {Name: "margin", Kind: db.KindInt, Nullable: true, Hidden: true}},
	}}})
	p := a.customer(t, "ada@example.com", "cus_ada")
	p.upgrade(t, object{"plan": "starter"})
	row := a.rows(t)[0]
	a.set[stripe.Subscription](t, row.ID, db.Patch{"status": "active", "note": "a", "margin": 5})
	sub := p.Get(t, "/subscription/list").Want(t, http.StatusOK).Decode[[]object](t)[0]
	if _, leaked := sub["margin"]; leaked || sub["note"] != "a" || sub["plan"] != "starter" {
		t.Errorf("the client gets %v", sub)
	}
	table := a.Schema().Table("subscription")
	if table.Name != "plan_subscription" || table.Column("plan").Physical() != "plan_name" || a.Schema().Table("user").Column("stripeCustomerId").Physical() != "stripe_customer" {
		t.Error("the names are not applied")
	}
}

func TestActive(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	if _, err := a.billing.Active(t.Context(), "nobody"); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("Active returns %v", err)
	}
	a.row(t, "team", "starter", stripe.PastDue, "cus", "sub_1")
	row := a.row(t, "team", "starter", stripe.Trialing, "cus", "sub_2")
	if got, err := a.billing.Active(t.Context(), "team"); err != nil || got.ID != row.ID {
		t.Errorf("Active returns %+v, %v", got, err)
	}
	if p, ok := a.Auth.Plugin[*stripe.Plugin](); !ok || p != a.billing || p.Client().Key != "sk_test" {
		t.Error("Lookup does not find the plugin")
	}
}

func TestBillingPortal(t *testing.T) {
	t.Parallel()
	subs := subscriptions(starter)
	subs.AuthorizeReference = decide(true)
	a := start(t, stripe.Config{Subscriptions: subs, Organizations: stripe.Organizations{Enabled: true}})
	p, poor := a.customer(t, "ada@example.com", "cus_ada"), a.person(t, "bob@example.com")
	id := a.organization(t, p, "acme", "")
	a.row(t, "workspace", "starter", stripe.Active, "cus_workspace", "sub_1")
	a.row(t, id, "starter", stripe.Active, "cus_of_subscription", "sub_2")
	for _, test := range []struct {
		name string
		by   *person
		in   object
		want string
	}{
		{"own", p, object{"returnUrl": "/dashboard"}, "customer=cus_ada&return_url=http%3A%2F%2Flocalhost%3A3000%2Fdashboard"},
		{"defaults", p, object{}, "customer=cus_ada&return_url=http%3A%2F%2Flocalhost%3A3000%2F"},
		{"locale", p, object{"locale": "de"}, "customer=cus_ada&locale=de&return_url=http%3A%2F%2Flocalhost%3A3000%2F"},
		{"another reference", poor, object{"referenceId": "workspace"}, "customer=cus_workspace&return_url=http%3A%2F%2Flocalhost%3A3000%2F"},
		{"organization", p, object{"customerType": "organization", "referenceId": id}, "customer=cus_of_subscription&return_url=http%3A%2F%2Flocalhost%3A3000%2F"},
	} {
		a.stripe.reset()
		if got := test.by.Post(t, "/subscription/billing-portal", test.in).Want(t, http.StatusOK).Decode[object](t); got["url"] != "https://billing.stripe.com/p/session" || got["redirect"] != true {
			t.Errorf("%s: the answer is %v", test.name, got)
		}
		if form := a.stripe.call(t, "POST", "billing_portal/sessions"); form.Encode() != test.want {
			t.Errorf("%s: the page is created with %s", test.name, form.Encode())
		}
	}
	poor.Post(t, "/subscription/billing-portal", object{}).WantError(t, http.StatusNotFound, stripe.ErrCustomerNotFound)
	poor.Post(t, "/subscription/billing-portal", object{"customerType": "organization", "referenceId": "x"}).WantError(t, http.StatusNotFound, stripe.ErrCustomerNotFound)
	p.Post(t, "/subscription/billing-portal", object{"locale": 5}).Want(t, http.StatusBadRequest)
	p.Post(t, "/subscription/billing-portal", object{"returnUrl": "https://evil.example"}).WantError(t, http.StatusForbidden, betterauth.ErrInvalidCallbackURL)
	a.stripe.answerWith(func(request) any { return refuse{400, "", "No configuration provided"} })
	p.Post(t, "/subscription/billing-portal", object{}).WantError(t, http.StatusInternalServerError, stripe.ErrPortalNotCreated)
}

func TestSuccess(t *testing.T) {
	t.Parallel()
	trial := object{"status": "trialing", "trial_start": 1_700_000_000, "trial_end": 1_701_000_000}
	for name, test := range map[string]struct {
		session, sub object // changes
		status       stripe.Status
		want         stripe.Status
	}{
		"paid":                 {object{}, object{}, stripe.Incomplete, stripe.Active},
		"trial":                {object{"payment_status": "no_payment_required"}, trial, stripe.Incomplete, stripe.Trialing},
		"unpaid":               {object{"payment_status": "unpaid"}, object{}, stripe.Incomplete, stripe.Incomplete},
		"open":                 {object{"payment_status": "unpaid", "subscription": nil}, object{}, stripe.Incomplete, stripe.Incomplete},
		"expanded":             {object{"subscription": object{"id": "sub_new", "object": "subscription"}}, object{}, stripe.Incomplete, stripe.Active},
		"foreign page":         {object{"metadata": object{}}, object{}, stripe.Incomplete, stripe.Incomplete},
		"unknown subscription": {object{"metadata": object{"subscriptionId": "x"}}, object{}, stripe.Incomplete, stripe.Incomplete},
		"missing at Stripe":    {object{"subscription": "sub_gone"}, object{}, stripe.Incomplete, stripe.Incomplete},
		"unknown price":        {object{}, object{"items": object{"data": []object{item("si", "price_other", 1)}}}, stripe.Incomplete, stripe.Incomplete},
		"no items":             {object{}, object{"items": object{"data": []object{}}}, stripe.Incomplete, stripe.Incomplete},
		"already known":        {object{}, object{"status": "past_due"}, stripe.Active, stripe.Active},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
			p := a.customer(t, "ada@example.com", "cus_ada")
			// The customer has another subscription, which this one must not be taken for.
			a.stripe.add(subscription("sub_other", "cus_ada", item("si_other", "price_starter", 7)))
			row := a.row(t, p.ID, "starter", test.status, "cus_ada", "")
			sub := a.stripe.add(with(subscription("sub_new", "cus_ada", item("si", "price_starter", 2)), test.sub))
			a.stripe.sessions["cs_1"] = with(object{"id": "cs_1", "payment_status": "paid", "subscription": "sub_new", "metadata": object{"subscriptionId": row.ID}}, test.session)
			res := p.Get(t, "/subscription/success?callbackURL=%2Fdashboard%3Fsession%3D%7BCHECKOUT_SESSION_ID%7D&checkoutSessionId=cs_1").Want(t, http.StatusFound)
			if res.Location() != "http://localhost:3000/dashboard?session=cs_1" {
				t.Errorf("the browser is sent to %s", res.Location())
			}
			got := a.stored(t, row.ID)
			if got.Status != test.want {
				t.Fatalf("the subscription is %s, want %s", got.Status, test.want)
			}
			if test.status == test.want {
				return
			}
			first := sub["items"].(object)["data"].([]object)[0]
			wantTime(t, "periodStart", got.PeriodStart, at(first["current_period_start"].(int64)))
			wantTime(t, "periodEnd", got.PeriodEnd, at(first["current_period_end"].(int64)))
			if *got.StripeSubscriptionID != "sub_new" || *got.Seats != 2 || *got.BillingInterval != "month" || got.Plan != "starter" {
				t.Errorf("the subscription is %+v", got)
			}
			if name == "trial" {
				wantTime(t, "trialStart", got.TrialStart, at(1_700_000_000))
				wantTime(t, "trialEnd", got.TrialEnd, at(1_701_000_000))
			}
		})
	}
}

func TestSuccessRedirects(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	p, nobody := &person{Client: a.customer(t, "ada@example.com", "cus_ada").Client}, &person{Client: a.Client()}
	for _, test := range []struct {
		name     string
		by       *person
		query    url.Values
		status   int
		location string
	}{
		{"nothing", p, nil, 302, "http://localhost:3000/"},
		{"no page", p, url.Values{"callbackURL": {"/dashboard"}}, 302, "http://localhost:3000/dashboard"},
		{"signed out", nobody, url.Values{"callbackURL": {"/x?s={CHECKOUT_SESSION_ID}"}, "checkoutSessionId": {"cs_1"}}, 302, "http://localhost:3000/x?s={CHECKOUT_SESSION_ID}"},
		{"unknown page", p, url.Values{"callbackURL": {"http://localhost:3000/billing?session_id={CHECKOUT_SESSION_ID}"}, "checkoutSessionId": {"cs_test_a1B2c3"}}, 302, "http://localhost:3000/billing?session_id=cs_test_a1B2c3"},
		{"odd id", p, url.Values{"callbackURL": {"/x"}, "checkoutSessionId": {".."}}, 302, "http://localhost:3000/x"},
		{"foreign target", p, url.Values{"callbackURL": {"https://evil.example"}}, 403, ""},
		{"id that changes the origin", p, url.Values{"callbackURL": {"http://{CHECKOUT_SESSION_ID}@localhost:3000/"}, "checkoutSessionId": {"evil.example/"}}, 403, ""},
		{"two targets", p, url.Values{"callbackURL": {"/dashboard", "duplicate"}, "checkoutSessionId": {"cs_1"}}, 400, ""},
		{"two ids", p, url.Values{"callbackURL": {"/dashboard"}, "checkoutSessionId": {"cs_1", "duplicate"}}, 400, ""},
	} {
		a.stripe.reset()
		if res := test.by.Get(t, "/subscription/success?"+test.query.Encode()).Want(t, test.status); res.Location() != test.location {
			t.Errorf("%s: the browser is sent to %q, want %q", test.name, res.Location(), test.location)
		}
		if asked := len(a.stripe.calls("GET", "checkout/sessions/"+test.query.Get("checkoutSessionId"))); (asked > 0) != (test.name == "unknown page") {
			t.Errorf("%s: Stripe was asked %d times", test.name, asked)
		}
	}
}

// The webhook is often faster than the browser. What it has stored is newer.
func TestSuccessAfterWebhook(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	p := a.customer(t, "ada@example.com", "cus_ada")
	row := a.row(t, p.ID, "starter", stripe.Incomplete, "cus_ada", "")
	a.stripe.add(subscription("sub_new", "cus_ada", item("si", "price_starter", 1)))
	a.stripe.sessions["cs_1"] = object{"id": "cs_1", "payment_status": "paid", "subscription": "sub_new", "metadata": object{"subscriptionId": row.ID}}
	a.stripe.answerWith(func(r request) any {
		if r.is("GET", "subscriptions/sub_new") {
			a.set[stripe.Subscription](t, row.ID, db.Patch{"status": "canceled", "stripeSubscriptionId": "sub_new", "endedAt": time.Now()})
		}
		return nil
	})
	p.Get(t, "/subscription/success?checkoutSessionId=cs_1").Want(t, http.StatusFound)
	if got := a.stored(t, row.ID).Status; got != stripe.Canceled {
		t.Errorf("the subscription is %s again", got)
	}
}
