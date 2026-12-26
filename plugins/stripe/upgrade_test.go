package stripe_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

func TestCheckout(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	p := a.customer(t, "ada@example.com", "cus_ada")
	got := p.upgrade(t, object{
		"plan": "Starter", "successUrl": "/success?a=1", "cancelUrl": "/pricing", "locale": "ko", "seats": 3,
		"metadata": object{"customField": "customValue", "count": 5, "deep": object{"on": true}, "userId": "forged", "constructor": "x", "__proto__": object{"polluted": "yes"}},
	})
	if got["url"] != "https://checkout.stripe.com/c/pay" || got["redirect"] != true || got["id"] == nil || got["object"] != "checkout.session" {
		t.Errorf("the answer is %v", got)
	}
	rows := a.rows(t, db.Eq("referenceId", p.ID))
	if len(rows) != 1 {
		t.Fatalf("%d subscriptions are stored", len(rows))
	}
	row := rows[0]
	if row.Plan != "starter" || row.Status != stripe.Incomplete || *row.StripeCustomerID != "cus_ada" || row.StripeSubscriptionID != nil ||
		*row.Seats != 3 || row.PeriodStart != nil || row.TrialStart != nil || row.TrialEnd != nil || row.CancelAtPeriodEnd {
		t.Errorf("the subscription is stored as %+v", row)
	}
	form := a.stripe.call(t, "POST", "checkout/sessions")
	want := url.Values{
		"mode": {"subscription"}, "customer": {"cus_ada"}, "customer_update[name]": {"auto"}, "customer_update[address]": {"auto"}, "locale": {"ko"},
		"success_url":             {"http://localhost:3000/api/auth/subscription/success?callbackURL=%2Fsuccess%3Fa%3D1&checkoutSessionId={CHECKOUT_SESSION_ID}"},
		"cancel_url":              {"http://localhost:3000/pricing"},
		"line_items[0][price]":    {"price_starter"},
		"line_items[0][quantity]": {"3"},
		"client_reference_id":     {p.ID},
	}
	for _, prefix := range []string{"metadata", "subscription_data[metadata]"} {
		for name, v := range map[string]string{"userId": p.ID, "subscriptionId": row.ID, "referenceId": p.ID, "customField": "customValue", "count": "5"} {
			want.Set(prefix+"["+name+"]", v)
		}
		want.Set(prefix+"[deep][on]", "true")
	}
	if form.Encode() != want.Encode() {
		t.Errorf("the page is created with\n%s, want\n%s", form.Encode(), want.Encode())
	}

	// Another attempt goes on with the same subscription.
	p.upgrade(t, object{"plan": "starter", "disableRedirect": true})
	if rows := a.rows(t); len(rows) != 1 || rows[0].ID != row.ID || *rows[0].Seats != 1 {
		t.Errorf("after another attempt there are %+v", rows)
	}
}

func TestCheckoutResult(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	p := a.customer(t, "ada@example.com", "cus_ada")
	res, err := a.billing.API.UpgradeSubscription.Call(t.Context(), stripe.UpgradeSubscriptionInput{Plan: "starter", DisableRedirect: true}, betterauth.WithHeader(p.Header()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Checkout == nil || res.Checkout.ID == "" || res.URL != res.Checkout.URL || res.Redirect {
		t.Errorf("the result is %+v", res)
	}
	wantForm(t, a.stripe.call(t, "POST", "checkout/sessions"), map[string]string{"cancel_url": "http://localhost:3000/", "locale": ""})
}

func TestUpgradeRefuses(t *testing.T) {
	t.Parallel()
	subs := subscriptions(starter, stripe.Plan{Name: "free"})
	subs.RequireEmailVerification = true
	a := start(t, stripe.Config{Subscriptions: subs})
	p := a.customer(t, "ada@example.com", "cus_ada")
	p.Post(t, "/subscription/upgrade", object{"plan": "starter"}).WantError(t, http.StatusBadRequest, stripe.ErrEmailVerificationRequired)
	a.set[betterauth.User](t, p.ID, db.Patch{"emailVerified": true})
	p.Post(t, "/subscription/upgrade", object{"plan": "unknown"}).WantError(t, http.StatusBadRequest, stripe.ErrPlanNotFound)
	p.Post(t, "/subscription/upgrade", object{"plan": "starter", "subscriptionId": "sub_unknown"}).WantError(t, http.StatusBadRequest, stripe.ErrSubscriptionNotFound)
	if res := p.Post(t, "/subscription/upgrade", object{"plan": "free"}).Want(t, http.StatusBadRequest); res.Message() != "Price ID not found for the selected plan" {
		t.Errorf("a plan without a price is refused with %s", res.Body)
	}
	for _, name := range []string{"successUrl", "cancelUrl", "returnUrl"} {
		p.Post(t, "/subscription/upgrade", object{"plan": "starter", name: "https://external.example.com/return"}).
			WantError(t, http.StatusForbidden, betterauth.ErrInvalidCallbackURL)
	}
	a.stripe.silent(t)

	a.stripe.answerWith(func(r request) any {
		if r.is("POST", "checkout/sessions") {
			return refuse{400, "parameter_invalid", "Invalid locale"}
		}
		return nil
	})
	if res := p.Post(t, "/subscription/upgrade", object{"plan": "starter"}).Want(t, http.StatusBadRequest); string(res.Body) != `{"code":"parameter_invalid","message":"Invalid locale"}` {
		t.Errorf("Stripe's refusal is passed on as %s", res.Body)
	}
}

func TestPrices(t *testing.T) {
	t.Parallel()
	plan := stripe.Plan{Name: "pro", PriceID: "price_id", LookupKey: "monthly", AnnualPriceID: "price_annual", AnnualLookupKey: "yearly"}
	for name, test := range map[string]struct {
		plan   stripe.Plan
		annual bool
		found  bool
		want   string // "price quantity"
	}{
		"lookup key":        {plan, false, true, "price=price_monthly quantity=1"},
		"annual lookup key": {plan, true, true, "price=price_yearly quantity=1"},
		"unknown key":       {plan, false, false, "price=price_id quantity=1"},
		"annual":            {stripe.Plan{Name: "pro", PriceID: "price_id", AnnualPriceID: "price_annual"}, true, true, "price=price_annual quantity=1"},
		"metered":           {stripe.Plan{Name: "pro", PriceID: "price_metered"}, false, true, "price=price_metered"},
		"unavailable":       {stripe.Plan{Name: "pro", PriceID: "price_gone"}, false, false, "price=price_gone quantity=1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, stripe.Config{Subscriptions: subscriptions(test.plan)})
			p := a.customer(t, "ada@example.com", "cus_ada")
			if !test.found {
				a.stripe.answerWith(func(r request) any {
					switch {
					case r.is("GET", "prices"):
						return object{"data": []object{}}
					case strings.HasPrefix(r.Path, "/v1/prices/") && name == "unavailable":
						return missing("price", "x")
					}
					return nil
				})
			}
			p.upgrade(t, object{"plan": "pro", "annual": test.annual})
			equal(t, "items", rows(a.stripe.call(t, "POST", "checkout/sessions"), "line_items"), test.want)
			if key := test.plan.LookupKey; key != "" && !test.annual {
				wantForm(t, a.stripe.call(t, "GET", "prices"), map[string]string{"lookup_keys[0]": key, "active": "true", "limit": "1"})
			}
		})
	}
}

func TestDynamicPlans(t *testing.T) {
	t.Parallel()
	subs := stripe.Subscriptions{Enabled: true, PlansFunc: func(context.Context) ([]stripe.Plan, error) { return []stripe.Plan{premium}, nil }}
	a := start(t, stripe.Config{Subscriptions: subs})
	p := a.customer(t, "ada@example.com", "cus_ada")
	p.upgrade(t, object{"plan": "PREMIUM"})
	p.Post(t, "/subscription/upgrade", object{"plan": "starter"}).WantError(t, http.StatusBadRequest, stripe.ErrPlanNotFound)
	if plan, err := a.billing.Plan(t.Context(), "Premium"); err != nil || plan.PriceID != premium.PriceID {
		t.Errorf("Plan returns %+v, %v", plan, err)
	}
}

func TestCheckoutParams(t *testing.T) {
	t.Parallel()
	var got stripe.Checkout
	custom := stripe.CheckoutParams{}
	subs := subscriptions(stripe.Plan{Name: "starter", PriceID: "price_starter", Trial: stripe.Trial{Days: 14}})
	subs.CheckoutParams = func(_ context.Context, c stripe.Checkout) (stripe.CheckoutParams, error) {
		got = c
		return custom, nil
	}
	a := start(t, stripe.Config{Subscriptions: subs})
	p := a.customer(t, "ada@example.com", "cus_ada")
	own := map[string]string{
		"mode": "subscription", "customer": "cus_ada", "customer_email": "", "client_reference_id": p.ID, "cancel_url": "http://localhost:3000/",
		"success_url":          "http://localhost:3000/api/auth/subscription/success?callbackURL=%2F&checkoutSessionId={CHECKOUT_SESSION_ID}",
		"line_items[0][price]": "price_starter", "line_items[1][price]": "", "metadata[userId]": p.ID, "subscription_data[metadata][userId]": p.ID,
	}
	for _, test := range []struct {
		name   string
		params stripeapi.Params
		locale string
		want   map[string]string
	}{
		{"none", nil, "", map[string]string{"customer_update[name]": "auto", "subscription_data[trial_period_days]": "14"}},
		{"flow", stripeapi.Params{
			"success_url": "https://attacker.example/success", "cancel_url": "https://attacker.example/cancel", "mode": "payment",
			"client_reference_id": "x", "customer": "cus_attacker", "customer_email": "attacker@example.com",
			"line_items": []stripeapi.Params{{"price": "price_attacker", "quantity": 99}, {"price": "price_other"}},
		}, "", nil},
		{"appearance", stripeapi.Params{
			"allow_promotion_codes": true, "payment_method_collection": "if_required", "tax_id_collection": stripeapi.Params{"enabled": true},
			"custom_text": map[string]any{"submit": map[string]any{"message": "Welcome aboard"}},
		}, "", map[string]string{
			"allow_promotion_codes": "true", "payment_method_collection": "if_required", "tax_id_collection[enabled]": "true",
			"custom_text[submit][message]": "Welcome aboard", "customer_update[name]": "auto", "customer_update[address]": "auto",
		}},
		{"customer update", stripeapi.Params{"customer_update": stripeapi.Params{"name": "never"}}, "", map[string]string{"customer_update[name]": "never", "customer_update[address]": ""}},
		{"locale of the client", stripeapi.Params{"locale": "ko"}, "en", map[string]string{"locale": "en"}},
		{"locale", stripeapi.Params{"locale": "ko"}, "", map[string]string{"locale": "ko"}},
		{"subscription data", stripeapi.Params{
			"subscription_data": stripeapi.Params{
				"trial_settings": stripeapi.Params{"end_behavior": stripeapi.Params{"missing_payment_method": "cancel"}},
				"metadata":       map[string]string{"plan": "a", "userId": "forged"},
			},
			"metadata": stripeapi.Params{"page": "b", "subscriptionId": "forged", "source": "function"},
		}, "", map[string]string{
			"subscription_data[trial_period_days]": "14", "subscription_data[trial_settings][end_behavior][missing_payment_method]": "cancel",
			"subscription_data[metadata][plan]": "a", "subscription_data[metadata][source]": "client", "metadata[page]": "b", "metadata[source]": "function",
		}},
		{"trial days", stripeapi.Params{"subscription_data": stripeapi.Params{"trial_period_days": 3}}, "", map[string]string{"subscription_data[trial_period_days]": "3"}},
	} { // one after the other: they share the function
		custom.Params = test.params
		a.stripe.reset()
		in := object{"plan": "starter", "metadata": object{"source": "client"}}
		if test.locale != "" {
			in["locale"] = test.locale
		}
		p.upgrade(t, in)
		form := a.stripe.call(t, "POST", "checkout/sessions")
		wantForm(t, form, own)
		wantForm(t, form, test.want)
		if row := a.rows(t)[0]; form.Get("metadata[subscriptionId]") != row.ID || form.Get("subscription_data[metadata][subscriptionId]") != row.ID {
			t.Errorf("%s: the metadata does not name the subscription", test.name)
		}
		if t.Failed() {
			t.Fatalf("with the params %q", test.name)
		}
	}
	if got.User.ID != p.ID || got.Session.UserID != p.ID || got.Plan.Name != "starter" || got.Subscription.ReferenceID != p.ID {
		t.Errorf("the function got %+v", got)
	}

	custom.Options = stripeapi.Options{IdempotencyKey: "once"}
	a.stripe.reset()
	p.upgrade(t, object{"plan": "starter"})
	if key := a.stripe.calls("POST", "checkout/sessions")[0].Header.Get("Idempotency-Key"); key != "once" {
		t.Errorf("the idempotency key is %q", key)
	}
	custom = stripe.CheckoutParams{}
	p.upgrade(t, object{"plan": "starter"})
}

func TestTrialOnce(t *testing.T) {
	t.Parallel()
	past := func(s *stripe.Subscription) { s.TrialStart, s.TrialEnd = at(1_700_000_000), at(1_701_000_000) }
	for name, test := range map[string]struct {
		before func(a *app, p *person)
		in     object
		trial  string
	}{
		"first": {func(a *app, p *person) {}, object{}, "14"},
		"after one without a trial": {func(a *app, p *person) {
			a.row(t, p.ID, "starter", stripe.Canceled, "cus_ada", "sub_1")
		}, object{}, "14"},
		"after a trial of the plan":   {func(a *app, p *person) { a.row(t, p.ID, "starter", stripe.Canceled, "cus_ada", "sub_1", past) }, object{}, ""},
		"after a trial of another":    {func(a *app, p *person) { a.row(t, p.ID, "premium", stripe.Canceled, "cus_ada", "sub_1", past) }, object{}, ""},
		"after a trial at a customer": {func(a *app, p *person) { a.row(t, p.ID, "premium", stripe.Canceled, "cus_old", "sub_1", past) }, object{}, ""},
		"trial of somebody else":      {func(a *app, p *person) { a.row(t, "bob", "starter", stripe.Canceled, "cus_bob", "sub_1", past) }, object{}, "14"},
		"while going on with another": {func(a *app, p *person) {
			a.row(t, p.ID, "premium", stripe.Canceled, "cus_ada", "sub_1", past)
			a.row(t, p.ID, "starter", stripe.Incomplete, "cus_ada", "sub_2")
		}, object{"subscriptionId": "sub_2"}, ""},
		"beyond the limit of a query": {func(a *app, p *person) {
			for _, id := range []string{"sub_1", "sub_2", "sub_3"} {
				a.row(t, p.ID, "starter", stripe.Canceled, "cus_ada", id)
			}
			a.row(t, p.ID, "starter", stripe.Canceled, "cus_ada", "sub_4", past)
		}, object{}, ""},
		"after the end of a trial that was reported late": {func(a *app, p *person) {
			a.row(t, p.ID, "starter", stripe.Canceled, "cus_ada", "sub_1")
			a.accept(t, event("customer.subscription.deleted", with(subscription("sub_1", "cus_ada", item("si", "price_starter", 1)), object{"status": "canceled", "trial_start": 1_700_000_000, "trial_end": 1_701_000_000})))
		}, object{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			trial := stripe.Trial{Days: 14}
			a := start(t, stripe.Config{Subscriptions: subscriptions(
				stripe.Plan{Name: "starter", PriceID: "price_starter", Trial: trial}, stripe.Plan{Name: "premium", PriceID: "price_premium", Trial: trial},
			)}, func(c *betterauth.Config) { c.Advanced.DefaultFindLimit = 2 })
			p := a.customer(t, "ada@example.com", "cus_ada")
			test.before(a, p)
			a.stripe.reset()
			p.upgrade(t, with(test.in, object{"plan": "starter"}))
			wantForm(t, a.stripe.call(t, "POST", "checkout/sessions"), map[string]string{"subscription_data[trial_period_days]": test.trial})
		})
	}
}

// subscribed is a user with an active subscription.
func subscribed(t testing.TB, a *app, plan string, items ...object) (*person, *stripe.Subscription) {
	t.Helper()
	p := a.customer(t, "ada@example.com", "cus_ada")
	a.stripe.add(subscription("sub_ada", "cus_ada", items...))
	row := a.row(t, p.ID, plan, stripe.Active, "cus_ada", "sub_ada", func(s *stripe.Subscription) {
		s.Seats, s.PeriodEnd = ptr(int64(1)), ptr(time.Now().Add(time.Hour).UTC().Truncate(time.Millisecond))
	})
	return p, row
}

func TestChangePlan(t *testing.T) {
	t.Parallel()
	annual := stripe.Plan{Name: "starter", PriceID: "price_starter", AnnualPriceID: "price_starter_annual"}
	metered := stripe.Plan{Name: "usage", PriceID: "price_metered"}
	for name, test := range map[string]struct {
		change func(*stripe.Subscription)
		in     object
		items  string // of the confirmation page, or an error
		err    *betterauth.Error
	}{
		"another plan":           {nil, object{"plan": "premium"}, "id=si price=price_premium quantity=1", nil},
		"by id":                  {nil, object{"plan": "premium", "subscriptionId": "sub_ada"}, "id=si price=price_premium quantity=1", nil},
		"more seats":             {nil, object{"plan": "starter", "seats": 5}, "id=si price=price_starter quantity=5", nil},
		"by the year":            {nil, object{"plan": "starter", "seats": 1, "annual": true, "subscriptionId": "sub_ada"}, "id=si price=price_starter_annual quantity=1", nil},
		"to a price by usage":    {nil, object{"plan": "usage"}, "id=si price=price_metered", nil},
		"the same":               {nil, object{"plan": "starter"}, "", stripe.ErrAlreadySubscribed},
		"the same with seats":    {func(s *stripe.Subscription) { s.Seats = ptr(int64(3)) }, object{"plan": "starter", "seats": 3}, "", stripe.ErrAlreadySubscribed},
		"the same after the end": {func(s *stripe.Subscription) { s.PeriodEnd = at(1_700_000_000) }, object{"plan": "starter"}, "id=si price=price_starter quantity=1", nil},
		"the same in a trial":    {func(s *stripe.Subscription) { s.Status = stripe.Trialing }, object{"plan": "starter"}, "id=si price=price_starter quantity=1", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, stripe.Config{Subscriptions: subscriptions(annual, premium, metered)}, func(c *betterauth.Config) { c.Advanced.DefaultFindLimit = 2 })
			p := a.customer(t, "ada@example.com", "cus_ada")
			// Ended ones must not hide the current one.
			for _, id := range []string{"sub_1", "sub_2", "sub_3"} {
				a.stripe.add(with(subscription(id, "cus_ada", item("old_"+id, "price_starter", 1)), object{"status": "canceled"}))
				a.row(t, p.ID, "starter", stripe.Canceled, "cus_ada", id)
			}
			a.stripe.add(subscription("sub_ada", "cus_ada", item("si", "price_starter", 1)))
			row := a.row(t, p.ID, "starter", stripe.Active, "cus_ada", "sub_ada", func(s *stripe.Subscription) {
				s.Seats, s.PeriodEnd = ptr(int64(1)), ptr(time.Now().Add(time.Hour))
				if test.change != nil {
					test.change(s)
				}
			})
			res := p.Post(t, "/subscription/upgrade", with(test.in, object{"returnUrl": "/billing"}))
			if test.err != nil {
				res.WantError(t, http.StatusBadRequest, test.err)
				a.stripe.silent(t)
				return
			}
			if got := string(res.Want(t, http.StatusOK).Body); got != `{"url":"https://billing.stripe.com/p/session","redirect":true}` {
				t.Errorf("the answer is %s", got)
			}
			form := a.stripe.call(t, "POST", "billing_portal/sessions")
			wantForm(t, form, map[string]string{
				"customer": "cus_ada", "return_url": "http://localhost:3000/billing", "flow_data[type]": "subscription_update_confirm",
				"flow_data[after_completion][type]":                       "redirect",
				"flow_data[after_completion][redirect][return_url]":       "http://localhost:3000/billing",
				"flow_data[subscription_update_confirm][subscription]":    "sub_ada",
				"flow_data[subscription_update_confirm][items][1][price]": "",
			})
			equal(t, "items", rows(form, "flow_data[subscription_update_confirm][items]"), test.items)
			if len(a.stripe.calls("POST", "checkout/sessions")) != 0 {
				t.Error("a payment page for a second subscription was created")
			}
			if n := len(a.rows(t, db.NoLimit())); n != 4 || a.stored(t, row.ID).Plan != "starter" {
				t.Errorf("%d subscriptions, and the plan has changed before the customer has confirmed: %t", n, a.stored(t, row.ID).Plan != "starter")
			}
		})
	}
}

// A subscription for something else is none of the user's own.
func TestUpgradeOtherReference(t *testing.T) {
	t.Parallel()
	subs := subscriptions(starter)
	subs.AuthorizeReference = decide(true)
	a := start(t, stripe.Config{Subscriptions: subs})
	p, own := subscribed(t, a, "starter", item("si", "price_starter", 1))
	p.upgrade(t, object{"plan": "starter", "referenceId": "workspace"})
	if len(a.stripe.calls("POST", "billing_portal/sessions")) != 0 {
		t.Error("the user's own subscription would have been changed")
	}
	rows := a.rows(t, db.Eq("referenceId", "workspace"))
	if len(rows) != 1 || rows[0].Status != stripe.Incomplete || a.stored(t, own.ID).Status != stripe.Active {
		t.Errorf("the workspace has %+v", rows)
	}
}

// The local copy may not know its id at Stripe yet.
func TestUpgradeLinksCopy(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter, premium)})
	p := a.customer(t, "ada@example.com", "cus_ada")
	row := a.row(t, p.ID, "starter", stripe.Active, "cus_ada", "")
	p.upgrade(t, object{"plan": "premium"}) // nothing at Stripe belongs to it
	wantForm(t, a.stripe.call(t, "POST", "checkout/sessions"), map[string]string{"metadata[subscriptionId]": row.ID})
}

func TestLineItems(t *testing.T) {
	t.Parallel()
	plan := func(name string, prices ...string) stripe.Plan {
		p := stripe.Plan{Name: name, PriceID: "price_" + name}
		for _, price := range prices {
			p.LineItems = append(p.LineItems, stripe.LineItem{Price: price})
		}
		return p
	}
	extra := func(id, price string) object { return item(id, price, -1) }
	for name, test := range map[string]struct {
		from, to stripe.Plan
		items    []object
		now      []string // items of the immediate change
		later    []string // items of the phase after this period
	}{
		"swap": {plan("starter", "events_1", "security_1"), plan("pro", "events_2", "security_2"),
			[]object{item("si", "price_starter", 1), extra("si_1", "events_1"), extra("si_2", "security_1")},
			[]string{"id=si price=price_pro quantity=1", "id=si_1 deleted=true", "id=si_2 deleted=true", "price=events_2", "price=security_2"},
			[]string{"price=price_pro quantity=1", "price=events_2", "price=security_2"}},
		"add": {plan("basic", "events_1"), plan("premium", "events_2", "security_2"),
			[]object{item("si", "price_basic", 1), extra("si_1", "events_1")},
			[]string{"id=si price=price_premium quantity=1", "id=si_1 deleted=true", "price=events_2", "price=security_2"},
			[]string{"price=price_premium quantity=1", "price=events_2", "price=security_2"}},
		"remove": {plan("premium", "events_2", "security_2"), plan("basic", "events_1"),
			[]object{item("si", "price_premium", 1), extra("si_1", "events_2"), extra("si_2", "security_2")},
			[]string{"id=si price=price_basic quantity=1", "id=si_1 deleted=true", "id=si_2 deleted=true", "price=events_1"},
			[]string{"price=price_basic quantity=1", "price=events_1"}},
		"already there": {plan("basic", "events_1"), plan("premium", "events_2", "security_2"),
			[]object{item("si", "price_basic", 1), extra("si_1", "events_1"), extra("si_stale", "security_2")},
			[]string{"id=si price=price_premium quantity=1", "id=si_1 deleted=true", "price=events_2"},
			[]string{"price=price_premium quantity=1", "price=security_2", "price=events_2"}},
		"twice": {plan("basic", "seat", "seat"), plan("premium", "seat", "seat", "seat"),
			[]object{item("si", "price_basic", 1), item("si_1", "seat", 2)},
			[]string{"id=si price=price_premium quantity=1"},
			[]string{"price=price_premium quantity=1", "price=seat quantity=2"}},
		"to a price by usage": {plan("basic", "events_1"), plan("metered"),
			[]object{item("si", "price_basic", 1), extra("si_1", "events_1")},
			[]string{"id=si price=price_metered", "id=si_1 deleted=true"},
			[]string{"price=price_metered"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, atPeriodEnd := range []bool{false, true} {
				a := start(t, stripe.Config{Subscriptions: subscriptions(test.from, test.to)})
				var items []object
				for _, o := range test.items {
					items = append(items, with(o, nil))
				}
				p, row := subscribed(t, a, test.from.Name, items...)
				got := p.upgrade(t, object{"plan": test.to.Name, "scheduleAtPeriodEnd": atPeriodEnd, "returnUrl": "/billing"})
				if got["url"] != "http://localhost:3000/billing" || len(a.stripe.calls("POST", "billing_portal/sessions")) != 0 {
					t.Errorf("the customer is sent to %v", got["url"])
				}
				stored := a.stored(t, row.ID)
				if atPeriodEnd {
					schedule := a.stripe.calls("POST", "subscription_schedules")
					if len(schedule) != 1 || stored.StripeScheduleID == nil || stored.Plan != test.from.Name {
						t.Fatalf("the subscription is %+v", stored)
					}
					equal(t, "later", rows(a.stripe.call(t, "POST", "subscription_schedules/"+*stored.StripeScheduleID), "phases[1][items]"), test.later...)
					continue
				}
				form := a.stripe.call(t, "POST", "subscriptions/sub_ada")
				equal(t, "now", rows(form, "items"), test.now...)
				wantForm(t, form, map[string]string{"proration_behavior": "create_prorations"})
				if stored.Plan != test.to.Name || stored.StripeScheduleID != nil {
					t.Errorf("the subscription is %+v", stored)
				}
			}
		})
	}
}

func TestLineItemsOnPaymentPage(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(stripe.Plan{Name: "pro", PriceID: "price_pro", LineItems: []stripe.LineItem{
		{Price: "price_events"}, {Price: "price_addon", Quantity: 2, Params: stripeapi.Params{"adjustable_quantity": stripeapi.Params{"enabled": true}}},
	}})})
	a.customer(t, "ada@example.com", "cus_ada").upgrade(t, object{"plan": "pro"})
	form := a.stripe.call(t, "POST", "checkout/sessions")
	equal(t, "items", rows(form, "line_items"), "price=price_pro quantity=1", "price=price_events", "price=price_addon quantity=2")
	wantForm(t, form, map[string]string{"line_items[2][adjustable_quantity][enabled]": "true"})
}

func TestSchedule(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter, premium)})
	p, row := subscribed(t, a, "premium", item("si", "price_premium", 1))
	got := p.upgrade(t, object{"plan": "starter", "scheduleAtPeriodEnd": true})
	if got["url"] != "http://localhost:3000/" || got["redirect"] != true {
		t.Errorf("the answer is %v", got)
	}
	wantForm(t, a.stripe.call(t, "POST", "subscription_schedules"), map[string]string{"from_subscription": "sub_ada"})
	stored := a.stored(t, row.ID)
	if stored.Plan != "premium" || stored.StripeScheduleID == nil {
		t.Fatalf("the subscription is %+v", stored)
	}
	first := *stored.StripeScheduleID
	form := a.stripe.call(t, "POST", "subscription_schedules/"+first)
	wantForm(t, form, map[string]string{
		"metadata[source]": "@better-auth/stripe", "end_behavior": "release",
		"phases[0][start_date]": "1700000000", "phases[0][end_date]": "1702000000", "phases[0][proration_behavior]": "",
		"phases[1][start_date]": "1702000000", "phases[1][end_date]": "", "phases[1][proration_behavior]": "none",
	})
	equal(t, "this period", rows(form, "phases[0][items]"), "price=price_premium quantity=1")
	equal(t, "the next one", rows(form, "phases[1][items]"), "price=price_starter quantity=1")
	for _, path := range []string{"billing_portal/sessions", "checkout/sessions", "subscriptions/sub_ada"} {
		if len(a.stripe.calls("POST", path)) != 0 {
			t.Errorf("there is a request to %s", path)
		}
	}

	// Another change replaces the one that has not happened yet.
	a.stripe.reset()
	p.upgrade(t, object{"plan": "starter", "seats": 2, "scheduleAtPeriodEnd": true})
	a.stripe.call(t, "POST", "subscription_schedules/"+first+"/release")
	second := *a.stored(t, row.ID).StripeScheduleID
	if second == first {
		t.Error("the subscription still has the first schedule")
	}
	p.upgrade(t, object{"plan": "premium", "seats": 2}) // at once
	a.stripe.call(t, "POST", "subscription_schedules/"+second+"/release")
	a.stripe.call(t, "POST", "billing_portal/sessions")
	if a.stored(t, row.ID).StripeScheduleID != nil {
		t.Error("the subscription still has a schedule")
	}
}

// Schedules that the application or somebody in the dashboard has made stay.
func TestForeignSchedules(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter, premium)})
	p, _ := subscribed(t, a, "starter", item("si", "price_starter", 1))
	a.stripe.schedule("sched_other", "sub_other", "active", object{"source": "@better-auth/stripe"})
	a.stripe.schedule("sched_old", "sub_ada", "released", object{"source": "@better-auth/stripe"})
	a.stripe.schedule("sched_external", "sub_ada", "active", object{})
	p.upgrade(t, object{"plan": "premium"})
	wantForm(t, a.stripe.call(t, "GET", "subscription_schedules"), map[string]string{"customer": "cus_ada"})
	for _, id := range []string{"sched_other", "sched_old", "sched_external"} {
		if len(a.stripe.calls("POST", "subscription_schedules/"+id+"/release")) != 0 {
			t.Errorf("%s was released", id)
		}
	}
	a.stripe.call(t, "POST", "billing_portal/sessions")
}

func TestRefusedChanges(t *testing.T) {
	t.Parallel()
	withItem := stripe.Plan{Name: "pro", PriceID: "price_pro", LineItems: []stripe.LineItem{{Price: "price_events"}}}
	for name, test := range map[string]struct {
		path string
		in   object
	}{
		"portal":   {"billing_portal/sessions", object{"plan": "premium"}},
		"items":    {"subscriptions/sub_ada", object{"plan": "pro"}},
		"schedule": {"subscription_schedules", object{"plan": "premium", "scheduleAtPeriodEnd": true}},
		"phases":   {"subscription_schedules/sub_sched_1", object{"plan": "premium", "scheduleAtPeriodEnd": true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, stripe.Config{Subscriptions: subscriptions(starter, premium, withItem)})
			p, row := subscribed(t, a, "starter", item("si", "price_starter", 1))
			a.stripe.answerWith(func(r request) any {
				if r.is("POST", test.path) {
					return refuse{402, "card_declined", "Your card was declined."}
				}
				return nil
			})
			res := p.Post(t, "/subscription/upgrade", test.in).Want(t, http.StatusBadRequest)
			if res.Code() != "card_declined" || res.Message() != "Your card was declined." {
				t.Errorf("the answer is %s", res.Body)
			}
			if stored := a.stored(t, row.ID); stored.Plan != "starter" || stored.StripeScheduleID != nil {
				t.Errorf("the subscription is %+v", stored)
			}
		})
	}
	t.Run("no phases", func(t *testing.T) {
		t.Parallel()
		a := start(t, stripe.Config{Subscriptions: subscriptions(starter, premium)})
		p, _ := subscribed(t, a, "starter", item("si", "price_starter", 1))
		a.stripe.answerWith(func(r request) any {
			if r.is("POST", "subscription_schedules") {
				return object{"id": "sched", "phases": []object{}}
			}
			return nil
		})
		if res := p.Post(t, "/subscription/upgrade", object{"plan": "premium", "scheduleAtPeriodEnd": true}).Want(t, 400); res.Message() != "Subscription schedule has no phases" {
			t.Errorf("the answer is %s", res.Body)
		}
	})
	t.Run("foreign prices", func(t *testing.T) {
		t.Parallel()
		a := start(t, stripe.Config{Subscriptions: subscriptions(starter, premium)})
		p, _ := subscribed(t, a, "starter", item("si_1", "price_x", 1), item("si_2", "price_y", 1))
		p.Post(t, "/subscription/upgrade", object{"plan": "premium"}).WantError(t, http.StatusNotFound, stripe.ErrSubscriptionNotFound)
	})
}

func TestPlansUnavailable(t *testing.T) {
	t.Parallel()
	available := true
	a := start(t, stripe.Config{Subscriptions: stripe.Subscriptions{Enabled: true, PlansFunc: func(context.Context) ([]stripe.Plan, error) {
		if !available {
			return nil, errors.New("no database")
		}
		return []stripe.Plan{starter}, nil
	}}}, func(c *betterauth.Config) { c.OnError.Handle = func(context.Context, error) {} })
	p, row := subscribed(t, a, "starter", item("si", "price_starter", 1))
	available = false
	p.Post(t, "/subscription/upgrade", object{"plan": "starter"}).Want(t, http.StatusInternalServerError)
	p.Get(t, "/subscription/list").Want(t, http.StatusInternalServerError)
	a.accept(t, updated(with(a.stripe.subscriptions["sub_ada"], object{"status": "past_due"})))
	a.accept(t, event("customer.subscription.deleted", with(a.stripe.subscriptions["sub_ada"], object{"status": "canceled"})))
	if got := a.stored(t, row.ID).Status; got != stripe.Canceled {
		t.Errorf("the subscription is %s", got)
	}
}
