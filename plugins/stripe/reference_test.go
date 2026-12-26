package stripe_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
)

func decide(allowed bool) func(context.Context, stripe.Reference) (bool, error) {
	return func(context.Context, stripe.Reference) (bool, error) { return allowed, nil }
}

func TestAuthorizeReference(t *testing.T) {
	t.Parallel()
	forOrganization := object{"customerType": "organization", "referenceId": "org_123"}
	for _, test := range []struct {
		name          string
		authorize     func(context.Context, stripe.Reference) (bool, error)
		organizations bool
		in            object
		status        int
		want          *betterauth.Error
	}{
		{"own by default", nil, false, object{}, 200, nil},
		{"own id", nil, false, object{"referenceId": "own"}, 200, nil},
		{"own id with a function", decide(false), false, object{"referenceId": "own"}, 200, nil},
		{"other without a function", nil, false, object{"referenceId": "other"}, 400, stripe.ErrReferenceNotAllowed},
		{"other refused", decide(false), false, object{"referenceId": "other"}, 401, stripe.ErrUnauthorized},
		{"other allowed", decide(true), false, object{"referenceId": "other"}, 200, nil},
		{"organization without a function", nil, true, forOrganization, 400, stripe.ErrAuthorizeReferenceRequired},
		{"organization without an id", decide(true), true, object{"customerType": "organization"}, 400, stripe.ErrReferenceRequired},
		{"organization refused", decide(false), true, forOrganization, 401, stripe.ErrUnauthorized},
		{"organizations off", decide(true), false, forOrganization, 400, stripe.ErrOrganizationsNotEnabled},
		{"organizations off without a function", nil, false, forOrganization, 400, stripe.ErrOrganizationsNotEnabled},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			subs := subscriptions(starter)
			subs.AuthorizeReference = test.authorize
			a := start(t, stripe.Config{Subscriptions: subs, Organizations: stripe.Organizations{Enabled: test.organizations}})
			p, other := a.person(t, "ada@example.com"), a.person(t, "bob@example.com")
			in := with(test.in, object{"plan": "starter"})
			reference := p.ID
			switch in["referenceId"] {
			case "own":
				in["referenceId"] = p.ID
			case "other":
				in["referenceId"], reference = other.ID, other.ID
			}
			res := p.Post(t, "/subscription/upgrade", in)
			if test.want != nil {
				res.WantError(t, test.status, test.want)
				a.stripe.silent(t)
				return
			}
			res.Want(t, test.status)
			// The user pays, also for somebody else.
			wantForm(t, a.stripe.call(t, "POST", "checkout/sessions"), map[string]string{
				"customer": a.customerOf(t, p.ID), "metadata[userId]": p.ID, "metadata[referenceId]": reference, "client_reference_id": reference,
			})
			if rows := a.rows(t, db.Eq("referenceId", reference)); len(rows) != 1 || rows[0].Status != stripe.Incomplete {
				t.Errorf("the reference has the subscriptions %+v", rows)
			}
		})
	}
}

func TestReferenceForFunction(t *testing.T) {
	t.Parallel()
	var got betterauthtest.Recorder[stripe.Reference]
	subs := subscriptions(starter)
	failure := errors.New("no database")
	subs.AuthorizeReference = func(ctx context.Context, r stripe.Reference) (bool, error) {
		if _, ok := betterauth.RequestFrom(ctx); !ok {
			t.Error("the function has no request")
		}
		return r.ID != "nobody", got.Record(ctx, r)
	}
	a := start(t, stripe.Config{Subscriptions: subs, Organizations: stripe.Organizations{Enabled: true}})
	p := a.person(t, "ada@example.com")
	id := a.organization(t, p, "acme", "cus_acme")

	in := object{"plan": "starter", "customerType": "organization", "returnUrl": "/"} // the active one
	for path, action := range map[string]stripe.Action{
		"upgrade": stripe.ActionUpgrade, "cancel": stripe.ActionCancel, "restore": stripe.ActionRestore, "billing-portal": stripe.ActionBillingPortal,
	} {
		p.Post(t, "/subscription/"+path, in)
		if r := got.Last(t); r.Action != action || r.ID != id || r.CustomerType != stripe.OrganizationCustomer || r.User.ID != p.ID || r.Session.UserID != p.ID {
			t.Errorf("%s: the function got %+v", path, r)
		}
	}
	p.Get(t, "/subscription/list?customerType=organization").Want(t, http.StatusOK)
	if r := got.Last(t); r.Action != stripe.ActionList || r.ID != id {
		t.Errorf("list: the function got %+v", r)
	}
	p.Get(t, "/subscription/list?referenceId=nobody").WantError(t, http.StatusUnauthorized, stripe.ErrUnauthorized)
	if r := got.Last(t); r.CustomerType != stripe.UserCustomer || r.ID != "nobody" {
		t.Errorf("another reference: the function got %+v", r)
	}
	got.Fail(failure)
	p.Get(t, "/subscription/list?referenceId=x").Want(t, http.StatusInternalServerError)
}

// What the function has approved is what the endpoint acts on, wherever the
// client has put it (GHSA-h3rm-78g3-j7cp).
func TestReferenceInQuery(t *testing.T) {
	t.Parallel()
	owned := ""
	subs := subscriptions(starter)
	subs.AuthorizeReference = func(_ context.Context, r stripe.Reference) (bool, error) { return r.ID == owned, nil }
	a := start(t, stripe.Config{Subscriptions: subs, Organizations: stripe.Organizations{Enabled: true}})
	p := a.person(t, "ada@example.com")
	owned = a.organization(t, p, "owned", "cus_owned")
	active := a.organization(t, p, "other", "cus_other")
	a.stripe.add(subscription("sub_other", "cus_other", item("si", "price_starter", 1)))
	a.row(t, active, "starter", stripe.Active, "cus_other", "sub_other")

	p.Post(t, "/subscription/cancel?referenceId="+owned, object{"customerType": "organization", "returnUrl": "/"}).
		WantError(t, http.StatusBadRequest, stripe.ErrSubscriptionNotFound)
	p.Post(t, "/subscription/cancel", object{"customerType": "organization", "returnUrl": "/"}).
		WantError(t, http.StatusUnauthorized, stripe.ErrUnauthorized)
	a.stripe.silent(t)

	p.Post(t, "/subscription/billing-portal?customerType=organization&referenceId="+owned, object{"returnUrl": "/"}).Want(t, http.StatusOK)
	wantForm(t, a.stripe.call(t, "POST", "billing_portal/sessions"), map[string]string{"customer": "cus_owned"})

	p.Post(t, "/subscription/cancel?referenceId=a&referenceId="+owned, object{"customerType": "organization", "returnUrl": "/"}).
		WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
}

func TestMembersAndPortal(t *testing.T) {
	t.Parallel()
	subs := subscriptions(starter)
	var a *app
	subs.AuthorizeReference = func(ctx context.Context, r stripe.Reference) (bool, error) {
		m, err := a.org.Membership(ctx, r.ID, r.User.ID)
		return err == nil && m.Member.HasRole("owner"), nil
	}
	a = start(t, stripe.Config{Subscriptions: subs, Organizations: stripe.Organizations{Enabled: true}})
	owner, member := a.customer(t, "owner@example.com", "cus_owner"), a.customer(t, "member@example.com", "cus_member")
	id := a.organization(t, owner, "acme", "cus_acme")
	if _, err := a.org.API.AddMember.Call(t.Context(), organization.AddMemberInput{UserID: member.ID, OrganizationID: id, Role: []string{"member"}}); err != nil {
		t.Fatal(err)
	}
	portal := object{"customerType": "organization", "referenceId": id, "returnUrl": "/"}
	member.Post(t, "/subscription/billing-portal", portal).WantError(t, http.StatusUnauthorized, stripe.ErrUnauthorized)
	member.Post(t, "/subscription/billing-portal", object{"returnUrl": "/"}).Want(t, http.StatusOK)
	owner.Post(t, "/subscription/billing-portal", object{"returnUrl": "/"}).Want(t, http.StatusOK)
	owner.Post(t, "/subscription/billing-portal", portal).Want(t, http.StatusOK)
	var got []string
	for _, call := range a.stripe.calls("POST", "billing_portal/sessions") {
		got = append(got, call.Form.Get("customer"))
	}
	equal(t, "customers", got, "cus_member", "cus_owner", "cus_acme")
}

func TestSubscriptionsOfOthers(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter, premium)})
	ada, eve := a.customer(t, "ada@example.com", "cus_ada"), a.customer(t, "eve@example.com", "cus_eve")
	a.stripe.add(subscription("sub_ada", "cus_ada", item("si", "price_starter", 1)))
	row := a.row(t, ada.ID, "starter", stripe.Active, "cus_ada", "sub_ada", func(s *stripe.Subscription) { s.CancelAtPeriodEnd = true })
	for _, id := range []string{"sub_ada", row.ID} {
		for path, in := range map[string]object{"upgrade": {"plan": "premium"}, "cancel": {"returnUrl": "/account"}, "restore": {}} {
			eve.Post(t, "/subscription/"+path, with(in, object{"subscriptionId": id})).WantError(t, http.StatusBadRequest, stripe.ErrSubscriptionNotFound)
		}
	}
	a.stripe.silent(t)
	if a.stored(t, row.ID) == nil {
		t.Error("the subscription is gone")
	}
}

func TestSignedOut(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	for _, path := range []string{"upgrade", "cancel", "restore", "billing-portal"} {
		a.Client().Post(t, "/subscription/"+path, object{"plan": "starter", "returnUrl": "/"}).Want(t, http.StatusUnauthorized)
	}
	a.Client().Get(t, "/subscription/list").Want(t, http.StatusUnauthorized)
}

func TestEndpoints(t *testing.T) {
	t.Parallel()
	with, without := start(t, stripe.Config{Subscriptions: subscriptions(starter)}), start(t, stripe.Config{})
	for _, name := range []string{"upgradeSubscription", "cancelSubscription", "restoreSubscription", "listActiveSubscriptions", "subscriptionSuccess", "createBillingPortal", "stripeWebhook"} {
		if _, ok := with.Endpoint(name); !ok {
			t.Errorf("%s is missing", name)
		}
		if _, ok := without.Endpoint(name); ok != (name == "stripeWebhook") {
			t.Errorf("without subscriptions, %s exists: %t", name, ok)
		}
	}
	if with.Schema().Table("subscription") == nil || without.Schema().Table("subscription") != nil {
		t.Error("the table subscription does not depend on the option")
	}
}

func TestRegisterRefuses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]stripe.Config{
		"no client":              {},
		"no name":                {Client: client(newFake()), Subscriptions: subscriptions(stripe.Plan{PriceID: "price"})},
		"no organization plugin": {Client: client(newFake()), Organizations: stripe.Organizations{Enabled: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := betterauth.New(t.Context(), betterauth.Config{
				BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{stripe.New(c)},
			})
			if err == nil {
				t.Error("the configuration is accepted")
			}
		})
	}
}
