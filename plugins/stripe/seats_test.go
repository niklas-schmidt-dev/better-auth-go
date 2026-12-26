package stripe_test

import (
	"context"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
)

func startSeats(t testing.TB, plans ...stripe.Plan) *app {
	t.Helper()
	subs := subscriptions(plans...)
	subs.AuthorizeReference = decide(true)
	return start(t, stripe.Config{Subscriptions: subs, Organizations: stripe.Organizations{Enabled: true}})
}

// member adds a new user to an organization without the hooks.
func (a *app) member(t testing.TB, organizationID string) *organization.Member {
	t.Helper()
	return betterauthtest.Add(t, a.Auth, &organization.Member{OrganizationID: organizationID, UserID: betterauthtest.AddUser(t, a.Auth).ID, Role: "member", CreatedAt: time.Now()})
}

func (a *app) join(t testing.TB, organizationID string) *organization.Member {
	t.Helper()
	m, err := a.org.API.AddMember.Call(t.Context(), organization.AddMemberInput{UserID: betterauthtest.AddUser(t, a.Auth).ID, OrganizationID: organizationID, Role: []string{"member"}})
	if err != nil {
		t.Fatal(err)
	}
	return &m
}

func (a *app) leave(t testing.TB, p *person, m *organization.Member) {
	t.Helper()
	p.Post(t, "/organization/remove-member", object{"memberIdOrEmail": m.ID, "organizationId": m.OrganizationID}).Want(t, http.StatusOK)
}

func TestSeatsOnPaymentPage(t *testing.T) {
	t.Parallel()
	meters := []stripe.LineItem{{Price: "price_meter_api"}, {Price: "price_meter_email"}}
	for name, test := range map[string]struct {
		plan         stripe.Plan
		organization bool
		want         []string
	}{
		"plan and seats":  {team, true, []string{"price=price_team quantity=1", "price=price_team_seat quantity=3"}},
		"with line items": {stripe.Plan{Name: "team", PriceID: "price_team", SeatPriceID: "price_team_seat", LineItems: meters}, true, []string{"price=price_team quantity=1", "price=price_team_seat quantity=3", "price=price_meter_api", "price=price_meter_email"}},
		"only seats":      {stripe.Plan{Name: "team", PriceID: "price_same", SeatPriceID: "price_same", LineItems: meters[:1]}, true, []string{"price=price_same quantity=3", "price=price_meter_api"}},
		"metered plan":    {stripe.Plan{Name: "team", PriceID: "price_metered", SeatPriceID: "price_seat"}, true, []string{"price=price_metered", "price=price_seat quantity=3"}},
		"for a user":      {team, false, []string{"price=price_team quantity=9"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := startSeats(t, test.plan)
			p := a.customer(t, "ada@example.com", "cus_ada")
			id := a.organization(t, p, "acme", "cus_acme")
			a.member(t, id)
			a.member(t, id)
			in, stored := object{"plan": "team", "seats": 9}, int64(9)
			if test.organization {
				in, stored = with(in, object{"customerType": "organization", "referenceId": id}), 3
			}
			p.upgrade(t, in)
			equal(t, "items", rows(a.stripe.call(t, "POST", "checkout/sessions"), "line_items"), test.want...)
			if got := *a.rows(t)[0].Seats; got != stored {
				t.Errorf("%d seats are stored, want %d", got, stored)
			}
		})
	}
}

func TestSeatsWithPlanChange(t *testing.T) {
	t.Parallel()
	seat := func(name, price, seatPrice, proration string) stripe.Plan {
		return stripe.Plan{Name: name, PriceID: price, SeatPriceID: seatPrice, Proration: proration}
	}
	for name, test := range map[string]struct {
		from, to  stripe.Plan
		items     []object
		now       []string // items of the change, or of the confirmation page
		later     []string
		proration string // or "" for a confirmation page
	}{
		"other seats": {team, large, []object{item("si", "price_team", 1), item("si_seat", "price_team_seat", 9)},
			[]string{"id=si price=price_enterprise quantity=1", "id=si_seat price=price_enterprise_seat quantity=2"},
			[]string{"price=price_enterprise quantity=1", "price=price_enterprise_seat quantity=2"}, "create_prorations"},
		"proration": {team, seat("enterprise", "price_enterprise", "price_enterprise_seat", "always_invoice"), []object{item("si", "price_team", 1), item("si_seat", "price_team_seat", 9)},
			[]string{"id=si price=price_enterprise quantity=1", "id=si_seat price=price_enterprise_seat quantity=2"},
			[]string{"price=price_enterprise quantity=1", "price=price_enterprise_seat quantity=2"}, "always_invoice"},
		"same seats": {seat("team", "price_team", "price_seat", ""), seat("enterprise", "price_enterprise", "price_seat", ""), []object{item("si", "price_team", 1), item("si_seat", "price_seat", 2)},
			[]string{"id=si price=price_enterprise"}, []string{"price=price_enterprise quantity=1", "price=price_seat quantity=2"}, ""},
		"only seats": {seat("team", "price_1", "price_1", ""), seat("enterprise", "price_2", "price_2", ""), []object{item("si", "price_1", 2)},
			[]string{"id=si price=price_2 quantity=2"}, []string{"price=price_2 quantity=2"}, "create_prorations"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, atPeriodEnd := range []bool{false, true} {
				a := startSeats(t, test.from, test.to)
				p := a.customer(t, "ada@example.com", "cus_ada")
				id := a.organization(t, p, "acme", "cus_acme")
				a.member(t, id)
				var items []object
				for _, o := range test.items {
					items = append(items, with(o, nil))
				}
				a.stripe.add(subscription("sub", "cus_acme", items...))
				row := a.row(t, id, "team", stripe.Active, "cus_acme", "sub")
				p.upgrade(t, object{"plan": "enterprise", "customerType": "organization", "referenceId": id, "scheduleAtPeriodEnd": atPeriodEnd})
				stored := a.stored(t, row.ID)
				switch {
				case atPeriodEnd:
					equal(t, "later", rows(a.stripe.call(t, "POST", "subscription_schedules/"+*stored.StripeScheduleID), "phases[1][items]"), test.later...)
				case test.proration == "":
					equal(t, "items", rows(a.stripe.call(t, "POST", "billing_portal/sessions"), "flow_data[subscription_update_confirm][items]"), test.now...)
				default:
					form := a.stripe.call(t, "POST", "subscriptions/sub")
					equal(t, "now", rows(form, "items"), test.now...)
					wantForm(t, form, map[string]string{"proration_behavior": test.proration})
					if stored.Plan != "enterprise" || *stored.Seats != 2 {
						t.Errorf("the subscription is %+v", stored)
					}
				}
			}
		})
	}
}

func TestSeatsFollowMembers(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		status    string
		proration string
		seat      bool // whether the subscription has an item for seats
	}{
		"active":        {"active", "", true},
		"trial":         {"trialing", "", true},
		"proration":     {"active", "none", true},
		"without seats": {"active", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			plan := team
			plan.Proration = test.proration
			a := startSeats(t, plan, starter)
			p := a.customer(t, "ada@example.com", "cus_ada")
			id := a.organization(t, p, "acme", "cus_acme")
			history := a.row(t, id, "team", stripe.Canceled, "cus_acme", "sub_old", func(s *stripe.Subscription) { s.Seats = ptr(int64(5)) })
			items := []object{item("si", "price_team", 1)}
			if test.seat {
				items = append(items, item("si_seat", "price_team_seat", 1))
			}
			a.stripe.add(with(subscription("sub", "cus_acme", items...), object{"status": test.status}))
			row := a.row(t, id, "team", stripe.Status(test.status), "cus_acme", "sub", func(s *stripe.Subscription) { s.Seats = ptr(int64(1)) })
			proration := "create_prorations"
			if test.proration != "" {
				proration = test.proration
			}
			check := func(want ...string) {
				t.Helper()
				if n := len(a.stripe.calls("GET", "subscriptions/sub")); n != 1 {
					t.Errorf("the subscription was loaded %d times", n)
				}
				form := a.stripe.call(t, "POST", "subscriptions/sub")
				equal(t, "items", rows(form, "items"), want...)
				wantForm(t, form, map[string]string{"proration_behavior": proration})
				if got := strconv.FormatInt(*a.stored(t, row.ID).Seats, 10); form.Get("items[0][quantity]") != got {
					t.Errorf("%s seats are stored", got)
				}
				a.stripe.reset()
			}

			m := a.join(t, id)
			if test.seat {
				check("id=si_seat quantity=2")
			} else {
				check("price=price_team_seat quantity=2")
			}
			a.leave(t, p, m)
			seat := a.stripe.subscriptions["sub"]["items"].(object)["data"].([]object)[1]["id"].(string)
			check("id=" + seat + " quantity=1")

			p.Post(t, "/organization/invite-member", object{"email": "bob@example.com", "role": "member", "organizationId": id}).Want(t, http.StatusOK)
			invitations, err := a.DB().Find[organization.Invitation](t.Context())
			if err != nil {
				t.Fatal(err)
			}
			bob := a.customer(t, "bob@example.com", "cus_bob")
			bob.Post(t, "/organization/accept-invitation", object{"invitationId": invitations[0].ID}).Want(t, http.StatusOK)
			check("id=" + seat + " quantity=2")
			if s := a.stored(t, history.ID); s.Status != stripe.Canceled || *s.Seats != 5 {
				t.Errorf("the former subscription is %+v", s)
			}
		})
	}
}

func TestSeatsThatStay(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		plan, customer, id string
		status             stripe.Status
		atStripe           string
		quantity           int
		asked              bool
	}{
		"canceled":           {"team", "cus_acme", "sub", stripe.Canceled, "canceled", 1, false},
		"without a customer": {"team", "", "sub", stripe.Active, "active", 1, false},
		"without an id":      {"team", "cus_acme", "", stripe.Active, "active", 1, false},
		"plan without seats": {"starter", "cus_acme", "sub", stripe.Active, "active", 1, false},
		"canceled at Stripe": {"team", "cus_acme", "sub", stripe.Active, "canceled", 1, true},
		"already right":      {"team", "cus_acme", "sub", stripe.Active, "active", 2, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := startSeats(t, team, starter)
			p := a.customer(t, "ada@example.com", "cus_ada")
			id := a.organization(t, p, "acme", test.customer)
			a.stripe.add(with(subscription("sub", "cus_acme", item("si", "price_team_seat", test.quantity)), object{"status": test.atStripe}))
			a.row(t, id, test.plan, test.status, "cus_acme", test.id)
			a.join(t, id)
			a.stripe.silent(t)
			if asked := len(a.stripe.calls("GET", "subscriptions/sub")) > 0; asked != test.asked {
				t.Errorf("the subscription was loaded: %t", asked)
			}
		})
	}
	t.Run("Stripe is down", func(t *testing.T) {
		t.Parallel()
		a := startSeats(t, team)
		p := a.customer(t, "ada@example.com", "cus_ada")
		id := a.organization(t, p, "acme", "cus_acme")
		a.row(t, id, "team", stripe.Active, "cus_acme", "sub")
		a.stripe.answerWith(func(request) any { return refuse{500, "", "down"} })
		a.join(t, id) // must not fail
	})
}

// Several members join at once. Whatever the order in which the requests reach
// Stripe, the last number has to be right.
func TestConcurrentMembers(t *testing.T) {
	t.Parallel()
	a := startSeats(t, team)
	p := a.customer(t, "ada@example.com", "cus_ada")
	id := a.organization(t, p, "acme", "cus_acme")
	a.stripe.add(subscription("sub", "cus_acme", item("si", "price_team", 1), item("si_seat", "price_team_seat", 1)))
	row := a.row(t, id, "team", stripe.Active, "cus_acme", "sub")

	// The first request waits until another member has joined and paid for.
	var waited atomic.Bool
	a.stripe.answerWith(func(r request) any {
		if r.is("POST", "subscriptions/sub") && !waited.Swap(true) {
			a.join(t, id)
		}
		return nil
	})
	a.join(t, id)
	quantity := a.stripe.subscriptions["sub"]["items"].(object)["data"].([]object)[1]["quantity"]
	if quantity != 3 || *a.stored(t, row.ID).Seats != 3 {
		t.Errorf("Stripe charges for %v seats and %d are stored, want 3", quantity, *a.stored(t, row.ID).Seats)
	}
}

func TestSeatsInWebhook(t *testing.T) {
	t.Parallel()
	a := startSeats(t, team)
	p := a.customer(t, "ada@example.com", "cus_ada")
	id := a.organization(t, p, "acme", "cus_acme")
	items := func(n int) []object {
		return []object{item("si_seat", "price_team_seat", n), item("si", "price_team", 1)}
	}
	a.accept(t, event("customer.subscription.created", subscription("sub", "cus_acme", items(5)...)))
	rows := a.rows(t)
	if len(rows) != 1 || rows[0].Plan != "team" || *rows[0].Seats != 5 || rows[0].ReferenceID != id {
		t.Fatalf("there are the subscriptions %+v", rows)
	}
	a.accept(t, updated(with(subscription("sub", "cus_acme", items(8)...), object{"metadata": object{"subscriptionId": rows[0].ID}})))
	if got := *a.stored(t, rows[0].ID).Seats; got != 8 {
		t.Errorf("%d seats are stored", got)
	}
}

// The subscriptions of an organization and of its members have nothing to do with
// each other.
func TestOrganizationSubscription(t *testing.T) {
	t.Parallel()
	var j journal
	subs := watched(&j, starter, premium)
	subs.AuthorizeReference = decide(true)
	a := start(t, stripe.Config{Subscriptions: subs, Organizations: stripe.Organizations{Enabled: true}})
	p := a.customer(t, "ada@example.com", "cus_ada")
	id := a.organization(t, p, "acme", "cus_acme")
	own := a.row(t, p.ID, "starter", stripe.Active, "cus_ada", "sub_ada")
	in := object{"customerType": "organization", "referenceId": id}

	sub := a.stripe.add(subscription("sub", "cus_acme", item("si", "price_starter", 5)))
	a.accept(t, event("customer.subscription.created", sub))
	if e := j.Last(t); e.name != "create" || e.event.Subscription.ReferenceID != id || *e.event.Subscription.Seats != 5 || e.event.Plan.Name != "starter" {
		t.Errorf("the function got %+v", e)
	}
	sub["items"] = object{"data": []object{item("si", "price_premium", 10)}}
	a.accept(t, updated(sub))
	if e := j.Last(t); e.name != "update" || e.event.Subscription.ReferenceID != id || e.event.Subscription.Plan != "premium" || *e.event.Subscription.Seats != 10 {
		t.Errorf("the function got %+v", e)
	}

	plans := func(query string) (out []any) {
		for _, sub := range p.Get(t, "/subscription/list"+query).Want(t, http.StatusOK).Decode[[]object](t) {
			out = append(out, sub["plan"])
		}
		return out
	}
	equal(t, "own", plans(""), any("starter"))
	equal(t, "of the organization", plans("?customerType=organization&referenceId="+id), any("premium"))

	p.Post(t, "/subscription/cancel", with(in, object{"returnUrl": "/dashboard"})).Want(t, http.StatusOK)
	wantForm(t, a.stripe.call(t, "POST", "billing_portal/sessions"), map[string]string{"customer": "cus_acme", "flow_data[subscription_cancel][subscription]": "sub"})
	sub["cancel_at_period_end"], sub["cancellation_details"] = true, object{"reason": "cancellation_requested"}
	j.Reset()
	a.accept(t, updated(sub))
	if e := j.All()[0]; e.name != "cancel" || e.event.Subscription.ReferenceID != id || e.event.Stripe.CancellationDetails.Reason != "cancellation_requested" {
		t.Errorf("the function got %+v", e)
	}
	p.Post(t, "/subscription/restore", in).Want(t, http.StatusOK)
	wantForm(t, a.stripe.call(t, "POST", "subscriptions/sub"), map[string]string{"cancel_at_period_end": "false"})
	rows := a.rows(t, db.Eq("referenceId", id))
	if len(rows) != 1 || rows[0].Ending() {
		t.Errorf("the organization has %+v", rows)
	}

	a.accept(t, event("customer.subscription.deleted", with(sub, object{"status": "canceled", "ended_at": time.Now().Unix()})))
	if e := j.Last(t); e.name != "delete" || e.event.Subscription.ReferenceID != id || e.event.Subscription.Status != stripe.Canceled || e.event.Subscription.EndedAt == nil {
		t.Errorf("the function got %+v", e)
	}
	if a.stored(t, own.ID).Status != stripe.Active {
		t.Error("the user's own subscription has ended")
	}
}

func TestOrganizationName(t *testing.T) {
	t.Parallel()
	a := startSeats(t, team)
	p := a.customer(t, "ada@example.com", "cus_ada")
	id := a.organization(t, p, "acme", "cus_acme")
	rename := func(name string) {
		t.Helper()
		p.Post(t, "/organization/update", object{"organizationId": id, "data": object{"name": name}}).Want(t, http.StatusOK)
	}
	rename("Acme Inc")
	if form := a.stripe.call(t, "POST", "customers/cus_acme"); form.Encode() != "name=Acme+Inc" {
		t.Errorf("the customer is changed with %s", form.Encode())
	}
	a.stripe.reset()
	rename("Acme Inc")
	for _, answer := range []any{object{"id": "cus_acme", "deleted": true}, refuse{500, "", "down"}} {
		a.stripe.answerWith(func(request) any { return answer })
		rename("Another name")
	}
	a.stripe.silent(t)
}

func TestDeleteOrganization(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		statuses []string
		want     *betterauth.Error
	}{
		"none":        {nil, nil},
		"ended":       {[]string{"canceled", "incomplete", "incomplete_expired"}, nil},
		"active":      {[]string{"canceled", "active"}, stripe.ErrOrganizationHasSubscription},
		"past due":    {[]string{"past_due"}, stripe.ErrOrganizationHasSubscription},
		"second page": {append(make([]string, 100), "active"), stripe.ErrOrganizationHasSubscription},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := startSeats(t, team)
			p := a.customer(t, "ada@example.com", "cus_ada")
			id := a.organization(t, p, "acme", "cus_acme")
			for i, status := range test.statuses {
				if status == "" {
					status = "canceled"
				}
				a.stripe.add(with(subscription("sub_"+strconv.Itoa(i), "cus_acme"), object{"status": status}))
			}
			res := p.Post(t, "/organization/delete", object{"organizationId": id})
			_, err := a.DB().First[organization.Organization](t.Context(), db.Eq("id", id))
			if test.want == nil {
				res.Want(t, http.StatusOK)
				if err == nil {
					t.Error("the organization still exists")
				}
				return
			}
			res.WantError(t, http.StatusBadRequest, test.want)
			if err != nil {
				t.Error("the organization is gone")
			}
			wantForm(t, a.stripe.calls("GET", "subscriptions")[0].Form, map[string]string{"customer": "cus_acme", "status": "all", "limit": "100"})
		})
	}
	t.Run("Stripe is down", func(t *testing.T) {
		t.Parallel()
		a := startSeats(t, team)
		p := a.customer(t, "ada@example.com", "cus_ada")
		id, free := a.organization(t, p, "acme", "cus_acme"), a.organization(t, p, "free", "")
		a.stripe.answerWith(func(request) any { return refuse{500, "", "down"} })
		p.Post(t, "/organization/delete", object{"organizationId": id}).Want(t, http.StatusInternalServerError)
		p.Post(t, "/organization/delete", object{"organizationId": free}).Want(t, http.StatusOK)
	})
}

func TestSeatPricesNeedOrganizations(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]stripe.Subscriptions{
		"static":  subscriptions(team),
		"dynamic": {Enabled: true, PlansFunc: func(context.Context) ([]stripe.Plan, error) { return []stripe.Plan{team}, nil }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log := &logs{}
			a := start(t, stripe.Config{Subscriptions: c}, func(c *betterauth.Config) { c.Logger = log.logger() })
			if err := a.Close(t.Context()); err != nil { // waits for background work
				t.Fatal(err)
			}
			if !log.contains("SeatPriceID") {
				t.Error("the mistake is not reported")
			}
		})
	}
}
