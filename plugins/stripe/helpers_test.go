package stripe_test

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

const secret = "whsec_test"

// app is a server with the plugin and a fake Stripe, without users.
type app struct {
	*betterauthtest.Instance
	billing *stripe.Plugin
	org     *organization.Plugin
	stripe  *fakeStripe
}

// person is a user with a session.
type person struct {
	*betterauthtest.Client
	ID    string
	Email string
}

var (
	starter = stripe.Plan{Name: "starter", PriceID: "price_starter"}
	premium = stripe.Plan{Name: "premium", PriceID: "price_premium"}
	team    = stripe.Plan{Name: "team", PriceID: "price_team", SeatPriceID: "price_team_seat"}
	large   = stripe.Plan{Name: "enterprise", PriceID: "price_enterprise", SeatPriceID: "price_enterprise_seat"}
)

func start(t testing.TB, c stripe.Config, configure ...func(*betterauth.Config)) *app {
	t.Helper()
	return startOn(t, betterauthtest.Options{DisableTestUser: true}, c, configure...)
}

// startOn also registers the organization plugin if the configuration needs it.
func startOn(t testing.TB, o betterauthtest.Options, c stripe.Config, configure ...func(*betterauth.Config)) *app {
	t.Helper()
	a := &app{stripe: newFake()}
	c.Client = client(a.stripe)
	if c.WebhookSecret == "" {
		c.WebhookSecret = secret
	}
	a.billing = stripe.New(c)
	a.Instance = o.New(t, append([]func(*betterauth.Config){func(b *betterauth.Config) {
		b.Plugins = append(b.Plugins, a.billing) // in either order
		if c.Organizations.Enabled {
			a.org = organization.New(organization.Config{})
			b.Plugins = append(b.Plugins, a.org)
		}
	}}, configure...)...)
	return a
}

func subscriptions(plans ...stripe.Plan) stripe.Subscriptions {
	return stripe.Subscriptions{Enabled: true, Plans: plans}
}

// person signs up.
func (a *app) person(t testing.TB, email string) *person {
	t.Helper()
	c := a.Client()
	c.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: email, Password: "password123"})
	u, err := a.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	return &person{Client: c, ID: u.ID, Email: u.Email}
}

// customer is person with a Stripe customer.
func (a *app) customer(t testing.TB, email, customerID string) *person {
	t.Helper()
	p := a.person(t, email)
	a.set[betterauth.User](t, p.ID, db.Patch{"stripeCustomerId": customerID})
	a.stripe.customer(customerID, email, object{"userId": p.ID, "customerType": "user"})
	a.stripe.reset()
	return p
}

// organization creates one that p owns, with a customer unless it is "".
func (a *app) organization(t testing.TB, p *person, slug, customerID string) string {
	t.Helper()
	o, err := a.org.API.CreateOrganization.Call(t.Context(), organization.CreateOrganizationInput{Name: slug, Slug: slug}, betterauth.WithHeader(p.Header()))
	if err != nil {
		t.Fatal(err)
	}
	if customerID != "" {
		a.set[organization.Organization](t, o.ID, db.Patch{"stripeCustomerId": customerID})
		a.stripe.customer(customerID, "", object{"organizationId": o.ID, "customerType": "organization"})
	}
	a.stripe.reset()
	return o.ID
}

func (a *app) set[T db.Model](t testing.TB, id string, set db.Patch) {
	t.Helper()
	if _, err := a.DB().Update[T](t.Context(), set, db.Eq("id", id)); err != nil {
		t.Fatal(err)
	}
}

// row stores a subscription. Empty ids are left out.
func (a *app) row(t testing.TB, referenceID, plan string, status stripe.Status, customerID, stripeID string, change ...func(*stripe.Subscription)) *stripe.Subscription {
	t.Helper()
	sub := &stripe.Subscription{Plan: plan, ReferenceID: referenceID, Status: status, StripeCustomerID: &customerID, StripeSubscriptionID: &stripeID}
	if customerID == "" {
		sub.StripeCustomerID = nil
	}
	if stripeID == "" {
		sub.StripeSubscriptionID = nil
	}
	for _, f := range change {
		f(sub)
	}
	return betterauthtest.Add(t, a.Auth, sub)
}

// stored returns the row with an id, or nil.
func (a *app) stored(t testing.TB, id string) *stripe.Subscription {
	t.Helper()
	rows := a.rows(t, db.Eq("id", id))
	if len(rows) == 0 {
		return nil
	}
	return &rows[0]
}

func (a *app) rows(t testing.TB, where ...db.Query) []stripe.Subscription {
	t.Helper()
	rows, err := a.DB().Find[stripe.Subscription](t.Context(), where...)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func (a *app) customerOf(t testing.TB, userID string) string {
	t.Helper()
	u, err := a.Users.Get(t.Context(), userID)
	if err != nil {
		t.Fatal(err)
	}
	return stripe.CustomerID(u)
}

func (a *app) organizationCustomer(t testing.TB, id string) string {
	t.Helper()
	o, err := a.DB().First[organization.Organization](t.Context(), db.Eq("id", id))
	if err != nil {
		t.Fatal(err)
	}
	return stripe.OrganizationCustomerID(o)
}

// upgrade sends a request that has to succeed and returns the answer.
func (p *person) upgrade(t testing.TB, in object) object {
	t.Helper()
	return p.Post(t, "/subscription/upgrade", in).Want(t, http.StatusOK).Decode[object](t)
}

// event returns an event with an object.
func event(kind string, o object) object {
	return object{"id": "evt_" + kind, "object": "event", "type": kind, "created": time.Now().Unix(), "data": object{"object": o}}
}

func updated(sub object) object { return event("customer.subscription.updated", sub) }

// changed is updated with what the subscription was before.
func changed(sub, before object) object {
	e := updated(sub)
	e["data"].(object)["previous_attributes"] = before
	return e
}

// deliver sends a signed event.
func (a *app) deliver(t testing.TB, e object) *betterauthtest.Reply {
	t.Helper()
	body, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return a.Client().Post(t, "/stripe/webhook", betterauthtest.Raw{ContentType: "application/json", Data: string(body)},
		betterauthtest.WithHeader("Stripe-Signature", stripeapi.SignPayload(body, secret, time.Now())))
}

// accept is deliver for an event that the server has to accept.
func (a *app) accept(t testing.TB, e object) {
	t.Helper()
	if body := string(a.deliver(t, e).Want(t, http.StatusOK).Body); body != `{"success":true}` {
		t.Errorf("the webhook answers %s", body)
	}
}

func ptr[T any](v T) *T { return &v }

func at(unix int64) *time.Time { return ptr(time.Unix(unix, 0).UTC()) }

func sameTime(a, b *time.Time) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Equal(*b)
}

func wantTime(t testing.TB, name string, got, want *time.Time) {
	t.Helper()
	if !sameTime(got, want) {
		t.Errorf("%s is %v, want %v", name, got, want)
	}
}

func wantError(t testing.TB, err error, status int, want *betterauth.Error) {
	t.Helper()
	e, ok := errors.AsType[*betterauth.Error](err)
	if !ok || e.Status != status || !errors.Is(err, want) {
		t.Fatalf("got %v, want %d %s", err, status, want.Code)
	}
}

func equal[E comparable](t testing.TB, what string, got []E, want ...E) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

// journal records which functions of a configuration ran.
type journal struct {
	betterauthtest.Recorder[entry]
}

type entry struct {
	name  string
	event *stripe.SubscriptionEvent
}

func (j *journal) names() []string {
	var out []string
	for _, e := range j.All() {
		out = append(out, e.name)
	}
	return out
}

// logs collects what a server logs.
type logs struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *logs) logger() *slog.Logger { return slog.New(slog.NewTextHandler(l, nil)) }

func (l *logs) contains(text string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.text.String(), text)
}
