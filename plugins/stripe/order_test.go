package stripe_test

import (
	"net/http"
	"sync"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
)

func sent(e object, at time.Time) object { return with(e, object{"created": at.Unix()}) }

// Stripe does not keep the order of events. The state after two of them has to
// be that of the newer one.
func TestEventsOutOfOrder(t *testing.T) {
	t.Parallel()
	plain := func(change object) object {
		return with(subscription("sub", "cus", item("si", "price_starter", 1)), change)
	}
	withPlan := func(price string, quantity int) object {
		return object{"items": object{"data": []object{item("si", price, quantity)}}}
	}
	deleted := object{"status": "canceled", "ended_at": 1_700_000_000}
	for name, test := range map[string]struct {
		// newer is the state at Stripe and arrives first.
		newer, before, older, olderBefore object
		newerKind                         string
		check                             func(s *stripe.Subscription) bool
	}{
		"payment fails after the trial": {
			object{"status": "past_due"}, object{"status": "active"}, object{"status": "active"}, object{"status": "trialing"}, "updated",
			func(s *stripe.Subscription) bool { return s.Status == stripe.PastDue },
		},
		"two changes of the plan": {
			withPlan("price_premium", 3), withPlan("price_middle", 2), withPlan("price_middle", 2), withPlan("price_starter", 1), "updated",
			func(s *stripe.Subscription) bool { return s.Plan == "premium" && *s.Seats == 3 },
		},
		"end after a cancellation": {
			deleted, nil, object{"cancel_at_period_end": true}, object{"cancel_at_period_end": false}, "deleted",
			func(s *stripe.Subscription) bool { return s.Status == stripe.Canceled && s.EndedAt != nil },
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, stripe.Config{Subscriptions: subscriptions(starter, premium, stripe.Plan{Name: "middle", PriceID: "price_middle"})})
			status := stripe.Active
			if test.olderBefore["status"] != nil {
				status = stripe.Trialing
			}
			row := a.row(t, "x", "starter", status, "cus", "sub", func(s *stripe.Subscription) { s.Seats, s.BillingInterval = ptr(int64(1)), ptr("month") })
			current := a.stripe.add(plain(test.newer))
			a.accept(t, event("customer.subscription."+test.newerKind, current))
			if test.newerKind == "updated" && len(a.stripe.requests) != 0 {
				t.Error("an event without previous_attributes is not trusted")
			}
			a.accept(t, changed(plain(test.older), test.olderBefore))
			if got := a.stored(t, row.ID); !test.check(got) {
				t.Errorf("the older event has won: %+v", got)
			}
			a.stripe.silent(t)
		})
	}
}

// In order, the events are enough.
func TestEventsInOrder(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter, premium)})
	row := a.row(t, "x", "starter", stripe.Incomplete, "cus", "")
	first := with(subscription("sub", "cus", item("si", "price_starter", 1)), object{"status": "trialing"})
	second := with(first, object{"status": "active"})
	third := with(second, object{"items": object{"data": []object{item("si", "price_premium", 2)}}, "schedule": "sched"})
	fourth := with(third, object{"cancel_at_period_end": true, "canceled_at": 1_700_000_000})
	for i, e := range []object{
		changed(first, object{"status": "incomplete"}), // before the payment page is reported
		changed(second, object{"status": "trialing"}),
		changed(second, object{"status": "trialing"}), // again
		changed(third, object{"items": first["items"], "schedule": nil}),
		changed(fourth, object{"cancel_at_period_end": false, "canceled_at": nil}),
	} {
		a.accept(t, e)
		if len(a.stripe.requests) != 0 {
			t.Fatalf("after event %d Stripe was asked for %v", i, a.stripe.requests)
		}
	}
	if got := a.stored(t, row.ID); got.Status != stripe.Active || got.Plan != "premium" || *got.Seats != 2 || !got.CancelAtPeriodEnd {
		t.Errorf("the subscription is %+v", got)
	}
}

// An event that could not be delivered comes again hours later. The customer may
// have restored the subscription since, which looks like the state before.
func TestLateEvents(t *testing.T) {
	t.Parallel()
	canceling := object{"cancel_at_period_end": true, "canceled_at": 1_700_000_000}
	for name, test := range map[string]struct {
		age       time.Duration
		available bool
		want      bool // whether it ends
	}{
		"late":                     {time.Hour, true, false},
		"on time":                  {10 * time.Second, true, true},
		"late, and Stripe is down": {time.Hour, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var j journal
			a := start(t, stripe.Config{Subscriptions: watched(&j, starter)})
			row := a.row(t, "x", "starter", stripe.Active, "cus", "sub")
			current := a.stripe.add(subscription("sub", "cus", item("si", "price_starter", 1)))
			a.accept(t, updated(current))
			j.Reset()
			if !test.available {
				a.stripe.answerWith(func(request) any { return refuse{500, "", "down"} })
			}
			e := changed(with(current, canceling), object{"cancel_at_period_end": false, "canceled_at": nil})
			a.accept(t, sent(e, time.Now().Add(-test.age)))
			if got := a.stored(t, row.ID).CancelAtPeriodEnd; got != test.want {
				t.Errorf("the subscription ends: %t", got)
			}
			if canceled := j.names()[0] == "cancel"; canceled != test.want {
				t.Errorf("the functions %v ran", j.names())
			}
		})
	}
}

// Stripe creates a subscription as incomplete and changes it a moment later.
func TestUpdateBeforeCreation(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"both on time", "late creation", "only the creation"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			var j journal
			a := start(t, stripe.Config{Subscriptions: watched(&j, starter)})
			a.customer(t, "ada@example.com", "cus_ada")
			current := a.stripe.add(with(subscription("sub", "cus_ada", item("si", "price_starter", 1)), object{"cancel_at_period_end": true}))
			created := event("customer.subscription.created", with(current, object{"status": "incomplete", "cancel_at_period_end": false}))
			want := []string{"create", "cancel", "update"}
			switch kind {
			case "both on time":
				a.accept(t, changed(current, object{"status": "incomplete"}))
				if len(a.rows(t)) != 0 || j.Len() != 0 {
					t.Fatal("the update has created a subscription")
				}
			case "late creation":
				created = sent(created, time.Now().Add(-time.Hour))
			case "only the creation":
				want = want[:1]
			}
			a.accept(t, created)
			rows := a.rows(t)
			if len(rows) != 1 || rows[0].CancelAtPeriodEnd != (len(want) > 1) || (rows[0].Status == stripe.Active) != (len(want) > 1) {
				t.Errorf("there are the subscriptions %+v", rows)
			}
			equal(t, "functions", j.names(), want...)
			if n, err := a.DB().Count[betterauth.Verification](t.Context()); err != nil || n != 0 {
				t.Errorf("%d notes are left (%v)", n, err)
			}
			a.accept(t, created)
			if len(a.rows(t)) != 1 || j.Len() != len(want) {
				t.Error("the repeated event has an effect")
			}
		})
	}
}

// deliverAtOnce sends an event several times through two servers with one
// database.
func deliverAtOnce(t *testing.T, a, b *app, n int, e func(i int) object) {
	t.Helper()
	var wg sync.WaitGroup
	for i := range n {
		server := a
		if i%2 == 1 {
			server = b
		}
		wg.Go(func() {
			if res := server.deliver(t, e(i)); res.Status != http.StatusOK {
				t.Errorf("the answer is %d %s", res.Status, res.Body)
			}
		})
	}
	wg.Wait()
}

func TestConcurrentEvents(t *testing.T) {
	t.Parallel()
	for _, database := range []string{"sqlite", "memory", "postgres", "mysql", "mssql", "mongodb"} {
		t.Run(database, func(t *testing.T) {
			t.Parallel()
			var j journal
			o := betterauthtest.Options{Database: betterauthtest.Database(database), DisableTestUser: true}
			c := stripe.Config{Subscriptions: watched(&j, starter, premium)}
			a := startOn(t, o, c)
			b := &app{billing: stripe.New(stripe.Config{Client: client(a.stripe), WebhookSecret: secret, Subscriptions: c.Subscriptions})}
			b.Instance = betterauthtest.Options{DisableTestUser: true, DisableMigration: true}.New(t, func(c *betterauth.Config) {
				c.Database, c.Plugins = a.Config().Database, append(c.Plugins, b.billing)
			})
			a.customer(t, "ada@example.com", "cus_ada")
			current := a.stripe.add(subscription("sub", "cus_ada", item("si", "price_starter", 1)))

			deliverAtOnce(t, a, b, 8, func(int) object { return event("customer.subscription.created", current) })
			rows := a.rows(t)
			if len(rows) != 1 || j.Len() != 1 {
				t.Fatalf("%d subscriptions, and the functions %v ran", len(rows), j.names())
			}

			// The customer cancels once.
			j.Reset()
			canceling := with(current, object{"cancel_at_period_end": true, "canceled_at": time.Now().Unix()})
			a.stripe.add(canceling)
			deliverAtOnce(t, a, b, 8, func(int) object {
				return changed(canceling, object{"cancel_at_period_end": false, "canceled_at": nil})
			})
			cancels := 0
			for _, name := range j.names() {
				if name == "cancel" {
					cancels++
				}
			}
			if cancels != 1 || !a.stored(t, rows[0].ID).CancelAtPeriodEnd {
				t.Errorf("OnCancel ran %d times", cancels)
			}

			// The end wins over everything that happened before.
			ended := with(canceling, object{"status": "canceled", "ended_at": time.Now().Unix()})
			a.stripe.add(ended)
			deliverAtOnce(t, a, b, 8, func(i int) object {
				if i == 4 {
					return event("customer.subscription.deleted", ended)
				}
				return changed(with(canceling, object{"items": object{"data": []object{item("si", "price_premium", i+1)}}}), object{"items": current["items"]})
			})
			if got := a.stored(t, rows[0].ID); got.Status != stripe.Canceled || got.EndedAt == nil {
				t.Errorf("the subscription is %+v", got)
			}
		})
	}
}

// Without random ids the database cannot tell the rows of one subscription
// apart, so one server has to do.
func TestConcurrentCreationWithSerialIDs(t *testing.T) {
	t.Parallel()
	a := startOn(t, betterauthtest.Options{Database: "sqlite", DisableTestUser: true}, stripe.Config{Subscriptions: subscriptions(starter)},
		func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs })
	a.customer(t, "ada@example.com", "cus_ada")
	deliverAtOnce(t, a, a, 8, func(int) object {
		return event("customer.subscription.created", subscription("sub", "cus_ada", item("si", "price_starter", 1)))
	})
	if rows := a.rows(t); len(rows) != 1 {
		t.Errorf("%d subscriptions", len(rows))
	}
}
