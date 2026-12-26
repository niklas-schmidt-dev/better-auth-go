package main

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// The configurations "stripe*" of ../reference/configs/enterprise.ts.
func init() {
	register("stripe", func(env *Environment) betterauth.Config {
		return withPlugins(env, stripe.New(stripe.Config{
			Client: stripeClient(), WebhookSecret: "whsec_test", CreateCustomerOnSignUp: true,
			OnCustomerCreate: func(_ context.Context, e *stripe.CustomerEvent) error {
				env.Send("stripe-customer", Message{"email": e.User.Email, "customer": e.Customer.ID})
				return nil
			},
			OnEvent: func(_ context.Context, e *stripeapi.Event) error {
				env.Send("stripe-event", Message{"event": e.Type})
				return nil
			},
			Subscriptions: subscriptions(env),
		}))
	})
	register("stripe-organization", func(env *Environment) betterauth.Config {
		subs := subscriptions(env, stripe.Plan{Name: "team", PriceID: "price_team", SeatPriceID: "price_seat"})
		subs.AuthorizeReference = func(_ context.Context, r stripe.Reference) (bool, error) {
			return r.User.Email != "eve@example.com" || r.Action == stripe.ActionList, nil
		}
		return withPlugins(env, organization.New(organization.Config{}), stripe.New(stripe.Config{
			Client: stripeClient(), WebhookSecret: "whsec_test",
			Organizations: stripe.Organizations{Enabled: true}, Subscriptions: subs,
		}))
	})
}

// The configurations of ../reference/configs/stripe.ts.
func init() {
	register("stripe-options", stripeOptions)
	register("stripe-verified", func(env *Environment) betterauth.Config {
		return withPlugins(env, stripe.New(stripe.Config{Client: stripeClient(), Subscriptions: stripe.Subscriptions{
			Enabled: true, RequireEmailVerification: true, Plans: []stripe.Plan{{Name: "starter", PriceID: "price_starter"}},
		}}))
	})
}

func stripeOptions(env *Environment) betterauth.Config {
	type event = *stripe.SubscriptionEvent
	send := func(kind string, message func(event) Message) func(context.Context, event) error {
		return func(_ context.Context, e event) error { env.Send(kind, message(e)); return nil }
	}
	planOnly := func(e event) Message { return Message{"plan": e.Subscription.Plan} }
	plans := []stripe.Plan{
		{Name: "Basic", PriceID: "price_basic", LineItems: []stripe.LineItem{{Price: "price_events_metered"}}},
		{
			Name: "plus", PriceID: "price_plus", AnnualPriceID: "price_plus_id", AnnualLookupKey: "plus_annual", Proration: "always_invoice",
			LineItems: []stripe.LineItem{{Price: "price_audit_metered"}, {
				Price: "price_support", Quantity: 2, Params: stripeapi.Params{"adjustable_quantity": stripeapi.Params{"enabled": true, "maximum": 5}},
			}},
			Limits: map[string]any{"seats": []int{1, 5}, "nested": map[string]any{"on": true}},
		},
		{Name: "usage", PriceID: "price_usage_metered"},
		{Name: "trial", PriceID: "price_trial", Trial: stripe.Trial{
			Days: 7, OnStart: send("trial-start", planOnly), OnEnd: send("trial-end", planOnly), OnExpire: send("trial-expired", planOnly),
		}},
		{Name: "team", PriceID: "price_team", SeatPriceID: "price_seat", Proration: "none"},
		{Name: "large", PriceID: "price_large", SeatPriceID: "price_seat_large"},
		{Name: "seats", PriceID: "price_only_seat", SeatPriceID: "price_only_seat"},
		{Name: "free"},
	}
	return withPlugins(env, organization.New(organization.Config{}), stripe.New(stripe.Config{
		Client: stripeClient(), WebhookSecret: "whsec_test", CreateCustomerOnSignUp: true,
		CustomerParams: func(_ context.Context, u *betterauth.User) (stripeapi.Params, error) {
			return stripeapi.Params{
				"phone": "+1234567890", "email": "ignored@example.com", "address": stripeapi.Params{"city": "London"},
				"metadata": stripeapi.Params{"tier": u.Name, "userId": "ignored"},
			}, nil
		},
		Organizations: stripe.Organizations{
			Enabled: true,
			CustomerParams: func(_ context.Context, o *organization.Organization) (stripeapi.Params, error) {
				return stripeapi.Params{"email": "billing@" + o.Slug + ".example.com", "metadata": stripeapi.Params{"slug": o.Slug, "organizationId": "ignored"}}, nil
			},
			OnCustomerCreate: func(_ context.Context, e *stripe.OrganizationCustomerEvent) error {
				env.Send("stripe-organization-customer", Message{
					"organization": e.Organization.Slug, "customer": e.Customer.ID, "linked": stripe.OrganizationCustomerID(e.Organization),
				})
				return nil
			},
		},
		Tables: stripe.Tables{
			Subscription: db.TableOptions{Name: "plan_subscription", Columns: map[string]string{
				"plan": "plan_name", "referenceId": "owner", "stripeSubscriptionId": "stripe_id",
			}},
			UserCustomerID: "stripe_customer",
		},
		Subscriptions: stripe.Subscriptions{
			Enabled:   true,
			PlansFunc: func(context.Context) ([]stripe.Plan, error) { return plans, nil },
			AuthorizeReference: func(_ context.Context, r stripe.Reference) (bool, error) {
				env.Send("authorize", Message{"action": r.Action, "own": r.ID == r.User.ID})
				return r.ID != "forbidden", nil
			},
			CheckoutParams: func(_ context.Context, c stripe.Checkout) (*stripe.CheckoutParams, error) {
				custom := &stripe.CheckoutParams{Params: stripeapi.Params{
					"mode": "payment", "customer": "cus_other", "success_url": "https://evil.example.net", "line_items": []stripeapi.Params{{"price": "price_evil", "quantity": 9}},
					"allow_promotion_codes": true, "locale": "ko",
					"custom_text": stripeapi.Params{"submit": stripeapi.Params{"message": "Welcome " + c.User.Name}},
					"subscription_data": stripeapi.Params{
						"description": c.Plan.Name, "trial_settings": stripeapi.Params{"end_behavior": stripeapi.Params{"missing_payment_method": "cancel"}},
						"metadata": stripeapi.Params{"status": c.Subscription.Status, "userId": "ignored"},
					},
					"metadata": stripeapi.Params{"own": c.Session.UserID == c.User.ID, "source": "server"},
				}}
				if c.Plan.Name == "usage" {
					custom.Params["customer_update"] = stripeapi.Params{"address": "never"}
					custom.Options = stripeapi.Options{IdempotencyKey: "checkout-usage", Account: "acct_1"}
				}
				return custom, nil
			},
			OnComplete: send("subscription-complete", func(e event) Message {
				return Message{"plan": e.Plan.Name, "status": e.Subscription.Status}
			}),
			OnCreate: send("subscription-created", func(e event) Message {
				return Message{"plan": e.Plan.Name, "status": e.Subscription.Status, "seats": e.Subscription.Seats}
			}),
			OnUpdate: send("subscription-update", func(e event) Message {
				return Message{"plan": e.Subscription.Plan, "status": e.Subscription.Status, "seats": e.Subscription.Seats}
			}),
			OnCancel: send("subscription-cancel", func(e event) Message {
				reason := ""
				if d := e.Stripe.CancellationDetails; d != nil {
					reason = d.Reason
				}
				return Message{"plan": e.Subscription.Plan, "reason": reason}
			}),
			OnDelete: send("subscription-deleted", func(e event) Message {
				return Message{"plan": e.Subscription.Plan, "status": e.Subscription.Status}
			}),
		},
	}))
}

func stripeClient() *stripeapi.Client {
	return &stripeapi.Client{Key: "sk_test_key", MaxRetries: -1}
}

func subscriptions(env *Environment, more ...stripe.Plan) stripe.Subscriptions {
	return stripe.Subscriptions{
		Enabled: true,
		Plans: append([]stripe.Plan{
			{Name: "starter", PriceID: "price_starter", AnnualPriceID: "price_starter_annual", Limits: map[string]any{"projects": 3}},
			{Name: "pro", LookupKey: "pro", Limits: map[string]any{"projects": 20}, Trial: stripe.Trial{Days: 14}},
		}, more...),
		OnComplete: func(_ context.Context, e *stripe.SubscriptionEvent) error {
			env.Send("subscription-complete", Message{"plan": e.Plan.Name, "status": e.Subscription.Status})
			return nil
		},
		OnUpdate: func(_ context.Context, e *stripe.SubscriptionEvent) error {
			env.Send("subscription-update", Message{"plan": e.Subscription.Plan, "status": e.Subscription.Status})
			return nil
		},
		OnCancel: func(_ context.Context, e *stripe.SubscriptionEvent) error {
			env.Send("subscription-cancel", Message{"plan": e.Subscription.Plan})
			return nil
		},
		OnDelete: func(_ context.Context, e *stripe.SubscriptionEvent) error {
			env.Send("subscription-deleted", Message{"plan": e.Subscription.Plan})
			return nil
		},
	}
}
