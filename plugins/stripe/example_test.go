package stripe_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

func Example() {
	org := organization.New(organization.Config{})
	billing := stripe.New(stripe.Config{
		Client:                 &stripeapi.Client{Key: "sk_test_..."},
		WebhookSecret:          "whsec_...",
		CreateCustomerOnSignUp: true,
		Organizations:          stripe.Organizations{Enabled: true},
		Subscriptions: stripe.Subscriptions{
			Enabled: true,
			Plans: []stripe.Plan{
				{Name: "pro", PriceID: "price_1", AnnualPriceID: "price_2", Trial: stripe.Trial{Days: 14}, Limits: map[string]any{"projects": 20}},
				{Name: "team", PriceID: "price_3", SeatPriceID: "price_4"},
			},
			// Only owners may manage what their organization pays for.
			AuthorizeReference: func(ctx context.Context, r stripe.Reference) (bool, error) {
				m, err := org.Membership(ctx, r.ID, r.User.ID)
				if errors.Is(err, organization.ErrNotMember) {
					return false, nil
				}
				return err == nil && m.Member.HasRole("owner"), err
			},
			CheckoutParams: func(context.Context, stripe.Checkout) (*stripe.CheckoutParams, error) {
				return &stripe.CheckoutParams{Params: stripeapi.Params{
					"allow_promotion_codes": true, "automatic_tax": stripeapi.Params{"enabled": true},
				}}, nil
			},
			OnComplete: func(ctx context.Context, e *stripe.SubscriptionEvent) error {
				slog.InfoContext(ctx, "somebody has subscribed", "reference", e.Subscription.ReferenceID, "plan", e.Plan.Name)
				return nil
			},
		},
		OnEvent: func(ctx context.Context, e *stripeapi.Event) error {
			if e.Type != "invoice.payment_failed" {
				return nil
			}
			var invoice struct {
				Customer stripeapi.ID `json:"customer"`
			}
			if err := json.Unmarshal(e.Data.Object, &invoice); err != nil {
				return err
			}
			slog.WarnContext(ctx, "a payment has failed", "customer", invoice.Customer)
			return nil
		},
	})
	_ = betterauth.Config{Plugins: []betterauth.Plugin{org, billing}}

	// What a request may do depends on the plan.
	http.HandleFunc("POST /projects", func(w http.ResponseWriter, r *http.Request) {
		s, _ := betterauth.SessionFrom(r.Context()) // behind Auth.RequireSession
		sub, err := billing.Active(r.Context(), s.User.ID)
		if errors.Is(err, db.ErrNotFound) {
			http.Error(w, "Please choose a plan", http.StatusPaymentRequired)
			return
		} else if err != nil {
			http.Error(w, "", http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "welcome to %s", sub.Plan)
	})
}

// Everything the plugin has no method for goes through its client.
func ExamplePlugin_Client() {
	list := func(ctx context.Context, billing *stripe.Plugin, u *betterauth.User) error {
		type invoice struct {
			ID    string `json:"id"`
			Total int64  `json:"total"`
		}
		page, err := billing.Client().Get[stripeapi.Page[invoice]](ctx, stripeapi.Path("invoices"), stripeapi.Params{"customer": stripe.CustomerID(u)})
		if err != nil {
			return err
		}
		for _, i := range page.Data {
			fmt.Println(i.ID, i.Total)
		}
		return nil
	}
	_ = list
}
