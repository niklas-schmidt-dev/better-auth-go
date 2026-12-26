package ciba_test

import (
	"context"
	"log"
	"net/http"
	"os"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// An assistant asks for payments, which the user approves in the app of the bank.
func Example() {
	requests := ciba.New(ciba.Config{
		DisableApprovalLink: true,
		Notify: func(ctx context.Context, n ciba.Notification) error {
			return push(ctx, n.User.ID, n.RequestID)
		},
		Details: map[string]func(context.Context, ciba.DetailInput) (bool, error){
			"payment": func(_ context.Context, d ciba.DetailInput) (bool, error) {
				amount, ok := d.Detail.Extra["amount"].(string)
				return ok && amount != "" && len(d.Detail.Extra) == 1, nil
			},
		},
		Actor: func(_ context.Context, in ciba.ActorInput) (*oauthprovider.Actor, error) {
			return &oauthprovider.Actor{Subject: in.Client.ClientID, Kind: oauthprovider.ActorService}, nil
		},
	})
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		BaseURL:  "https://bank.example.com",
		Secret:   os.Getenv("AUTH_SECRET"),
		Database: memory.New(),
		Plugins: []betterauth.Plugin{
			jwt.New(jwt.Config{DisableSessionHeader: true}),
			oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}),
			requests,
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth)
	// The app has shown what requests.API.GetRequest returns.
	mux.Handle("POST /payments/{id}/approve", auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := betterauth.SessionFrom(r.Context())
		_, err := requests.API.Decide.Call(r.Context(), ciba.Decision{
			RequestID: r.PathValue("id"), UserID: s.User.ID, Status: ciba.Approved, AuthTime: s.Session.CreatedAt,
		})
		if err != nil {
			http.Error(w, "it is too late for this payment", http.StatusGone)
		}
	})))
}

func push(_ context.Context, userID, requestID string) error {
	log.Print("ask ", userID, " about ", requestID)
	return nil
}
