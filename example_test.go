package betterauth_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// The quick start of README.md.
func Example() {
	ctx := context.Background()

	database, err := postgres.Open(os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	defer database.Close()

	auth, err := betterauth.New(ctx, betterauth.Config{
		BaseURL:       "http://localhost:3000",
		Secret:        os.Getenv("BETTER_AUTH_SECRET"),
		Database:      database,
		EmailPassword: betterauth.EmailPassword{Enabled: true},
		Social: []oauth.Provider{
			social.GitHub(social.Config{
				ClientID:     os.Getenv("GITHUB_CLIENT_ID"),
				ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET"),
			}),
		},
		Plugins: []betterauth.Plugin{
			organization.New(organization.Config{}),
			twofactor.New(twofactor.Config{}),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth)
	mux.Handle("/api/hello", auth.RequireSession(http.HandlerFunc(hello)))
	log.Fatal(http.ListenAndServe(":3000", mux))
}

func hello(w http.ResponseWriter, r *http.Request) {
	s, _ := betterauth.SessionFrom(r.Context())
	fmt.Fprintf(w, "Hello %s", s.User.Name)
}
