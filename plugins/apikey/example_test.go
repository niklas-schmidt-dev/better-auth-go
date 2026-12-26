package apikey_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
)

const ReportRead access.Permission = "report:read"

func Example() {
	ctx := context.Background()
	keys := apikey.New(apikey.Config{Prefix: "acme_", Permissions: access.Of(ReportRead)})
	auth, err := betterauth.New(ctx, betterauth.Config{Plugins: []betterauth.Plugin{keys}})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth)
	mux.Handle("GET /reports", keys.Require(ReportRead)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key, _ := apikey.KeyFrom(r.Context())
		fmt.Fprintln(w, "the reports of", key.ReferenceID)
	})))
}

// Outside of net/http, a key is checked like this.
func ExamplePlugin_Verify() {
	var keys *apikey.Plugin

	key, err := keys.Verify(context.Background(), apikey.VerifyInput{Key: "acme_...", Permissions: access.Of(ReportRead)})
	if wait, limited := apikey.RetryAfter(err); limited {
		log.Println("try again in", wait)
		return
	}
	switch {
	case errors.Is(err, apikey.ErrKeyExpired):
		log.Println("the key needs to be replaced")
	case err != nil:
		log.Println("refused:", err)
	default:
		log.Println("the user is", key.ReferenceID)
	}
}

// Users have keys for themselves and for their organizations.
func ExampleConfig() {
	_ = apikey.New(apikey.Config{
		Prefix: "usr_", EnableSessions: true,
		Additional: []apikey.Kind{{
			ID: "organization", Owner: apikey.OwnerOrganization, Prefix: "org_",
			ExpiresIn: 90 * 24 * time.Hour,
			RateLimit: betterauth.RateLimitRule{Window: time.Minute, Max: 600},
		}},
	})
}
