package onetap_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetap"
)

// The plugin works without the redirect to Google, too. It then only needs the client id.
func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		Plugins: []betterauth.Plugin{onetap.New(onetap.Config{ClientID: "id.apps.googleusercontent.com"})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
