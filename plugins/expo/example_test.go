package expo_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/expo"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		BaseURL:        "https://example.com",
		TrustedOrigins: []string{"myapp://"},
		Social:         []oauth.Provider{social.GitHub(social.Config{ClientID: "id", ClientSecret: "secret"})},
		Plugins:        []betterauth.Plugin{expo.New(expo.Config{})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
