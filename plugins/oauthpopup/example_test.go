package oauthpopup_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthpopup"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		TrustedOrigins: []string{"https://embedded.example.com"},
		Social:         []oauth.Provider{social.GitHub(social.Config{ClientID: "id", ClientSecret: "secret"})},
		Plugins:        []betterauth.Plugin{oauthpopup.New(oauthpopup.Config{}), bearer.New(bearer.Config{})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
