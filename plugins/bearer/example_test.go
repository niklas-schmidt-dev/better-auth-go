package bearer_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
)

func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Plugins:       []betterauth.Plugin{bearer.New(bearer.Config{RequireSignature: true})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
