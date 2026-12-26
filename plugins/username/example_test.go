package username_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

func Example() {
	ctx := context.Background()
	names := username.New(username.Config{
		MinLength: 5,
		Validate:  func(_ context.Context, name string) (bool, error) { return name != "admin", nil },
	})
	auth, err := betterauth.New(ctx, betterauth.Config{
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Plugins:       []betterauth.Plugin{names},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	free, err := names.API.IsAvailable.Call(ctx, username.IsAvailableInput{Username: "ada.lovelace"})
	if err != nil {
		log.Fatal(err)
	}
	log.Println(free.Available)
}
