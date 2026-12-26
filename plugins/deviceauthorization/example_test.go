package deviceauthorization_test

import (
	"context"
	"fmt"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
)

func Example() {
	ctx := context.Background()
	devices := deviceauthorization.New(deviceauthorization.Config{
		VerificationURI: "https://example.com/device",
		ValidateClient: func(_ context.Context, clientID string) (bool, error) {
			return clientID == "tv", nil
		},
	})
	auth, err := betterauth.New(ctx, betterauth.Config{
		Secret: "a-secret-of-at-least-32-characters", Database: memory.New(),
		Plugins: []betterauth.Plugin{devices},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	codes, err := devices.API.RequestCode.Call(ctx, deviceauthorization.CodeInput{ClientID: "tv"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Open %s and enter a code of %d characters\n", codes.VerificationURI, len(codes.UserCode))
	// Output: Open https://example.com/device and enter a code of 8 characters
}
