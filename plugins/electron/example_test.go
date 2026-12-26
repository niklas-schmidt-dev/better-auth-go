package electron_test

import (
	"context"
	"log"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/electron"
)

func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		BaseURL:        "https://example.com",
		TrustedOrigins: []string{"com.example.app:/"},
		EmailPassword:  betterauth.EmailPasswordConfig{Enabled: true},
		Plugins: []betterauth.Plugin{electron.New(electron.Config{
			ClientID:      "desktop",
			CodeExpiresIn: time.Minute,
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
