package captcha_test

import (
	"context"
	"log"
	"os"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/captcha"
)

func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Plugins: []betterauth.Plugin{captcha.New(captcha.Config{
			Provider: captcha.Turnstile{Secret: os.Getenv("TURNSTILE_SECRET"), Hostnames: []string{"example.com"}},
			Paths:    []string{"/sign-up/*", "/sign-in/*", "/request-password-reset"},
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
