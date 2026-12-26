package magiclink_test

import (
	"context"
	"log"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func Example() {
	sendMail := func(ctx context.Context, to, subject, text string) error { return nil }

	auth, err := betterauth.New(context.Background(), betterauth.Config{
		Plugins: []betterauth.Plugin{magiclink.New(magiclink.Config{
			Send: func(ctx context.Context, m magiclink.Mail) error {
				return sendMail(ctx, m.Email, "Sign in", "Open "+m.URL)
			},
			ExpiresIn: 10 * time.Minute,
			Storage:   secret.Hashed,
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
