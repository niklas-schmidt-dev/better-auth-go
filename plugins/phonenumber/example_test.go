package phonenumber_test

import (
	"context"
	"log"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
)

func Example() {
	sendText := func(ctx context.Context, to, text string) error { return nil }

	auth, err := betterauth.New(context.Background(), betterauth.Config{
		Plugins: []betterauth.Plugin{phonenumber.New(phonenumber.Config{
			Send: func(ctx context.Context, m phonenumber.Message) error {
				return sendText(ctx, m.PhoneNumber, "Your code is "+m.Code)
			},
			Validate: func(_ context.Context, number string) (bool, error) { return strings.HasPrefix(number, "+"), nil },
			// Verifying an unknown number creates a user.
			SignUp: &phonenumber.SignUp{GenerateEmail: func(_ context.Context, number string) (string, error) {
				return strings.TrimPrefix(number, "+") + "@phone.example.com", nil
			}},
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
