package anonymous_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/anonymous"
)

func Example() {
	moveCart := func(ctx context.Context, from, to string) error { return nil }

	auth, err := betterauth.New(context.Background(), betterauth.Config{
		Plugins: []betterauth.Plugin{anonymous.New(anonymous.Config{
			// The visitor has signed in or up. The anonymous user is deleted after this.
			OnLink: func(ctx context.Context, l anonymous.Link) error {
				return moveCart(ctx, l.Anonymous.User.ID, l.New.User.ID)
			},
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
