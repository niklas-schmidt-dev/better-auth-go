package lastloginmethod_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/lastloginmethod"
)

func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Plugins: []betterauth.Plugin{lastloginmethod.New(lastloginmethod.Config{
			StoreInDatabase: true,
			AllowCookie: func(ctx context.Context, _ string) (bool, error) {
				r, _ := betterauth.RequestFrom(ctx)
				return r.Cookie("consent") == "yes", nil
			},
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())

	u, err := auth.Users.ByEmail(context.Background(), "ada@example.com")
	if err != nil {
		log.Fatal(err)
	}
	log.Println(lastloginmethod.Method(u))
}
