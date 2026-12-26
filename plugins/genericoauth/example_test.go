package genericoauth_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
)

// A provider without a discovery document needs its URLs, and MapProfile if it names
// the members of a user in its own way.
func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		Plugins: []betterauth.Plugin{genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{{
			ID: "acme", ClientID: "client", ClientSecret: "secret",
			Endpoints: oauth.Endpoints{
				AuthorizationURL: "https://id.acme.com/authorize",
				TokenURL:         "https://id.acme.com/token",
				UserInfoURL:      "https://id.acme.com/me",
			},
			Scopes:              []string{"profile", "email"},
			AuthorizationParams: netx.Params("audience", "https://api.acme.com"),
			MapProfile: func(_ context.Context, p *oauth.Profile) error {
				p.Name, _ = p.Raw["display_name"].(string)
				return nil
			},
		}}})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
