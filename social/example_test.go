package social_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		Social: []oauth.Provider{
			social.GitHub(social.Config{ClientID: "id", ClientSecret: "secret"}),
			social.Microsoft(social.MicrosoftConfig{
				Config:   social.Config{ClientID: "id", ClientSecret: "secret", Scopes: []string{"User.Read"}},
				TenantID: "contoso.example",
			}),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}

// MapProfile adjusts what a provider reports before it becomes a user.
func ExampleConfig() {
	_ = social.GitHub(social.Config{
		ClientID: "id", ClientSecret: "secret",
		MapProfile: func(_ context.Context, p *oauth.Profile) error {
			if login, ok := p.Raw["login"].(string); ok {
				p.Name = login
			}
			return nil
		},
	})
}
