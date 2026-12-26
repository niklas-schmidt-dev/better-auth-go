package oauthproxy_test

import (
	"context"
	"log"
	"os"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthproxy"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// Production and previews run the same code. The secret of the plugin is the only one
// that they share.
func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		BaseURL:        os.Getenv("APP_URL"),
		TrustedOrigins: []string{"https://example-*.vercel.app"},
		Social:         []oauth.Provider{social.GitHub(social.Config{ClientID: "id", ClientSecret: "secret"})},
		Plugins: []betterauth.Plugin{oauthproxy.New(oauthproxy.Config{
			ProductionURL: "https://example.com",
			Secret:        os.Getenv("OAUTH_PROXY_SECRET"),
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
