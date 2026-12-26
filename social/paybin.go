package social

import (
	"cmp"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// PaybinConfig configures [Paybin].
type PaybinConfig struct {
	Config
	// Issuer is the authorization server, by default https://idp.paybin.io.
	Issuer string
}

// Paybin returns the Paybin provider.
func Paybin(c PaybinConfig) oauth.Provider {
	issuer := cmp.Or(c.Issuer, "https://idp.paybin.io")
	return build(c.Config, spec{
		id:   "paybin",
		name: "Paybin",
		endpoints: oauth.Endpoints{
			AuthorizationURL: issuer + "/oauth2/authorize",
			TokenURL:         issuer + "/oauth2/token",
		},
		scopes:   []string{"openid", "email", "profile"},
		features: pkce | loginHint | prompt | needsSecret | needsVerifier,
		subject:  id("sub"),
		profile: fromIDToken(func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:          raw.first("name", "preferred_username"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.str("picture"),
			}
		}),
	})
}
