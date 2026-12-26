package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// Polar returns the Polar provider. The user can also be an organization, which
// may have no email address.
func Polar(c Config) oauth.Provider {
	return build(c, spec{
		id:   "polar",
		name: "Polar",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://polar.sh/oauth2/authorize",
			TokenURL:         "https://api.polar.sh/v1/oauth2/token",
			UserInfoURL:      "https://api.polar.sh/v1/oauth2/userinfo",
		},
		scopes:   []string{"openid", "profile", "email"},
		features: pkce | prompt,
		subject:  id("sub"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:          raw.str("name"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
			}
		}),
	})
}
