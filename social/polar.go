package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// Polar returns the Polar provider.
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
		subject:  id("id"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:          raw.first("public_name", "username"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.str("avatar_url"),
			}
		}),
	})
}
