package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// LinkedIn returns the LinkedIn provider.
func LinkedIn(c Config) oauth.Provider {
	return build(c, spec{
		id:   "linkedin",
		name: "Linkedin",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://www.linkedin.com/oauth/v2/authorization",
			TokenURL:         "https://www.linkedin.com/oauth/v2/accessToken",
			UserInfoURL:      "https://api.linkedin.com/v2/userinfo",
		},
		scopes:   []string{"profile", "email", "openid"},
		features: loginHint,
		subject:  id("sub"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:          raw.str("name"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.str("picture"),
			}
		}),
	})
}
