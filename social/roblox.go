package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// Roblox returns the Roblox provider. Roblox does not reveal email addresses, so
// users get a placeholder unless MapProfile sets one.
func Roblox(c Config) oauth.Provider {
	return build(c, spec{
		id:   "roblox",
		name: "Roblox",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://apis.roblox.com/oauth/v1/authorize",
			TokenURL:         "https://apis.roblox.com/oauth/v1/token",
			UserInfoURL:      "https://apis.roblox.com/oauth/v1/userinfo",
		},
		scopes:    []string{"openid", "profile"},
		features:  prompt,
		authorize: oauth.AuthorizationOptions{Prompt: "select_account consent"},
		subject:   id("sub"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:  raw.first("nickname", "preferred_username"),
				Email: placeholderEmail("", raw.str("sub"), "roblox"),
				Image: raw.str("picture"),
			}
		}),
	})
}
