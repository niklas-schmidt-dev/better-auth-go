package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// Figma returns the Figma provider.
func Figma(c Config) oauth.Provider {
	return build(c, spec{
		id:   "figma",
		name: "Figma",
		endpoints: Endpoints{
			Authorization: "https://www.figma.com/oauth",
			Token:         "https://api.figma.com/v1/oauth/token",
			UserInfo:      "https://api.figma.com/v1/me",
		},
		scopes:   []string{"current_user:read"},
		features: pkce | needsSecret | needsVerifier,
		auth:     oauth.AuthBasic,
		subject:  id("id"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:  raw.str("handle"),
				Email: raw.str("email"),
				Image: raw.str("img_url"),
			}
		}),
	})
}
