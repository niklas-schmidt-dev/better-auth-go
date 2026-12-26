package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// Figma returns the Figma provider.
func Figma(c Config) oauth.Provider {
	return build(c, spec{
		id:   "figma",
		name: "Figma",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://www.figma.com/oauth",
			TokenURL:         "https://api.figma.com/v1/oauth/token",
			UserInfoURL:      "https://api.figma.com/v1/me",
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
