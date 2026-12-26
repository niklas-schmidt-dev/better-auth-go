package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// TwitchConfig configures [Twitch].
type TwitchConfig struct {
	Config
	// Claims are requested for the ID token. The default covers the fields of
	// the user: email, email_verified, preferred_username and picture.
	Claims []string
}

// Twitch returns the Twitch provider.
func Twitch(c TwitchConfig) oauth.Provider {
	requested := c.Claims
	if requested == nil {
		requested = []string{"email", "email_verified", "preferred_username", "picture"}
	}
	return build(c.Config, spec{
		id:   "twitch",
		name: "Twitch",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://id.twitch.tv/oauth2/authorize",
			TokenURL:         "https://id.twitch.tv/oauth2/token",
		},
		scopes:    []string{"user:read:email", "openid"},
		authorize: oauth.AuthorizationOptions{Claims: requested},
		subject:   id("sub"),
		profile: fromIDToken(func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:          raw.str("preferred_username"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.str("picture"),
			}
		}),
	})
}
