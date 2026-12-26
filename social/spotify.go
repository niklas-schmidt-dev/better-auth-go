package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// Spotify returns the Spotify provider. Spotify does not verify email
// addresses.
func Spotify(c Config) oauth.Provider {
	return build(c, spec{
		id:   "spotify",
		name: "Spotify",
		endpoints: Endpoints{
			Authorization: "https://accounts.spotify.com/authorize",
			Token:         "https://accounts.spotify.com/api/token",
			UserInfo:      "https://api.spotify.com/v1/me",
		},
		scopes:   []string{"user-read-email"},
		features: pkce,
		subject:  id("id"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:  raw.str("display_name"),
				Email: raw.str("email"),
				Image: object(firstOf(raw.list("images"))).str("url"),
			}
		}),
	})
}
