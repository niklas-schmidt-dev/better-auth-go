package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// Kick returns the Kick provider.
func Kick(c Config) oauth.Provider {
	return build(c, spec{
		id:   "kick",
		name: "Kick",
		endpoints: Endpoints{
			Authorization: "https://id.kick.com/oauth/authorize",
			Token:         "https://id.kick.com/oauth/token",
			UserInfo:      "https://api.kick.com/public/v1/users",
		},
		scopes:   []string{"user:read"},
		features: pkce,
		subject:  id("user_id"),
		profile: fromUserInfo(nil, func(res claims) *oauth.Profile {
			raw := object(firstOf(res.list("data")))
			if raw == nil {
				return nil
			}
			return &oauth.Profile{
				Name:  raw.str("name"),
				Email: raw.str("email"),
				Image: raw.str("profile_picture"),
				Raw:   raw,
			}
		}),
	})
}
