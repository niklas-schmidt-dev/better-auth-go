package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// Naver returns the Naver provider.
func Naver(c Config) oauth.Provider {
	return build(c, spec{
		id:   "naver",
		name: "Naver",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://nid.naver.com/oauth2.0/authorize",
			TokenURL:         "https://nid.naver.com/oauth2.0/token",
			UserInfoURL:      "https://openapi.naver.com/v1/nid/me",
		},
		scopes:  []string{"profile", "email"},
		subject: id("response", "id"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			if raw.str("resultcode") != "00" {
				return nil
			}
			user := raw.object("response")
			return &oauth.Profile{
				Name:  user.first("name", "nickname"),
				Email: user.str("email"),
				Image: user.str("profile_image"),
			}
		}),
	})
}
