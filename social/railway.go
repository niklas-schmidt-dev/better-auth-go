package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// Railway returns the Railway provider.
func Railway(c Config) oauth.Provider {
	return build(c, spec{
		id:   "railway",
		name: "Railway",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://backboard.railway.com/oauth/auth",
			TokenURL:         "https://backboard.railway.com/oauth/token",
			UserInfoURL:      "https://backboard.railway.com/oauth/me",
		},
		scopes:   []string{"openid", "email", "profile"},
		features: pkce,
		auth:     oauth.AuthBasic,
		subject:  id("sub"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:  raw.str("name"),
				Email: raw.str("email"),
				Image: raw.str("picture"),
			}
		}),
	})
}
