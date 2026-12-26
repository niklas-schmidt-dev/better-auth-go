package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// HuggingFace returns the Hugging Face provider.
func HuggingFace(c Config) oauth.Provider {
	return build(c, spec{
		id:   "huggingface",
		name: "Hugging Face",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://huggingface.co/oauth/authorize",
			TokenURL:         "https://huggingface.co/oauth/token",
			UserInfoURL:      "https://huggingface.co/oauth/userinfo",
		},
		scopes:   []string{"openid", "profile", "email"},
		features: pkce,
		subject:  id("sub"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:          raw.first("name", "preferred_username"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.str("picture"),
			}
		}),
	})
}
