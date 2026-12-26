package social

import (
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Slack returns the Sign in with Slack provider.
func Slack(c Config) oauth.Provider {
	return build(c, spec{
		id:   "slack",
		name: "Slack",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://slack.com/openid/connect/authorize",
			TokenURL:         "https://slack.com/api/openid.connect.token",
			UserInfoURL:      "https://slack.com/api/openid.connect.userInfo",
		},
		scopes:         []string{"openid", "profile", "email"},
		features:       requestScopesFirst,
		subject:        id("https://slack.com/user_id"),
		userInfoMethod: http.MethodPost,
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			if raw["ok"] != true { // errors have status 200
				return nil
			}
			return &oauth.Profile{
				Name:          raw.str("name"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.first("picture", "https://slack.com/user_image_512"),
			}
		}),
	})
}
