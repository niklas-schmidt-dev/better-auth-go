package social

import (
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Notion returns the Notion provider. Scopes are configured in the integration.
func Notion(c Config) oauth.Provider {
	return build(c, spec{
		id:   "notion",
		name: "Notion",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://api.notion.com/v1/oauth/authorize",
			TokenURL:         "https://api.notion.com/v1/oauth/token",
			UserInfoURL:      "https://api.notion.com/v1/users/me",
		},
		features:    loginHint,
		authorize:   oauth.AuthorizationOptions{Fixed: netx.Params("owner", "user")},
		auth:        oauth.AuthBasic,
		refreshAuth: oauth.AuthPost,
		subject:     id("id"),
		profile: fromUserInfo(http.Header{"Notion-Version": {"2022-06-28"}}, func(res claims) *oauth.Profile {
			raw := res.object("bot").object("owner").object("user")
			if raw == nil {
				return nil
			}
			return &oauth.Profile{
				Name:  raw.str("name"),
				Email: raw.object("person").str("email"),
				Image: raw.str("avatar_url"),
				Raw:   raw,
			}
		}),
	})
}
