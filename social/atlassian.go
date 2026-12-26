package social

import (
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Atlassian returns the Atlassian provider.
func Atlassian(c Config) oauth.Provider {
	return build(c, spec{
		id:   "atlassian",
		name: "Atlassian",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://auth.atlassian.com/authorize",
			TokenURL:         "https://auth.atlassian.com/oauth/token",
			UserInfoURL:      "https://api.atlassian.com/me",
		},
		scopes:    []string{"read:jira-user", "offline_access"},
		features:  pkce | prompt | needsSecret | needsVerifier,
		authorize: oauth.AuthorizationOptions{Fixed: netx.Params("audience", "api.atlassian.com")},
		subject:   id("account_id"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:  raw.str("name"),
				Email: raw.str("email"),
				Image: raw.str("picture"),
			}
		}),
	})
}
