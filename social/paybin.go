package social

import (
	"cmp"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// PaybinConfig configures [Paybin].
type PaybinConfig struct {
	Config
	// Issuer is the authorization server, by default https://idp.paybin.io. It may
	// have a path.
	Issuer string
}

// Paybin returns the Paybin provider. The user comes from the userinfo endpoint,
// which needs an access token.
func Paybin(c PaybinConfig) oauth.Provider {
	base := strings.TrimSuffix(cmp.Or(c.Issuer, "https://idp.paybin.io"), "/") + "/oauth/"
	return build(c.Config, spec{
		id:   "paybin",
		name: "Paybin",
		endpoints: oauth.Endpoints{
			AuthorizationURL: base + "authorize",
			TokenURL:         base + "token",
			UserInfoURL:      base + "userinfo",
		},
		scopes:   []string{"openid", "email", "profile"},
		features: pkce | loginHint | prompt | needsSecret | needsVerifier,
		subject:  id("sub"),
		profile: sameSubject(fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:          raw.first("name", "preferred_username"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.str("picture"),
			}
		})),
	})
}
