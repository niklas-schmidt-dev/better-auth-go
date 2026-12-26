package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// SalesforceConfig configures [Salesforce].
type SalesforceConfig struct {
	Config
	// Sandbox uses test.salesforce.com instead of login.salesforce.com.
	Sandbox bool
	// LoginHost is the host of a My Domain login page. It takes precedence over
	// Sandbox.
	LoginHost string
}

// Salesforce returns the Salesforce provider.
func Salesforce(c SalesforceConfig) oauth.Provider {
	host := c.LoginHost
	switch {
	case host != "":
	case c.Sandbox:
		host = "test.salesforce.com"
	default:
		host = "login.salesforce.com"
	}
	base := "https://" + host + "/services/oauth2/"
	return build(c.Config, spec{
		id:   "salesforce",
		name: "Salesforce",
		endpoints: oauth.Endpoints{
			AuthorizationURL: base + "authorize",
			TokenURL:         base + "token",
			UserInfoURL:      base + "userinfo",
		},
		scopes:   []string{"openid", "email", "profile"},
		features: pkce | needsSecret | needsVerifier,
		subject:  id("user_id"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:          raw.str("name"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.object("photos").first("picture", "thumbnail"),
			}
		}),
	})
}
