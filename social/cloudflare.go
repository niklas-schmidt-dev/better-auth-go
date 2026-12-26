package social

import (
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// CloudflareConfig configures [Cloudflare].
type CloudflareConfig struct {
	Config
	// ClientAuth is the method of the OAuth client. The default is
	// oauth.AuthBasic with a client secret and oauth.AuthNone without.
	ClientAuth oauth.AuthMethod
}

// Cloudflare returns the Cloudflare provider. Clients without a secret are
// supported.
func Cloudflare(c CloudflareConfig) oauth.Provider {
	auth := c.ClientAuth
	switch {
	case auth != "":
	case c.ClientSecret != "":
		auth = oauth.AuthBasic
	default:
		auth = oauth.AuthNone
	}
	return build(c.Config, spec{
		id:   "cloudflare",
		name: "Cloudflare",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://dash.cloudflare.com/oauth2/auth",
			TokenURL:         "https://dash.cloudflare.com/oauth2/token",
			// The OpenID Connect userinfo endpoint only returns the subject.
			UserInfoURL: "https://api.cloudflare.com/client/v4/user",
		},
		scopes:   []string{"user-details.read"},
		features: pkce | noExtra,
		auth:     auth,
		err:      oauth.CheckClientAuth(auth, c.ClientSecret != ""),
		prepare: func(req *oauth.AuthorizationRequest, _ *oauth.AuthorizationOptions) {
			var distinct []string
			for _, scope := range req.Scopes {
				if !slices.Contains(distinct, scope) {
					distinct = append(distinct, scope)
				}
			}
			req.Scopes = distinct
		},
		subject: id("id"),
		profile: fromUserInfo(nil, func(res claims) *oauth.Profile {
			raw := res.object("result")
			if raw == nil || !res.flag("success") {
				return nil
			}
			name := strings.TrimSpace(raw.str("first_name") + " " + raw.str("last_name"))
			if name == "" {
				name = raw.str("email")
			}
			return &oauth.Profile{Name: name, Email: raw.str("email"), Raw: raw}
		}),
	})
}
