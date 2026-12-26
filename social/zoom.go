package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// ZoomConfig configures [Zoom].
type ZoomConfig struct {
	Config
	// DisablePKCE sends no code challenge.
	DisablePKCE bool
}

// Zoom returns the Zoom provider. It ignores scopes: they are configured in the
// Zoom app.
func Zoom(c ZoomConfig) oauth.Provider {
	return build(c.Config, spec{
		id:   "zoom",
		name: "Zoom",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://zoom.us/oauth/authorize",
			TokenURL:         "https://zoom.us/oauth/token",
			UserInfoURL:      "https://api.zoom.us/v2/users/me",
		},
		features: pkce | noScopes,
		prepare: func(req *oauth.AuthorizationRequest, _ *oauth.AuthorizationOptions) {
			if c.DisablePKCE {
				req.CodeVerifier = ""
			}
		},
		subject: id("id"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			// verified is 1 or 0.
			verified, _ := raw["verified"].(float64)
			return &oauth.Profile{
				Name:          raw.str("display_name"),
				Email:         raw.str("email"),
				EmailVerified: verified != 0 || raw.flag("verified"),
				Image:         raw.str("pic_url"),
			}
		}),
	})
}
