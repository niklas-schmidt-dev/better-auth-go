package social

import "github.com/niklas-schmidt-dev/better-auth-go/oauth"

// VercelConfig configures [Vercel].
type VercelConfig struct {
	Config
	// ClientAuth authenticates the code exchange, for example with signed
	// assertions or Vercel OIDC tokens. The default sends the client secret in
	// the request body, if there is one.
	ClientAuth oauth.ClientAuth
}

// Vercel returns the Vercel provider. Its tokens cannot be refreshed.
func Vercel(c VercelConfig) oauth.Provider {
	return build(c.Config, spec{
		id:   "vercel",
		name: "Vercel",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://vercel.com/oauth/authorize",
			TokenURL:         "https://api.vercel.com/login/oauth/token",
			UserInfoURL:      "https://api.vercel.com/login/oauth/userinfo",
		},
		features: pkce | needsVerifier | noRefresh,
		auth:     c.ClientAuth,
		err:      oauth.CheckClientAuth(c.ClientAuth, c.ClientSecret != ""),
		subject:  id("sub"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			return &oauth.Profile{
				Name:          raw.present("name", "preferred_username"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.str("picture"),
			}
		}),
	})
}
