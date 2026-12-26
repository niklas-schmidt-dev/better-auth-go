package social

import (
	"context"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// PayPalConfig configures [PayPal].
type PayPalConfig struct {
	Config
	// Live uses the production environment instead of the sandbox.
	Live bool
}

// PayPal returns the PayPal provider. It ignores scopes: the attributes an app
// receives are selected in the PayPal developer dashboard.
func PayPal(c PayPalConfig) oauth.Provider {
	web, api := "https://www.sandbox.paypal.com", "https://api-m.sandbox.paypal.com"
	if c.Live {
		web, api = "https://www.paypal.com", "https://api-m.paypal.com"
	}
	return build(c.Config, spec{
		id:   "paypal",
		name: "PayPal",
		endpoints: oauth.Endpoints{
			AuthorizationURL: web + "/signin/authorize",
			TokenURL:         api + "/v1/oauth2/token",
			UserInfoURL:      api + "/v1/identity/oauth2/userinfo",
		},
		features:       pkce | prompt | noScopes | needsSecret,
		auth:           oauth.AuthBasic,
		subject:        id("user_id"),
		profile:        paypalProfile,
		userInfoParams: netx.Params("schema", "paypalv1.1"),
	})
}

func paypalProfile(ctx context.Context, p *provider, t *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
	profile, err := fromUserInfo(http.Header{"Accept": {"application/json"}}, func(raw claims) *oauth.Profile {
		return &oauth.Profile{
			Name:          raw.str("name"),
			Email:         raw.str("email"),
			EmailVerified: raw.flag("email_verified"),
			Image:         raw.str("picture"),
		}
	})(ctx, p, t, hint)
	if err != nil || t.IDToken == "" {
		return profile, err
	}
	// OpenID Connect requires both to name the same user.
	token, err := decodeIDToken(t.IDToken)
	if err != nil {
		return nil, noProfile(err)
	}
	if subject := token.str("sub"); subject == "" || subject != claims(profile.Raw).present("sub", "user_id") {
		return nil, noProfile(errOtherSubject)
	}
	return profile, nil
}
