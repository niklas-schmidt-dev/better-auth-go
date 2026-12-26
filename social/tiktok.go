package social

import (
	"cmp"
	"context"
	"net/url"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// TikTokConfig configures [TikTok].
type TikTokConfig struct {
	Config
	// ClientKey is TikTok's name for the client id. It takes precedence over
	// ClientID.
	ClientKey string
}

// TikTok returns the TikTok provider. TikTok does not reveal email addresses, so
// users get a placeholder unless MapProfile sets one.
func TikTok(c TikTokConfig) oauth.Provider {
	c.ClientID = cmp.Or(c.ClientKey, c.ClientID)
	return build(c.Config, spec{
		id:   "tiktok",
		name: "TikTok",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://www.tiktok.com/v2/auth/authorize",
			TokenURL:         "https://open.tiktokapis.com/v2/oauth/token/",
			UserInfoURL:      "https://open.tiktokapis.com/v2/user/info/",
		},
		scopes:   []string{"user.info.profile"},
		features: pkce,
		buildURL: tiktokURL,
		auth: oauth.ClientAuthFunc(func(_ context.Context, r *oauth.TokenRequest) error {
			r.Body.Set("client_key", r.ClientID)
			r.Body.Set("client_secret", r.ClientSecret)
			return nil
		}),
		subject:        id("data", "user", "open_id"),
		userInfoParams: netx.Params("fields", "open_id,avatar_large_url,display_name,username"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			user := raw.object("data").object("user")
			return &oauth.Profile{
				Name:  user.first("display_name", "username"),
				Email: placeholderEmail(user.str("email"), user.str("open_id"), "tiktok"),
				Image: user.str("avatar_large_url"),
			}
		}),
	})
}

// tiktokURL builds the authorization URL by hand: the client id is called
// client_key and the scopes are separated by commas.
func tiktokURL(p *provider, req oauth.AuthorizationRequest, _ *oauth.AuthorizationOptions) (*url.URL, error) {
	return p.manualURL(req, netx.Params(
		"scope", strings.Join(req.Scopes, ","),
		"response_type", "code",
		"client_key", p.cfg.ClientID,
		"redirect_uri", cmp.Or(p.cfg.RedirectURI, req.RedirectURI),
		"state", req.State,
	), "client_key")
}
