package social

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// VK returns the VK ID provider. Users without an email address cannot sign in
// unless MapProfile sets one.
func VK(c Config) oauth.Provider {
	return build(c, spec{
		id:   "vk",
		name: "VK",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://id.vk.com/authorize",
			TokenURL:         "https://id.vk.com/oauth2/auth",
			UserInfoURL:      "https://id.vk.com/oauth2/user_info",
		},
		scopes:   []string{"email", "phone"},
		features: pkce | deviceID | needsEmail,
		subject:  id("user", "user_id"),
		profile:  vkProfile,
	})
}

func vkProfile(ctx context.Context, p *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
	if t.AccessToken == "" {
		return nil, noProfile(errors.New("there is no access token"))
	}
	form := netx.Params("access_token", t.AccessToken, "client_id", p.cfg.ClientID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoints.UserInfoURL, strings.NewReader(form.String()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return p.mapResponse(req, func(raw claims) *oauth.Profile {
		user := raw.object("user")
		extra := map[string]any{}
		for _, name := range []string{"first_name", "last_name", "birthday", "sex"} {
			copyClaim(extra, name, user, name)
		}
		return &oauth.Profile{
			Name:  user.str("first_name") + " " + user.str("last_name"),
			Email: user.str("email"),
			Image: user.str("avatar"),
			Extra: extra,
		}
	})
}
