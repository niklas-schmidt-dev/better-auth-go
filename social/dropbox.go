package social

import (
	"context"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// DropboxConfig configures [Dropbox].
type DropboxConfig struct {
	Config
	// AccessType is "offline", "online" or "legacy". Refresh tokens need
	// "offline".
	AccessType string
}

// Dropbox returns the Dropbox provider.
func Dropbox(c DropboxConfig) oauth.Provider {
	s := spec{
		id:   "dropbox",
		name: "Dropbox",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://www.dropbox.com/oauth2/authorize",
			TokenURL:         "https://api.dropboxapi.com/oauth2/token",
			UserInfoURL:      "https://api.dropboxapi.com/2/users/get_current_account",
		},
		scopes:   []string{"account_info.read"},
		features: pkce,
		subject:  id("account_id"),
		profile:  dropboxProfile,
	}
	if c.AccessType != "" {
		s.authorize.Defaults = netx.Params("token_access_type", c.AccessType)
	}
	return build(c.Config, s)
}

func dropboxProfile(ctx context.Context, p *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
	req, err := bearer(ctx, p.endpoints.UserInfoURL, t)
	if err != nil {
		return nil, err
	}
	req.Method = http.MethodPost
	return p.mapResponse(req, func(raw claims) *oauth.Profile {
		return &oauth.Profile{
			Name:          raw.object("name").str("display_name"),
			Email:         raw.str("email"),
			EmailVerified: raw.flag("email_verified"),
			Image:         raw.str("profile_photo_url"),
		}
	})
}
