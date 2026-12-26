package social

import (
	"cmp"
	"regexp"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// GitLabConfig configures [GitLab].
type GitLabConfig struct {
	Config
	// Issuer is the base URL of a self-managed instance. The default is
	// https://gitlab.com.
	Issuer string
}

var slashes = regexp.MustCompile(`/{2,}`)

// GitLab returns the GitLab provider.
func GitLab(c GitLabConfig) oauth.Provider {
	scheme, host, _ := strings.Cut(cmp.Or(c.Issuer, "https://gitlab.com"), "://")
	endpoint := func(path string) string {
		return scheme + "://" + slashes.ReplaceAllString(host+path, "/")
	}
	return build(c.Config, spec{
		id:   "gitlab",
		name: "Gitlab",
		endpoints: oauth.Endpoints{
			AuthorizationURL: endpoint("/oauth/authorize"),
			TokenURL:         endpoint("/oauth/token"),
			UserInfoURL:      endpoint("/api/v4/user"),
		},
		scopes:   []string{"read_user"},
		features: pkce | loginHint,
		subject:  id("id"),
		profile: fromUserInfo(nil, func(raw claims) *oauth.Profile {
			if raw.str("state") != "active" || raw["locked"] == true {
				return nil
			}
			return &oauth.Profile{
				Name:          raw.present("name", "username"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.str("avatar_url"),
			}
		}),
	})
}
