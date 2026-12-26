package social

import (
	"net/http"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// RedditConfig configures [Reddit].
type RedditConfig struct {
	Config
	// Duration is "temporary" or "permanent". Refresh tokens need "permanent".
	Duration string
}

// Reddit returns the Reddit provider. Reddit does not reveal email addresses, so
// users get a placeholder unless MapProfile sets one.
func Reddit(c RedditConfig) oauth.Provider {
	return build(c.Config, spec{
		id:   "reddit",
		name: "Reddit",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://www.reddit.com/api/v1/authorize",
			TokenURL:         "https://www.reddit.com/api/v1/access_token",
			UserInfoURL:      "https://oauth.reddit.com/api/v1/me",
		},
		scopes:    []string{"identity"},
		authorize: oauth.AuthorizationOptions{Duration: c.Duration},
		auth:      oauth.AuthBasic,
		exchangeOptions: &oauth.TokenOptions{Header: http.Header{
			"Accept":     {"text/plain"},
			"User-Agent": {userAgent},
		}},
		subject: id("id"),
		profile: fromUserInfo(http.Header{"User-Agent": {userAgent}}, func(raw claims) *oauth.Profile {
			image, _, _ := strings.Cut(raw.str("icon_img"), "?")
			return &oauth.Profile{
				Name:  raw.str("name"),
				Email: placeholderEmail("", raw.str("id"), "reddit"),
				Image: image,
			}
		}),
	})
}
