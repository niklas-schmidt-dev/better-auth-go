package social

import (
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// TwitchConfig configures [Twitch].
type TwitchConfig struct {
	Config
	// Claims are requested for the ID token, for applications that read it. The
	// default is email, email_verified, preferred_username and picture.
	Claims []string
}

// Twitch returns the Twitch provider. The user comes from the Twitch API, which
// needs an access token.
func Twitch(c TwitchConfig) oauth.Provider {
	requested := c.Claims
	if requested == nil {
		requested = []string{"email", "email_verified", "preferred_username", "picture"}
	}
	return build(c.Config, spec{
		id:   "twitch",
		name: "Twitch",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://id.twitch.tv/oauth2/authorize",
			TokenURL:         "https://id.twitch.tv/oauth2/token",
			UserInfoURL:      "https://api.twitch.tv/helix/users",
		},
		scopes:    []string{"user:read:email", "openid"},
		authorize: oauth.AuthorizationOptions{Claims: requested},
		subject:   id("sub"),
		profile: sameSubject(fromUserInfo(http.Header{"Client-Id": {c.ClientID}}, func(res claims) *oauth.Profile {
			user := object(firstOf(res.list("data")))
			if user.str("id") == "" {
				return nil
			}
			// In the shape of the ID token. Only verified addresses are returned.
			raw := claims{"sub": user["id"], "email_verified": user.str("email") != ""}
			copyClaim(raw, "preferred_username", user, "display_name")
			copyClaim(raw, "email", user, "email")
			copyClaim(raw, "picture", user, "profile_image_url")
			return &oauth.Profile{
				Name:          raw.str("preferred_username"),
				Email:         raw.str("email"),
				EmailVerified: raw.flag("email_verified"),
				Image:         raw.str("picture"),
				Raw:           raw,
			}
		})),
	})
}
