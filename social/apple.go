package social

import (
	"cmp"
	"context"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// AppleConfig configures [Apple]. The client secret is a JWT signed with the
// key from the Apple developer account.
type AppleConfig struct {
	Config
	// BundleID is the accepted ID token audience for native apps.
	BundleID string
	// Audiences are the accepted ID token audiences. They take precedence over
	// BundleID and the client ids.
	Audiences []string
}

// Apple returns the Sign in with Apple provider.
func Apple(c AppleConfig) oauth.Provider {
	audiences := c.Audiences
	if len(audiences) == 0 && c.BundleID != "" {
		audiences = []string{c.BundleID}
	}
	return build(c.Config, spec{
		id:   "apple",
		name: "Apple",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://appleid.apple.com/auth/authorize",
			TokenURL:         "https://appleid.apple.com/auth/token",
			KeysURL:          "https://appleid.apple.com/auth/keys",
		},
		scopes:    []string{"email", "name"},
		features:  pkce | needsSecret,
		authorize: oauth.AuthorizationOptions{ResponseMode: "form_post", ResponseType: "code id_token"},
		subject:   id("sub"),
		profile:   appleProfile,
		idToken: &oauth.IDTokenRules{
			Issuers:    []string{"https://appleid.apple.com"},
			Audiences:  audiences,
			Algorithms: []jose.Algorithm{jose.RS256},
			MaxAge:     time.Hour,
			// Native iOS apps send the raw nonce here and its hash to Apple.
			HashedNonce: true,
		},
	})
}

func appleProfile(ctx context.Context, p *provider, t *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
	return fromIDToken(func(raw claims) *oauth.Profile {
		// Apple sends the name once, in the callback form.
		name := strings.TrimSpace(hint.FirstName + " " + hint.LastName)
		raw["name"] = cmp.Or(name, raw.str("name"))
		return &oauth.Profile{
			Name:          raw.str("name"),
			Email:         raw.str("email"),
			EmailVerified: raw.flag("email_verified"),
		}
	})(ctx, p, t, hint)
}
