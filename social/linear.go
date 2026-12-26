package social

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

const linearViewer = `query { viewer { id name email avatarUrl active createdAt updatedAt } }`

// Linear returns the Linear provider.
func Linear(c Config) oauth.Provider {
	return build(c, spec{
		id:   "linear",
		name: "Linear",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://linear.app/oauth/authorize",
			TokenURL:         "https://api.linear.app/oauth/token",
			UserInfoURL:      "https://api.linear.app/graphql",
		},
		scopes:    []string{"read"},
		authorize: oauth.AuthorizationOptions{ScopeSeparator: ","},
		features:  loginHint,
		subject:   id("id"),
		profile:   linearProfile,
	})
}

func linearProfile(ctx context.Context, p *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
	auth, err := bearer(ctx, p.endpoints.UserInfoURL, t)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]string{"query": linearViewer})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoints.UserInfoURL, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header = auth.Header
	req.Header.Set("Content-Type", "application/json")
	return p.mapResponse(req, func(res claims) *oauth.Profile {
		raw := res.object("data").object("viewer")
		if raw == nil {
			return nil
		}
		return &oauth.Profile{
			Name:  raw.str("name"),
			Email: raw.str("email"),
			Image: raw.str("avatarUrl"),
			Raw:   raw,
		}
	})
}
