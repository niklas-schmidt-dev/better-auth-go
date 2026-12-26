package social

import (
	"context"
	"fmt"
	"slices"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

const githubEmails = "https://api.github.com/user/emails"

// GitHub returns the GitHub provider.
func GitHub(c Config) oauth.Provider {
	return build(c, spec{
		id:   "github",
		name: "GitHub",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://github.com/login/oauth/authorize",
			TokenURL:         "https://github.com/login/oauth/access_token",
			UserInfoURL:      "https://api.github.com/user",
		},
		scopes:   []string{"read:user", "user:email"},
		features: pkce | loginHint | prompt,
		subject:  id("id"),
		exchange: func(ctx context.Context, p *provider, req oauth.CodeExchange) (*oauth.Tokens, error) {
			tokens, err := p.client.Exchange(ctx, req, nil)
			if err != nil {
				return nil, err
			}
			// GitHub reports a rejected code with status 200.
			if code, failed := tokens.Raw["error"]; failed {
				return nil, fmt.Errorf("social: GitHub rejected the code: %v", code)
			}
			return tokens, nil
		},
		profile: githubProfile,
	})
}

func githubProfile(ctx context.Context, p *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
	load := func(endpoint string, out any) error {
		req, err := bearer(ctx, endpoint, t)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", userAgent)
		return p.fetch(req, out)
	}
	type address struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	var (
		raw    claims
		emails []address
		err    error
		work   group.Group
	)
	work.Go(func() error { err = load(p.endpoints.UserInfoURL, &raw); return nil })
	work.Go(func() error {
		// Without the scope user:email only the public address is available.
		if load(githubEmails, &emails) != nil {
			emails = nil
		}
		return nil
	})
	_ = work.Wait()
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, noProfile(errNoUser)
	}

	if raw.str("email") == "" && len(emails) > 0 {
		primary := max(0, slices.IndexFunc(emails, func(a address) bool { return a.Primary }))
		raw["email"] = emails[primary].Email
	}
	email := raw.str("email")
	return &oauth.Profile{
		Name:  raw.first("name", "login"),
		Email: email,
		EmailVerified: slices.ContainsFunc(emails, func(a address) bool {
			return a.Email == email && a.Verified
		}),
		Image: raw.str("avatar_url"),
		Raw:   raw,
	}, nil
}

// userAgent is sent to the APIs that reject anonymous clients.
const userAgent = "better-auth"
