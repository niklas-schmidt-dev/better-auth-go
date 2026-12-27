package social

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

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
		if endpoint := githubEmails(p.endpoints.UserInfoURL); endpoint == "" || load(endpoint, &emails) != nil {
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

// githubEmails returns where the addresses of a user are, given the URL of the
// user. It is "" for a URL that is not like that of GitHub.
func githubEmails(user string) string {
	u, err := url.Parse(user)
	if err != nil || !strings.HasSuffix(strings.TrimSuffix(u.Path, "/"), "/user") {
		return ""
	}
	u.RawQuery = ""
	return u.JoinPath("emails").String()
}

// userAgent is sent to the APIs that reject anonymous clients.
const userAgent = "better-auth"
