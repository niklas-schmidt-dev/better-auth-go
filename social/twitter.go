package social

import (
	"context"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Twitter returns the X (formerly Twitter) provider. Users without a confirmed
// email address get a placeholder.
func Twitter(c Config) oauth.Provider {
	return build(c, spec{
		id:   "twitter",
		name: "Twitter",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://x.com/i/oauth2/authorize",
			TokenURL:         "https://api.x.com/2/oauth2/token",
			UserInfoURL:      "https://api.x.com/2/users/me",
		},
		scopes:   []string{"users.read", "tweet.read", "offline.access", "users.email"},
		features: pkce,
		auth:     oauth.AuthBasic,
		subject:  id("data", "id"),
		profile:  twitterProfile,
	})
}

// twitterProfile asks for the email address separately, because apps without
// access to it get an error for the whole request.
func twitterProfile(ctx context.Context, p *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
	load := func(field string) (raw claims, err error) {
		req, err := p.userInfoRequest(ctx, t, netx.Params("user.fields", field))
		if err != nil {
			return nil, err
		}
		return raw, p.fetch(req, &raw)
	}
	var (
		raw, email claims
		err        error
		work       group.Group
	)
	work.Go(func() error { raw, err = load("profile_image_url"); return nil })
	work.Go(func() error { email, _ = load("confirmed_email"); return nil })
	_ = work.Wait()
	if err != nil {
		return nil, err
	}

	user := raw.object("data")
	confirmed := email.object("data").str("confirmed_email")
	if confirmed != "" && user != nil {
		user["email"] = confirmed
	}
	return &oauth.Profile{
		Name:          user.str("name"),
		Email:         placeholderEmail(user.str("email"), user.str("id"), "twitter"),
		EmailVerified: confirmed != "",
		Image:         user.str("profile_image_url"),
		Raw:           raw,
	}, nil
}
