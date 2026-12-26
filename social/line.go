package social

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

const lineVerifyIDToken = "https://api.line.me/oauth2/v2.1/verify"

// LINE returns the LINE provider.
func LINE(c Config) oauth.Provider {
	mapping := func(raw claims) *oauth.Profile {
		return &oauth.Profile{
			Name:  raw.str("name"),
			Email: raw.str("email"),
			Image: raw.str("picture"),
			Raw:   raw,
		}
	}
	return build(c, spec{
		id:   "line",
		name: "LINE",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://access.line.me/oauth2/v2.1/authorize",
			TokenURL:         "https://api.line.me/oauth2/v2.1/token",
			UserInfoURL:      "https://api.line.me/oauth2/v2.1/userinfo",
		},
		scopes:        []string{"openid", "profile", "email"},
		features:      pkce | loginHint,
		subject:       id("sub"),
		verifyIDToken: lineCheckIDToken,
		profile: func(ctx context.Context, p *provider, t *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
			if raw, err := decodeIDToken(t.IDToken); err == nil {
				return mapping(raw), nil
			}
			return fromUserInfo(nil, mapping)(ctx, p, t, hint)
		},
	})
}

// lineCheckIDToken lets LINE verify the token. Tokens for web apps are signed
// with the channel secret and not with a published key.
func lineCheckIDToken(ctx context.Context, p *provider, token, nonce string) error {
	form := netx.Params("id_token", token, "client_id", p.cfg.ClientID)
	if nonce != "" {
		form.Set("nonce", nonce)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, lineVerifyIDToken, strings.NewReader(form.String()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var raw claims
	if err := (oauth.Fetcher{Client: p.cfg.HTTPClient}).JSON(req, &raw); err != nil {
		return err
	}
	if p.cfg.ClientID == "" || raw.str("aud") != p.cfg.ClientID {
		return errors.New("social: LINE ID token was issued to another channel")
	}
	if got := raw.str("nonce"); got != "" && got != nonce {
		return errors.New("social: LINE ID token nonce does not match")
	}
	return nil
}
