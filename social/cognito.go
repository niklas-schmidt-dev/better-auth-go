package social

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// CognitoConfig configures [Cognito]. Domain, Region and UserPoolID are
// required.
type CognitoConfig struct {
	Config
	// Domain is the host of the hosted UI, such as
	// "your-app.auth.us-east-1.amazoncognito.com".
	Domain     string
	Region     string
	UserPoolID string
	// RequireClientSecret fails sign-ins when no secret is configured.
	RequireClientSecret bool
	// IdentityProvider skips the provider picker of the hosted UI. A sign-in
	// can override it with the parameter identity_provider.
	IdentityProvider string
}

// Cognito returns the Amazon Cognito provider for one user pool.
func Cognito(c CognitoConfig) oauth.Provider {
	host := strings.TrimPrefix(strings.TrimPrefix(c.Domain, "https://"), "http://")
	const keys = "/.well-known/jwks.json"
	pool := "cognito-idp." + c.Region + ".amazonaws.com/" + c.UserPoolID
	// Pools can switch to the second issuer, which has keys of its own.
	issuer, second := "https://"+pool, "https://issuer-"+pool
	s := spec{
		id:   "cognito",
		name: "Cognito",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://" + host + "/oauth2/authorize",
			TokenURL:         "https://" + host + "/oauth2/token",
			UserInfoURL:      "https://" + host + "/oauth2/userinfo",
			KeysURL:          issuer + keys,
		},
		scopes:   []string{"openid", "profile", "email"},
		features: pkce | prompt,
		buildURL: cognitoURL,
		subject:  id("sub"),
		profile:  cognitoProfile,
		idToken: &oauth.IDTokenRules{
			Issuers:    []string{issuer, second},
			Algorithms: []jose.Algorithm{jose.RS256},
			MaxAge:     time.Hour,
		},
	}
	if c.KeysURL == "" {
		s.issuerKeys = map[string]string{second: second + keys}
	}
	if c.RequireClientSecret {
		s.features |= needsSecret
	}
	if c.IdentityProvider != "" {
		s.authorize.Defaults = netx.Params("identity_provider", c.IdentityProvider)
	}
	if c.Domain == "" || c.Region == "" || c.UserPoolID == "" {
		s.err = errors.New("social: Cognito needs Domain, Region and UserPoolID")
	}
	return build(c.Config, s)
}

// cognitoURL moves the scopes to the end of the query. Cognito does not accept
// a plus sign as their separator.
func cognitoURL(p *provider, req oauth.AuthorizationRequest, opts *oauth.AuthorizationOptions) (*url.URL, error) {
	scopes := req.Scopes
	req.Scopes = nil
	u, err := p.client.AuthorizationURL(req, opts)
	if err != nil || len(scopes) == 0 {
		return u, err
	}
	u.RawQuery += "&scope=" + strings.ReplaceAll(url.QueryEscape(strings.Join(scopes, " ")), "+", "%20")
	return u, nil
}

func cognitoProfile(ctx context.Context, p *provider, t *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
	mapping := func(raw claims) *oauth.Profile {
		return &oauth.Profile{
			Name:          raw.first("name", "given_name", "username", "cognito:username"),
			Email:         raw.str("email"),
			EmailVerified: raw.flag("email_verified"),
			Image:         raw.str("picture"),
		}
	}
	raw, err := decodeIDToken(t.IDToken)
	if err != nil {
		return fromUserInfo(nil, mapping)(ctx, p, t, hint)
	}
	profile := mapping(raw)
	raw["name"] = profile.Name
	profile.Raw = raw
	return profile, nil
}
