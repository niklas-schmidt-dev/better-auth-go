package social

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// FacebookConfig configures [Facebook].
type FacebookConfig struct {
	Config
	// Fields are loaded in addition to id, name, email and picture. They end up
	// in Profile.Raw.
	Fields []string
	// ConfigID is the Facebook Login for Business configuration to use.
	ConfigID string
}

// Facebook returns the Facebook provider. Besides Limited Login ID tokens it
// accepts Graph access tokens as directly posted ID tokens, once Facebook has
// confirmed that they were issued to this app.
func Facebook(c FacebookConfig) oauth.Provider {
	s := spec{
		id:   "facebook",
		name: "Facebook",
		endpoints: oauth.Endpoints{
			AuthorizationURL: "https://www.facebook.com/v24.0/dialog/oauth",
			TokenURL:         "https://graph.facebook.com/v24.0/oauth/access_token",
			UserInfoURL:      "https://graph.facebook.com/me",
			KeysURL:          "https://limited.facebook.com/.well-known/oauth/openid/jwks/",
		},
		scopes:   []string{"email", "public_profile"},
		features: loginHint | needsSecret,
		subject:  anyID("sub", "id"),
		guard:    facebookGuard,
		profile: func(ctx context.Context, p *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
			return facebookProfile(ctx, p, t, c.Fields)
		},
		idToken: &oauth.IDTokenRules{
			Issuers:    []string{"https://www.facebook.com"},
			Algorithms: []jose.Algorithm{jose.RS256},
		},
		verifyIDToken: func(ctx context.Context, p *provider, token, nonce string) error {
			if !isJWT(token) {
				// An access token. Profile checks it before trusting it.
				if nonce != "" {
					return errors.New("social: an access token cannot carry a nonce")
				}
				return nil
			}
			_, err := p.idToken.Verify(ctx, token, nonce)
			return err
		},
	}
	if c.ConfigID != "" {
		s.authorize.Defaults = netx.Params("config_id", c.ConfigID)
	}
	return build(c.Config, s)
}

func isJWT(token string) bool { return strings.Count(token, ".") == 2 }

// facebookGuard binds the token a client has posted to this app before a custom
// LoadProfile uses it.
func facebookGuard(ctx context.Context, p *provider, t *oauth.Tokens) error {
	token := t.AccessToken
	if token == "" && !isJWT(t.IDToken) {
		token = t.IDToken
	}
	if token == "" {
		return nil
	}
	_, err := facebookUser(ctx, p, token)
	return err
}

// facebookUser returns the user an access token was issued for. The Graph API
// answers tokens of any app, so a token of another app must be refused here.
func facebookUser(ctx context.Context, p *provider, accessToken string) (string, error) {
	if p.cfg.ClientID == "" || p.cfg.ClientSecret == "" {
		return "", noProfile(ErrMissingCredentials)
	}
	// The endpoint that reports the app and the user of a token is next to that of
	// the user.
	u, err := url.Parse(p.endpoints.UserInfoURL)
	if err != nil {
		return "", err
	}
	u.Path, u.RawPath = strings.TrimRight(u.Path, "/"), ""
	u = u.ResolveReference(&url.URL{Path: "debug_token"})
	u.RawQuery = netx.Params("input_token", accessToken, "access_token", p.cfg.ClientID+"|"+p.cfg.ClientSecret).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	var res struct {
		Data claims `json:"data"`
	}
	if err := (oauth.Fetcher{Client: p.cfg.HTTPClient}).JSON(req, &res); err != nil {
		return "", noProfile(err)
	}
	user := res.Data.str("user_id")
	if res.Data["is_valid"] != true || user == "" || !slices.Contains(p.cfg.clientIDs(), res.Data.str("app_id")) {
		return "", noProfile(errors.New("the access token was not issued to this app"))
	}
	return user, nil
}

func facebookProfile(ctx context.Context, p *provider, t *oauth.Tokens, extraFields []string) (*oauth.Profile, error) {
	if isJWT(t.IDToken) {
		raw, err := decodeIDToken(t.IDToken)
		if err != nil {
			return nil, noProfile(err)
		}
		return &oauth.Profile{Name: raw.str("name"), Email: raw.str("email"), Image: raw.str("picture"), Raw: raw}, nil
	}
	fields := append([]string{"id", "name", "email", "picture"}, extraFields...)
	req, err := p.userInfoRequest(ctx, t, netx.Params("fields", strings.Join(fields, ",")))
	if err != nil {
		return nil, err
	}
	user, err := facebookUser(ctx, p, t.AccessToken)
	if err != nil {
		return nil, err
	}
	return p.mapResponse(req, func(raw claims) *oauth.Profile {
		if raw.str("id") != user {
			return nil
		}
		return &oauth.Profile{
			Name:          raw.str("name"),
			Email:         raw.str("email"),
			EmailVerified: raw.flag("email_verified"),
			Image:         raw.object("picture").object("data").str("url"),
		}
	})
}
