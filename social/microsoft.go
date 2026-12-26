package social

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

const (
	microsoftPhotos = "https://graph.microsoft.com/v1.0/me/photos/"
	// microsoftConsumers is the tenant of all personal accounts.
	microsoftConsumers = "9188040d-6c67-4c5b-b112-36a304b66dad"
)

// MicrosoftConfig configures [Microsoft]. The client secret is optional: public
// clients rely on PKCE.
type MicrosoftConfig struct {
	Config
	// TenantID is a tenant, or "common" (the default), "organizations" or
	// "consumers" for a class of accounts.
	TenantID string
	// Authority is the sign-in host, by default
	// https://login.microsoftonline.com. External tenants use
	// https://<tenant>.ciamlogin.com.
	Authority string
	// ClientAssertion authenticates with a certificate or a federated workload
	// identity instead of a client secret.
	ClientAssertion oauth.PrivateKeyJWT
	// PhotoSize is the width of the profile photo in pixels: 48 (the default),
	// 64, 96, 120, 240, 360, 432, 504 or 648.
	PhotoSize int
	// DisablePhoto skips the profile photo, which is stored as a data URL.
	DisablePhoto bool
}

// Microsoft returns the provider for Microsoft Entra ID and personal accounts.
func Microsoft(c MicrosoftConfig) oauth.Provider {
	tenant := cmp.Or(c.TenantID, "common")
	authority := strings.TrimRight(cmp.Or(c.Authority, "https://login.microsoftonline.com"), "/")
	base := authority + "/" + tenant
	s := spec{
		id:   "microsoft",
		name: "Microsoft EntraID",
		endpoints: oauth.Endpoints{
			AuthorizationURL: base + "/oauth2/v2.0/authorize",
			TokenURL:         base + "/oauth2/v2.0/token",
			KeysURL:          base + "/discovery/v2.0/keys",
		},
		scopes:   []string{"openid", "profile", "email", "User.Read", "offline_access"},
		features: pkce | loginHint | prompt,
		subject:  id("oid"),
		profile: func(ctx context.Context, p *provider, t *oauth.Tokens, _ oauth.ProfileHint) (*oauth.Profile, error) {
			return microsoftProfile(ctx, p, t, c)
		},
		// A refreshed token is limited to the scopes of the refresh request.
		refresh: func(ctx context.Context, p *provider, refreshToken string) (*oauth.Tokens, error) {
			scope := strings.Join(p.scopesFor(nil), " ")
			return p.client.Refresh(ctx, refreshToken, &oauth.TokenOptions{Params: netx.Params("scope", scope)})
		},
		idToken: &oauth.IDTokenRules{
			Algorithms: []jose.Algorithm{jose.RS256},
			MaxAge:     time.Hour,
			Check:      func(raw map[string]any) error { return checkTenant(raw, tenant, authority) },
		},
	}
	if c.ClientAssertion != nil {
		s.auth = c.ClientAssertion
		if c.ClientSecret != "" {
			s.err = errors.New("social: Microsoft ClientAssertion cannot be combined with ClientSecret")
		}
	}
	switch tenant {
	case "common", "organizations", "consumers":
	default:
		s.idToken.Issuers = []string{base + "/v2.0"}
	}
	return build(c.Config, s)
}

// checkTenant binds a token to an account class. The endpoints shared by several
// tenants have no fixed issuer and overlapping keys, so the signature alone does
// not tell them apart.
func checkTenant(raw claims, tenant, authority string) error {
	tid := raw.str("tid")
	switch {
	case tid == "" || raw.str("iss") != authority+"/"+tid+"/v2.0":
		return errors.New("the issuer does not match the tenant")
	case tenant == "organizations" && tid == microsoftConsumers:
		return errors.New("personal accounts are not allowed")
	case tenant == "consumers" && tid != microsoftConsumers:
		return errors.New("only personal accounts are allowed")
	}
	return nil
}

func microsoftProfile(ctx context.Context, p *provider, t *oauth.Tokens, c MicrosoftConfig) (*oauth.Profile, error) {
	raw, err := decodeIDToken(t.IDToken)
	if err != nil {
		return nil, noProfile(err)
	}
	// sub differs per app registration, only oid is stable.
	if strings.TrimSpace(raw.str("oid")) == "" {
		return nil, noProfile(errors.New("the ID token has no oid claim"))
	}
	if !c.DisablePhoto && t.AccessToken != "" {
		if photo := microsoftPhoto(ctx, p, t, cmp.Or(c.PhotoSize, 48)); photo != "" {
			raw["picture"] = photo
		}
	}
	email := raw.str("email")
	verified := raw.flag("email_verified")
	if _, reported := raw["email_verified"]; !reported && email != "" {
		verified = slices.Contains(raw.list("verified_primary_email"), any(email)) ||
			slices.Contains(raw.list("verified_secondary_email"), any(email))
	}
	return &oauth.Profile{
		Name:          raw.str("name"),
		Email:         email,
		EmailVerified: verified,
		Image:         raw.str("picture"),
		Raw:           raw,
	}, nil
}

// microsoftPhoto returns the photo as a data URL, or "" if there is none.
func microsoftPhoto(ctx context.Context, p *provider, t *oauth.Tokens, size int) string {
	side := strconv.Itoa(size)
	req, err := bearer(ctx, microsoftPhotos+side+"x"+side+"/$value", t)
	if err != nil {
		return ""
	}
	res, err := oauth.Fetcher{Client: p.cfg.HTTPClient, FollowRedirects: true}.Do(req)
	if err != nil || !res.OK() {
		return ""
	}
	return "data:image/jpeg;base64, " + base64.StdEncoding.EncodeToString(res.Body)
}
