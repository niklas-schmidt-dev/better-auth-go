package oauthprovider

import (
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	"errors"
	"maps"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

type rawJSON = jsontext.Value

// Claims that only the provider may set, since others rely on them (RFC 9068
// §2.2, RFC 7800, OpenID Connect Core §2).
var (
	reservedAccessTokenClaims = []string{"iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "auth_time", "acr", "amr", "cnf"}
	reservedIDTokenClaims     = []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "auth_time", "nonce", "acr", "amr", "azp", "sid", "at_hash", "c_hash", "s_hash"}
)

// withoutReserved removes reserved claims and says so in the log.
func (p *Plugin) withoutReserved(ctx context.Context, kind string, claims map[string]any, reserved []string) map[string]any {
	out := make(map[string]any, len(claims))
	var dropped []string
	for name, v := range claims {
		if slices.Contains(reserved, name) {
			dropped = append(dropped, name)
			continue
		}
		out[name] = v
	}
	if len(dropped) > 0 {
		slices.Sort(dropped)
		p.Auth().Logger().WarnContext(ctx, "dropped custom claims that only the OAuth provider may set", "token", kind, "claims", dropped)
	}
	return out
}

// accessTokenClaims returns the custom claims of an access token, for a JWT that
// is issued as well as for an opaque token that is introspected. The precedence,
// from low to high: extensions, the grant, the configuration, the resources.
func (p *Plugin) accessTokenClaims(ctx context.Context, in ClaimsInput, grant, resource map[string]any) (map[string]any, error) {
	claims, err := p.extensionClaims(ctx, func(e *Extension) (map[string]any, error) {
		if e.AccessTokenClaims == nil {
			return nil, nil
		}
		return e.AccessTokenClaims(ctx, in)
	})
	if err != nil {
		return nil, err
	}
	maps.Copy(claims, grant)
	if p.config.AccessTokenClaims != nil {
		custom, err := p.config.AccessTokenClaims(ctx, in)
		if err != nil {
			return nil, err
		}
		maps.Copy(claims, custom)
	}
	maps.Copy(claims, resource)
	return p.withoutReserved(ctx, "access token", claims, reservedAccessTokenClaims), nil
}

// standardClaims are the UserInfo claims the server can supply from its own user
// table, each with the scope that requests it (OpenID Connect Core §5.4). value
// returns nil for a claim the user does not have.
var standardClaims = []struct {
	name, scope string
	value       func(u *betterauth.User) any
}{
	{"name", scopeProfile, func(u *betterauth.User) any { return optionalText(u.Name, u.Name != "") }},
	{"picture", scopeProfile, func(u *betterauth.User) any { return optionalText(text(u.Image), u.Image != nil) }},
	{"given_name", scopeProfile, func(u *betterauth.User) any { given, _ := splitName(u.Name); return optionalText(given, given != "") }},
	{"family_name", scopeProfile, func(u *betterauth.User) any {
		_, family := splitName(u.Name)
		return optionalText(family, family != "")
	}},
	{"email", scopeEmail, func(u *betterauth.User) any { return u.Email }},
	{"email_verified", scopeEmail, func(u *betterauth.User) any { return u.EmailVerified }},
}

func optionalText(s string, ok bool) any {
	if !ok {
		return nil
	}
	return s
}

// splitName takes the last word as the family name, if there are several.
func splitName(name string) (given, family string) {
	parts := slices.DeleteFunc(strings.Split(name, " "), func(s string) bool { return s == "" })
	if len(parts) < 2 {
		return "", ""
	}
	last := len(parts) - 1
	return strings.Join(parts[:last], " "), parts[last]
}

func isStandardClaim(name string) bool {
	for _, c := range standardClaims {
		if c.name == name {
			return true
		}
	}
	return false
}

// supportedClaims are the claims_supported of the discovery document.
func (p *Plugin) supportedClaims() []string {
	if p.config.Advertised.Claims != nil {
		return p.config.Advertised.Claims
	}
	list := []string{"sub", "iss", "aud", "exp", "iat", "sid", "scope", "azp"}
	for _, c := range standardClaims {
		if slices.Contains(p.config.Scopes, c.scope) {
			list = append(list, c.name)
		}
	}
	return list
}

// userClaims returns the UserInfo claims that a scope or their name asks for.
func userClaims(u *betterauth.User, scopes, requested []string) map[string]any {
	claims := map[string]any{}
	for _, c := range standardClaims {
		if !slices.Contains(scopes, c.scope) && !slices.Contains(requested, c.name) {
			continue
		}
		if v := c.value(u); v != nil {
			claims[c.name] = v
		}
	}
	return claims
}

// Subject returns the identifier of a user for a client, as in its ID tokens. The
// claims of access tokens that methods of this package return have the user id.
func (p *Plugin) Subject(userID string, c *Client) (string, error) { return p.subject(userID, c) }

// subject returns how a client knows the user: by the id or, for a client with
// pairwise subjects, by a value that only this sector gets (OpenID Connect Core
// §8.1). The sector is the host of the first redirect URI.
func (p *Plugin) subject(userID string, c *Client) (string, error) {
	if text(c.SubjectType) != subjectPairwise || p.config.PairwiseSecret == "" {
		return userID, nil
	}
	if len(c.RedirectURIs) == 0 {
		return "", errors.New("oauthprovider: client " + c.ClientID + " has no redirect URI, which pairwise subjects are derived from")
	}
	u, err := netx.ParseURL(c.RedirectURIs[0])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(secret.MAC([]byte(p.config.PairwiseSecret), []byte(u.Host()+"."+userID))), nil
}

const (
	subjectPublic   = "public"
	subjectPairwise = "pairwise"
)
