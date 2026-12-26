package genericoauth

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// The functions below complete a configuration that has at least the client id
// and secret. Fields that are set are kept.

func (c ProviderConfig) complete(d ProviderConfig) ProviderConfig {
	set := func(to *string, value string) {
		if *to == "" {
			*to = value
		}
	}
	set(&c.ID, d.ID)
	set(&c.Name, d.Name)
	set(&c.DiscoveryURL, d.DiscoveryURL)
	c.Endpoints = c.Endpoints.Or(d.Endpoints)
	if c.Scopes == nil {
		c.Scopes = d.Scopes
	}
	if c.AccountSubject == nil {
		c.AccountSubject = d.AccountSubject
	}
	c.RequireVerifiedIDToken = c.RequireVerifiedIDToken || d.RequireVerifiedIDToken
	c.load, c.err = d.load, d.err
	return c
}

func openID() []string { return []string{"openid", "profile", "email"} }

func bySub(_ context.Context, _ *oauth.Tokens, p *oauth.Profile) (string, error) {
	return idString(p.Raw["sub"]), nil
}

// Auth0 completes the configuration of an Auth0 tenant. The domain is like
// "dev-1.eu.auth0.com".
func Auth0(domain string, c ProviderConfig) ProviderConfig {
	if !strings.HasPrefix(domain, "http://") && !strings.HasPrefix(domain, "https://") {
		domain = "https://" + domain
	}
	d := ProviderConfig{ID: "auth0", Scopes: openID()}
	if u, err := netx.ParseURL(domain); err != nil {
		d.err = errors.New("the Auth0 domain is invalid")
	} else {
		d.DiscoveryURL = "https://" + u.Host() + "/.well-known/openid-configuration"
	}
	return c.complete(d)
}

// Keycloak completes the configuration of a Keycloak realm. The issuer contains
// the realm: "https://id.example.com/realms/main".
func Keycloak(issuer string, c ProviderConfig) ProviderConfig {
	return c.complete(ProviderConfig{ID: "keycloak", DiscoveryURL: discoveryURL(issuer), Scopes: openID()})
}

// Okta completes the configuration of an Okta authorization server, such as
// "https://dev-1.okta.com/oauth2/default".
func Okta(issuer string, c ProviderConfig) ProviderConfig {
	c.Auth = forTokenEndpoint(c.Auth)
	return c.complete(ProviderConfig{ID: "okta", DiscoveryURL: discoveryURL(issuer), Scopes: openID()})
}

// forTokenEndpoint keeps the issuer from client assertions, so that they are made
// for the token endpoint. Some providers document no other audience.
func forTokenEndpoint(auth oauth.ClientAuth) oauth.ClientAuth {
	sign, ok := auth.(oauth.PrivateKeyJWT)
	if !ok {
		return auth
	}
	return oauth.PrivateKeyJWT(func(ctx context.Context, r oauth.AssertionRequest) (string, error) {
		r.Issuer = ""
		return sign(ctx, r)
	})
}

func discoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}

// Gumroad completes the configuration of Gumroad.
func Gumroad(c ProviderConfig) ProviderConfig {
	return c.complete(ProviderConfig{
		ID: "gumroad", AuthorizationURL: "https://gumroad.com/oauth/authorize", TokenURL: "https://api.gumroad.com/oauth/token",
		Scopes: []string{"view_profile"},
		load: func(ctx context.Context, client *http.Client, t *oauth.Tokens) (map[string]any, error) {
			res, err := fetchUser(ctx, client, "https://api.gumroad.com/v2/user", t.AccessToken)
			if err != nil {
				return nil, err
			}
			user, ok := res["user"].(map[string]any)
			if !ok || !js.Bool(res["success"]) {
				return nil, noProfile(errors.New("Gumroad reported no success"))
			}
			return pick(user, false, "user_id", "name", "email", "profile_url"), nil
		},
	})
}

// HubSpot completes the configuration of HubSpot. It knows no name of the user,
// so that is the address.
func HubSpot(c ProviderConfig) ProviderConfig {
	return c.complete(ProviderConfig{
		ID: "hubspot", AuthorizationURL: "https://app.hubspot.com/oauth/authorize", TokenURL: "https://api.hubapi.com/oauth/v1/token",
		Scopes: []string{"oauth"},
		load: func(ctx context.Context, client *http.Client, t *oauth.Tokens) (map[string]any, error) {
			if t.AccessToken == "" {
				return nil, noProfile(errors.New("there is no access token"))
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.hubapi.com/oauth/v1/access-tokens/"+netx.EscapeComponent(t.AccessToken), nil)
			if err != nil {
				return nil, noProfile(errors.New("the access token does not fit into a URL"))
			}
			req.Header.Set("Content-Type", "application/json")
			res, err := fetch(client, req)
			if err != nil {
				return nil, err
			}
			if res["user_id"] == nil {
				signed, _ := res["signed_access_token"].(map[string]any)
				res["user_id"] = signed["userId"]
			}
			if !js.Bool(res["user_id"]) {
				return nil, noProfile(errors.New("the response has no user id"))
			}
			return pick(res, false, "user_id", "user", "user", ""), nil
		},
	})
}

// LINE completes the configuration of a LINE channel. LINE has separate channels
// for Japan, Thailand and Taiwan; give each an ID of its own, such as "line-jp".
func LINE(c ProviderConfig) ProviderConfig {
	const userInfo = "https://api.line.me/oauth2/v2.1/userinfo"
	return c.complete(ProviderConfig{
		ID: "line", AuthorizationURL: "https://access.line.me/oauth2/v2.1/authorize", TokenURL: "https://api.line.me/oauth2/v2.1/token",
		UserInfoURL: userInfo, Scopes: openID(), AccountSubject: bySub,
		load: func(ctx context.Context, client *http.Client, t *oauth.Tokens) (map[string]any, error) {
			res, err := decode(t.IDToken)
			if err != nil {
				if res, err = fetchUser(ctx, client, userInfo, t.AccessToken); err != nil {
					return nil, err
				}
			}
			return withSub(pick(res, false, "", "name", "email", "picture"), res), nil
		},
	})
}

// Patreon completes the configuration of Patreon.
func Patreon(c ProviderConfig) ProviderConfig {
	return c.complete(ProviderConfig{
		ID: "patreon", AuthorizationURL: "https://www.patreon.com/oauth2/authorize", TokenURL: "https://www.patreon.com/api/oauth2/token",
		Scopes: []string{"identity[email]"},
		load: func(ctx context.Context, client *http.Client, t *oauth.Tokens) (map[string]any, error) {
			res, err := fetchUser(ctx, client, "https://www.patreon.com/api/oauth2/v2/identity?fields[user]=email,full_name,image_url,is_email_verified", t.AccessToken)
			if err != nil {
				return nil, err
			}
			data, _ := res["data"].(map[string]any)
			attributes, ok := data["attributes"].(map[string]any)
			if !ok {
				return nil, noProfile(errors.New("the response contains no user"))
			}
			raw := pick(attributes, flag(attributes["is_email_verified"]), "", "full_name", "email", "image_url")
			setPresent(raw, "id", data["id"])
			return raw, nil
		},
	})
}

// Slack completes the configuration of Slack.
func Slack(c ProviderConfig) ProviderConfig {
	const userInfo = "https://slack.com/api/openid.connect.userInfo"
	return c.complete(ProviderConfig{
		ID: "slack", AuthorizationURL: "https://slack.com/openid/connect/authorize", TokenURL: "https://slack.com/api/openid.connect.token",
		UserInfoURL: userInfo, Scopes: openID(), AccountSubject: bySub,
		load: func(ctx context.Context, client *http.Client, t *oauth.Tokens) (map[string]any, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, userInfo, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", oauth.SchemeBearer+" "+t.AccessToken)
			res, err := fetch(client, req)
			if err != nil {
				return nil, err
			}
			if !js.Bool(res["ok"]) { // errors have status 200 here
				return nil, noProfile(errors.New("Slack reported no success"))
			}
			if res["picture"] == nil {
				res["picture"] = res["https://slack.com/user_image_512"]
			}
			return withSub(pick(res, flag(res["email_verified"]), "", "name", "email", "picture"), res), nil
		},
	})
}

// Yandex completes the configuration of Yandex.
func Yandex(c ProviderConfig) ProviderConfig {
	return c.complete(ProviderConfig{
		ID: "yandex", AuthorizationURL: "https://oauth.yandex.com/authorize", TokenURL: "https://oauth.yandex.com/token",
		Scopes: []string{"login:info", "login:email", "login:avatar"},
		load: func(ctx context.Context, client *http.Client, t *oauth.Tokens) (map[string]any, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://login.yandex.ru/info?format=json", nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "OAuth "+t.AccessToken)
			res, err := fetch(client, req)
			if err != nil {
				return nil, err
			}
			email := res["default_email"]
			if emails, _ := res["emails"].([]any); email == nil && len(emails) > 0 {
				email = emails[0]
			}
			if !js.Bool(email) {
				return nil, noProfile(errors.New("the profile has no email address"))
			}
			raw := map[string]any{"email": email, "emailVerified": false}
			setPresent(raw, "id", res["id"])
			for _, name := range []string{"display_name", "real_name", "first_name", "login"} {
				if res[name] != nil {
					raw["name"] = res[name]
					break
				}
			}
			if avatar := str(res["default_avatar_id"]); avatar != "" && !js.Bool(res["is_avatar_empty"]) {
				raw["image"] = "https://avatars.yandex.net/get-yapic/" + avatar + "/islands-200"
			}
			return raw, nil
		},
	})
}

var tenantPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// MicrosoftEntraID completes the configuration of one Entra ID tenant, given by
// its GUID. For the authorities common, organizations and consumers use
// social.Microsoft, which derives the issuer of an account from the token.
func MicrosoftEntraID(tenantID string, c ProviderConfig) ProviderConfig {
	tenant := strings.ToLower(tenantID)
	if !tenantPattern.MatchString(tenant) {
		return c.complete(ProviderConfig{
			ID:  "microsoft-entra-id",
			err: errors.New("MicrosoftEntraID requires a concrete Microsoft Entra tenant GUID; use social.Microsoft for common, organizations or consumers"),
		})
	}
	c.Auth = forTokenEndpoint(c.Auth)
	authority := "https://login.microsoftonline.com/" + tenant
	return c.complete(ProviderConfig{
		ID:                     "microsoft-entra-id",
		DiscoveryURL:           authority + "/v2.0/.well-known/openid-configuration",
		RequireVerifiedIDToken: true,
		AuthorizationURL:       authority + "/oauth2/v2.0/authorize",
		TokenURL:               authority + "/oauth2/v2.0/token",
		UserInfoURL:            entraUserInfo,
		Scopes:                 openID(),
		// The sub claim differs between the apps of a tenant, oid does not.
		AccountSubject: func(_ context.Context, _ *oauth.Tokens, p *oauth.Profile) (string, error) {
			return str(p.Raw["oid"]), nil
		},
		load: entraProfile,
	})
}

const entraUserInfo = "https://graph.microsoft.com/oidc/userinfo"

func entraProfile(ctx context.Context, client *http.Client, t *oauth.Tokens) (map[string]any, error) {
	claims, err := decode(t.IDToken)
	if err != nil {
		return nil, noProfile(err)
	}
	oid := str(claims["oid"])
	if js.TrimSpace(oid) == "" {
		return nil, noProfile(errors.New("the ID token has no oid claim"))
	}
	// Graph may add what the token leaves out, if it speaks of the same user.
	var graph map[string]any
	if t.AccessToken != "" {
		if user, err := fetchUser(ctx, client, entraUserInfo, t.AccessToken); err == nil && str(claims["sub"]) != "" && user["sub"] == claims["sub"] {
			graph = user
		}
	}
	first := func(name string) any {
		if claims[name] != nil {
			return claims[name]
		}
		return graph[name]
	}
	raw := map[string]any{}
	maps.Copy(raw, graph)
	maps.Copy(raw, claims)
	delete(raw, "name")
	if name := entraName(claims); name != "" {
		raw["name"] = name
	} else if name := entraName(graph); name != "" {
		raw["name"] = name
	}
	delete(raw, "image")
	setPresent(raw, "image", first("picture"))
	raw["emailVerified"] = false
	if raw["email"] = first("email"); raw["email"] != nil {
		// Entra only has this claim if the app registration asks for it.
		raw["emailVerified"] = flag(first("email_verified"))
		return raw, nil
	}
	placeholder, err := netx.PlaceholderEmail(oid, "microsoft-entra-id")
	if err != nil {
		return nil, noProfile(err)
	}
	raw["email"] = placeholder
	return raw, nil
}

func entraName(profile map[string]any) string {
	if profile["name"] != nil {
		return str(profile["name"])
	}
	part := func(names ...string) string {
		for _, name := range names {
			if profile[name] != nil {
				return str(profile[name])
			}
		}
		return ""
	}
	return strings.TrimSpace(part("given_name", "givenname") + " " + part("family_name", "familyname"))
}

// pick returns a raw profile with the members of a response that have the given
// names there.
func pick(res map[string]any, verified bool, id, name, email, image string) map[string]any {
	raw := map[string]any{"emailVerified": verified}
	setPresent(raw, "id", res[id])
	setPresent(raw, "name", res[name])
	setPresent(raw, "email", res[email])
	setPresent(raw, "image", res[image])
	return raw
}

func withSub(raw, res map[string]any) map[string]any {
	setPresent(raw, "sub", res["sub"])
	return raw
}
