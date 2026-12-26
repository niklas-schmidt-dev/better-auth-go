package main

import (
	"context"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthproxy"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetap"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/siwe"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// The configurations of ../reference/configs/tokens.ts.
func init() {
	register("jwt-session-cache", func(env *Environment) betterauth.Config {
		c := withPlugins(env, jwt.New(jwt.Config{SignSessionCache: true, Keys: jwt.Keys{
			KeyPair: jwt.KeyPair{Algorithm: jose.ES256}, Additional: []jwt.KeyPair{{Algorithm: jose.EdDSA}},
		}}))
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: betterauth.CacheJWT, ExpiresIn: time.Minute}
		return c
	})
	register("generic-oauth-helpers", func(env *Environment) betterauth.Config {
		client := genericoauth.ProviderConfig{ClientID: "client", ClientSecret: "secret"}
		japan := client
		japan.ID = "line-jp"
		return withPlugins(env, genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{
			genericoauth.Gumroad(client), genericoauth.HubSpot(client), genericoauth.LINE(japan), genericoauth.Patreon(client),
			genericoauth.Slack(client), genericoauth.Yandex(client),
			genericoauth.MicrosoftEntraID("12345678-1234-1234-1234-123456789012", client),
			genericoauth.Okta("https://idp.example.com/", client), genericoauth.Auth0("idp.example.com", client),
			genericoauth.Keycloak("https://other-idp.example.com", client),
		}}))
	})
	register("generic-oauth-options", genericOAuthOptions)
	register("oauth-proxy-shared-secret", func(env *Environment) betterauth.Config {
		c := configs["oauth-proxy"](env)
		c.Plugins = []betterauth.Plugin{oauthproxy.New(oauthproxy.Config{
			ProductionURL: "https://auth.example.com", Secret: "proxy-secret-0123456789-0123456789-0123456789", MaxAge: 30 * time.Second,
		})}
		c.Account.StoreStateInCookie, c.Account.Linking.AllowDifferentEmails = true, true
		return c
	})
	register("one-tap-domain", func(env *Environment) betterauth.Config {
		c := withPlugins(env, onetap.New(onetap.Config{ClientID: "tap-id"}))
		google := credentials(env, "google")
		google.UpdateUserInfo = true
		c.Social = []oauth.Provider{social.Google(social.GoogleConfig{Config: google, HostedDomain: "company.example.com"})}
		return c
	})
	register("one-tap-alone", func(env *Environment) betterauth.Config {
		return withPlugins(env, onetap.New(onetap.Config{ClientID: "tap-id", DisableSignUp: true}))
	})
	register("siwe-email", func(env *Environment) betterauth.Config {
		c := siweConfig(env)
		c.RequireEmail, c.EmailDomain, c.LookupENS = true, "wallets.example.com", nil
		return withPlugins(env, siwe.New(c))
	})
	register("device-authorization-codes", func(env *Environment) betterauth.Config {
		return withPlugins(env, deviceauthorization.New(deviceauthorization.Config{
			ExpiresIn: 90 * time.Second, Interval: 3 * time.Second, DeviceCodeLength: 60, UserCodeLength: 6,
			VerificationURI: "https://app.example.com/activate?lang=en",
		}), bearer.New(bearer.Config{}))
	})
}

func genericOAuthOptions(env *Environment) betterauth.Config {
	const idp, discovery = "https://idp.example.com", "https://idp.example.com/.well-known/openid-configuration"
	return withPlugins(env, genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{
		{
			ID: "portal", Name: "Portal", ClientID: "client", ClientSecret: "secret", DiscoveryURL: discovery,
			AllowIDPInitiated: true, RequireEmailVerification: true, AccessTokenExpiresIn: time.Minute,
			RefreshParams: func(ctx context.Context) (netx.Query, error) {
				org := "none"
				if r, ok := betterauth.RequestFrom(ctx); ok && r.Header.Get("X-Org") != "" {
					org = r.Header.Get("X-Org")
				}
				return netx.Params("audience", org, "grant_type", "password"), nil
			},
			TokenHeader: http.Header{"X-Staging": {"token"}}, TokenParams: netx.Params("extra", "1", "code", "ignored"),
			AuthorizationParams: netx.Params("audience", "api", "nonce", "ignored", "state", "ignored"),
		},
		{
			ID: "plain", ClientID: "client", ClientSecret: "secret", Auth: oauth.AuthBasic, DisablePKCE: true, DisableImplicitSignUp: true,
			AuthorizationURL: idp + "/authorize?tenant=a%20b", TokenURL: idp + "/token", UserInfoURL: idp + "/userinfo",
			AccountSubject: func(_ context.Context, _ *oauth.Tokens, p *oauth.Profile) (string, error) {
				name, _ := p.Raw["preferred_username"].(string)
				return name, nil
			},
		},
		{
			ID: "strict", ClientID: "client", ClientSecret: "secret", DiscoveryURL: discovery, DisableNonce: true,
			PostLogoutRedirectURI: "/signed-out", EndSessionURL: idp + "/logout?x=1",
		},
		{ID: "late", ClientID: "client", ClientSecret: "secret", DiscoveryURL: "https://late-idp.example.com/.well-known/openid-configuration"},
		{ID: "empty", ClientID: "client"},
	}}))
}
