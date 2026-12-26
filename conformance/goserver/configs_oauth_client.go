package main

import (
	"context"
	"encoding/json/v2"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

// The configurations of ../reference/configs/oauth-client.ts.
func init() {
	const push, bound = "https://push-idp.example.com", "https://bound-idp.example.com"
	provider := func(id, issuer string, change func(c *genericoauth.ProviderConfig)) genericoauth.ProviderConfig {
		c := genericoauth.ProviderConfig{ID: id, ClientID: "client", ClientSecret: "secret", DiscoveryURL: issuer + "/.well-known/openid-configuration"}
		if change != nil {
			change(&c)
		}
		return c
	}
	assertion := func(audience oauth.AssertionAudience) func(c *genericoauth.ProviderConfig) {
		return func(c *genericoauth.ProviderConfig) {
			c.ClientSecret, c.Auth = "", must(oauth.SignedAssertion(clientKey(), oauth.AssertionOptions{Audience: audience}))
		}
	}
	register("generic-oauth-par", func(env *Environment) betterauth.Config {
		return withPlugins(env, genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{
			provider("required", push, func(c *genericoauth.ProviderConfig) {
				c.Scopes, c.Prompt = []string{"openid", "email"}, "consent"
				c.AuthorizationParams, c.TokenHeader = netx.Params("audience", "api"), http.Header{"X-Staging": {"token"}}
			}),
			provider("off", push, func(c *genericoauth.ProviderConfig) { c.PushedAuthorization = betterauth.Off }),
			provider("configured", push, func(c *genericoauth.ProviderConfig) {
				c.DiscoveryURL, c.Auth, c.PushedAuthorization = "", oauth.AuthBasic, betterauth.On
				c.Endpoints = oauth.Endpoints{
					AuthorizationURL: push + "/authorize?tenant=a%20b", TokenURL: push + "/token", UserInfoURL: push + "/userinfo", PushedAuthorizationURL: push + "/par",
				}
				c.AccountSubject = func(_ context.Context, _ *oauth.Tokens, p *oauth.Profile) (string, error) {
					sub, _ := p.Raw["sub"].(string)
					return sub, nil
				}
			}),
			provider("assertion", push, assertion("")),
			provider("endpoint-assertion", push, assertion(oauth.AudienceTokenEndpoint)),
			provider("no-endpoint", "https://idp.example.com", func(c *genericoauth.ProviderConfig) { c.PushedAuthorization = betterauth.On }),
		}}))
	})
	register("generic-oauth-dpop", func(env *Environment) betterauth.Config {
		return withPlugins(env, genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{
			provider("bound", bound, func(c *genericoauth.ProviderConfig) { c.Scopes, c.DPoPKey = []string{"email"}, clientKey() }),
			provider("pushed", bound, func(c *genericoauth.ProviderConfig) { c.PushedAuthorization, c.DPoPKey = betterauth.On, clientKey() }),
		}}))
	})
	register("sso-mapping", func(env *Environment) betterauth.Config {
		c := withPlugins(env, sso.New(sso.Config{
			MapProfile: mapEmployee, TrustEmailVerified: true,
			ResolvePrivateKey: func(context.Context, sso.PrivateKeyRequest) (*jose.Key, error) { return clientKey(), nil },
			ProvisionUser: func(_ context.Context, p sso.Provisioning) error {
				env.Send("sso-provision", Message{"email": p.User.Email, "userInfo": p.UserInfo})
				return nil
			},
			SAML: sso.SAMLOptions{AllowIDPInitiated: true},
		}))
		c.TrustedOrigins = append(c.TrustedOrigins, "https://idp.example.com", "https://saml.example.com")
		return c
	})
}

// clientKey is the key of both servers, for client assertions and DPoP proofs.
func clientKey() *jose.Key {
	var jwk jose.JWK
	const text = `{"kty":"EC","crv":"P-256","alg":"ES256","kid":"key-1","x":"IZEttP4uKANy8SK5hvFMRy8qdyEQ1kruQJig3q5j_-o","y":"Bbou2ChHZ83TPN6-GBhiXAO1d70MJeNsEaaoIX_DRdc","d":"uW9r3_6GR8wkJLgxIsvxz1mqejaTGIGXUUlqwCiMQoo"}`
	if err := json.Unmarshal([]byte(text), &jwk); err != nil {
		panic(err)
	}
	return must(jwk.Key(jose.ES256))
}

// mapEmployee asks a person's directory, as an application would.
func mapEmployee(_ context.Context, id *sso.Identity) (err error) {
	p := &id.Profile
	switch id.Account.AccountID {
	case "refused":
		p.Email = ""
	case "broken":
		return betterauth.NewError("NOT_IN_DIRECTORY", "directory unavailable").WithStatus(http.StatusForbidden)
	case "invalid":
		p.Email = "not an address"
	case "renamed":
		p.Email, p.Name, p.Image = "renamed@example.com", "Renamed", "https://app.example.com/renamed.png"
	default:
		if p.Email == "" {
			p.Email, err = netx.PlaceholderEmail(id.Account.AccountID, id.ProviderID)
		}
	}
	return err
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
