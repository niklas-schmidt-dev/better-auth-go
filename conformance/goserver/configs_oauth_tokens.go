package main

import (
	"context"
	"math"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// The configurations of ../reference/configs/oauth-tokens.ts.
func init() {
	const api, files = "https://api.example.com", "https://files.example.com"
	provider := func(c oauthprovider.Config) *oauthprovider.Plugin {
		c.LoginPage, c.ConsentPage, c.AnyClientResource = "/login", "/consent", true
		c.Registration.Enabled, c.Registration.Anonymous = true, true
		c.Scopes = append(oauthprovider.DefaultScopes(), "items:read", "items:write")
		c.AuthorizeClient = func(context.Context, oauthprovider.ClientAction) (bool, error) { return true, nil }
		return oauthprovider.New(c)
	}
	register("oauth-nonces", func(env *Environment) betterauth.Config {
		return withPlugins(env, jwt.New(jwt.Config{}), provider(oauthprovider.Config{
			Resources: []oauthprovider.ResourceConfig{{Identifier: api, DPoPRequired: true}},
			DPoP:      oauthprovider.DPoP{Nonce: oauthprovider.DPoPNonce{Required: true, ExpiresIn: time.Minute}},
		}))
	})
	register("oauth-grants", func(env *Environment) betterauth.Config {
		c := withPlugins(env, jwt.New(jwt.Config{}), provider(oauthprovider.Config{
			Resources:     []oauthprovider.ResourceConfig{{Identifier: api}},
			RevocableJWTs: true,
			OnTokenRevoked: func(_ context.Context, t oauthprovider.RevokedToken) error {
				reason := "revocation_request"
				if t.Reused {
					reason = "reuse_detected"
				}
				env.Send("token-revoked", Message{
					"type": string(t.Kind), "reason": reason, "user": t.UserID != "", "grant": t.GrantID != "", "token": t.TokenID != "",
					"seconds": math.Round(time.Until(t.ExpiresAt).Seconds() / 100),
				})
				return nil
			},
			BeforeIssue: func(_ context.Context, in oauthprovider.Issuance) error {
				env.Send("before-issue", Message{"grantType": in.GrantType, "scopes": notNil(in.Scopes), "user": in.User != nil, "grant": in.GrantID != "", "acr": in.AuthContext.ACR})
				if in.Client.Name != nil && *in.Client.Name == "Refused" {
					return oauthprovider.Error(http.StatusForbidden, "access_denied", "not for this client")
				}
				return nil
			},
			ResponseFields: func(_ context.Context, in oauthprovider.Issuance) (map[string]any, error) {
				return map[string]any{"issued_by": in.GrantType, "access_token": "forged", "id_token": "forged", "expires_in": 1}, nil
			},
		}))
		c.EmailPassword = betterauth.EmailPasswordConfig{Enabled: true, RevokeSessionsOnReset: true, SendResetPassword: sendResetPassword(env)}
		return c
	})
	register("oauth-formats", func(env *Environment) betterauth.Config {
		return withPlugins(env, jwt.New(jwt.Config{Keys: jwt.Keys{Additional: []jwt.KeyPair{{Algorithm: jose.ES256}}}}), provider(oauthprovider.Config{
			Resources: []oauthprovider.ResourceConfig{
				{Identifier: api},
				{Identifier: files, AccessTokenFormat: oauthprovider.FormatOpaque, Claims: map[string]any{"tier": "files", "act": "forged"}},
			},
			Lifetimes: oauthprovider.Lifetimes{
				ForGrant: func(_ context.Context, in oauthprovider.LifetimeInput) (time.Duration, error) {
					switch {
					case in.GrantType == "refresh_token":
						return 2 * time.Minute, nil
					case slices.Contains(in.Scopes, "items:write"):
						return 2 * time.Hour, nil
					case slices.Contains(in.Scopes, "items:read"):
						return 0, nil
					}
					return 600700 * time.Millisecond, nil
				},
				MaxAccessToken: 90 * time.Minute, MachineToken: 5 * time.Minute,
			},
			PairwiseAccessTokens: true, PairwiseSecret: "pairwise-secret-0123456789-0123456789",
			ReuseInterval: 30 * time.Second,
			AccessTokenClaims: func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
				return map[string]any{"reference_id": "forged", "grant_id": "own", "tenant": "t1"}, nil
			},
			Assertions: oauthprovider.Assertions{AcceptEndpoint: true},
		}))
	})
}
