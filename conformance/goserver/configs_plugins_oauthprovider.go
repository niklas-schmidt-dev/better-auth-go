package main

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func init() {
	register("oauth-provider", func(env *Environment) betterauth.Config {
		const api = "https://api.example.com"
		return withPlugins(env, jwt.New(jwt.Config{}), oauthprovider.New(oauthprovider.Config{
			LoginPage: "/login", ConsentPage: "/consent", SignUp: oauthprovider.SignUp{Page: "/register"},
			Scopes:       append(oauthprovider.DefaultScopes(), "items:read", "items:write"),
			Registration: oauthprovider.Registration{Enabled: true, Anonymous: true, Resources: []string{api}},
			Resources:    []oauthprovider.ResourceConfig{{Identifier: api, Name: "API", AllowedScopes: []string{"items:read", "items:write"}}},
			AccessTokenClaims: func(_ context.Context, in *oauthprovider.ClaimsInput) (map[string]any, error) {
				tier := "machine"
				if in.User != nil {
					tier = "user"
				}
				return map[string]any{"https://example.com/tier": tier}, nil
			},
			UserInfoClaims: func(_ context.Context, in *oauthprovider.UserInfoInput) (map[string]any, error) {
				return map[string]any{"nickname": in.User.Name}, nil
			},
			IDTokenClaims: func(context.Context, *oauthprovider.ClaimsInput) (map[string]any, error) {
				return map[string]any{"locale": "en"}, nil
			},
			AllowPrelogin: true, AllowKeyRotation: true,
			AuthorizeClient: func(_ context.Context, a oauthprovider.ClientAction) (bool, error) {
				return a.User.Email != "eve@example.com", nil
			},
		}))
	})
	register("oauth-provider-strict", func(env *Environment) betterauth.Config {
		return withPlugins(env, jwt.New(jwt.Config{DisableSessionHeader: true}), oauthprovider.New(oauthprovider.Config{
			LoginPage: "/login", ConsentPage: "/consent",
			Lifetimes: oauthprovider.Lifetimes{
				AccessToken: time.Minute, Code: 30 * time.Second, IDToken: 2 * time.Minute, RefreshToken: 10 * time.Minute,
			},
			ReuseInterval:  20 * time.Second,
			Prefix:         oauthprovider.Prefix{AccessToken: "at_", RefreshToken: "rt_", ClientSecret: "cs_"},
			PairwiseSecret: "pairwise-secret-0123456789-0123456789",
		}))
	})
	register("oauth-device", func(env *Environment) betterauth.Config {
		return withPlugins(env, jwt.New(jwt.Config{}), oauthprovider.New(oauthprovider.Config{
			LoginPage: "/login", ConsentPage: "/consent", Registration: oauthprovider.Registration{Enabled: true, Anonymous: true},
		}), oauthprovider.NewDeviceAuthorization(deviceauthorization.Config{
			VerificationURI: "/activate", Interval: 2 * time.Second, OnRequest: deviceRequest(env),
		}))
	})
}
