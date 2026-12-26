package main

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func init() {
	register("jwt", func(env *Environment) betterauth.Config { return withPlugins(env, jwt.New(jwt.Config{})) })
	register("jwt-options", func(env *Environment) betterauth.Config {
		return withPlugins(env, jwt.New(jwt.Config{
			Keys: jwt.Keys{
				KeyPair: jwt.KeyPair{Algorithm: jose.ES256}, Path: "/.well-known/jwks.json",
				RotationInterval: time.Hour, GracePeriod: 30 * time.Minute, Storage: secret.Plain,
			},
			Issuer: "https://issuer.example.com", Audience: []string{"https://api.example.com", "other"}, ExpiresIn: time.Hour,
			Claims: func(_ context.Context, s *betterauth.SessionUser) (map[string]any, error) {
				return map[string]any{"email": s.User.Email, "scope": "read"}, nil
			},
			Subject: func(_ context.Context, s *betterauth.SessionUser) (string, error) {
				return "session:" + s.Session.ID, nil
			},
			DisableSessionHeader: true,
		}))
	})
}
