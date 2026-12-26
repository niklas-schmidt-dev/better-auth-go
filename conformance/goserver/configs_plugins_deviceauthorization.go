package main

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
)

func init() {
	register("device-authorization", func(env *Environment) betterauth.Config {
		return withPlugins(env, deviceauthorization.New(deviceauthorization.Config{
			ExpiresIn: 5 * time.Minute, Interval: 2 * time.Second, VerificationURI: "/activate",
			ValidateClient: func(_ context.Context, id string) (bool, error) { return id != "blocked", nil },
			OnRequest:      deviceRequest(env),
		}), bearer.New(bearer.Config{}))
	})
}

func deviceRequest(env *Environment) func(ctx context.Context, req deviceauthorization.CodeRequest) error {
	return func(_ context.Context, req deviceauthorization.CodeRequest) error {
		m := Message{"clientId": req.ClientID}
		if req.Scope != "" {
			m["scope"] = req.Scope
		}
		env.Send("device-request", m)
		return nil
	}
}
