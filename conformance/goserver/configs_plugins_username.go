package main

import (
	"context"
	"regexp"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

func init() {
	register("username", func(env *Environment) betterauth.Config {
		return withPlugins(env, username.New(username.Config{}))
	})
	name := regexp.MustCompile(`^[a-zA-Z0-9-]+$`)
	register("username-rules", func(env *Environment) betterauth.Config {
		c := withPlugins(env, username.New(username.Config{
			MinLength: 5, MaxLength: 10, CaseSensitive: true, DisableDisplayUsername: true, Immutable: true,
			Validate: func(_ context.Context, s string) (bool, error) { return name.MatchString(s), nil },
		}))
		c.EmailPassword.RequireEmailVerification = true
		c.EmailVerification.Send = sendVerificationEmail(env)
		return c
	})
}
