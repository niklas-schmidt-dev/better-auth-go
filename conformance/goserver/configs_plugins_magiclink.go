package main

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func sendMagicLink(env *Environment) func(context.Context, magiclink.Mail) error {
	return func(_ context.Context, m magiclink.Mail) error {
		msg := Message{"to": m.Email, "url": m.URL, "token": m.Token}
		if m.Metadata != nil {
			msg["metadata"] = m.Metadata
		}
		env.Send("magic-link", msg)
		return nil
	}
}

func init() {
	register("magic-link", func(env *Environment) betterauth.Config {
		return withPlugins(env, magiclink.New(magiclink.Config{Send: sendMagicLink(env)}))
	})
	register("magic-link-strict", func(env *Environment) betterauth.Config {
		return withPlugins(env, magiclink.New(magiclink.Config{
			Send: sendMagicLink(env), DisableSignUp: true, ExpiresIn: time.Minute,
			TokenStorage: secret.Hashed,
		}))
	})
}
