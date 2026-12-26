package main

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/anonymous"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
)

func init() {
	register("anonymous", func(env *Environment) betterauth.Config {
		c := withPlugins(env,
			anonymous.New(anonymous.Config{OnLink: func(_ context.Context, l anonymous.Link) error {
				env.Send("link-account", Message{"from": l.Anonymous.User.Name, "to": l.New.User.Email})
				return nil
			}}),
			magiclink.New(magiclink.Config{Send: sendMagicLink(env)}),
		)
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		return c
	})
	register("anonymous-kept", func(env *Environment) betterauth.Config {
		return withPlugins(env, anonymous.New(anonymous.Config{
			EmailDomain: "guests.example.com", DisableDeletion: true,
			GenerateName: func(context.Context) (string, error) { return "Guest", nil },
		}))
	})
}
