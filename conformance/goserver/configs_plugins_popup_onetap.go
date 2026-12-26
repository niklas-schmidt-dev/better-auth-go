package main

import (
	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthpopup"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetap"
)

func init() {
	register("oauth-popup", func(env *Environment) betterauth.Config {
		c := withPlugins(env, oauthpopup.New(oauthpopup.Config{}), bearer.New(bearer.Config{}))
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		return c
	})
	register("one-tap", func(env *Environment) betterauth.Config {
		c := withPlugins(env, onetap.New(onetap.Config{}))
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		return c
	})
}
