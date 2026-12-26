package main

import (
	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/electron"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/expo"
)

func init() {
	register("expo", func(env *Environment) betterauth.Config {
		c := withPlugins(env, expo.New(expo.Config{}))
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		c.TrustedOrigins = []string{"myapp://"}
		return c
	})
	register("electron", func(env *Environment) betterauth.Config {
		c := withPlugins(env, electron.New(electron.Config{ClientID: "desktop"}))
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		return c
	})
}
