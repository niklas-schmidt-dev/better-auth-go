package main

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/lastloginmethod"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

func init() {
	register("last-login-method", with(func(env *Environment, c *betterauth.Config) {
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		c.Plugins = []betterauth.Plugin{
			lastloginmethod.New(lastloginmethod.Config{}),
			magiclink.New(magiclink.Config{Send: func(_ context.Context, m magiclink.Mail) error {
				env.Send("magic-link", Message{"to": m.Email, "url": m.URL, "token": m.Token})
				return nil
			}}),
		}
	}))
	register("last-login-method-stored", with(func(env *Environment, c *betterauth.Config) {
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		c.Plugins = []betterauth.Plugin{
			lastloginmethod.New(lastloginmethod.Config{StoreInDatabase: true, CookieName: "app.last_method", ExpiresIn: time.Minute}),
			username.New(username.Config{}),
		}
	}))
}
