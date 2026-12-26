package main

import (
	"context"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/customsession"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/multisession"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetimetoken"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func init() {
	register("bearer", func(env *Environment) betterauth.Config { return withPlugins(env, bearer.New(bearer.Config{})) })
	register("bearer-signed", func(env *Environment) betterauth.Config {
		return withPlugins(env, bearer.New(bearer.Config{RequireSignature: true}))
	})
	register("multi-session", func(env *Environment) betterauth.Config {
		return withPlugins(env, multisession.New(multisession.Config{MaxSessions: 2}))
	})
	register("one-time-token", func(env *Environment) betterauth.Config {
		return withPlugins(env, onetimetoken.New(onetimetoken.Config{}))
	})
	register("one-time-token-variants", func(env *Environment) betterauth.Config {
		return withPlugins(env, onetimetoken.New(onetimetoken.Config{
			DisableClientRequests: true, ExpiresIn: time.Minute, Storage: secret.Hashed, Header: true,
		}))
	})
	register("custom-session", with(func(_ *Environment, c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{
			customsession.New(customsession.Config[customSession]{Build: buildCustomSession, DeviceSessions: true}),
			multisession.New(multisession.Config{}),
		}
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, ExpiresIn: time.Minute}
	}))
}

type customSession struct {
	User struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Upper string `json:"upper"`
	} `json:"user"`
	Session struct {
		ID    string `json:"id"`
		Token string `json:"token"`
	} `json:"session"`
	Extra struct {
		Roles   []string `json:"roles"`
		Nothing *string  `json:"nothing"`
	} `json:"extra"`
}

func buildCustomSession(_ context.Context, s *betterauth.GetSessionResult) (customSession, error) {
	var out customSession
	out.User.ID, out.User.Email, out.User.Upper = s.User.ID, s.User.Email, strings.ToUpper(s.User.Name)
	out.Session.ID, out.Session.Token = s.Session.ID, s.Session.Token
	out.Extra.Roles = []string{"a", "b"}
	return out, nil
}
