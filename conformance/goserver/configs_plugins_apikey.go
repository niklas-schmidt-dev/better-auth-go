package main

import (
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

func init() {
	register("api-key", func(env *Environment) betterauth.Config {
		return withPlugins(env, apikey.New(apikey.Config{
			EnableMetadata: true, EnableSessions: true, RateLimit: apikey.RateLimit{Disabled: true},
		}))
	})
	register("api-key-rules", func(env *Environment) betterauth.Config {
		return withPlugins(env, apikey.New(apikey.Config{
			Prefix: "app_", KeyLength: 40, StartLength: 8,
			RequireName: true, MinNameLength: 3, MaxNameLength: 12, MinPrefixLength: 2, MaxPrefixLength: 6,
			Headers:   []string{"x-api-key", "x-app-key"},
			ExpiresIn: 24 * time.Hour, MaxExpiresIn: 30 * 24 * time.Hour,
			RateLimit:   apikey.RateLimit{Window: time.Minute, Max: 2},
			Permissions: access.Statements{"files": {"read"}},
			Additional: []apikey.Config{
				{ID: "team", Owner: apikey.OwnerOrganization, DisableHashing: true, RateLimit: apikey.RateLimit{Disabled: true}},
			},
		}), organization.New(organization.Config{}))
	})

	limited := apikey.Config{EnableMetadata: true, EnableSessions: true, RateLimit: apikey.RateLimit{Window: time.Minute, Max: 3}}
	register("api-key-secondary", func(env *Environment) betterauth.Config {
		c := limited
		c.Storage, c.Store = apikey.SecondaryStorage, env.KV
		return withPlugins(env, apikey.New(c))
	})
	register("api-key-fallback", func(env *Environment) betterauth.Config {
		c := limited
		c.Storage, c.Store = apikey.DatabaseAndSecondaryStorage, env.KV
		return withPlugins(env, apikey.New(c))
	})
	register("api-key-admin", func(env *Environment) betterauth.Config {
		c := limited
		c.DisableCustomExpiry, c.DisableStart = true, true
		return withPlugins(env, apikey.New(c), admin.New(admin.Config{}), organization.New(organization.Config{}))
	})
}
