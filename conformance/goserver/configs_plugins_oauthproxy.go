package main

import (
	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthproxy"
)

func init() {
	register("oauth-proxy", func(env *Environment) betterauth.Config {
		c := withPlugins(env, oauthproxy.New(oauthproxy.Config{ProductionURL: "https://auth.example.com"}))
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		c.BaseURL = ""
		c.DynamicBaseURL = &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"localhost:3000", "auth.example.com"}, Fallback: "http://localhost:3000"}
		// Node.js takes the scheme of a request from X-Forwarded-Proto on its own.
		c.Advanced.TrustProxyHeaders = true
		c.TrustedOrigins = []string{"https://app.example.com", "http://localhost:3000", "https://auth.example.com"}
		return c
	})
}
