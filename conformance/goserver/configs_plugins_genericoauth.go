package main

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
)

func init() {
	register("generic-oauth", func(env *Environment) betterauth.Config {
		provider := func(id, host string, change func(c *genericoauth.ProviderConfig)) genericoauth.ProviderConfig {
			c := genericoauth.ProviderConfig{
				ID: id, ClientID: "client", ClientSecret: "secret",
				AuthorizationURL: host + "/authorize", TokenURL: host + "/token", UserInfoURL: host + "/userinfo",
			}
			change(&c)
			return c
		}
		const idp, other = "https://idp.example.com", "https://other-idp.example.com"
		c := withPlugins(env, genericoauth.New(genericoauth.Config{Providers: []genericoauth.ProviderConfig{
			{
				ID: "discovered", DiscoveryURL: idp + "/.well-known/openid-configuration", ClientID: "client", ClientSecret: "secret",
				Scopes: []string{"openid", "email", "profile"},
			},
			provider("manual", idp, func(c *genericoauth.ProviderConfig) {
				c.Auth, c.Scopes, c.Prompt, c.AccessType = oauth.AuthBasic, []string{"email"}, "consent", "offline"
				c.AuthorizationParams, c.TokenParams = netx.Params("resource", "x"), netx.Params("extra", "1")
			}),
			provider("closed", idp, func(c *genericoauth.ProviderConfig) { c.DisableSignUp, c.ResponseMode = true, "form_post" }),
			provider("mapped", other, func(c *genericoauth.ProviderConfig) {
				c.UpdateUserInfo = true
				c.MapProfile = func(_ context.Context, p *oauth.Profile) error {
					p.Name, p.Email = "Dr. "+p.Name, "mapped-"+p.Email
					return nil
				}
			}),
			{
				ID: "logout", DiscoveryURL: other + "/.well-known/openid-configuration", EndSessionURL: other + "/logout",
				ClientID: "client", ClientSecret: "secret", Scopes: []string{"openid"},
			},
		}}))
		c.Account.Linking.TrustedProviders = []string{"discovered"}
		return c
	})
}
