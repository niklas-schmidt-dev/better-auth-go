package main

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/anonymous"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/multisession"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetap"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetimetoken"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/openapi"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/siwe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

func init() {
	register("open-api", func(env *Environment) betterauth.Config {
		return withPlugins(env, openapi.New(openapi.Config{}))
	})
	register("open-api-plugins", func(env *Environment) betterauth.Config {
		return withPlugins(env, openapi.New(openapi.Config{Path: "/docs", Theme: openapi.ThemeMoon, Nonce: "abc"}),
			username.New(username.Config{}), organization.New(organization.Config{}), admin.New(admin.Config{}), jwt.New(jwt.Config{}))
	})
	register("open-api-more", with(func(_ *Environment, c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{
			openapi.New(openapi.Config{}),
			anonymous.New(anonymous.Config{}),
			twofactor.New(twofactor.Config{}),
			magiclink.New(magiclink.Config{Send: func(context.Context, magiclink.Mail) error { return nil }}),
			emailotp.New(emailotp.Config{Send: func(context.Context, emailotp.Mail) error { return nil }, AllowEmailChange: true}),
			phonenumber.New(phonenumber.Config{Send: func(context.Context, phonenumber.Message) error { return nil }}),
			multisession.New(multisession.Config{}),
			onetimetoken.New(onetimetoken.Config{}),
			siwe.New(siwe.Config{
				Domain: "example.com", GenerateNonce: func(context.Context) (string, error) { return "nonce", nil },
				VerifyMessage: func(context.Context, siwe.SignedMessage) (bool, error) { return true, nil },
			}),
			onetap.New(onetap.Config{ClientID: "id"}),
			organization.New(organization.Config{
				Teams: organization.Teams{Enabled: true}, Control: access.New(organization.RoleRead), DynamicRoles: organization.DynamicRoles{Enabled: true},
				Tables: organization.Tables{Organization: db.TableOptions{Extra: []*db.Column{{Name: "region", Kind: db.KindString}}}},
			}),
			apikey.New(apikey.Config{}),
		}
		c.User.Table.Extra = []*db.Column{
			{Name: "nickname", Kind: db.KindString},
			{Name: "note", Kind: db.KindString, Nullable: true},
			{Name: "tags", Kind: db.KindStrings, Nullable: true},
			constant(&db.Column{Name: "score", Kind: db.KindInt}, int64(1)),
			{Name: "hidden", Kind: db.KindString, Nullable: true, Hidden: true},
			{Name: "readOnly", Kind: db.KindTime, Nullable: true, ReadOnly: true},
		}
		c.DisabledPaths = []string{"/sign-in/email", "/ok"}
		c.RateLimit.Storage = betterauth.RateLimitDatabase
	}))
}
