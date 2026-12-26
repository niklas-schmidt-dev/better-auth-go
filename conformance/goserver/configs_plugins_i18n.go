package main

import (
	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/i18n"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

func init() {
	register("i18n", with(func(_ *Environment, c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{
			i18n.New(i18n.Config{
				Translations: map[string]i18n.Messages{
					"en": {"INVALID_EMAIL_OR_PASSWORD": "Wrong email or password"},
					"de": {"INVALID_EMAIL_OR_PASSWORD": "E-Mail oder Passwort ist falsch", "USERNAME_IS_ALREADY_TAKEN": "Der Name ist vergeben"},
					"fr": {"INVALID_EMAIL_OR_PASSWORD": "Identifiants invalides"},
				},
				Detect: []i18n.Detector{i18n.FromCookie("locale"), i18n.FromUser("language"), i18n.FromHeader},
			}),
			username.New(username.Config{}),
		}
		c.User.Table.Extra = []*db.Column{{Name: "language", Kind: db.KindString, Nullable: true}}
	}))
}
