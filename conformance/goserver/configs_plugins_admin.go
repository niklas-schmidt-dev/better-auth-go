package main

import (
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
)

func init() {
	register("admin", func(env *Environment) betterauth.Config {
		c := withPlugins(env, admin.New(admin.Config{DefaultBanReason: "Spam", BannedMessage: "You are banned. Contact support."}))
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		return c
	})
	register("admin-roles", func(env *Environment) betterauth.Config {
		const reportRead access.Permission = "report:read"
		return withPlugins(env, admin.New(admin.Config{
			Roles: access.Roles{
				"admin": access.NewRole(admin.UserCreate, admin.UserList, admin.UserGet, admin.UserSetRole, admin.UserBan, admin.UserImpersonate,
					admin.UserDelete, admin.UserSetPassword, admin.UserUpdate, admin.SessionList, admin.SessionRevoke, admin.SessionDelete, reportRead),
				"support": access.NewRole(admin.UserList, admin.UserGet, admin.SessionList),
				"user":    access.NewRole(),
			},
			AdminRoles:             []string{"admin"},
			ImpersonationExpiresIn: 10 * time.Minute,
			DefaultBanExpiresIn:    time.Hour,
		}))
	})
}
