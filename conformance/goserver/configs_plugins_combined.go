package main

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/lastloginmethod"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/multisession"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetimetoken"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/passkey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// The configurations of ../reference/configs/protection.ts.
func init() {
	oneTwo := func(context.Context) ([]string, error) { return []string{"one", "two"}, nil }
	register("two-factor-messages", func(env *Environment) betterauth.Config {
		return withPlugins(env, twofactor.New(twofactor.Config{
			TOTP:        twofactor.TOTP{Disabled: true},
			OTP:         twofactor.OTP{Send: sendTwoFactorOTP(env), Storage: secret.Encrypted},
			BackupCodes: twofactor.BackupCodes{Generate: oneTwo},
			Lockout:     twofactor.Lockout{MaxFailures: -1},
		}))
	})
	register("two-factor-lenient", func(env *Environment) betterauth.Config {
		return withPlugins(env, twofactor.New(twofactor.Config{
			AllowPasswordless: true,
			TOTP:              twofactor.TOTP{AllowPasswordless: betterauth.Off},
			BackupCodes:       twofactor.BackupCodes{Generate: oneTwo, AllowPasswordless: betterauth.Off},
		}))
	})
	register("session-plugins", with(func(env *Environment, c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{
			lastloginmethod.New(lastloginmethod.Config{StoreInDatabase: true}), bearer.New(bearer.Config{}),
			twofactor.New(twofactor.Config{OTP: twofactor.OTP{Send: sendTwoFactorOTP(env)}}),
			multisession.New(multisession.Config{}), onetimetoken.New(onetimetoken.Config{Header: true}),
		}
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, ExpiresIn: time.Minute}
	}))
	register("passkey-options", func(env *Environment) betterauth.Config {
		return withPlugins(env, passkey.New(passkey.Config{
			Selection:  passkey.Selection{Attachment: passkey.Platform, ResidentKey: passkey.Discouraged, UserVerification: passkey.Discouraged},
			CookieName: "my-challenge",
			Registration: passkey.Registration{
				Algorithms: []passkey.Algorithm{passkey.RS256, passkey.ES256},
				Extensions: passkey.Extensions{"largeBlob": map[string]any{"support": "preferred"}},
				AfterVerify: func(_ context.Context, v passkey.VerifiedRegistration) (passkey.Assignment, error) {
					var passed any
					if v.Context != "" {
						passed = v.Context
					}
					env.Send("passkey-registered", Message{"user": v.User.Name, "context": passed, "aaguid": *v.Passkey.AAGUID, "id": v.Response["id"]})
					return passkey.Assignment{Name: "  Named by the server "}, nil
				},
			},
			Authentication: passkey.Authentication{
				ExtensionsFunc: func(context.Context) (passkey.Extensions, error) {
					return passkey.Extensions{"appid": "https://app.example.com"}, nil
				},
				AfterVerify: func(_ context.Context, v passkey.VerifiedAuthentication) error {
					env.Send("passkey-used", Message{"counter": v.Counter, "id": v.Response["id"]})
					return nil
				},
			},
		}))
	})
	register("passkey-invited", func(env *Environment) betterauth.Config {
		return withPlugins(env, passkey.New(passkey.Config{Registration: passkey.Registration{
			AllowSignedOut: true,
			ResolveUser: func(_ context.Context, invitation string) (passkey.User, error) {
				if invitation == "nobody" {
					return passkey.User{Name: invitation}, nil
				}
				return passkey.User{ID: "pending", Name: invitation}, nil
			},
			AfterVerify: func(ctx context.Context, v passkey.VerifiedRegistration) (passkey.Assignment, error) {
				if v.Context == "refused" {
					return passkey.Assignment{}, nil
				}
				r, _ := betterauth.RequestFrom(ctx)
				u := &betterauth.User{Name: "Invited", Email: v.Context + "@example.com"}
				if err := r.Auth().Users.Create(ctx, u, betterauth.ProvisioningSource{Method: "passkey"}); err != nil {
					return passkey.Assignment{}, err
				}
				env.Send("passkey-registered", Message{"context": v.Context})
				return passkey.Assignment{UserID: u.ID}, nil
			},
		}}))
	})
}
