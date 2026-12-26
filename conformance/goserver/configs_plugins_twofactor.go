package main

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func init() {
	register("two-factor", func(env *Environment) betterauth.Config {
		return withPlugins(env, twofactor.New(twofactor.Config{
			Issuer:  "Conformance App",
			OTP:     twofactor.OTP{Send: sendTwoFactorOTP(env)},
			Lockout: twofactor.Lockout{MaxFailures: 6},
		}), username.New(username.Config{}))
	})
	register("two-factor-variants", with(func(env *Environment, c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{twofactor.New(twofactor.Config{
			DisableSetupVerification: true, AllowPasswordless: true,
			TOTP: twofactor.TOTP{Digits: 8, Period: time.Minute},
			OTP: twofactor.OTP{
				Send: sendTwoFactorOTP(env), Digits: 8, ExpiresIn: time.Minute, MaxAttempts: 2,
				Storage: secret.Hashed,
			},
			BackupCodes:            twofactor.BackupCodes{Count: 3, Length: 12, Storage: secret.Plain},
			TrustedDeviceExpiresIn: time.Hour,
			ChallengeExpiresIn:     2 * time.Minute,
		})}
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, ExpiresIn: time.Minute}
	}))
}

func sendTwoFactorOTP(env *Environment) func(context.Context, twofactor.Message) error {
	return func(_ context.Context, m twofactor.Message) error {
		env.Send("two-factor-otp", Message{"to": m.User.Email, "otp": m.Code})
		return nil
	}
}
