package main

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func init() {
	configure := func(env *Environment, c emailotp.Config) betterauth.Config {
		c.Send = func(_ context.Context, m emailotp.Mail) error {
			env.Send("otp", Message{"to": m.Email, "otp": m.Code, "purpose": m.Purpose})
			return nil
		}
		return withPlugins(env, emailotp.New(c))
	}
	register("email-otp", func(env *Environment) betterauth.Config {
		c := configure(env, emailotp.Config{AllowEmailChange: true})
		c.User.ChangeEmail.Enabled = true
		return c
	})
	register("email-otp-strict", func(env *Environment) betterauth.Config {
		c := configure(env, emailotp.Config{
			Digits: 8, ExpiresIn: time.Minute, MaxAttempts: 2, Storage: secret.Hashed,
			DisableSignUp: true, SendOnSignUp: true, OverrideEmailVerification: true,
			AllowEmailChange: true, VerifyCurrentEmail: true,
		})
		c.EmailPassword.RequireEmailVerification = true
		c.EmailVerification.AutoSignIn = true
		return c
	})
	register("email-otp-encrypted", func(env *Environment) betterauth.Config {
		return configure(env, emailotp.Config{Storage: secret.Encrypted, Reuse: true})
	})
}
