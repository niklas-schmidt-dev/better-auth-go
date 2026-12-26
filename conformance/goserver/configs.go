package main

import (
	"context"
	"log/slog"
	"os"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// Configure returns one configuration. It runs again after every reset and
// has to return new plugin values each time.
type Configure func(env *Environment) betterauth.Config

// configs holds the configurations of ../reference/configs by name. Each
// configs_*.go file adds its own with an init function:
//
//	func init() {
//		register("magic-link", func(env *Environment) betterauth.Config {
//			return withPlugins(env, magiclink.New(magiclink.Config{...}))
//		})
//	}
var configs = map[string]Configure{}

func register(name string, c Configure) {
	if _, ok := configs[name]; ok {
		panic("configuration " + name + " is registered twice")
	}
	configs[name] = c
}

// base is what all configurations share, see ../reference/configs/base.ts.
func base(env *Environment) betterauth.Config {
	return betterauth.Config{
		AppName:        "Conformance",
		BaseURL:        env.BaseURL,
		Secret:         env.Secret,
		Database:       env.Database,
		TrustedOrigins: []string{"https://app.example.com", "https://*.preview.example.com", "myapp://"},
		EmailPassword:  betterauth.EmailPasswordConfig{Enabled: true},
		RateLimit:      betterauth.RateLimitConfig{Enabled: betterauth.Off},
		HTTPClient:     env.HTTPClient,
		LookupHost:     env.LookupIP,
		Logger:         slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
	}
}

// with returns a configuration that changes the base.
func with(change func(env *Environment, c *betterauth.Config)) Configure {
	return func(env *Environment) betterauth.Config {
		c := base(env)
		change(env, &c)
		return c
	}
}

// withPlugins returns the base configuration with plugins.
func withPlugins(env *Environment, plugins ...betterauth.Plugin) betterauth.Config {
	c := base(env)
	c.Plugins = plugins
	return c
}

func sendResetPassword(env *Environment) func(context.Context, betterauth.ResetPasswordMail) error {
	return func(_ context.Context, m betterauth.ResetPasswordMail) error {
		env.Send("reset-password", Message{"to": m.User.Email, "url": m.URL, "token": m.Token})
		return nil
	}
}

func sendVerificationEmail(env *Environment) func(context.Context, betterauth.VerificationMail) error {
	return func(_ context.Context, m betterauth.VerificationMail) error {
		env.Send("verification-email", Message{"to": m.User.Email, "url": m.URL, "token": m.Token})
		return nil
	}
}

// emails turns on everything about email, like everythingAboutEmail in
// ../reference/configs/core.ts.
func emails(env *Environment, c *betterauth.Config) {
	c.EmailPassword = betterauth.EmailPasswordConfig{Enabled: true, SendResetPassword: sendResetPassword(env)}
	c.EmailVerification = betterauth.EmailVerificationConfig{Send: sendVerificationEmail(env)}
	c.User.ChangeEmail.Enabled = true
	c.User.DeleteUser.Enabled = true
}

// notify returns a callback that puts the user's address into the outbox.
func notify(env *Environment, kind string) func(context.Context, *betterauth.User) error {
	return func(_ context.Context, u *betterauth.User) error {
		env.Send(kind, Message{"to": u.Email})
		return nil
	}
}
