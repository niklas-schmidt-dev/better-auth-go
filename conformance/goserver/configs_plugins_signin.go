package main

import (
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/electron"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
)

// Plugins for signing in that have to agree with each other.
func init() {
	twoFactor := func(env *Environment) betterauth.Plugin {
		return twofactor.New(twofactor.Config{OTP: twofactor.OTP{Send: sendTwoFactorOTP(env)}})
	}
	register("electron-two-factor", func(env *Environment) betterauth.Config {
		return withPlugins(env, electron.New(electron.Config{ClientID: "desktop", CodeExpiresIn: 2 * time.Minute}),
			magiclink.New(magiclink.Config{Send: sendMagicLink(env)}), twoFactor(env))
	})
	register("api-key-factors", func(env *Environment) betterauth.Config {
		return withPlugins(env, apikey.New(apikey.Config{EnableSessions: true, RateLimit: betterauth.RateLimitRule{Max: -1}}),
			phonenumber.New(phonenumber.Config{Send: sendPhoneOTP(env, "phone-otp")}), organization.New(organization.Config{}), twoFactor(env))
	})
}
