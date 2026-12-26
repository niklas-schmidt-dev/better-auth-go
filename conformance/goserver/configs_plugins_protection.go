package main

import (
	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/captcha"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/haveibeenpwned"
)

func init() {
	protected := func(c captcha.Config) Configure {
		return with(func(env *Environment, cfg *betterauth.Config) {
			cfg.Plugins = []betterauth.Plugin{captcha.New(c)}
			cfg.EmailPassword.SendResetPassword = sendResetPassword(env)
		})
	}
	register("captcha-turnstile", protected(captcha.Config{Provider: captcha.Turnstile{Secret: "secret"}}))
	register("captcha-recaptcha", protected(captcha.Config{Provider: captcha.ReCaptcha{Secret: "secret", MinScore: 0.5}, Paths: []string{"/sign-in/*"}}))
	register("captcha-hcaptcha", protected(captcha.Config{Provider: captcha.HCaptcha{Secret: "secret", SiteKey: "site"}}))
	register("captcha-captchafox", protected(captcha.Config{Provider: captcha.CaptchaFox{Secret: "secret", SiteKey: "site"}}))
	register("have-i-been-pwned", with(func(env *Environment, c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{haveibeenpwned.New(haveibeenpwned.Config{Message: "Choose another password."})}
		c.EmailPassword.SendResetPassword = sendResetPassword(env)
	}))
}
