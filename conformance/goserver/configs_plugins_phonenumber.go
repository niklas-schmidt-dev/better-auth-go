package main

import (
	"context"
	"regexp"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
)

func sendPhoneOTP(env *Environment, kind string) func(context.Context, phonenumber.Message) error {
	return func(_ context.Context, m phonenumber.Message) error {
		env.Send(kind, Message{"to": m.PhoneNumber, "otp": m.Code})
		return nil
	}
}

func init() {
	number := regexp.MustCompile(`^\+\d{8,15}$`)
	register("phone-number", func(env *Environment) betterauth.Config {
		return withPlugins(env, phonenumber.New(phonenumber.Config{
			Send: sendPhoneOTP(env, "phone-otp"), SendReset: sendPhoneOTP(env, "phone-reset-otp"),
			SignUp: &phonenumber.SignUp{GenerateEmail: func(_ context.Context, n string) (string, error) {
				return strings.Replace(n, "+", "", 1) + "@phone.example.com", nil
			}},
			OnVerify: func(_ context.Context, u *betterauth.User) error {
				env.Send("phone-verified", Message{"phoneNumber": phonenumber.PhoneNumber(u)})
				return nil
			},
			Validate: func(_ context.Context, n string) (bool, error) { return number.MatchString(n), nil },
		}))
	})
	register("phone-number-strict", func(env *Environment) betterauth.Config {
		return withPlugins(env, phonenumber.New(phonenumber.Config{
			Send: sendPhoneOTP(env, "phone-otp"), RequireVerification: true, Digits: 4, ExpiresIn: time.Minute, MaxAttempts: 2,
		}))
	})
}
