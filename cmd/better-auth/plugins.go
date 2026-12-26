package main

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/anonymous"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/passkey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/siwe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

// plugins are those that change the schema, with their default options.
var plugins = map[string]func() betterauth.Plugin{
	"admin":                func() betterauth.Plugin { return admin.New(admin.Config{}) },
	"anonymous":            func() betterauth.Plugin { return anonymous.New(anonymous.Config{}) },
	"api-key":              func() betterauth.Plugin { return apikey.New(apikey.Config{}) },
	"device-authorization": func() betterauth.Plugin { return deviceauthorization.New(deviceauthorization.Config{}) },
	"jwt":                  func() betterauth.Plugin { return jwt.New(jwt.Config{}) },
	"oauth-provider": func() betterauth.Plugin {
		return oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"})
	},
	"organization": func() betterauth.Plugin { return organization.New(organization.Config{}) },
	"passkey":      func() betterauth.Plugin { return passkey.New(passkey.Config{}) },
	"phone-number": func() betterauth.Plugin { return phonenumber.New(phonenumber.Config{}) },
	"scim": func() betterauth.Plugin {
		return scim.New(scim.Config{VerifyToken: func(context.Context, *betterauth.Request, string) (*scim.Verification, error) { return nil, nil }})
	},
	"siwe": func() betterauth.Plugin {
		return siwe.New(siwe.Config{Domain: "localhost", VerifyMessage: func(context.Context, siwe.SignedMessage) (bool, error) { return false, nil }})
	},
	"sso":        func() betterauth.Plugin { return sso.New(sso.Config{}) },
	"two-factor": func() betterauth.Plugin { return twofactor.New(twofactor.Config{}) },
	"username":   func() betterauth.Plugin { return username.New(username.Config{}) },
}
