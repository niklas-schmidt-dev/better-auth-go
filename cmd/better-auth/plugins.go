package main

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/anonymous"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/passkey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/siwe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

func newProvider() betterauth.Plugin {
	return oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"})
}

// plugins are those that change the schema, with their default options.
var plugins = map[string]func() betterauth.Plugin{
	"admin":     func() betterauth.Plugin { return admin.New(admin.Config{}) },
	"anonymous": func() betterauth.Plugin { return anonymous.New(anonymous.Config{}) },
	"api-key":   func() betterauth.Plugin { return apikey.New(apikey.Config{}) },
	"ciba": func() betterauth.Plugin {
		return ciba.New(ciba.Config{DisableApprovalLink: true, Notify: func(context.Context, ciba.Notification) error { return nil }})
	},
	"device-authorization": func() betterauth.Plugin { return deviceauthorization.New(deviceauthorization.Config{}) },
	"jwt":                  func() betterauth.Plugin { return jwt.New(jwt.Config{}) },
	// The tables are those of the provider. The plugin itself would also store its
	// resource, the URL of the MCP server, which is not known here.
	"mcp":            newProvider,
	"oauth-provider": newProvider,
	"organization":   func() betterauth.Plugin { return organization.New(organization.Config{}) },
	"passkey":        func() betterauth.Plugin { return passkey.New(passkey.Config{}) },
	"phone-number":   func() betterauth.Plugin { return phonenumber.New(phonenumber.Config{}) },
	"scim": func() betterauth.Plugin {
		return scim.New(scim.Config{VerifyToken: func(context.Context, string) (*scim.Verification, error) { return nil, nil }})
	},
	"siwe": func() betterauth.Plugin {
		return siwe.New(siwe.Config{Domain: "localhost", VerifyMessage: func(context.Context, siwe.SignedMessage) (bool, error) { return false, nil }})
	},
	"sso": func() betterauth.Plugin { return sso.New(sso.Config{}) },
	"stripe": func() betterauth.Plugin { // with the table subscription, which most applications need
		return stripe.New(stripe.Config{Client: &stripeapi.Client{}, Subscriptions: stripe.Subscriptions{Enabled: true}})
	},
	"two-factor": func() betterauth.Plugin { return twofactor.New(twofactor.Config{}) },
	"username":   func() betterauth.Plugin { return username.New(username.Config{}) },
}
