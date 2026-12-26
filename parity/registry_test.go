package parity_test

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/anonymous"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/captcha"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/customsession"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/electron"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/expo"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/haveibeenpwned"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/i18n"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/lastloginmethod"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/mcp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/multisession"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthpopup"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthproxy"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetap"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetimetoken"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/openapi"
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

// setup builds the plugins of one configuration in the manifest.
type setup struct {
	// requires are plugins the tested one cannot start without. What they add
	// is not compared.
	requires func() []betterauth.Plugin
	// configurations have the names and the meaning of those in
	// upstream/extract/src/plugins.ts. "default" is the plugin with nothing but
	// its mandatory options.
	configurations map[string]func() betterauth.Plugin
}

// plugins holds the Go counterpart of every plugin in the manifest, by its
// name there. A new plugin adds one entry:
//
//	"two-factor": {configurations: map[string]func() betterauth.Plugin{
//		"default": func() betterauth.Plugin { return twofactor.New(twofactor.Config{}) },
//		"otp":     func() betterauth.Plugin { return twofactor.New(twofactor.Config{SendOTP: ...}) },
//	}},
//
// Then remove its line from pending.json and run
//
//	go test ./parity -run TestManifest/two-factor
var plugins = map[string]setup{
	"sso": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return sso.New(sso.Config{}) },
		"domain-verification": func() betterauth.Plugin {
			return sso.New(sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}})
		},
		"shared-redirect": func() betterauth.Plugin { return sso.New(sso.Config{RedirectURI: "/sso/callback"}) },
		"single-logout": func() betterauth.Plugin {
			return sso.New(sso.Config{SAML: sso.SAMLOptions{SingleLogout: true}})
		},
	}},
	"scim": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin {
			return scim.New(scim.Config{Connections: []scim.Connection{{ID: "directory", Credentials: []scim.Credential{{ID: "primary", Token: "0123456789abcdef0123456789abcdef"}}}}})
		},
		"managed-connections": func() betterauth.Plugin {
			return scim.New(scim.Config{Managed: scim.ManagedConfig{Secret: "0123456789abcdef0123456789abcdef"}})
		},
	}},
	"stripe": {
		requires: func() []betterauth.Plugin {
			return []betterauth.Plugin{organization.New(organization.Config{})}
		},
		configurations: map[string]func() betterauth.Plugin{
			"default": func() betterauth.Plugin { return stripe.New(stripe.Config{Client: &stripeapi.Client{Key: "sk"}}) },
			"subscriptions": func() betterauth.Plugin {
				return stripe.New(stripe.Config{
					Client: &stripeapi.Client{Key: "sk"}, Subscriptions: stripe.Subscriptions{Enabled: true},
				})
			},
			"organization-customers": func() betterauth.Plugin {
				return stripe.New(stripe.Config{
					Client: &stripeapi.Client{Key: "sk"}, Subscriptions: stripe.Subscriptions{Enabled: true},
					Organizations: stripe.Organizations{Enabled: true},
				})
			},
		},
	},
	"generic-oauth": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return genericoauth.New(genericoauth.Config{}) },
	}},
	"oauth-popup": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return oauthpopup.New(oauthpopup.Config{}) },
	}},
	"oauth-provider": {
		requires: func() []betterauth.Plugin { return []betterauth.Plugin{jwt.New(jwt.Config{})} },
		configurations: map[string]func() betterauth.Plugin{
			"default": func() betterauth.Plugin {
				return oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"})
			},
		},
	},
	"mcp": {
		requires: func() []betterauth.Plugin { return []betterauth.Plugin{jwt.New(jwt.Config{})} },
		configurations: map[string]func() betterauth.Plugin{
			"default": func() betterauth.Plugin {
				return mcp.New(mcp.Config{Resource: "https://api.example.com/mcp", Provider: oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}})
			},
		},
	},
	"ciba": {
		requires: func() []betterauth.Plugin {
			return []betterauth.Plugin{
				jwt.New(jwt.Config{}), oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}),
			}
		},
		configurations: map[string]func() betterauth.Plugin{
			"default": func() betterauth.Plugin {
				return ciba.New(ciba.Config{ResultPage: "/ciba", Notify: func(context.Context, ciba.Notification) error { return nil }})
			},
		},
	},
	"cimd": {
		requires: func() []betterauth.Plugin {
			return []betterauth.Plugin{
				jwt.New(jwt.Config{}), oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}),
			}
		},
		configurations: map[string]func() betterauth.Plugin{
			"default": func() betterauth.Plugin { return cimd.New(cimd.Config{}) },
		},
	},
	"oauth-proxy": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return oauthproxy.New(oauthproxy.Config{}) },
	}},
	"one-tap": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return onetap.New(onetap.Config{ClientID: "id"}) },
	}},
	"siwe": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin {
			return siwe.New(siwe.Config{Domain: "example.com", VerifyMessage: func(context.Context, siwe.SignedMessage) (bool, error) { return true, nil }})
		},
	}},
	"device-authorization": {
		requires: func() []betterauth.Plugin {
			return []betterauth.Plugin{
				jwt.New(jwt.Config{}), oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}),
			}
		},
		configurations: map[string]func() betterauth.Plugin{
			"default": func() betterauth.Plugin { return deviceauthorization.New(deviceauthorization.Config{}) },
			"oauth-provider": func() betterauth.Plugin {
				return oauthprovider.NewDeviceAuthorization(deviceauthorization.Config{})
			},
		},
	},
	"jwt": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return jwt.New(jwt.Config{}) },
		"custom-jwks-path": func() betterauth.Plugin {
			return jwt.New(jwt.Config{Keys: jwt.Keys{Path: "/.well-known/jwks.json"}})
		},
	}},
	"admin": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return admin.New(admin.Config{}) },
	}},
	"organization": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return organization.New(organization.Config{}) },
		"teams": func() betterauth.Plugin {
			return organization.New(organization.Config{Teams: organization.Teams{Enabled: true}})
		},
		"dynamic-access-control": func() betterauth.Plugin {
			return organization.New(organization.Config{Control: access.New(organization.Statements()), DynamicRoles: organization.DynamicRoles{Enabled: true}})
		},
		"additional-fields": func() betterauth.Plugin {
			extra := db.TableOptions{Extra: []*db.Column{
				{Name: "reference", Kind: db.KindString, Nullable: true},
				{Name: "secretNote", Kind: db.KindString, ReadOnly: true, Hidden: true},
			}}
			return organization.New(organization.Config{
				Teams:  organization.Teams{Enabled: true},
				Tables: organization.Tables{Organization: extra, Member: extra, Invitation: extra, Team: extra},
			})
		},
	}},
	"username": {configurations: map[string]func() betterauth.Plugin{
		"default":                  func() betterauth.Plugin { return username.New(username.Config{}) },
		"without-display-username": func() betterauth.Plugin { return username.New(username.Config{DisableDisplayUsername: true}) },
	}},
	"anonymous": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return anonymous.New(anonymous.Config{}) },
	}},
	"magic-link": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin {
			return magiclink.New(magiclink.Config{Send: func(context.Context, magiclink.Mail) error { return nil }})
		},
	}},
	"email-otp": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return emailotp.New(emailotp.Config{}) },
		"change-email": func() betterauth.Plugin {
			return emailotp.New(emailotp.Config{AllowEmailChange: true, VerifyCurrentEmail: true})
		},
	}},
	"phone-number": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return phonenumber.New(phonenumber.Config{}) },
	}},
	"two-factor": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return twofactor.New(twofactor.Config{}) },
		"otp": func() betterauth.Plugin {
			return twofactor.New(twofactor.Config{OTP: twofactor.OTP{Send: func(context.Context, twofactor.Message) error { return nil }}})
		},
	}},
	"api-key": {
		configurations: map[string]func() betterauth.Plugin{
			"default": func() betterauth.Plugin { return apikey.New(apikey.Config{}) },
			"multiple-configurations": func() betterauth.Plugin {
				return apikey.New(apikey.Config{ID: "user-keys", Additional: []apikey.Kind{{ID: "org-keys", Owner: apikey.OwnerOrganization}}})
			},
		},
	},
	"one-time-token": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return onetimetoken.New(onetimetoken.Config{}) },
	}},
	"have-i-been-pwned": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return haveibeenpwned.New(haveibeenpwned.Config{}) },
	}},
	"captcha": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin {
			return captcha.New(captcha.Config{Provider: captcha.Turnstile{Secret: "secret"}})
		},
	}},
	"last-login-method": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return lastloginmethod.New(lastloginmethod.Config{}) },
		"store-in-database": func() betterauth.Plugin {
			return lastloginmethod.New(lastloginmethod.Config{StoreInDatabase: true})
		},
	}},
	"multi-session": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return multisession.New(multisession.Config{}) },
	}},
	"bearer": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return bearer.New(bearer.Config{}) },
	}},
	"custom-session": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin {
			return customsession.New(customsession.Config[*betterauth.GetSessionResult]{
				Build: func(_ context.Context, s *betterauth.GetSessionResult) (*betterauth.GetSessionResult, error) {
					return s, nil
				},
			})
		},
	}},
	"open-api": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return openapi.New(openapi.Config{}) },
	}},
	"i18n": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin {
			return i18n.New(i18n.Config{Translations: map[string]i18n.Messages{"en": {}}})
		},
	}},
	"expo": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return expo.New(expo.Config{}) },
	}},
	"electron": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return electron.New(electron.Config{}) },
	}},
	"passkey": {configurations: map[string]func() betterauth.Plugin{
		"default": func() betterauth.Plugin { return passkey.New(passkey.Config{}) },
	}},
}
