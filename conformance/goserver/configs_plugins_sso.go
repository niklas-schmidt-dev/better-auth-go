package main

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

// The configurations "sso*" of ../reference/configs/enterprise.ts.
func init() {
	ssoConfig := func(make func(env *Environment) []betterauth.Plugin) Configure {
		return func(env *Environment) betterauth.Config {
			c := withPlugins(env, make(env)...)
			c.TrustedOrigins = append(c.TrustedOrigins, "https://idp.example.com", "https://other-idp.example.com", "https://saml.example.com")
			return c
		}
	}
	one := func(make func(env *Environment) sso.Config) Configure {
		return ssoConfig(func(env *Environment) []betterauth.Plugin {
			c := make(env)
			c.LookupHost = env.LookupIP
			return []betterauth.Plugin{sso.New(c)}
		})
	}
	register("sso", ssoConfig(func(env *Environment) []betterauth.Plugin {
		return []betterauth.Plugin{organization.New(organization.Config{}), sso.New(sso.Config{
			MaxProviders: 3, LookupHost: env.LookupIP,
			ProvisionUser: func(_ context.Context, p sso.Provisioning) error {
				env.Send("sso-provision", Message{"email": p.User.Email, "provider": p.Provider.ProviderID})
				return nil
			},
		})}
	}))
	register("sso-domain", one(func(env *Environment) sso.Config {
		return sso.Config{
			DomainVerification: sso.DomainVerification{Enabled: true, TokenPrefix: "conformance", LookupTXT: env.LookupTXT},
			RedirectURI:        "/sso/callback", DisableImplicitSignUp: true,
		}
	}))
	register("sso-saml", one(func(env *Environment) sso.Config {
		return sso.Config{
			SAML: sso.SAMLOptions{SingleLogout: true, AllowIDPInitiated: true, IDPInitiatedCallbackURL: "/from-idp"},
			ProvisionUser: func(_ context.Context, p sso.Provisioning) error {
				env.Send("sso-provision", Message{"email": p.User.Email})
				return nil
			},
		}
	}))
	register("sso-saml-closed", one(func(*Environment) sso.Config { return sso.Config{DisableImplicitSignUp: true} }))
	register("sso-saml-trusted", one(func(*Environment) sso.Config { return sso.Config{TrustEmailVerified: true} }))
	register("sso-saml-domain", one(func(env *Environment) sso.Config {
		return sso.Config{DomainVerification: sso.DomainVerification{Enabled: true, TokenPrefix: "conformance", LookupTXT: env.LookupTXT}}
	}))
	register("sso-saml-strict", one(func(*Environment) sso.Config {
		return sso.Config{SAML: sso.SAMLOptions{RequireTimestamps: true, Leeway: time.Second}}
	}))
}
