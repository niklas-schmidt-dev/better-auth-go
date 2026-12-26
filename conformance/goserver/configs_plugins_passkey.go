package main

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/passkey"
)

func init() {
	register("passkey", func(env *Environment) betterauth.Config {
		return withPlugins(env, passkey.New(passkey.Config{RPID: "localhost", RPName: "Conformance", Origins: []string{"http://localhost:3000"}}))
	})
	register("passkey-first", func(env *Environment) betterauth.Config {
		return withPlugins(env, passkey.New(passkey.Config{
			RPID: "localhost", RPName: "Conformance", Origins: []string{"http://localhost:3000", "https://app.example.com"},
			Selection: passkey.Selection{ResidentKey: passkey.Required, UserVerification: passkey.Required},
			Registration: passkey.Registration{
				AllowSignedOut: true,
				ResolveUser: func(_ context.Context, invitation string) (passkey.User, error) {
					if invitation == "" {
						invitation = "null"
					}
					return passkey.User{ID: "new-" + invitation, Name: invitation + "@example.com", DisplayName: invitation}, nil
				},
			},
		}))
	})
}
