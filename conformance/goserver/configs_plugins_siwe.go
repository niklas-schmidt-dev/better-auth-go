package main

import (
	"context"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/siwe"
)

func init() {
	register("siwe", func(env *Environment) betterauth.Config { return withPlugins(env, siwe.New(siweConfig(env))) })
}

func siweConfig(env *Environment) siwe.Config {
	return siwe.Config{
		Domain:        "localhost:3000",
		GenerateNonce: func(context.Context) (string, error) { return "a1b2c3d4e5f6g7h8", nil },
		VerifyMessage: func(_ context.Context, m siwe.SignedMessage) (bool, error) {
			env.Send("siwe-verify", Message{"message": m.Message, "signature": m.Signature, "address": m.Address, "chainId": m.ChainID, "cacao": m.CACAO})
			return m.Signature == "valid", nil
		},
		LookupENS: func(_ context.Context, address string) (siwe.ENSProfile, error) {
			return siwe.ENSProfile{Name: address[:6] + ".eth", Avatar: "https://app.example.com/ens.png"}, nil
		},
	}
}
