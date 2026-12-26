package siwe_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/siwe"
)

func Example() {
	// recovers returns the address that has signed a message, for example with the
	// package crypto of go-ethereum.
	recovers := func(message, signature string) (string, error) { return "", nil }

	auth, err := betterauth.New(context.Background(), betterauth.Config{
		Plugins: []betterauth.Plugin{siwe.New(siwe.Config{
			Domain: "example.com",
			VerifyMessage: func(_ context.Context, m siwe.SignedMessage) (bool, error) {
				address, err := recovers(m.Message, m.Signature)
				return address == m.Address, err
			},
			LookupENS: func(_ context.Context, address string) (siwe.ENSProfile, error) {
				return siwe.ENSProfile{Name: "vitalik.eth"}, nil
			},
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
