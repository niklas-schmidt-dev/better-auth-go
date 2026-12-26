package passkey_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/passkey"
)

func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		AppName: "Example",
		BaseURL: "https://example.com",
		Plugins: []betterauth.Plugin{passkey.New(passkey.Config{
			RPID:      "example.com",
			Selection: passkey.Selection{UserVerification: passkey.Required},
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}

// Passkeys that the user has not named get the name of the password manager.
func ExampleRegistration() {
	_ = passkey.Config{Registration: passkey.Registration{
		AfterVerify: func(_ context.Context, v passkey.VerifiedRegistration) (passkey.Assignment, error) {
			if v.Passkey.AAGUID == nil {
				return passkey.Assignment{}, nil
			}
			return passkey.Assignment{Name: passkey.AuthenticatorName(*v.Passkey.AAGUID)}, nil
		},
	}}
}
