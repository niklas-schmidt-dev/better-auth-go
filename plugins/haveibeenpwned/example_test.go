package haveibeenpwned_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/haveibeenpwned"
)

func Example() {
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Plugins:       []betterauth.Plugin{haveibeenpwned.New(haveibeenpwned.Config{Message: "This password is known from a data breach."})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}

func ExampleCompromised() {
	found, err := haveibeenpwned.Compromised(context.Background(), nil, "correct horse battery staple")
	if err != nil {
		log.Fatal(err)
	}
	log.Println(found)
}
