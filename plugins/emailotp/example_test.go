package emailotp_test

import (
	"context"
	"log"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func Example() {
	sendMail := func(ctx context.Context, to, subject, text string) error { return nil }
	subjects := map[emailotp.Purpose]string{
		emailotp.SignIn: "Sign in", emailotp.VerifyEmail: "Confirm your address", emailotp.ResetPassword: "Reset your password",
	}

	auth, err := betterauth.New(context.Background(), betterauth.Config{
		Plugins: []betterauth.Plugin{emailotp.New(emailotp.Config{
			Send: func(ctx context.Context, m emailotp.Mail) error {
				return sendMail(ctx, m.Email, subjects[m.Purpose], "Your code is "+m.Code)
			},
			Storage: secret.Encrypted,
		})},
		// Answers do not wait for the mail.
		Advanced: betterauth.AdvancedConfig{RunInBackground: true},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}
