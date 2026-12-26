package twofactor_test

import (
	"context"
	"errors"
	"log"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
)

func Example() {
	sendMail := func(ctx context.Context, to, subject, text string) error { return nil }

	auth, err := betterauth.New(context.Background(), betterauth.Config{
		AppName:       "Example", // shown in authenticator apps
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Plugins: []betterauth.Plugin{twofactor.New(twofactor.Config{
			OTP: twofactor.OTP{Send: func(ctx context.Context, m twofactor.Message) error {
				return sendMail(ctx, m.User.Email, "Your code", m.Code)
			}},
		})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())
}

// A sign-in from Go that needs a second step fails with [twofactor.Required].
func ExampleRequired() {
	var auth *betterauth.Auth

	http.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		_, err := auth.API.SignInEmail.Call(r.Context(), betterauth.SignInEmailInput{
			Email: r.FormValue("email"), Password: r.FormValue("password"),
		}, betterauth.WithRequest(r), betterauth.WithResponseWriter(w))
		if second, ok := errors.AsType[*twofactor.Required](err); ok {
			log.Println("ask for a code of", second.Methods)
			http.Redirect(w, r, "/login/code", http.StatusSeeOther)
			return
		}
		if err != nil {
			auth.ServeError(w, r, err)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
}

// Other ways to sign in than a password are only challenged on request.
func ExamplePlugin_RequireSecondFactor() {
	second := twofactor.New(twofactor.Config{})
	_ = betterauth.Config{
		Plugins: []betterauth.Plugin{second},
		Hooks: betterauth.EndpointHooks{After: func(ctx context.Context, r *betterauth.Request) error {
			if s := r.NewSession(); s != nil && s.Method == betterauth.MethodEmailOTP {
				return second.RequireSecondFactor(ctx, r)
			}
			return nil
		}},
	}
}
