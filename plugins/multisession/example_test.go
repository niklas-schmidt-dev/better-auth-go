package multisession_test

import (
	"context"
	"fmt"
	"log"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/multisession"
)

// A menu to switch between the accounts of a browser.
func Example() {
	accounts := multisession.New(multisession.Config{MaxSessions: 3})
	auth, err := betterauth.New(context.Background(), betterauth.Config{
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Plugins:       []betterauth.Plugin{accounts},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(context.Background())

	http.HandleFunc("GET /accounts", func(w http.ResponseWriter, r *http.Request) {
		sessions, err := accounts.API.List.Call(r.Context(), betterauth.None{}, betterauth.WithRequest(r))
		if err != nil {
			auth.ServeError(w, r, err)
			return
		}
		for _, s := range sessions {
			fmt.Fprintln(w, s.User.Name)
		}
	})
}
