package onetimetoken_test

import (
	"log"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/onetimetoken"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// A signed-in user continues on another domain.
func Example() {
	tokens := onetimetoken.New(onetimetoken.Config{ExpiresIn: time.Minute, Storage: secret.Hashed, DisableClientRequests: true})
	_ = betterauth.Config{Plugins: []betterauth.Plugin{tokens}}

	http.HandleFunc("GET /continue", func(w http.ResponseWriter, r *http.Request) {
		res, err := tokens.API.Generate.Call(r.Context(), betterauth.None{}, betterauth.WithRequest(r))
		if err != nil {
			log.Println(err)
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		// The page there sends the token to /one-time-token/verify.
		http.Redirect(w, r, "https://shop.example.net/welcome#"+res.Token, http.StatusSeeOther)
	})
}
