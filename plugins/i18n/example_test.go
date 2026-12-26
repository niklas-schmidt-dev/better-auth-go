package i18n_test

import (
	"context"
	"fmt"
	"log"
	"net/http/httptest"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/i18n"
)

func Example() {
	ctx := context.Background()
	auth, err := betterauth.New(ctx, betterauth.Config{
		BaseURL:       "http://localhost:3000",
		Secret:        "a-secret-of-at-least-32-characters",
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Plugins:       []betterauth.Plugin{i18n.New(i18n.Config{Locales: i18n.Builtin()})},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	r := httptest.NewRequest("POST", "http://localhost:3000/api/auth/sign-in/email", strings.NewReader(`{"email":"nobody","password":"password"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept-Language", "de-DE, en;q=0.5")
	w := httptest.NewRecorder()
	auth.ServeHTTP(w, r)
	fmt.Println(w.Body)
	// Output: {"code":"INVALID_EMAIL","message":"Ungültige E-Mail-Adresse","originalMessage":"Invalid email"}
}
