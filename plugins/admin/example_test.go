package admin_test

import (
	"context"
	"log"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
)

func Example() {
	ctx := context.Background()
	admins := admin.New(admin.Config{})
	auth, err := betterauth.New(ctx, betterauth.Config{
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Plugins:       []betterauth.Plugin{admins},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer auth.Close(ctx)

	// The first administrator. The call has no headers, so nobody is asked for a
	// permission.
	_, err = admins.API.CreateUser.Call(ctx, admin.CreateUserInput{
		Email: "root@example.com", Name: "Root", Password: "a long password", Role: []string{"admin"},
	})
	if err != nil {
		log.Fatal(err)
	}
}

// Applications add permissions and roles of their own.
func ExampleConfig() {
	const ReportRead access.Permission = "report:read"
	control := access.New(admin.Statements(), ReportRead)
	admins := admin.New(admin.Config{Roles: access.Roles{
		"admin":   control.MustRole(admin.AdminRole(), ReportRead),
		"support": control.MustRole(admin.UserList, admin.UserGet, ReportRead),
		"user":    control.MustRole(),
	}})

	http.HandleFunc("GET /reports", func(w http.ResponseWriter, r *http.Request) {
		s, err := admins.Auth().Session(r)
		if err != nil || s == nil || !admins.Allows(&s.User, ReportRead) {
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		// ...
	})
}
