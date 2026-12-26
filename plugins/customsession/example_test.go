package customsession_test

import (
	"context"
	"fmt"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/customsession"
)

// Session is what clients and handlers of the application see.
type Session struct {
	User  *betterauth.PublicUser `json:"user"`
	Roles []string               `json:"roles"`
}

func Example() {
	rolesOf := func(ctx context.Context, userID string) ([]string, error) { return []string{"reader"}, nil }

	sessions := customsession.New(customsession.Config[Session]{
		Build: func(ctx context.Context, s *betterauth.GetSessionResult) (Session, error) {
			roles, err := rolesOf(ctx, s.User.ID)
			return Session{User: s.User, Roles: roles}, err
		},
	})
	_ = betterauth.Config{Plugins: []betterauth.Plugin{sessions}}

	http.Handle("GET /me", sessions.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := sessions.SessionFrom(r.Context())
		fmt.Fprintln(w, s.User.Name, s.Roles)
	})))
}
