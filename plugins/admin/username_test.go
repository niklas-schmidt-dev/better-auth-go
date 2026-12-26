package admin_test

import (
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/phonenumber"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
)

// The username plugin checks and normalizes the usernames that administrators
// choose, which only reach it through hooks.
func TestUsernames(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, username.New(username.Config{})) })
	create := func(email, name string) *betterauthtest.Reply {
		return s.root.Post(t, "/admin/create-user", body{"name": "X", "email": email, "password": password, "data": body{"username": name}})
	}
	james := userOf(t, create("james@example.com", "JamesSmith"))
	if james.Username != "jamessmith" || james.Display != "JamesSmith" {
		t.Errorf("%+v", james)
	}
	create("x@example.com", "JAMESSMITH").WantError(t, 400, username.ErrTaken)
	create("x@example.com", "Invalid Username!").WantError(t, 400, username.ErrInvalid)
	create("x@example.com", "ab").WantError(t, 400, username.ErrTooShort)

	update := func(id string, data body) *betterauthtest.Reply {
		return s.root.Post(t, "/admin/update-user", body{"userId": id, "data": data})
	}
	update(s.rootID, body{"username": "root_user"}).Want(t, 200)
	update(james.ID, body{"username": "root_user"}).WantError(t, 400, username.ErrTaken)
	for id, name := range map[string]string{james.ID: "jamessmith", s.rootID: "root_user"} {
		if u := update(id, body{"username": name, "name": "Renamed"}).Want(t, 200).Decode[user](t); u.Name != "Renamed" || u.Username != name {
			t.Errorf("%+v", u)
		}
	}
	if u := update(james.ID, body{"name": "Again"}).Want(t, 200).Decode[user](t); u.Name != "Again" || u.Username != "jamessmith" {
		t.Errorf("%+v", u)
	}
}

// Numbers of other users need UserSetPhone, which the default role has.
func TestPhoneNumbers(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, phonenumber.New(phonenumber.Config{})) })
	target := betterauthtest.AddUser(t, s.Auth)
	s.root.Post(t, "/admin/update-user", body{"userId": target.ID, "data": body{"phoneNumber": "+15550000003"}}).Want(t, 200)
	u, err := s.Users.Get(t.Context(), target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if number := phonenumber.PhoneNumber(u); number != "+15550000003" {
		t.Errorf("%+v", u)
	}
}
