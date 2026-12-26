package apikey_test

import (
	"errors"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
)

// A ban ends the use of the user's keys, as it ends their sessions, and the keys work
// again after it.
func TestKeyOfBannedUser(t *testing.T) {
	t.Parallel()
	for name, config := range stores() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := config()
			c.EnableSessions = true
			s := newSite(t, c, func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, admin.New(admin.Config{BannedMessage: "Go away"}))
			})
			k := s.create(t, apikey.CreateInput{Remaining: new(int64(3))})
			client := s.Client()
			client.SetHeader("x-api-key", k.Secret)
			client.Get(t, "/list-sessions").Want(t, 200)

			set := func(patch db.Patch) {
				t.Helper()
				if _, err := s.Users.Update(t.Context(), s.userID, patch); err != nil {
					t.Fatal(err)
				}
			}
			set(db.Patch{"banned": true})
			for _, path := range []string{"/get-session", "/list-sessions"} {
				if r := client.Get(t, path).WantError(t, 403, admin.ErrBannedUser); r.Message() != "Go away" {
					t.Errorf("%s: %s", path, r.Body)
				}
			}
			_, err := s.verify(t, k.Secret)
			wantError(t, err, 403, admin.ErrBannedUser)

			// A refused use does not count, and a ban that is over does not refuse.
			set(db.Patch{"banExpires": time.Now().Add(-time.Minute)})
			client.Get(t, "/get-session").Want(t, 200)
			if got := s.mustVerify(t, k.Secret); *got.Remaining != 0 {
				t.Errorf("%d uses remain", *got.Remaining)
			}
		})
	}
}

// Keys let their owner in, so they go with the account: when it is deleted, and when
// the owner of the address takes it over from whoever registered it.
func TestKeysGoWithTheAccount(t *testing.T) {
	t.Parallel()
	for event, end := range map[string]func(t *testing.T, s *site) error{
		"claimed": func(t *testing.T, s *site) error {
			u, err := s.Users.Get(t.Context(), s.userID)
			if err == nil {
				_, err = s.Users.ClaimEmail(t.Context(), u)
			}
			return err
		},
		"deleted": func(t *testing.T, s *site) error { return s.Users.Delete(t.Context(), s.userID) },
	} {
		for name, config := range stores() {
			t.Run(event+" "+name, func(t *testing.T) {
				t.Parallel()
				c := config()
				c.Additional = []apikey.Kind{{ID: "team", Owner: apikey.OwnerOrganization, Location: c.Location, SecondaryStorage: c.SecondaryStorage}}
				s := newSite(t, c, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, organization.New(organization.Config{})) })
				var secrets []string
				for range 3 {
					secrets = append(secrets, s.create(t, apikey.CreateInput{}).Secret)
				}
				other := s.Client()
				other.Post(t, "/sign-up/email", body{"name": "Eve", "email": "eve@example.com", "password": "password1234"}).Want(t, 200)
				foreign := other.Post(t, "/api-key/create", body{}).Want(t, 200).Decode[struct {
					Key string `json:"key"`
				}](t).Key
				team := s.user.Post(t, "/organization/create", body{"name": "acme", "slug": "acme"}).Want(t, 200).Decode[organization.Organization](t)
				shared := s.create(t, apikey.CreateInput{ConfigID: "team", OrganizationID: team.ID}).Secret

				if err := end(t, s); err != nil {
					t.Fatal(err)
				}
				for _, secret := range secrets {
					if k, err := s.verify(t, secret); !errors.Is(err, apikey.ErrInvalidKey) {
						t.Errorf("%+v, %v", k, err)
					}
				}
				s.mustVerify(t, foreign)
				if _, err := s.keys.Verify(t.Context(), apikey.VerifyInput{Key: shared, ConfigID: "team"}); err != nil {
					t.Errorf("the key of the organization: %v", err)
				}
			})
		}
	}
}
