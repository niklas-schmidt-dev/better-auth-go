package betterauth_test

import (
	"net/http"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
)

// Rules that concern several plugins at once.

func serverWithPlugins(t *testing.T) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.New(t, func(c *betterauth.Config) {
		c.Plugins = []betterauth.Plugin{
			organization.New(organization.Config{Teams: organization.Teams{Enabled: true}}), admin.New(admin.Config{}),
			twofactor.New(twofactor.Config{}), emailotp.New(emailotp.Config{}), jwt.New(jwt.Config{}),
		}
	})
}

// These operations trust their caller. A new one belongs into this list.
func TestTrustedOperationsHaveNoRoute(t *testing.T) {
	t.Parallel()
	srv := serverWithPlugins(t)
	for _, name := range []string{
		"setPassword", "addMember", "viewBackupCodes", "generateTOTP", "createVerificationOTP", "getVerificationOTP", "signJWT", "verifyJWT",
	} {
		t.Run(name, func(t *testing.T) {
			e, ok := srv.Endpoint(name)
			if !ok {
				t.Fatal("the operation is not registered")
			}
			if s := e.Describe(); s.Path != "" && !s.ServerOnly {
				t.Errorf("it has the route %s", s.Path)
			}
		})
	}
	browser := srv.SignIn(t)
	for _, path := range []string{"/organization/add-member", "/two-factor/view-backup-codes"} {
		t.Run(strings.ReplaceAll(path[1:], "/", " "), func(t *testing.T) {
			browser.Post(t, path, map[string]any{}).Want(t, http.StatusNotFound)
		})
	}
}

// Plugins decide by these columns what a session may do, so a client must not be
// able to set them.
func TestSessionAuthorityCannotBeForged(t *testing.T) {
	t.Parallel()
	browser := serverWithPlugins(t).SignIn(t)
	for _, field := range []string{"activeOrganizationId", "activeTeamId", "impersonatedBy"} {
		browser.Post(t, "/update-session", map[string]any{field: "forged-value"}).WantError(t, http.StatusBadRequest, betterauth.ErrFieldNotAllowed)
	}
}
