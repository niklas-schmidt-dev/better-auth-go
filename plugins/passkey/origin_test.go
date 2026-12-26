package passkey_test

import (
	"context"
	"errors"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/passkey"
)

const (
	own      = "http://localhost:3000"
	sibling  = "http://sibling.localhost:3000"
	frontend = "http://localhost:5173"
	tenant   = "http://tenant.localhost:3000"
)

func trust(origins ...string) func(*betterauth.Config) {
	return func(c *betterauth.Config) { c.TrustedOrigins = origins }
}

func noBaseURL(c *betterauth.Config) { c.BaseURL = "" }

func behindProxy(c *betterauth.Config) {
	c.BaseURL, c.Advanced.TrustProxyHeaders = "", true
}

func allowedHosts(hosts ...string) func(*betterauth.Config) {
	return func(c *betterauth.Config) {
		c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: hosts, Protocol: "http"}
	}
}

// tenants trusts the tenant for requests from its pages only.
func tenants(c *betterauth.Config) {
	allowedHosts("localhost:3000", "*.localhost:3000")(c)
	c.TrustedOriginsFunc = func(ctx context.Context) ([]string, error) {
		if r, ok := betterauth.RequestFrom(ctx); ok && r.HTTP != nil && r.Header.Get("Origin") == tenant {
			return []string{tenant}, nil
		}
		return nil, nil
	}
}

func TestOrigin(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		config    passkey.Config
		configure func(*betterauth.Config)
		// The request is sent to this server, by a page of the origin header, with
		// a response made on another one.
		server, header, forwarded string
		accepted                  []string
		refused                   []string
	}{
		"own, not the header": {configure: trust("http://*.localhost:3000"), header: sibling, accepted: []string{own}, refused: []string{sibling}},
		"listed frontend":     {configure: trust(frontend), header: frontend, accepted: []string{own, frontend}, refused: []string{sibling}},
		"untrusted":           {accepted: []string{own}, refused: []string{frontend, sibling, "", "null", "http://LOCALHOST:3000"}},
		"configured":          {config: passkey.Config{Origins: []string{"https://app.example.com", "https://admin.example.com"}}, accepted: []string{"https://app.example.com", "https://admin.example.com"}, refused: []string{own, sibling}},
		"one configured":      {config: passkey.Config{Origins: []string{"https://app.example.com"}}, configure: trust(frontend), accepted: []string{"https://app.example.com"}, refused: []string{own, frontend}},
		// The address of the server counts. The forwarded one is only another trusted
		// origin, and only if the proxy headers are trusted.
		"no base URL, proxy":         {config: passkey.Config{RPID: "localhost"}, configure: behindProxy, header: sibling, forwarded: "sibling.localhost:3000", accepted: []string{own, sibling}, refused: []string{tenant}},
		"no base URL, forged header": {config: passkey.Config{RPID: "localhost"}, configure: noBaseURL, forwarded: "sibling.localhost:3000", accepted: []string{own}, refused: []string{sibling}},
		// The hosts that are allowed by name are trusted origins too.
		"allowed host":               {config: passkey.Config{RPID: "localhost"}, configure: allowedHosts("localhost:3000", "sibling.localhost:3000"), server: sibling, header: sibling, accepted: []string{sibling, own}, refused: []string{tenant, frontend}},
		"tenant that is trusted":     {config: passkey.Config{RPID: "localhost"}, configure: tenants, server: tenant, header: tenant, accepted: []string{tenant}, refused: []string{sibling}},
		"sibling of a wildcard host": {config: passkey.Config{RPID: "localhost"}, configure: tenants, server: sibling, header: sibling, accepted: []string{own}, refused: []string{sibling, tenant}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, _ := newServer(t, tt.config, tt.configure)
			browser := betterauthtest.NewClient(srv, or(tt.server, own)+"/api/auth", nil)
			if tt.forwarded != "" {
				browser.SetHeader("X-Forwarded-Host", tt.forwarded)
				browser.SetHeader("X-Forwarded-Proto", "http")
			}
			browser.SetHeader("Origin", or(tt.header, or(tt.server, own)))
			browser.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password-1234"})
			user, err := srv.Users.ByEmail(t.Context(), "ada@example.com")
			if err != nil {
				t.Fatal(err)
			}
			for _, origin := range tt.refused {
				s := situation{origin: or(origin, " ")}
				verifyRegistration(t, browser, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, browser, "").Challenge, s)).WantError(t, 400, passkey.ErrRegistrationFailed)
			}
			for _, origin := range tt.accepted {
				verifyRegistration(t, browser, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, browser, "").Challenge, situation{origin: origin})).Want(t, 200)
			}
			d := newAuthenticator(t, passkey.ES256)
			key := registered(t, d)
			key.UserID = user.ID
			if err := srv.DB().Insert(t.Context(), &key); err != nil {
				t.Fatal(err)
			}
			for _, origin := range tt.refused {
				verifyAuthentication(t, browser, d.get(authenticationOptions(t, browser).Challenge, situation{origin: or(origin, " ")})).WantError(t, 400, passkey.ErrAuthenticationFailed)
			}
			for _, origin := range tt.accepted {
				verifyAuthentication(t, browser, d.get(authenticationOptions(t, browser).Challenge, situation{origin: origin})).Want(t, 200)
			}
		})
	}
}

// registered returns the row of a passkey that another server has registered.
func registered(t *testing.T, d *authenticator) passkey.Passkey {
	t.Helper()
	srv, _ := newServer(t, passkey.Config{})
	return register(t, srv.SignIn(t), d)
}

func TestOriginNotConfigured(t *testing.T) {
	t.Parallel()
	srv, p := newServer(t, passkey.Config{RPID: "localhost"}, noBaseURL)
	c := betterauthtest.NewClient(srv, own+"/api/auth", nil)
	d := newAuthenticator(t, passkey.ES256)
	c.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password-1234"})
	register(t, c, d)
	// A call from Go has no URL, and the header must not take its place.
	response := d.get(authenticationOptions(t, c).Challenge, situation{origin: sibling})
	c.SetHeader("Origin", sibling)
	header := c.Header()
	header.Del("Host")
	_, err := p.API.VerifyAuthentication.Call(t.Context(), passkey.VerifyAuthenticationInput{Response: response}, betterauth.WithHeader(header))
	if e, _ := errors.AsType[*betterauth.Error](err); e == nil || e.Status != 500 || e.Code != passkey.ErrOriginNotConfigured.Code {
		t.Errorf("Call = %v", err)
	}
}

// Two servers have plugins of their own, and with them their own origins.
func TestTwoServers(t *testing.T) {
	t.Parallel()
	fixed, p := newServer(t, passkey.Config{})
	derived, _ := newServer(t, passkey.Config{RPID: "localhost"}, behindProxy)
	for srv, origin := range map[*betterauthtest.Instance]string{fixed: own, derived: "http://localhost:4000"} {
		c := betterauthtest.NewClient(srv, origin+"/api/auth", nil)
		c.SignUp(t, betterauthtest.Credentials{Name: "Ada", Email: "ada@example.com", Password: "password-1234"})
		verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "").Challenge, situation{origin: origin})).Want(t, 200)
	}
	if _, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: own, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{p}}); err == nil {
		t.Error("a second server accepts the plugin of the first")
	}
}
