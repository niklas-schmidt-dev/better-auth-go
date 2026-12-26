package cimd_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// tenants are servers with databases of their own that share a resolver.
type tenants struct {
	resolver *cimd.Resolver
	web      *web
}

func share(change func(c *cimd.ResolverConfig)) *tenants {
	s := &tenants{web: &web{}}
	c := cimd.ResolverConfig{Transport: s.web, RevalidateAfter: -1, Limits: cimd.Limits{RetryInterval: -1}}
	if change != nil {
		change(&c)
	}
	s.resolver = cimd.NewResolver(c)
	return s
}

func (s *tenants) start(t *testing.T, change func(c *cimd.Config), opts ...options) *env {
	t.Helper()
	e := start(t, func(c *cimd.Config) {
		*c = cimd.Config{Resolver: s.resolver}
		if change != nil {
			change(c)
		}
	}, opts...)
	e.web = s.web
	return e
}

func fresh(c *cimd.ResolverConfig) { c.RevalidateAfter = time.Hour }

func TestDocument(t *testing.T) {
	t.Parallel()
	ids := []string{}
	s := share(func(c *cimd.ResolverConfig) {
		fresh(c)
		c.AllowDocument = func(ctx context.Context, id string) (bool, error) {
			name, _ := ctx.Value(requestKey{}).(string)
			ids = append(ids, name)
			return name != "refused", nil
		}
	})
	s.web.set(clientID, named("Client"))
	for _, id := range []string{"plain-client", "http://client.example.com/client.json", ""} {
		if doc, cached, err := s.resolver.Document(t.Context(), id); doc != nil || cached || err != nil {
			t.Errorf("%s: %+v, %v, %v", id, doc, cached, err)
		}
	}
	_, _, err := s.resolver.Document(request(t, "refused"), clientID)
	wantRefused(t, err, 400, "invalid_client", "client_id URL is not permitted by the server's fetch policy")
	for i, name := range []string{"first", "second"} {
		doc, cached, err := s.resolver.Document(request(t, name), clientID)
		if err != nil || *doc.Name != "Client" || cached != (i > 0) || !slices.Equal(doc.RedirectURIs, []string{callback}) || *doc.AuthMethod != "none" {
			t.Fatalf("%s: %+v, %v, %v", name, doc, cached, err)
		}
		doc.RedirectURIs[0], *doc.Name = "https://evil.example.com/", "Changed" // only this copy
	}
	if n := s.web.count(clientID); n != 1 || !slices.Equal(ids, []string{"refused", "first"}) {
		t.Errorf("%d requests, allowed %q", n, ids)
	}
	s.web.set(otherID, status(404))
	_, _, err = s.resolver.Document(t.Context(), otherID)
	wantRefused(t, err, 400, "invalid_client", "Metadata document fetch returned HTTP 404")
}

func TestSharedResolver(t *testing.T) {
	t.Parallel()
	inTime(t, "one request for all", func(t *testing.T) {
		s := share(fresh)
		var refreshed []string
		events := func(name string) func(c *cimd.Config) {
			return func(c *cimd.Config) {
				c.OnRefreshed = func(context.Context, cimd.Event) error { refreshed = append(refreshed, name); return nil }
			}
		}
		a, b := s.start(t, events("a")), s.start(t, events("b"))
		released := make(chan struct{})
		s.web.set(clientID, after(released, named("Client")))
		first, second := a.begin(t.Context(), clientID), b.begin(t.Context(), clientID)
		close(released)
		first.name(t)
		second.name(t)
		for _, e := range []*env{a, b} {
			if e.stored(t, clientID) == nil {
				t.Error("no client")
			}
			e.want(t, clientID)
		}
		a.fetched(t, clientID, 1)

		// The first to need a new version fetches it, and each stores it once.
		time.Sleep(time.Hour)
		s.web.set(clientID, named("Changed"))
		for range 2 {
			for _, e := range []*env{a, b} {
				e.wantName(t, clientID, "Changed")
				if c := e.stored(t, clientID); *c.Name != "Changed" {
					t.Errorf("stored client is %q", *c.Name)
				}
			}
		}
		a.fetched(t, clientID, 2)
		if !slices.Equal(refreshed, []string{"a", "b"}) {
			t.Errorf("refreshed by %q", refreshed)
		}
	})
	stale := func(c *cimd.ResolverConfig) { c.StaleIfError = time.Hour }
	inTime(t, "each has its own client during an outage", func(t *testing.T) {
		s := share(stale)
		a, b := s.start(t, nil), s.start(t, nil)
		s.web.set(clientID, named("Client"))
		first, second := a.want(t, clientID), b.want(t, clientID)
		s.web.set(clientID, status(503))
		if x, y := a.want(t, clientID), b.want(t, clientID); x.ID != first.ID || y.ID != second.ID || x.ID == y.ID {
			t.Errorf("clients %s and %s, want %s and %s", x.ID, y.ID, first.ID, second.ID)
		}
		// A third one has never seen the client.
		s.start(t, nil).refused(t, clientID, http503)
	})
	inTime(t, "document is gone for all", func(t *testing.T) {
		s := share(stale)
		e := s.start(t, nil)
		s.web.queue(clientID, named("Client"), status(404), status(503))
		e.want(t, clientID)
		if _, _, err := s.resolver.Document(t.Context(), clientID); err == nil {
			t.Error("no error")
		}
		e.refused(t, clientID, http503)
	})
	inTime(t, "refused by one provider", func(t *testing.T) {
		s := share(stale)
		lenient := s.start(t, nil, options{provider: func(c *oauthprovider.Config) { c.PushedRequests.Enabled = true }})
		strict := s.start(t, nil)
		s.web.set(clientID, named("Client"))
		lenient.want(t, clientID)
		strict.want(t, clientID)
		released := make(chan struct{})
		s.web.queue(clientID, after(released, document(object{"client_name": "Pushing", "require_pushed_authorization_requests": true})), status(503))
		first, second := lenient.begin(t.Context(), clientID), strict.begin(t.Context(), clientID)
		close(released)
		if first.name(t) != "Pushing" {
			t.Error("the lenient server has another client")
		}
		if <-second.done; oauthprovider.ErrorCode(second.err) != "invalid_client_metadata" {
			t.Errorf("error %v", second.err)
		}
		for range 2 {
			lenient.wantName(t, clientID, "Pushing")
			strict.refused(t, clientID, http503)
			time.Sleep(2 * minute)
		}
	})
	inTime(t, "one cannot store it", func(t *testing.T) {
		s := share(fresh)
		broken := s.start(t, nil, options{provider: func(c *oauthprovider.Config) { c.GrantTypes = []string{"client_credentials"} }})
		healthy := s.start(t, nil)
		s.web.set(clientID, named("Client"))
		if _, err := broken.find(t.Context(), clientID); oauthprovider.ErrorCode(err) != "invalid_client_metadata" {
			t.Errorf("error %v", err)
		}
		healthy.want(t, clientID)
		healthy.fetched(t, clientID, 1)
	})
	inTime(t, "settings of the resolver", func(t *testing.T) {
		for name, tc := range map[string]struct {
			change func(c *cimd.ResolverConfig)
			page   page
			want   string
		}{
			"policy": {func(c *cimd.ResolverConfig) {
				c.AllowDocument = func(context.Context, string) (bool, error) { return false, nil }
			}, document(nil), "client_id URL is not permitted by the server's fetch policy"},
			"profile": {func(c *cimd.ResolverConfig) { c.Profile = cimd.ProfileMCP }, document(object{"client_name": nil}), "client_name must be a non-empty string"},
			"origins": {func(c *cimd.ResolverConfig) { c.OriginBound = []string{"client_uri"} }, document(object{"client_uri": "https://elsewhere.example.com/"}), `client_uri value "https://elsewhere.example.com/" must have the same origin as client_id (https://client.example.com)`},
			"nothing": {func(c *cimd.ResolverConfig) { c.OriginBound = []string{} }, document(object{"client_uri": "https://elsewhere.example.com/"}), ""},
		} {
			s := share(tc.change)
			e := s.start(t, nil)
			s.web.set(clientID, tc.page)
			if tc.want == "" {
				e.want(t, clientID)
				continue
			}
			if _, err := e.find(t.Context(), clientID); description(err) != tc.want {
				t.Errorf("%s: error %v", name, err)
			}
		}
	})
	inTime(t, "keys", func(t *testing.T) {
		s := share(fresh)
		key := newSigner(t, "key")
		s.web.set(clientID, document(withKeysAt("https://keys.example.net/jwks")))
		s.web.set("https://keys.example.net/jwks", jsonPage(set(t, key)))
		allow := func(c *cimd.Config) {
			c.AllowKeysURI = func(_ context.Context, k oauthprovider.ClientKeysURI) (bool, error) {
				return strings.HasPrefix(k.URI, "https://keys."), nil
			}
		}
		open, closed := s.start(t, allow), s.start(t, nil)
		open.exchange(t, clientID, open.code(t, clientID, nil), key.authenticate(t, open, clientID)).Want(t, 200)
		if n := s.web.count("https://keys.example.net/jwks"); n != 1 { // by the same transport
			t.Errorf("%d requests for keys", n)
		}
		if _, err := closed.find(t.Context(), clientID); oauthprovider.ErrorCode(err) != "invalid_client_metadata" {
			t.Errorf("error %v", err)
		}
	})
	inTime(t, "closed server", func(t *testing.T) {
		s := share(func(c *cimd.ResolverConfig) { stale(c); fresh(c) })
		closing, staying := s.start(t, nil), s.start(t, nil)
		s.web.set(clientID, named("Client"))
		closing.want(t, clientID)
		if err := closing.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		staying.want(t, clientID)
		staying.fetched(t, clientID, 1)
	})
	t.Run("configuration", func(t *testing.T) {
		t.Parallel()
		const twice = "give the ResolverConfig to NewResolver instead"
		for name, tc := range map[string]struct {
			config cimd.Config
			want   string
		}{
			"fine":            {cimd.Config{OnCreated: func(context.Context, cimd.Event) error { return nil }}, ""},
			"transport":       {cimd.Config{Transport: http.DefaultTransport}, twice},
			"policy":          {cimd.Config{AllowDocument: func(context.Context, string) (bool, error) { return true, nil }}, twice},
			"entries":         {cimd.Config{MaxEntries: 10}, twice},
			"limits":          {cimd.Config{Limits: cimd.Limits{RetryInterval: -1}}, twice},
			"profile":         {cimd.Config{Profile: cimd.ProfileMCP}, twice},
			"revalidation":    {cimd.Config{RevalidateAfter: time.Minute}, twice},
			"stale":           {cimd.Config{StaleIfError: time.Minute}, twice},
			"origins":         {cimd.Config{OriginBound: []string{}}, twice},
			"empty resolver":  {cimd.Config{Resolver: &cimd.Resolver{}}, "has to come from NewResolver"},
			"wrong resolver":  {cimd.Config{Resolver: cimd.NewResolver(cimd.ResolverConfig{StaleIfError: -1})}, "StaleIfError must be between"},
			"without network": {cimd.Config{Resolver: cimd.NewResolver(cimd.ResolverConfig{})}, ""},
		} {
			if tc.config.Resolver == nil {
				tc.config.Resolver = share(nil).resolver
			}
			a, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: memory.New(), Plugins: []betterauth.Plugin{
				jwt.New(jwt.Config{}), oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}), cimd.New(tc.config),
			}})
			if err == nil {
				err = errors.Join(err, a.Close(t.Context()))
			}
			if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: error %v, want %q", name, err, tc.want)
			}
		}
	})
}
