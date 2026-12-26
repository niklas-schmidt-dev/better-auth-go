package oauthprovider_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// seeding is a server whose table of resources has problems.
type seeding struct {
	*env
	database tap
	log      logs
}

func seed(tb testing.TB, fault func(ctx context.Context, statement string) error, change func(c *config)) *seeding {
	tb.Helper()
	s := &seeding{}
	s.database.on(fault)
	s.env = start(tb, func(c *config) {
		opened(c)
		c.Resources, c.Registration.Resources = []oauthprovider.ResourceConfig{{Identifier: api}}, []string{api}
		if change != nil {
			change(c)
		}
	}, options{noUser: true, server: func(c *betterauth.Config) { s.database.use(c); s.log.use(c) }})
	return s
}

func (s *seeding) works(tb testing.TB) {
	tb.Helper()
	c := s.register(tb, nil, object{"redirect_uris": []string{callback}}).Want(tb, 201).Decode[oauthprovider.ClientInfo](tb)
	if !slices.Contains(c.Resources, api) {
		tb.Errorf("client has %v", c.Resources)
	}
}

func (s *seeding) resources(tb testing.TB) []oauthprovider.Resource {
	tb.Helper()
	list, err := s.DB().Find[oauthprovider.Resource](tb.Context(), db.OrderBy("identifier"))
	if err != nil {
		tb.Fatal(err)
	}
	return list
}

func onResources(err error) func(context.Context, string) error {
	return func(_ context.Context, statement string) error {
		if strings.HasSuffix(statement, " oauthResource") {
			return err
		}
		return nil
	}
}

func TestSeedAfterFailure(t *testing.T) {
	t.Parallel()
	s := seed(t, onResources(errStore), nil)
	s.log.want(t, "level=ERROR msg=\"failed to create the configured OAuth resources")
	s.log.want(t, "restricted to the resources they are linked to\" restricted=true")
	s.Client().SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password) // everything else works
	if r := s.register(t, nil, object{"redirect_uris": []string{callback}}); r.Status != 500 || strings.Contains(string(r.Body), errStore.Error()) {
		t.Errorf("answered with %d %s", r.Status, r.Body)
	}
	s.database.on(nil)
	s.works(t)
	if n := len(s.resources(t)); n != 1 {
		t.Errorf("%d resources", n)
	}
}

// TestSeedBeforeMigration starts the server before the tables exist, as every
// test on a real database does.
func TestSeedBeforeMigration(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"SQL logic error: no such table: oauthResource (1)", `ERROR: relation "oauthResource" does not exist (SQLSTATE 42P01)`,
		"Error 1146 (42S02): Table 'app.oauthResource' doesn't exist", "mssql: Invalid object name 'oauthResource'.",
	} {
		s := seed(t, onResources(textError(text)), nil)
		if strings.Contains(s.log.String(), "level=ERROR") {
			t.Errorf("%s is logged as an error", text)
		}
		s.database.on(nil)
		s.works(t)
	}
	if name := os.Getenv("BETTERAUTH_TEST_DB"); name == "memory" || name == "mongodb" {
		return // they have no tables to create
	}
	var log logs
	e := start(t, anyResource, options{noUser: true, server: log.use})
	if strings.Contains(log.String(), "level=ERROR") {
		t.Errorf("log: %s", &log)
	}
	if n := count[oauthprovider.Resource](t, e); n != 0 {
		t.Errorf("%d resources before the first lookup", n)
	}
}

type textError string

func (e textError) Error() string { return string(e) }

func TestConcurrentSeeds(t *testing.T) {
	t.Parallel()
	t.Run("other process", func(t *testing.T) {
		t.Parallel()
		for mode, want := range map[oauthprovider.SeedMode]bool{oauthprovider.SeedMissing: false, oauthprovider.SeedMerge: true} {
			var s *seeding
			var once sync.Once
			database := memory.New()
			other := &tap{opener: database}
			first := sharing(t, database)
			other.on(func(ctx context.Context, statement string) error {
				if statement == "insert oauthResource" {
					once.Do(func() {
						if err := first.DB().Insert(ctx, &oauthprovider.Resource{Identifier: api, Name: "first"}); err != nil {
							t.Error(err)
						}
					})
				}
				return nil
			})
			s = &seeding{}
			s.env = start(t, func(c *config) {
				opened(c)
				c.Resources, c.Registration.Resources, c.Seed = []oauthprovider.ResourceConfig{{Identifier: api, AccessTokenTTL: 300e9}}, []string{api}, mode
			}, options{noUser: true, server: func(c *betterauth.Config) { c.Database = other; s.log.use(c) }})
			if strings.Contains(s.log.String(), "level=ERROR") {
				t.Errorf("log: %s", &s.log)
			}
			got := s.resources(t)
			if len(got) != 1 || got[0].Name != "first" || (got[0].AccessTokenTTL != nil) != want {
				t.Errorf("mode %d: resources are %+v", mode, got)
			}
			s.works(t)
		}
	})
	// The first request is stuck in its first query while others arrive.
	t.Run("stuck request", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			s := seed(t, onResources(errStore), func(c *config) { c.Resources[0].Name, c.Seed = "From config", oauthprovider.SeedMerge })
			release := make(chan struct{})
			s.database.once("select oauthResource", func() { <-release })
			done := make(chan struct{})
			go func() { defer close(done); s.works(t) }()
			synctest.Wait()
			s.works(t)
			patch[oauthprovider.Resource](t, s.env, db.Patch{"name": "Edited"})
			close(release)
			<-done
			if got := s.resources(t); len(got) != 1 || got[0].Name != "Edited" {
				t.Errorf("resources are %+v", got)
			}
		})
	})
}

func TestSeedResumes(t *testing.T) {
	t.Parallel()
	const second = "https://b.example.com"
	inserts, reads := 0, 0
	s := seed(t, func(_ context.Context, statement string) error {
		if statement == "insert oauthResource" {
			if inserts++; inserts == 2 {
				return errStore
			}
		}
		return nil
	}, func(c *config) {
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api, Name: "First"}, {Identifier: second, Name: "Second"}}
		c.Seed = oauthprovider.SeedMerge
	})
	s.log.want(t, errStore.Error())
	patch[oauthprovider.Resource](t, s.env, db.Patch{"name": "Edited"})
	s.database.on(func(_ context.Context, statement string) error {
		if statement == "select oauthResource" {
			reads++
		}
		return nil
	})
	s.works(t)
	if reads != 2 { // for the second resource, and the lookup
		t.Errorf("%d reads", reads)
	}
	if got := s.resources(t); len(got) != 2 || got[0].Name != "Edited" || got[1].Name != "Second" {
		t.Errorf("resources are %+v", got)
	}
}

// sharing starts a server on a database that others use as well.
func sharing(tb testing.TB, database db.Opener, resources ...string) *betterauthtest.Instance {
	tb.Helper()
	c := config{LoginPage: "/login", ConsentPage: "/consent", OpaqueTokens: true}
	for _, id := range resources {
		c.Resources = append(c.Resources, oauthprovider.ResourceConfig{Identifier: id})
	}
	return betterauthtest.Options{DisableTestUser: true}.New(tb, func(bc *betterauth.Config) {
		bc.Database, bc.Plugins = database, append(bc.Plugins, oauthprovider.New(c))
	})
}

func TestSeedsOfSeveralServers(t *testing.T) {
	t.Parallel()
	database := memory.New()
	sharing(t, database, api)
	srv := sharing(t, database, "https://b.example.com")
	if n, err := srv.DB().Count[oauthprovider.Resource](t.Context()); err != nil || n != 2 {
		t.Errorf("%d resources, %v", n, err)
	}
}
