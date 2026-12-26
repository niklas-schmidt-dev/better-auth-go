package cimd_test

import (
	"context"
	"errors"
	"net/http"
	"strconv"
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

const (
	clientsFull      = "metadata fetch client state is at capacity"
	originsFull      = "metadata fetch origin state is at capacity"
	tooManyAtOnce    = "global metadata fetch concurrency limit exceeded"
	tooManyForOrigin = "metadata fetch concurrency limit exceeded for client origin"
	tooFast          = "global metadata fetch rate limit exceeded"
	tooFastForOrigin = "metadata fetch rate limit exceeded for client origin"
)

var errNetwork = errors.New("network failed")

func TestConfig(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		config   cimd.Config
		alone    bool // without a provider
		messages string
	}{
		"zero":                  {},
		"no provider":           {alone: true, messages: "the oauthprovider or the mcp plugin is required"},
		"unknown profile":       {config: cimd.Config{Profile: "mcp"}, messages: "Profile mcp does not exist"},
		"negative StaleIfError": {config: cimd.Config{StaleIfError: -time.Second}, messages: "StaleIfError must be between 0 and 24 hours"},
		"long StaleIfError":     {config: cimd.Config{StaleIfError: 24*time.Hour + time.Second}, messages: "StaleIfError must be between 0 and 24 hours"},
		"longest StaleIfError":  {config: cimd.Config{StaleIfError: 24 * time.Hour}},
		"short StaleIfError":    {config: cimd.Config{StaleIfError: 30 * time.Minute}},
	} {
		c := betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: memory.New(), Plugins: []betterauth.Plugin{cimd.New(tc.config)}}
		if !tc.alone {
			c.Plugins = append(c.Plugins, jwt.New(jwt.Config{}), oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}))
		}
		a, err := betterauth.New(t.Context(), c)
		if err == nil {
			_ = a.Close(t.Context())
		}
		if (err == nil) != (tc.messages == "") || err != nil && !strings.Contains(err.Error(), tc.messages) {
			t.Errorf("%s: error %v, want %q", name, err, tc.messages)
		}
	}
}

func TestPause(t *testing.T) {
	t.Parallel()
	inTime(t, "one second by default", func(t *testing.T) {
		e := start(t, nil)
		e.web.set(clientID, failing(errNetwork))
		e.refused(t, clientID, noAnswer)
		time.Sleep(999 * time.Millisecond)
		r := e.authorize(t, clientID, nil).Want(t, 429)
		if got := r.Decode[map[string]any](t); got["error"] != "temporarily_unavailable" || got["error_description"] != paused {
			t.Errorf("answer %s", r.Body)
		}
		time.Sleep(time.Millisecond)
		e.refused(t, clientID, noAnswer)
		e.fetched(t, clientID, 2)
	})
	inTime(t, "configured", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval = 10 * time.Second })
		e.web.set(clientID, failing(errNetwork))
		e.refused(t, clientID, noAnswer)
		e.busy(t, clientID, paused)
		e.fetched(t, clientID, 1)
		time.Sleep(10 * time.Second)
		e.refused(t, clientID, noAnswer)
		e.fetched(t, clientID, 2)
	})
	inTime(t, "begins with the failure", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval = 10 * time.Second })
		e.web.set(clientID, func(*http.Request) (*http.Response, error) {
			time.Sleep(4 * time.Second)
			return nil, errNetwork
		})
		e.refused(t, clientID, noAnswer)
		time.Sleep(7 * time.Second)
		e.busy(t, clientID, paused)
		time.Sleep(3 * time.Second)
		e.refused(t, clientID, noAnswer)
		e.fetched(t, clientID, 2)
	})
	inTime(t, "not after a success", func(t *testing.T) {
		for _, control := range []string{"private, max-age=0, must-revalidate", "no-store", "no-cache", "max-age=0, must-revalidate"} {
			e := start(t, nil)
			e.web.set(clientID, named("Client", "Cache-Control", control))
			for range 2 {
				if u := location(t, e.authorize(t, clientID, nil)); u.Path != "/consent" {
					t.Errorf("%s: sent to %s", control, u)
				}
			}
			e.fetched(t, clientID, 2)
		}
	})
	inTime(t, "turned off", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval, c.MaxEntries = -1, 2 })
		for _, id := range []string{"https://unpaced.example/a", "https://unpaced.example/b", "https://unpaced.example/c"} {
			e.web.set(id, failing(errNetwork))
			e.refused(t, id, noAnswer)
			e.refused(t, id, noAnswer)
			e.fetched(t, id, 2)
		}
	})
	inTime(t, "after a failure of the database", func(t *testing.T) {
		e := start(t, nil)
		e.web.set(clientID, named("Client", "Cache-Control", "max-age=60"))
		e.tap.next(func(context.Context) error { return errDatabase })
		if _, err := e.find(t.Context(), clientID); !errors.Is(err, errDatabase) {
			t.Errorf("error %v", err)
		}
		e.busy(t, clientID, paused)
		e.fetched(t, clientID, 1)
		time.Sleep(time.Second)
		e.want(t, clientID)
		e.fetched(t, clientID, 2)
	})
	inTime(t, "is not forgotten to make room", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval, c.MaxEntries = minute, 2 })
		ids := []string{"https://bounded.example/a", "https://bounded.example/b", "https://bounded.example/c"}
		for _, id := range ids {
			e.web.set(id, failing(errNetwork))
		}
		e.refused(t, ids[0], noAnswer)
		e.refused(t, ids[1], noAnswer)
		e.busy(t, ids[2], clientsFull)
		e.busy(t, ids[0], paused)
		time.Sleep(minute)
		e.refused(t, ids[2], noAnswer)
		e.fetched(t, ids[2], 1)
	})
}

func TestConcurrency(t *testing.T) {
	t.Parallel()
	const a, b, c = "https://one.example/a", "https://one.example/b", "https://two.example/c"
	inTime(t, "per origin", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.Concurrent, c.Limits.ConcurrentPerOrigin = 4, 1 })
		released := make(chan struct{})
		e.web.set(a, after(released, named("A")))
		e.web.set(b, named("B"))
		first := e.begin(t.Context(), a)
		e.busy(t, b, tooManyForOrigin)
		e.fetched(t, b, 0)
		close(released)
		first.name(t)
		e.wantName(t, b, "B")
	})
	inTime(t, "at all", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.Concurrent = 1 })
		released := make(chan struct{})
		e.web.set(a, after(released, failing(errNetwork)))
		e.web.set(c, named("C"))
		first := e.begin(t.Context(), a)
		e.busy(t, c, tooManyAtOnce)
		close(released)
		<-first.done
		wantRefused(t, first.err, 400, "invalid_client", noAnswer)
		e.wantName(t, c, "C")
	})
	inTime(t, "defaults", func(t *testing.T) {
		e := start(t, nil)
		released := make(chan struct{})
		defer close(released)
		for i := range 16 {
			id := "https://" + string(rune('a'+i/4)) + ".example/" + string(rune('a'+i))
			e.web.set(id, after(released, named("X")))
			e.begin(t.Context(), id)
			if i == 3 {
				e.busy(t, "https://a.example/x", tooManyForOrigin)
			}
		}
		e.busy(t, "https://z.example/x", tooManyAtOnce)
	})
	inTime(t, "a fetch keeps its place", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.MaxEntries, c.Limits.RetryInterval = 1, time.Second })
		released := make(chan struct{})
		e.web.set(a, after(released, failing(errNetwork)))
		e.web.set(b, failing(errNetwork))
		first := e.begin(t.Context(), a)
		time.Sleep(time.Second)
		e.busy(t, b, clientsFull)
		e.fetched(t, b, 0)
		close(released)
		<-first.done
	})
}

func TestRate(t *testing.T) {
	t.Parallel()
	inTime(t, "both", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) {
			always(c)
			c.Limits.PerMinute, c.Limits.PerOriginPerMinute = 2, 1
		})
		ids := []string{"https://a.example/1", "https://a.example/2", "https://b.example/3", "https://c.example/4"}
		for _, id := range ids {
			e.web.set(id, named("Client"))
		}
		e.want(t, ids[0])
		e.busy(t, ids[1], tooFastForOrigin)
		e.want(t, ids[2])
		e.busy(t, ids[3], tooFast)
		time.Sleep(minute - time.Second)
		e.busy(t, ids[3], tooFast)
		time.Sleep(time.Second)
		e.want(t, ids[3])
	})
	inTime(t, "origins are not forgotten to make room", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) {
			always(c)
			c.MaxEntries, c.Limits.PerOriginPerMinute = 2, 1
		})
		ids := []string{"https://a.example/x", "https://b.example/x", "https://c.example/x"}
		for _, id := range ids {
			e.web.set(id, named("Client"))
		}
		e.want(t, ids[0])
		e.want(t, ids[1])
		e.busy(t, ids[2], originsFull)
		e.busy(t, ids[0], tooFastForOrigin)
		time.Sleep(minute)
		e.want(t, ids[2])
	})
}

func TestAllowDocument(t *testing.T) {
	t.Parallel()
	const notPermitted = "client_id URL is not permitted by the server's fetch policy"
	inTime(t, "refuses before the request", func(t *testing.T) {
		calls := 0
		e := start(t, func(c *cimd.Config) {
			c.AllowDocument = func(ctx context.Context, id string) (bool, error) {
				calls++
				r, ok := betterauth.RequestFrom(ctx)
				return ok && r.Path == "/oauth2/authorize" && strings.HasPrefix(id, "https://allowed.example.com/"), nil
			}
		})
		const allowed = "https://allowed.example.com/client.json"
		e.web.set(allowed, named("Allowed"))
		e.web.set(clientID, named("Blocked"))
		r := e.authorize(t, clientID, nil).Want(t, 400)
		if got := r.Decode[map[string]any](t); got["error_description"] != notPermitted {
			t.Errorf("answer %s", r.Body)
		}
		e.fetched(t, clientID, 0)
		if u := location(t, e.authorize(t, allowed, nil)); u.Path != "/consent" {
			t.Errorf("sent to %s", u)
		}
		// Once for a fetch, not for each request.
		e.authorize(t, allowed, nil)
		if calls != 2 {
			t.Errorf("asked %d times", calls)
		}
	})
	inTime(t, "a refusal costs nothing", func(t *testing.T) {
		const allowed = "https://allowed.example/client.json"
		e := start(t, func(c *cimd.Config) {
			always(c)
			c.Limits.PerMinute, c.Limits.PerOriginPerMinute = 2, 1
			c.AllowDocument = func(_ context.Context, id string) (bool, error) { return id == allowed, nil }
		})
		for i := range 4 {
			e.refused(t, "https://flood-"+strconv.Itoa(i)+".example/client.json", notPermitted)
		}
		e.refused(t, "https://allowed.example/not-this-one.json", notPermitted)
		e.web.set(allowed, named("Allowed"))
		e.want(t, allowed)
		e.fetched(t, allowed, 1)
	})
	inTime(t, "neither does a URL that is not valid", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.MaxEntries, c.Limits.RetryInterval, c.Limits.PerMinute = 2, minute, 2 })
		for _, host := range []string{"10.0.0.1", "192.168.0.1", "127.0.0.1"} {
			e.refused(t, "https://"+host+"/client.json", "client_id URL must not target a private or reserved address")
		}
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.fetched(t, clientID, 1)
	})

	// Each request is asked for by itself, and the tests decide when.
	type decision chan bool
	asking := func(c *cimd.Config) chan decision {
		asked := make(chan decision, 9)
		c.AllowDocument = func(context.Context, string) (bool, error) {
			d := make(decision)
			asked <- d
			return <-d, nil
		}
		return asked
	}
	for name, second := range map[string]bool{"asked while another one fetches": true, "refused while another one fetches": false} {
		inTime(t, name, func(t *testing.T) {
			var asked chan decision
			e := start(t, func(c *cimd.Config) { asked = asking(c); c.Limits.PerOriginPerMinute = 1 })
			released := make(chan struct{})
			e.web.set(clientID, after(released, named("Client", "Cache-Control", "no-store")))
			first := e.begin(t.Context(), clientID)
			<-asked <- true
			synctest.Wait()
			e.fetched(t, clientID, 1)
			other := e.begin(t.Context(), clientID)
			<-asked <- second
			if !second {
				<-other.done
				wantRefused(t, other.err, 400, "invalid_client", notPermitted)
			}
			synctest.Wait()
			close(released)
			first.name(t)
			if second {
				other.name(t)
			}
			e.fetched(t, clientID, 1)
		})
	}
	inTime(t, "document that came meanwhile", func(t *testing.T) {
		var asked chan decision
		e := start(t, func(c *cimd.Config) { asked = asking(c); c.Limits.RetryInterval = -1 })
		e.web.queue(clientID, named("Old", "Cache-Control", "max-age=60"), named("New", "Cache-Control", "max-age=60"))
		for i, name := range []string{"Old", "New"} {
			first, second := e.begin(t.Context(), clientID), e.begin(t.Context(), clientID)
			<-asked <- true
			synctest.Wait()
			<-asked <- true
			for _, r := range []*result{first, second} {
				// Not the stored client, which was read before the document changed.
				if got := r.name(t); got != name {
					t.Errorf("got %q, want %q", got, name)
				}
			}
			e.fetched(t, clientID, i+1)
			time.Sleep(61 * time.Second)
		}
	})
	inTime(t, "fails", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) {
			c.AllowDocument = func(context.Context, string) (bool, error) { return true, errNetwork }
		})
		if _, err := e.find(t.Context(), clientID); !errors.Is(err, errNetwork) || description(err) != "" {
			t.Errorf("error %v", err)
		}
		e.authorize(t, "https://client.example.com/other.json", nil).Want(t, 500)
		e.fetched(t, clientID, 0)
	})
}

func TestLimitsTurnedOff(t *testing.T) {
	t.Parallel()
	inTime(t, "requests", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) {
			c.Limits = cimd.Limits{RetryInterval: -1, Concurrent: -1, ConcurrentPerOrigin: -1, PerMinute: -1, PerOriginPerMinute: -1}
			c.MaxEntries = -1
		})
		for i := range 150 { // more than any default
			id := "https://unlimited.example/" + strconv.Itoa(i)
			e.web.set(id, failing(errNetwork))
			e.refused(t, id, noAnswer)
		}
	})
}
