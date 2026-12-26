package cimd_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const otherID = "https://other.example.com/client.json"

type requestKey struct{}

func request(t *testing.T, name string) context.Context {
	return context.WithValue(t.Context(), requestKey{}, name)
}

// TestSharedFetch lets several requests need the same document at once.
func TestSharedFetch(t *testing.T) {
	t.Parallel()
	inTime(t, "each stores the client itself", func(t *testing.T) {
		var created, refreshed atomic.Int32
		e := start(t, func(c *cimd.Config) {
			c.OnCreated = func(context.Context, cimd.Event) error { created.Add(1); return nil }
			c.OnRefreshed = func(context.Context, cimd.Event) error { refreshed.Add(1); return nil }
		})
		released := make(chan struct{})
		e.web.set(clientID, after(released, named("Client")))
		var mu sync.Mutex
		var writers []string
		e.tap.on(func(ctx context.Context, statement string) error {
			if name, ok := ctx.Value(requestKey{}).(string); ok {
				mu.Lock()
				defer mu.Unlock()
				writers = append(writers, name)
			}
			return nil
		})
		first, second, third := e.begin(request(t, "first"), clientID), e.begin(request(t, "second"), clientID), e.begin(request(t, "third"), clientID)
		close(released)
		for _, r := range []*result{first, second, third} {
			r.name(t)
		}
		slices.Sort(writers)
		if writers = slices.Compact(writers); !slices.Equal(writers, []string{"first", "second", "third"}) {
			t.Errorf("stored by %q", writers)
		}
		if n, err := e.DB().Count[client](t.Context()); n != 1 || err != nil {
			t.Errorf("%d clients, %v", n, err)
		}
		// The others have found no client, so for them there is nothing to compare.
		if created.Load() != 1 || refreshed.Load() != 0 {
			t.Errorf("created %d times, refreshed %d times", created.Load(), refreshed.Load())
		}
		e.fetched(t, clientID, 1)
	})
	inTime(t, "over HTTP", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval = minute })
		released := make(chan struct{})
		e.web.set(clientID, after(released, named("Client", "Cache-Control", "no-store")))
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() {
				if u := location(t, e.authorize(t, clientID, nil)); u.Path != "/consent" {
					t.Errorf("sent to %s", u)
				}
			})
		}
		synctest.Wait()
		close(released)
		wg.Wait()
		e.fetched(t, clientID, 1)
	})
	inTime(t, "one cannot store it", func(t *testing.T) {
		e := start(t, nil)
		released := make(chan struct{})
		e.web.set(clientID, after(released, named("Client")))
		first, second := e.begin(t.Context(), clientID), e.begin(t.Context(), clientID)
		e.tap.next(func(context.Context) error { return errDatabase })
		close(released)
		<-first.done
		<-second.done
		if (first.err == nil) == (second.err == nil) || !errors.Is(errors.Join(first.err, second.err), errDatabase) {
			t.Errorf("errors %v and %v", first.err, second.err)
		}
		if e.stored(t, clientID) == nil {
			t.Error("no client")
		}
		e.fetched(t, clientID, 1)
	})
	inTime(t, "the first gives up", func(t *testing.T) {
		e := start(t, nil)
		e.web.queue(clientID, hanging(true), named("Client"))
		ctx, cancel := context.WithCancel(t.Context())
		first := e.begin(ctx, clientID)
		second := e.begin(t.Context(), clientID)
		cancel()
		if <-first.done; !errors.Is(first.err, context.Canceled) {
			t.Errorf("error %v", first.err)
		}
		// Nobody else suffers from it, and it is no reason for a pause.
		second.name(t)
		e.fetched(t, clientID, 2)
	})
	inTime(t, "the second gives up", func(t *testing.T) {
		e := start(t, nil)
		released := make(chan struct{})
		e.web.set(clientID, after(released, named("Client")))
		first := e.begin(t.Context(), clientID)
		ctx, cancel := context.WithCancel(t.Context())
		second := e.begin(ctx, clientID)
		cancel()
		if <-second.done; !errors.Is(second.err, context.Canceled) {
			t.Errorf("error %v", second.err)
		}
		close(released)
		first.name(t)
		e.fetched(t, clientID, 1)
	})
	inTime(t, "the first panics", func(t *testing.T) {
		var calls atomic.Int32
		released := make(chan struct{})
		e := start(t, func(c *cimd.Config) {
			web := c.Transport
			c.Transport = roundTripper(func(req *http.Request) (*http.Response, error) {
				if calls.Add(1) == 1 {
					<-released
					panic("bug in the application")
				}
				return web.RoundTrip(req)
			})
		})
		e.web.set(clientID, named("Client"))
		done := make(chan any)
		go func() {
			defer func() { done <- recover() }()
			_, _ = e.find(t.Context(), clientID)
		}()
		synctest.Wait()
		second := e.begin(t.Context(), clientID)
		close(released)
		if v := <-done; v != "bug in the application" {
			t.Errorf("panic %v", v)
		}
		second.name(t)
	})
}

// TestIndependentSaves holds what one request stores.
func TestIndependentSaves(t *testing.T) {
	t.Parallel()
	for _, held := range []string{"first", "second"} {
		inTime(t, "slow "+held, func(t *testing.T) {
			e := start(t, nil)
			released := make(chan struct{})
			e.web.set(clientID, after(released, named("Client", "Cache-Control", "no-store")))
			first, second := e.begin(request(t, "first"), clientID), e.begin(request(t, "second"), clientID)
			var hold sync.Once
			finish := make(chan struct{})
			e.tap.on(func(ctx context.Context, statement string) error {
				if ctx.Value(requestKey{}) == held && statement == "insert oauthClient" {
					hold.Do(func() { <-finish })
				}
				return nil
			})
			close(released)
			slow, fast := first, second
			if held == "second" {
				slow, fast = second, first
			}
			fast.name(t)
			e.want(t, clientID)
			e.fetched(t, clientID, 2)
			if !slow.pending() {
				t.Error("the slow request is done")
			}
			close(finish)
			slow.name(t)
		})
	}
	inTime(t, "first fails while second is slow", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval = -1 })
		released := make(chan struct{})
		e.web.queue(clientID, after(released, named("Client")), named("Client"))
		first, second := e.begin(request(t, "first"), clientID), e.begin(request(t, "second"), clientID)
		finish := make(chan struct{})
		var fail, hold sync.Once
		e.tap.on(func(ctx context.Context, statement string) (err error) {
			switch ctx.Value(requestKey{}) {
			case "first":
				fail.Do(func() { err = errDatabase })
			case "second":
				hold.Do(func() { <-finish })
			}
			return err
		})
		close(released)
		if <-first.done; !errors.Is(first.err, errDatabase) {
			t.Errorf("error %v", first.err)
		}
		e.want(t, clientID)
		e.fetched(t, clientID, 2)
		close(finish)
		second.name(t)
	})
	for name, giveUp := range map[string]bool{"stuck refresh": false, "refresh that was given up": true} {
		inTime(t, name, func(t *testing.T) {
			refreshed := 0
			e := start(t, func(c *cimd.Config) {
				c.OnRefreshed = func(context.Context, cimd.Event) error { refreshed++; return nil }
			})
			e.web.queue(clientID, named("Old", "Cache-Control", "max-age=60"), named("New", "Cache-Control", "max-age=60"))
			e.want(t, clientID)
			time.Sleep(2 * minute)
			begun, release := e.tap.hold()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			stuck := e.begin(ctx, clientID)
			<-begun
			if giveUp {
				cancel()
				<-stuck.done
			}
			e.wantName(t, clientID, "New")
			if c := e.stored(t, clientID); *c.Name != "New" {
				t.Errorf("stored client is %q", *c.Name)
			}
			e.wantName(t, clientID, "New")
			if refreshed != 1 {
				t.Errorf("refreshed %d times", refreshed)
			}
			e.fetched(t, clientID, 2)
			release()
			<-stuck.done
		})
	}
	inTime(t, "out of order", func(t *testing.T) {
		e := start(t, nil)
		noStore := []string{"Cache-Control", "no-store"}
		e.web.queue(clientID, named("Seed", noStore...), named("First", noStore...), named("Second", noStore...))
		e.want(t, clientID)
		begun, release := e.tap.hold()
		first := e.begin(t.Context(), clientID)
		<-begun
		e.wantName(t, clientID, "Second")
		release()
		if name := first.name(t); name != "First" {
			t.Errorf("the first got %q", name)
		}
		e.wantName(t, clientID, "Second")
		if c := e.stored(t, clientID); *c.Name != "Second" {
			t.Errorf("stored client is %q", *c.Name)
		}
	})
	inTime(t, "older document last", func(t *testing.T) {
		e := start(t, nil)
		short := []string{"Cache-Control", "max-age=1"}
		e.web.queue(clientID, named("v0", short...), named("v1", short...), named("v2"))
		e.want(t, clientID)
		time.Sleep(1100 * time.Millisecond)
		begun, release := e.tap.hold()
		older := e.begin(t.Context(), clientID)
		<-begun
		time.Sleep(1100 * time.Millisecond)
		e.wantName(t, clientID, "v2")
		release()
		older.name(t)
		if c := e.stored(t, clientID); *c.Name != "v1" {
			t.Errorf("stored client is %q", *c.Name)
		}
		e.wantName(t, clientID, "v2")
		if c := e.stored(t, clientID); *c.Name != "v2" {
			t.Errorf("stored client is %q", *c.Name)
		}
		e.fetched(t, clientID, 3)
	})
	inTime(t, "pause ends with the next document", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval = time.Hour })
		released := make(chan struct{})
		noStore := []string{"Cache-Control", "no-store"}
		e.web.queue(clientID, named("First", noStore...), after(released, named("Second", noStore...)), named("Third", noStore...))
		fail := make(chan struct{})
		e.tap.next(func(context.Context) error { <-fail; return errDatabase })
		first := e.begin(t.Context(), clientID)
		second := e.begin(t.Context(), clientID)
		close(fail)
		if <-first.done; !errors.Is(first.err, errDatabase) {
			t.Errorf("error %v", first.err)
		}
		close(released)
		second.name(t)
		e.wantName(t, clientID, "Third")
	})
	inTime(t, "revalidated document", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval = -1 })
		e.web.queue(clientID, named("Client", "Cache-Control", "no-cache", "ETag", `"v1"`), status(304), named("Client"))
		e.want(t, clientID)
		e.tap.next(func(context.Context) error { return errDatabase })
		if _, err := e.find(t.Context(), clientID); !errors.Is(err, errDatabase) {
			t.Errorf("error %v", err)
		}
		if tag := e.web.last().Header.Get("If-None-Match"); tag != `"v1"` {
			t.Errorf("tag %q", tag)
		}
		e.want(t, clientID)
		if tag := e.web.last().Header.Get("If-None-Match"); tag != "" {
			t.Errorf("tag %q after the document was dropped", tag)
		}
	})
	inTime(t, "first save of another request fails", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval = -1 })
		e.web.set(clientID, named("Client"))
		begun, release := e.tap.hold()
		first := e.begin(t.Context(), clientID)
		<-begun
		e.tap.next(func(context.Context) error { return errDatabase })
		if _, err := e.find(t.Context(), clientID); !errors.Is(err, errDatabase) {
			t.Errorf("error %v", err)
		}
		e.want(t, clientID)
		e.fetched(t, clientID, 2)
		release()
		first.name(t)
	})
}

// TestCached uses the stored client as it is while the document is fresh.
func TestCached(t *testing.T) {
	t.Parallel()
	inTime(t, "change by the operator", func(t *testing.T) {
		refreshed := 0
		e := start(t, func(c *cimd.Config) {
			c.OnRefreshed = func(context.Context, cimd.Event) error { refreshed++; return nil }
		})
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.patch(t, clientID, db.Patch{"name": "Edited"})
		e.wantName(t, clientID, "Edited")
		if refreshed != 0 {
			t.Errorf("refreshed %d times", refreshed)
		}
		e.fetched(t, clientID, 1)
	})
	inTime(t, "deleted client", func(t *testing.T) {
		e := start(t, nil)
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		if _, err := e.DB().Delete[client](t.Context(), db.Eq("clientId", clientID)); err != nil {
			t.Fatal(err)
		}
		e.want(t, clientID)
		e.fetched(t, clientID, 1)
	})
	inTime(t, "after a restart", func(t *testing.T) {
		e := start(t, nil)
		now := time.Now()
		if err := e.DB().Insert(t.Context(), &client{
			ClientID: clientID, DiscoveryID: ptr("cimd"), Name: ptr("Before"), RedirectURIs: []string{callback}, AuthMethod: ptr("none"),
			ApplicationType: ptr(oauthprovider.ApplicationNative), GrantTypes: oauthprovider.Strings{"authorization_code"}, ResponseTypes: oauthprovider.Strings{"code"}, CreatedAt: &now, UpdatedAt: &now,
		}); err != nil {
			t.Fatal(err)
		}
		e.web.set(clientID, named("After"))
		if c := e.want(t, clientID); *c.Name != "After" || *c.DiscoveryID != "cimd" {
			t.Errorf("client is %+v", c)
		}
		e.fetched(t, clientID, 1)
	})
}

// slowTransport holds the request with the number n until the test sends to held, also
// when the context of the request has ended. An error is its result.
type slowTransport struct {
	n     int32
	calls atomic.Int32
	held  chan error
}

func (p *slowTransport) use(c *cimd.Config) {
	p.held = make(chan error)
	web := c.Transport
	c.Transport = roundTripper(func(req *http.Request) (*http.Response, error) {
		if p.calls.Add(1) == p.n {
			if err := <-p.held; err != nil {
				return nil, err
			}
		}
		return web.RoundTrip(req)
	})
}

// TestLease covers fetches that take longer than others wait for them.
func TestLease(t *testing.T) {
	t.Parallel()
	const lease = 10 * time.Second
	cached := []string{"Cache-Control", "max-age=600"}
	noStore := []string{"Cache-Control", "no-store"}
	inTime(t, "others fetch themselves", func(t *testing.T) {
		transport := &slowTransport{n: 1}
		e := start(t, func(c *cimd.Config) {
			transport.use(c)
			c.Limits.Concurrent = 1
		})
		e.web.set(clientID, named("Client", cached...))
		stuck := e.begin(t.Context(), clientID)
		waiting := e.begin(t.Context(), clientID)
		time.Sleep(lease - time.Millisecond)
		if !waiting.pending() {
			t.Error("not waiting")
		}
		e.fetched(t, clientID, 0)
		waiting.name(t)
		e.want(t, clientID)
		e.fetched(t, clientID, 1)
		if !stuck.pending() {
			t.Error("the first is done")
		}
		transport.held <- nil
		stuck.name(t)
	})
	for name, headers := range map[string][]string{"late document is dropped": cached, "late document is dropped, no-store": noStore} {
		inTime(t, name, func(t *testing.T) {
			transport := &slowTransport{n: 1}
			e := start(t, transport.use)
			released := make(chan struct{})
			// The slow one is the second to ask, and gets an older document.
			e.web.queue(clientID, named("New", headers...), after(released, named("Old", headers...)), named("New", headers...))
			slow, waiting := e.begin(t.Context(), clientID), e.begin(t.Context(), clientID)
			if name := waiting.name(t); name != "New" {
				t.Errorf("got %q", name)
			}
			transport.held <- nil
			synctest.Wait()
			close(released)
			if name := slow.name(t); name != "New" {
				t.Errorf("the slow request got %q", name)
			}
			if c := e.stored(t, clientID); *c.Name != "New" {
				t.Errorf("stored client is %q", *c.Name)
			}
			e.wantName(t, clientID, "New")
		})
	}
	inTime(t, "stored client is brought up to date", func(t *testing.T) {
		transport := &slowTransport{n: 2}
		e := start(t, transport.use)
		e.web.queue(clientID, named("Old", noStore...), named("New", cached...), named("Old", cached...), named("New", cached...))
		e.want(t, clientID)
		slow := e.begin(t.Context(), clientID)
		waiting := e.begin(t.Context(), clientID)
		if name := waiting.name(t); name != "New" {
			t.Errorf("got %q", name)
		}
		// The slow request still has the client of before, and nobody has told it.
		e.patch(t, clientID, db.Patch{"name": "Old"})
		e.tap.next(func(context.Context) error { return errDatabase })
		transport.held <- nil
		if <-slow.done; !errors.Is(slow.err, errDatabase) {
			t.Errorf("error %v", slow.err)
		}
		// The version could not be stored, so it does not count any more.
		time.Sleep(time.Second)
		e.wantName(t, clientID, "New")
		if c := e.stored(t, clientID); *c.Name != "New" {
			t.Errorf("stored client is %q", *c.Name)
		}
		e.fetched(t, clientID, 4)
	})
	inTime(t, "version of the other fetch is stored", func(t *testing.T) {
		transport := &slowTransport{n: 2}
		e := start(t, transport.use)
		e.web.queue(clientID, named("Old", noStore...), named("New", cached...), named("Old", cached...))
		e.want(t, clientID)
		slow, waiting := e.begin(t.Context(), clientID), e.begin(t.Context(), clientID)
		waiting.name(t)
		e.patch(t, clientID, db.Patch{"name": "Old"})
		transport.held <- nil
		if name := slow.name(t); name != "New" {
			t.Errorf("got %q", name)
		}
		if c := e.stored(t, clientID); *c.Name != "New" {
			t.Errorf("stored client is %q", *c.Name)
		}
		e.fetched(t, clientID, 3)
	})
	inTime(t, "late failure", func(t *testing.T) {
		transport := &slowTransport{n: 1}
		e := start(t, func(c *cimd.Config) {
			transport.use(c)
			c.Limits.RetryInterval = time.Hour
		})
		e.web.set(clientID, named("Client", noStore...))
		slow, waiting := e.begin(t.Context(), clientID), e.begin(t.Context(), clientID)
		waiting.name(t)
		transport.held <- errNetwork
		slow.name(t) // neither the failure nor a pause because of it
		e.want(t, clientID)
		e.fetched(t, clientID, 3)
	})
	inTime(t, "late document is the newest", func(t *testing.T) {
		transport := &slowTransport{n: 1}
		e := start(t, func(c *cimd.Config) {
			transport.use(c)
			c.Limits.Concurrent = 1
		})
		e.web.set(clientID, named("Late", cached...))
		e.web.set(otherID, named("Other", cached...))
		slow := e.begin(t.Context(), clientID)
		time.Sleep(lease)
		e.want(t, otherID)
		transport.held <- nil
		if name := slow.name(t); name != "Late" {
			t.Errorf("got %q", name)
		}
		e.wantName(t, clientID, "Late")
		e.fetched(t, clientID, 1)
	})
	inTime(t, "late document of a request that is stuck", func(t *testing.T) {
		transport := &slowTransport{n: 2}
		e := start(t, func(c *cimd.Config) {
			transport.use(c)
			c.Limits.Concurrent = 1
		})
		e.web.queue(clientID, named("Old", noStore...), named("Late", cached...))
		e.web.set(otherID, named("Other", cached...))
		e.want(t, clientID)
		slow := e.begin(t.Context(), clientID)
		time.Sleep(lease)
		e.want(t, otherID)
		begun, release := e.tap.hold()
		transport.held <- nil
		<-begun
		e.wantName(t, clientID, "Late")
		if c := e.stored(t, clientID); *c.Name != "Late" {
			t.Errorf("stored client is %q", *c.Name)
		}
		e.fetched(t, clientID, 2)
		release()
		slow.name(t)
	})
	inTime(t, "failure is not passed on", func(t *testing.T) {
		transport := &slowTransport{n: 1}
		e := start(t, func(c *cimd.Config) {
			transport.use(c)
			c.Limits.Concurrent = 1
		})
		e.web.set(clientID, named("Client", cached...))
		e.web.set(otherID, named("Other", cached...))
		slow := e.begin(t.Context(), clientID)
		time.Sleep(lease / 2)
		waiting := e.begin(t.Context(), clientID)
		time.Sleep(lease / 2)
		synctest.Wait()
		e.want(t, otherID)
		transport.held <- errNetwork
		waiting.name(t)
		slow.name(t)
	})
	inTime(t, "a later request fetches", func(t *testing.T) {
		transport := &slowTransport{n: 1}
		e := start(t, transport.use)
		e.web.set(clientID, named("Client", noStore...))
		slow, waiting := e.begin(t.Context(), clientID), e.begin(t.Context(), clientID)
		waiting.name(t)
		e.want(t, clientID)
		e.fetched(t, clientID, 2)
		transport.held <- nil
		slow.name(t)
	})
	for name, tc := range map[string]struct {
		other  string
		limit  func(c *cimd.Config)
		reason string
	}{
		"place at all":          {otherID, func(c *cimd.Config) { c.Limits.Concurrent = 1 }, tooManyAtOnce},
		"place of the origin":   {"https://client.example.com/other", func(c *cimd.Config) { c.Limits.ConcurrentPerOrigin = 1 }, tooManyForOrigin},
		"record of the clients": {"https://client.example.com/other", func(c *cimd.Config) { c.MaxEntries = 1 }, clientsFull},
	} {
		inTime(t, "gives back its "+name, func(t *testing.T) {
			transport := &slowTransport{n: 1}
			e := start(t, func(c *cimd.Config) {
				transport.use(c)
				tc.limit(c)
			})
			e.web.set(clientID, named("Client", cached...))
			e.web.set(tc.other, named("Other", cached...))
			slow := e.begin(t.Context(), clientID)
			time.Sleep(lease - time.Millisecond)
			e.busy(t, tc.other, tc.reason)
			time.Sleep(time.Millisecond)
			e.want(t, tc.other)
			e.want(t, clientID)
			transport.held <- nil
			slow.name(t)
			// The place is free once, not twice.
			e.web.set("https://client.example.com/third", hanging(true))
			third := e.begin(t.Context(), "https://client.example.com/third")
			e.web.set("https://client.example.com/fourth", named("Fourth"))
			e.busy(t, "https://client.example.com/fourth", tc.reason)
			<-third.done
		})
	}
}
