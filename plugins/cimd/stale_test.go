package cimd_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"syscall"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const http503 = "Metadata document fetch returned HTTP 503"

// staleFor asks for the document each time and lets clients stand in.
func staleFor(d time.Duration) func(c *cimd.Config) {
	return func(c *cimd.Config) {
		always(c)
		c.StaleIfError = d
	}
}

// slowError fails some time after the deadline.
func slowError(err error) page {
	return func(req *http.Request) (*http.Response, error) {
		time.Sleep(5100 * time.Millisecond)
		return nil, err
	}
}

// keptConnection does not answer on a connection from before.
func keptConnection(req *http.Request) (*http.Response, error) {
	httptrace.ContextClientTrace(req.Context()).GotConn(httptrace.GotConnInfo{Reused: true})
	<-req.Context().Done()
	return nil, req.Context().Err()
}

// stalledBody does not know the context of the request.
func stalledBody(*http.Request) (*http.Response, error) {
	r, _ := io.Pipe()
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: r, ContentLength: -1}, nil
}

func TestStandIn(t *testing.T) {
	t.Parallel()
	refused := errors.New("refused") // says nothing about the reason
	for name, tc := range map[string]struct {
		page   page
		reason string
		stale  bool
		// ends is whether the client must not be used any more until the document
		// is valid again.
		ends bool
	}{
		"timeout":            {hanging(true), timedOut, true, false},
		"500":                {status(500), "Metadata document fetch returned HTTP 500", true, false},
		"502":                {status(502), "Metadata document fetch returned HTTP 502", true, false},
		"503":                {status(503), http503, true, false},
		"504":                {status(504), "Metadata document fetch returned HTTP 504", true, false},
		"reset":              {failing(syscall.ECONNRESET), noAnswer, true, false},
		"connection timeout": {failing(syscall.ETIMEDOUT), noAnswer, true, false},
		"cut off":            {brokenBody(io.ErrUnexpectedEOF, nil), noAnswer, true, false},

		"timeout on a connection that was kept": {keptConnection, timedOut, true, false},
		"timeout of the body":                   {stalledBody, timedOut, true, false},

		"timeout before a connection": {hanging(false), timedOut, false, false},
		"no address":                  {failing(notFound("client.example.com")), noAnswer, false, false},
		"refused by the transport":    {failing(refused), noAnswer, false, false},
		"refused after the deadline":  {slowError(refused), timedOut, false, false},
		"broken body":                 {brokenBody(errors.New("terminated"), nil), noAnswer, false, false},

		"404":           {status(404), "Metadata document fetch returned HTTP 404", false, true},
		"501":           {status(501), "Metadata document fetch returned HTTP 501", false, true},
		"505":           {status(505), "Metadata document fetch returned HTTP 505", false, true},
		"507":           {status(507), "Metadata document fetch returned HTTP 507", false, true},
		"429":           {status(429), "Metadata document fetch returned HTTP 429", false, true},
		"redirect":      {status(302, "Location", "https://elsewhere.example.com/"), "Metadata document fetch returned HTTP 302", false, true},
		"wrong type":    {respond(200, "{}", "Content-Type", "text/html"), `Metadata document must be JSON (got Content-Type "text/html")`, false, true},
		"invalid JSON":  {respond(200, "{", "Content-Type", "application/json"), "Metadata document is not valid JSON", false, true},
		"other id":      {document(object{"client_id": "https://other.example.com/client.json"}), `client_id "https://other.example.com/client.json" does not match the metadata document URL`, false, true},
		"wrong members": {document(object{"client_secret": "x"}), `metadata document MUST NOT contain "client_secret"`, false, true},
	} {
		inTime(t, name, func(t *testing.T) {
			for _, configured := range []bool{true, false} {
				e := start(t, func(c *cimd.Config) {
					always(c)
					if configured {
						c.StaleIfError = time.Hour
					}
				})
				e.web.set(clientID, named("Client"))
				e.want(t, clientID)
				before := e.stored(t, clientID)
				e.web.set(clientID, tc.page)
				if !configured || !tc.stale {
					e.refused(t, clientID, tc.reason)
				} else if c := e.want(t, clientID); *c.UpdatedAt != *before.UpdatedAt {
					t.Error("the client was changed")
				} else {
					e.logs.want(t, clientID)
					e.logs.want(t, tc.reason[:20])
				}
				if !configured {
					continue
				}
				time.Sleep(minute)
				e.web.set(clientID, status(503))
				if tc.ends {
					e.refused(t, clientID, http503)
				} else {
					e.want(t, clientID)
				}
				e.web.set(clientID, named("Client"))
				time.Sleep(minute)
				e.want(t, clientID)
				e.web.set(clientID, status(503))
				e.want(t, clientID)
			}
		})
	}
}

func TestStandInLimits(t *testing.T) {
	t.Parallel()
	inTime(t, "age of the client", func(t *testing.T) {
		e := start(t, staleFor(minute))
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.web.set(clientID, status(503))
		time.Sleep(minute)
		e.want(t, clientID)
		time.Sleep(time.Second)
		e.refused(t, clientID, http503)
	})
	inTime(t, "after a restart", func(t *testing.T) {
		for _, stale := range []time.Duration{time.Hour, 0} {
			e := start(t, staleFor(stale))
			now := time.Now()
			if err := e.DB().Insert(t.Context(), &client{ClientID: clientID, DiscoveryID: ptr("cimd"), Name: ptr("Stored"), RedirectURIs: []string{callback}, AuthMethod: ptr("none"), UpdatedAt: &now}); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			e.web.set(clientID, status(502))
			if stale > 0 {
				e.wantName(t, clientID, "Stored")
			} else {
				e.refused(t, clientID, "Metadata document fetch returned HTTP 502")
			}
		}
	})
	inTime(t, "refused by the policy", func(t *testing.T) {
		allowed := true
		e := start(t, func(c *cimd.Config) {
			staleFor(time.Hour)(c)
			c.AllowDocument = func(context.Context, string) (bool, error) { return allowed, nil }
		})
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		allowed = false
		e.refused(t, clientID, "client_id URL is not permitted by the server's fetch policy")
		allowed = true
		e.web.set(clientID, status(503))
		e.refused(t, clientID, http503)
	})
	inTime(t, "refused by the policy during an outage", func(t *testing.T) {
		allowed := true
		e := start(t, func(c *cimd.Config) {
			staleFor(time.Hour)(c)
			c.AllowDocument = func(context.Context, string) (bool, error) { return allowed, nil }
		})
		e.web.queue(clientID, named("Client"), status(503))
		e.want(t, clientID)
		e.want(t, clientID)
		allowed = false
		e.refused(t, clientID, "client_id URL is not permitted by the server's fetch policy")
		allowed = true
		e.refused(t, clientID, http503)
	})
	inTime(t, "one request per minute", func(t *testing.T) {
		e := start(t, staleFor(time.Hour))
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.web.set(clientID, status(503))
		e.want(t, clientID)
		for range 3 {
			time.Sleep(19 * time.Second)
			e.want(t, clientID)
		}
		e.fetched(t, clientID, 2)
		time.Sleep(3 * time.Second)
		e.want(t, clientID)
		e.fetched(t, clientID, 3)
	})
	inTime(t, "pause after an outage", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) {
			staleFor(time.Hour)(c)
			c.Limits.RetryInterval = 2 * minute
		})
		at := func(d time.Duration, begin time.Time) { time.Sleep(time.Until(begin.Add(d))) }
		begin := time.Now()
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.web.set(clientID, status(503))
		for _, v := range []struct {
			at      time.Duration
			fetches int
		}{{0, 2}, {59 * time.Second, 2}, {minute, 2}, {2 * minute, 3}} {
			at(v.at, begin)
			e.want(t, clientID)
			e.fetched(t, clientID, v.fetches)
		}
		at(4*minute, begin)
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.fetched(t, clientID, 4)
		e.web.set(clientID, status(503))
		e.want(t, clientID)
		e.fetched(t, clientID, 5)
	})
	inTime(t, "limit without an outage", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) {
			staleFor(time.Hour)(c)
			c.Limits.PerOriginPerMinute = 1
		})
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.busy(t, clientID, tooFastForOrigin)
	})
	inTime(t, "unclear failure after an outage", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) {
			staleFor(time.Hour)(c)
			c.Limits.RetryInterval = 30 * time.Second
		})
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.web.set(clientID, status(503))
		e.want(t, clientID)
		time.Sleep(minute)
		e.web.set(clientID, failing(errNetwork))
		e.refused(t, clientID, noAnswer)
		e.busy(t, clientID, paused) // it is not known any more that there is an outage
	})
	inTime(t, "long pause", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) {
			staleFor(time.Hour)(c)
			c.Limits.RetryInterval = 10 * minute
		})
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.web.set(clientID, status(503))
		e.want(t, clientID)
		time.Sleep(minute)
		e.want(t, clientID)
		time.Sleep(4 * minute)
		e.want(t, clientID)
		time.Sleep(time.Second)
		e.busy(t, clientID, paused)
		e.fetched(t, clientID, 2)
	})
	inTime(t, "document is gone", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) {
			staleFor(time.Hour)(c)
			c.Limits.RetryInterval = 2 * minute
		})
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.web.set(clientID, status(503))
		e.want(t, clientID)
		time.Sleep(2 * minute)
		e.web.set(clientID, status(404))
		e.refused(t, clientID, "Metadata document fetch returned HTTP 404")
		time.Sleep(2 * minute)
		e.web.set(clientID, status(503))
		e.refused(t, clientID, http503)
		time.Sleep(minute)
		e.busy(t, clientID, paused)
		e.fetched(t, clientID, 4)
		time.Sleep(minute)
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		time.Sleep(2 * minute)
		e.web.set(clientID, status(503))
		e.want(t, clientID)
		e.fetched(t, clientID, 6)
	})
	inTime(t, "no-store", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.StaleIfError = time.Hour })
		e.web.queue(clientID, named("Client", "Cache-Control", "no-store, must-revalidate"), status(503))
		e.want(t, clientID)
		e.want(t, clientID)
		e.fetched(t, clientID, 2)
	})
	inTime(t, "document that did not change", func(t *testing.T) {
		e := start(t, staleFor(time.Hour))
		e.web.set(clientID, notModified(named("Client", "ETag", `"v1"`, "Cache-Control", "no-cache"), "ETag", `"v1"`))
		first := *e.want(t, clientID).UpdatedAt
		time.Sleep(10 * time.Second)
		if d := e.want(t, clientID).UpdatedAt.Sub(first); d != 10*time.Second {
			t.Errorf("updated %s later", d)
		}
		if d := e.stored(t, clientID).UpdatedAt.Sub(first); d != 10*time.Second {
			t.Errorf("stored %s later", d)
		}
	})
}

// TestStandInAfterSave is about documents that are valid but cannot be stored.
func TestStandInAfterSave(t *testing.T) {
	t.Parallel()
	refusedByProvider := document(object{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://keys.example/jwks.json"})
	inTime(t, "refused by the provider", func(t *testing.T) {
		e := start(t, staleFor(time.Hour))
		e.web.queue(clientID, named("Client"), refusedByProvider, status(503))
		e.want(t, clientID)
		if _, err := e.find(t.Context(), clientID); oauthprovider.ErrorCode(err) != "invalid_client_metadata" {
			t.Errorf("error %v", err)
		}
		e.refused(t, clientID, http503)
	})
	inTime(t, "database", func(t *testing.T) {
		e := start(t, staleFor(time.Hour))
		e.web.queue(clientID, named("Client"), named("Client"), status(503))
		e.want(t, clientID)
		e.tap.next(func(context.Context) error { return errDatabase })
		if _, err := e.find(t.Context(), clientID); !errors.Is(err, errDatabase) {
			t.Errorf("error %v", err)
		}
		e.want(t, clientID)
	})

	// The provider refuses a document for one request and accepts it for another.
	refusal := oauthprovider.Error(400, "invalid_client_metadata", "provider rejected metadata")
	for name, tc := range map[string]struct {
		control  string
		between  page // fetched after the refusal
		rejected bool // the document fetched in between is refused as well
		reason   string
		recovers bool
	}{
		"same document":           {control: "no-cache", recovers: true},
		"same document, no-store": {control: "no-store", recovers: true},
		"gone later":              {control: "no-store", between: status(404), reason: "Metadata document fetch returned HTTP 404"},
		"outage later":            {control: "no-store", between: status(503), reason: http503, recovers: true},
		"another refused later":   {control: "no-cache", between: named("Replacement", "Cache-Control", "no-store"), rejected: true, reason: "provider rejected metadata"},
	} {
		inTime(t, name, func(t *testing.T) {
			e := start(t, staleFor(time.Hour))
			e.web.set(clientID, named("Client", "Cache-Control", "no-store"))
			e.want(t, clientID)

			released := make(chan struct{})
			e.web.set(clientID, after(released, named("Client", "Cache-Control", tc.control)))
			first, second := e.begin(request(t, "first"), clientID), e.begin(request(t, "second"), clientID)
			finish := make(chan struct{})
			e.tap.on(func(ctx context.Context, statement string) error {
				if statement != "update oauthClient" {
					return nil
				}
				switch ctx.Value(requestKey{}) {
				case "first":
					return refusal
				case "second":
					<-finish
				}
				return nil
			})
			close(released)
			<-first.done
			wantRefused(t, first.err, 400, "invalid_client_metadata", "provider rejected metadata")
			if tc.between != nil {
				e.web.set(clientID, tc.between)
				if _, err := e.find(request(t, "first"), clientID); description(err) != tc.reason {
					t.Errorf("error %v, want %q", err, tc.reason)
				}
			}
			close(finish)
			second.name(t)
			e.web.set(clientID, status(503))
			if tc.recovers {
				e.want(t, clientID)
			} else {
				e.refused(t, clientID, http503)
			}
		})
	}
}

// TestStandInRecords fills the records of failures, for which there is room for
// one.
func TestStandInRecords(t *testing.T) {
	t.Parallel()
	const first, second = "https://client.example.com/first", "https://client.example.com/second"
	one := func(c *cimd.Config) {
		staleFor(time.Hour)(c)
		c.MaxEntries = 1
	}
	all := func(e *env, p page, ids ...string) {
		for _, id := range ids {
			e.web.set(id, p)
		}
	}
	const unknown = "https://client.example.com/unknown"
	inTime(t, "dropped refusal", func(t *testing.T) {
		e := start(t, one)
		all(e, named("Client"), first, second)
		e.want(t, first)
		e.want(t, second)
		time.Sleep(time.Second)
		all(e, status(404), first, second)
		e.refused(t, first, "Metadata document fetch returned HTTP 404")
		e.refused(t, second, "Metadata document fetch returned HTTP 404")
		all(e, status(503), first, second)
		e.refused(t, first, http503)
		// It is valid again later.
		time.Sleep(time.Second)
		all(e, named("Client"), first)
		e.want(t, first)
		all(e, status(503), first)
		e.want(t, first)
	})
	inTime(t, "refusal that is not needed any more", func(t *testing.T) {
		e := start(t, one)
		all(e, named("Client"), first, second)
		e.want(t, first)
		all(e, status(404), first)
		e.refused(t, first, "Metadata document fetch returned HTTP 404")
		time.Sleep(time.Hour)
		e.want(t, second)
		time.Sleep(time.Second)
		all(e, status(503), second)
		e.want(t, second)
		time.Sleep(minute)
		e.want(t, second)
	})
	inTime(t, "unknown client, outage", func(t *testing.T) {
		e := start(t, one)
		all(e, named("Client"), first)
		e.want(t, first)
		all(e, status(503), first, unknown)
		e.want(t, first)
		e.refused(t, unknown, http503)
		n := e.web.count(first)
		e.want(t, first)
		e.fetched(t, first, n)
	})
	inTime(t, "unknown clients, gone", func(t *testing.T) {
		e := start(t, one)
		all(e, named("Client"), first)
		e.want(t, first)
		e.refused(t, unknown, "Metadata document fetch returned HTTP 404")
		e.refused(t, unknown+"2", "Metadata document fetch returned HTTP 404")
		all(e, status(503), first)
		e.want(t, first)
	})
}
