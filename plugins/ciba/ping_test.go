package ciba_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
)

const endpointHost = "client.example.com"

// told returns the pings that the client has got.
func (e *env) told() []betterauthtest.OutgoingRequest { return e.Network.Requests("") }

// decisions are the ways in which a request can be decided.
func (e *env) decisions() map[string]func(*testing.T, ciba.Notification) {
	return map[string]func(*testing.T, ciba.Notification){
		"approve": func(t *testing.T, n ciba.Notification) { e.approve(t, n.URL) },
		"deny": func(t *testing.T, n ciba.Notification) {
			wantResult(t, answer(t, e.user, e.page(t, e.user, n.URL), false, nil), "status", "denied")
		},
		"Decide": func(t *testing.T, n ciba.Notification) {
			if err := e.decide(t, ciba.Decision{RequestID: n.RequestID}); err != nil {
				t.Fatal(err)
			}
		},
	}
}

func TestPing(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *ciba.Config) { c.Interval = -1 })
	answer := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	e.Network.Handle(endpointHost, answer)
	c, sent := e.client(t, pinged), 0
	for name, decide := range e.decisions() {
		id, n := e.begin(t, c, form{"client_notification_token": bearer})
		row := e.row(t, n.RequestID)
		for _, stored := range []*string{row.EncryptedToken, row.EncryptedAuthReqID} {
			if stored == nil || *stored == "" || strings.Contains(*stored, bearer) || strings.Contains(*stored, id) {
				t.Errorf("%s: stored as %v", name, stored)
			}
		}
		if len(e.told()) != sent {
			t.Errorf("%s: told too early", name)
		}
		decide(t, n)
		sent++
		pings := e.told()
		if len(pings) != sent {
			t.Fatalf("%s: %d pings", name, len(pings)-sent+1)
		}
		p := pings[len(pings)-1]
		if p.Method != "POST" || p.URL.String() != endpoint || p.Header.Get("Authorization") != "Bearer "+bearer || p.Header.Get("Content-Type") != "application/json" ||
			!reflect.DeepEqual(decoded(string(p.Body)), object{"auth_req_id": id}) {
			t.Errorf("%s: sent %+v with %s", name, p, p.Body)
		}
		if r := e.poll(t, c, id, nil); (r.Status == 200) != (name != "deny") {
			t.Errorf("%s: answered with %d %s", name, r.Status, r.Body)
		}
	}
	// A client that polls may send a token, too.
	_, n := e.begin(t, e.client(t), form{"client_notification_token": bearer})
	e.approve(t, n.URL)
	if len(e.told()) != sent {
		t.Error("told a client that polls")
	}

	for name, h := range map[string]http.HandlerFunc{
		"error":    func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"redirect": http.RedirectHandler("https://other.example.com/", http.StatusTemporaryRedirect).ServeHTTP,
	} {
		e.Network.Handle(endpointHost, h)
		id, n := e.begin(t, c, form{"client_notification_token": bearer})
		e.approve(t, n.URL)
		if sent++; len(e.told()) != sent {
			t.Errorf("%s: not told once", name)
		}
		e.issued(t, c, id, nil)
	}
}

// TestSlowPing has a client that does not answer.
func TestSlowPing(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, nil)
		e.Network.Handle(endpointHost, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		c := e.client(t, pinged)
		id, n := e.begin(t, c, form{"client_notification_token": bearer})
		began := time.Now()
		e.approve(t, n.URL)
		if d := time.Since(began); d > 5*time.Second {
			t.Errorf("the user has waited for %v", d)
		}
		e.issued(t, c, id, nil)
	})
}

func TestPingAddresses(t *testing.T) {
	t.Parallel()
	addrs := func(list ...string) []netip.Addr {
		var out []netip.Addr
		for _, a := range list {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	const public, inside = "93.184.216.34", "10.0.0.5"
	client := []string{"https://client.example.com"}
	for name, tc := range map[string]struct {
		addrs   []netip.Addr
		trusted []string
		request []string // trusted for a request only
		stored  string
		sent    bool
		lookups bool
	}{
		"public":              {addrs: addrs(public, "2606:2800:220:1:248:1893:25c8:1946"), sent: true, lookups: true},
		"private":             {addrs: addrs(inside), lookups: true},
		"loopback":            {addrs: addrs("127.0.0.1"), lookups: true},
		"metadata of a cloud": {addrs: addrs("169.254.169.254"), lookups: true},
		"unique local":        {addrs: addrs("fd00::1"), lookups: true},
		"mapped loopback":     {addrs: addrs("::ffff:127.0.0.1"), lookups: true},
		"one of two":          {addrs: addrs(public, inside), lookups: true},
		"none":                {addrs: addrs(), lookups: true},
		"unknown":             {lookups: true},
		"stored address":      {addrs: addrs(public), stored: "https://" + inside + "/ciba"},
		"trusted":             {addrs: addrs(inside), trusted: client, sent: true},
		"trusted by requests": {addrs: addrs(inside), request: client, lookups: true},
		"trusted address":     {addrs: addrs(public), trusted: []string{"https://" + inside}, stored: "https://" + inside + "/ciba"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			lookups := 0
			e := start(t, func(c *ciba.Config) { c.Interval = -1 }, options{server: func(c *betterauth.Config) {
				c.Logger = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelWarn}))
				c.TrustedOrigins = tc.trusted
				c.TrustedOriginsFunc = func(context.Context) ([]string, error) { return tc.request, nil }
				c.LookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
					if lookups++; host != endpointHost {
						t.Errorf("looked for %s", host)
					}
					if tc.addrs == nil && name == "unknown" {
						return nil, errors.New("no such host")
					}
					return tc.addrs, nil
				}
			}})
			for _, host := range []string{endpointHost, inside} {
				e.Network.Handle(host, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			}
			c := e.client(t, pinged)
			for how, decide := range e.decisions() {
				log.Reset()
				lookups = 0
				id, n := e.begin(t, c, form{"client_notification_token": bearer})
				if tc.stored != "" {
					e.patch(t, n.RequestID, db.Patch{"clientNotificationEndpoint": tc.stored})
				}
				before := len(e.told())
				decide(t, n)
				if got := len(e.told()) - before; (got == 1) != tc.sent || (lookups > 0) != tc.lookups {
					t.Errorf("%s: %d pings, %d lookups", how, got, lookups)
				}
				if skipped := strings.Contains(log.String(), "CIBA ping skipped") && strings.Contains(log.String(), c.ClientID); skipped == tc.sent || strings.Contains(log.String(), bearer) || strings.Contains(log.String(), id) {
					t.Errorf("%s: logged %s", how, log.String())
				}
				if how != "deny" {
					e.issued(t, c, id, nil)
				}
			}
		})
	}
}

// TestTwoServers shares nothing between two servers of a process.
func TestTwoServers(t *testing.T) {
	t.Parallel()
	private := func(trusted ...string) options {
		return options{server: func(c *betterauth.Config) {
			c.TrustedOrigins = trusted
			c.LookupHost = func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
			}
		}}
	}
	renamed := func(c *ciba.Config) { c.Table.Name = "renamed_request" }
	first, second := start(t, nil, private()), start(t, renamed, private("https://client.example.com"))
	for e, want := range map[*env]int{first: 0, second: 1} {
		e.Network.Handle(endpointHost, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		_, n := e.begin(t, e.client(t, pinged), form{"client_notification_token": bearer})
		e.approve(t, n.URL)
		if got := len(e.told()); got != want {
			t.Errorf("%d pings, want %d", got, want)
		}
	}
	if a, b := first.Tables().Table("cibaRequest").Name, second.Tables().Table("cibaRequest").Name; a != "cibaRequest" || b != "renamed_request" {
		t.Errorf("tables %q and %q", a, b)
	}
}
