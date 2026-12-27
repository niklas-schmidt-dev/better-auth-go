package netx_test

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// wire is a dialer that leads every address to one server.
type wire struct {
	server *httptest.Server
	mu     sync.Mutex
	dialed []string
}

func newWire(t *testing.T, h http.HandlerFunc) *wire {
	w := &wire{server: httptest.NewServer(h)}
	t.Cleanup(w.server.Close)
	return w
}

func (w *wire) dial(ctx context.Context, network, address string) (net.Conn, error) {
	w.mu.Lock()
	w.dialed = append(w.dialed, address)
	w.mu.Unlock()
	return new(net.Dialer).DialContext(ctx, network, w.server.Listener.Addr().String())
}

// names is a resolver.
func names(m map[string]string) netx.LookupFunc {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		if a, ok := m[host]; ok {
			return addrs(strings.Fields(a)...), nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
}

var zone = names(map[string]string{"a.example.com": public4, "b.example.com": public6 + " " + public4, "internal.example.com": "10.0.0.7", "mixed.example.com": public4 + " 10.0.0.7"})

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func fetch(t *testing.T, tr http.RoundTripper, address string) (string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), nil
}

func echoHost(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Host) }

func TestPublicTransport(t *testing.T) {
	t.Parallel()
	w := newWire(t, echoHost)
	base := &http.Transport{DialContext: w.dial}
	t.Cleanup(base.CloseIdleConnections)
	tr := &netx.PublicTransport{Base: base, Lookup: zone, Trusts: func(u *url.URL) bool { return u.Port() == "8443" }}
	t.Cleanup(tr.CloseIdleConnections)
	for _, tc := range []struct{ url, body, dialed string }{
		{"http://a.example.com/", "a.example.com", public4 + ":80"},
		{"http://a.example.com/again", "a.example.com", ""}, // the connection is kept
		{"http://b.example.com:81/", "b.example.com:81", "[" + public6 + "]:81"},
		{"http://" + public4 + ":82/", public4 + ":82", public4 + ":82"},
		{"http://internal.example.com:8443/", "internal.example.com:8443", "internal.example.com:8443"},
		{"http://internal.example.com/", "", ""},
		{"http://mixed.example.com/", "", ""},
		{"http://10.0.0.7:8443/", "", ""},
		{"http://localhost:8443/", "", ""},
		{"http://127.0.0.1/", "", ""},
	} {
		w.dialed = nil
		body, err := fetch(t, tr, tc.url)
		_, refused := errors.AsType[*netx.NotPublicError](err)
		if body != tc.body || refused != (tc.body == "") || strings.Join(w.dialed, " ") != tc.dialed {
			t.Errorf("%s: body %q, error %v, dialed %q", tc.url, body, err, w.dialed)
		}
	}
	if _, err := fetch(t, tr, "http://unknown.example.com/"); !errors.Is(err, netx.ErrUnresolved) {
		t.Errorf("error %v", err)
	}
	// Only somebody else could resolve the name.
	direct := &netx.PublicTransport{Base: base, Lookup: zone, AllowUnresolved: true}
	w.dialed = nil
	if _, err := fetch(t, direct, "http://unknown.example.com/"); !errors.Is(err, netx.ErrUnresolved) || w.dialed != nil {
		t.Errorf("error %v, dialed %q", err, w.dialed)
	}
}

// TestPublicTransportRedirect is about a client that follows redirects.
func TestPublicTransportRedirect(t *testing.T) {
	t.Parallel()
	w := newWire(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://internal.example.com/", http.StatusFound)
	})
	tr := &netx.PublicTransport{Base: &http.Transport{DialContext: w.dial, DisableKeepAlives: true}, Lookup: zone}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://a.example.com/", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&http.Client{Transport: tr}).Do(req)
	if err == nil {
		res.Body.Close()
	}
	if _, ok := errors.AsType[*netx.NotPublicError](err); !ok || !slices.Equal(w.dialed, []string{public4 + ":80"}) {
		t.Errorf("error %v, dialed %q", err, w.dialed)
	}
}

// TestPublicTransportOthers is about connections that somebody else makes: the
// host is checked, and the request goes there as it is.
func TestPublicTransportOthers(t *testing.T) {
	t.Parallel()
	for name, open := range map[string]func(t *testing.T) (base http.RoundTripper, sent func() string){
		"round tripper": func(*testing.T) (http.RoundTripper, func() string) {
			host := ""
			return roundTripper(func(req *http.Request) (*http.Response, error) {
				host = req.URL.Host
				return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
			}), func() string { return host }
		},
		"proxy": func(t *testing.T) (http.RoundTripper, func() string) {
			host := ""
			proxy := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { host = r.URL.Host }))
			t.Cleanup(proxy.Close)
			at, err := url.Parse(proxy.URL) // a loopback address
			if err != nil {
				t.Fatal(err)
			}
			return &http.Transport{Proxy: http.ProxyURL(at), DisableKeepAlives: true}, func() string { return host }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base, sent := open(t)
			tr := &netx.PublicTransport{Base: base, Lookup: zone}
			if _, err := fetch(t, tr, "http://internal.example.com/"); err == nil || sent() != "" {
				t.Errorf("error %v, sent to %q", err, sent())
			}
			if _, err := fetch(t, tr, "http://a.example.com/"); err != nil || sent() != "a.example.com" {
				t.Errorf("error %v, sent to %q", err, sent())
			}
			if _, err := fetch(t, tr, "http://unknown.example.com/"); !errors.Is(err, netx.ErrUnresolved) || sent() != "a.example.com" {
				t.Errorf("error %v, sent to %q", err, sent())
			}
			tr = &netx.PublicTransport{Base: base, Lookup: zone, AllowUnresolved: true}
			if _, err := fetch(t, tr, "http://internal.example.com/"); err == nil || sent() != "a.example.com" {
				t.Errorf("error %v, sent to %q", err, sent())
			}
			want, refused := "unknown.example.com", false
			if _, ok := base.(*http.Transport); !ok { // nobody knows where it connects to
				want, refused = "a.example.com", true
			}
			if _, err := fetch(t, tr, "http://unknown.example.com/"); errors.Is(err, netx.ErrUnresolved) != refused || (err != nil) != refused || sent() != want {
				t.Errorf("error %v, sent to %q", err, sent())
			}
		})
	}
	t.Run("TLS dialer", func(t *testing.T) {
		t.Parallel()
		w, failed := newWire(t, echoHost), errors.New("no TLS")
		dialed := ""
		tr := &netx.PublicTransport{Lookup: zone, Base: &http.Transport{DialContext: w.dial, DisableKeepAlives: true, DialTLSContext: func(_ context.Context, _, address string) (net.Conn, error) {
			dialed = address
			return nil, failed
		}}}
		if _, err := fetch(t, tr, "https://a.example.com/"); !errors.Is(err, failed) || dialed != "a.example.com:443" {
			t.Errorf("error %v, dialed %q", err, dialed)
		}
		if _, err := fetch(t, tr, "http://a.example.com/"); err != nil || !slices.Equal(w.dialed, []string{public4 + ":80"}) {
			t.Errorf("error %v, dialed %q", err, w.dialed)
		}
	})
}

// TestPublicTransportOldDialers covers the fields that http.Transport had before those with
// a context, and still uses.
func TestPublicTransportOldDialers(t *testing.T) {
	t.Parallel()
	w, failed, dialed := newWire(t, echoHost), errors.New("no TLS"), ""
	base := &http.Transport{DisableKeepAlives: true}
	//lint:ignore SA1019 this is about the old fields
	base.Dial = func(network, address string) (net.Conn, error) { return w.dial(context.Background(), network, address) }
	//lint:ignore SA1019 this is about the old fields
	base.DialTLS = func(_, address string) (net.Conn, error) { dialed = address; return nil, failed }
	tr := &netx.PublicTransport{Base: base, Lookup: zone}
	if body, err := fetch(t, tr, "http://a.example.com/"); body != "a.example.com" || !slices.Equal(w.dialed, []string{public4 + ":80"}) {
		t.Errorf("body %q, error %v, dialed %q", body, err, w.dialed)
	}
	// Somebody else makes this connection, by name.
	if _, err := fetch(t, &netx.PublicTransport{Base: base, Lookup: zone, AllowUnresolved: true}, "https://unknown.example.com/"); !errors.Is(err, failed) || dialed != "unknown.example.com:443" {
		t.Errorf("error %v, dialed %q", err, dialed)
	}
}

// at is a connection that claims to lead to an address.
type at struct {
	net.Conn
	remote net.Addr
}

func (c at) RemoteAddr() net.Addr { return c.remote }

// TestPublicTransportTLSDialer covers a base that makes TLS connections itself, by name.
// Where it has arrived is checked before anything is sent.
func TestPublicTransportTLSDialer(t *testing.T) {
	t.Parallel()
	for remote, allowed := range map[string]bool{"": false, "10.0.0.7:443": false, "[::1]:443": false, public4 + ":443": true} {
		for _, host := range []string{"a.example.com", "unknown.example.com"} {
			hits := 0
			w := newWire(t, func(w http.ResponseWriter, r *http.Request) { hits++; echoHost(w, r) })
			tr := &netx.PublicTransport{Lookup: zone, AllowUnresolved: true, Base: &http.Transport{DisableKeepAlives: true, DialTLSContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				conn, err := w.dial(ctx, network, address)
				if err != nil || remote == "" {
					return conn, err
				}
				return at{conn, net.TCPAddrFromAddrPort(netip.MustParseAddrPort(remote))}, nil
			}}}
			body, err := fetch(t, tr, "https://"+host+"/")
			if allowed && (err != nil || body != host || hits != 1) {
				t.Errorf("%s at %q: body %q, %d requests, error %v", host, remote, body, hits, err)
			}
			if refused, ok := errors.AsType[*netx.NotPublicError](err); !allowed && (!ok || refused.Host != host || hits != 0) {
				t.Errorf("%s at %q: %d requests, error %v", host, remote, hits, err)
			}
		}
	}
}

func TestPublicTransportLimits(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		refused := errors.New("connection refused")
		tr := &netx.PublicTransport{
			MaxLookups: 1,
			Lookup:     func(context.Context, string) ([]netip.Addr, error) { <-release; return addrs(public4), nil },
			Base:       &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, refused }},
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://a.example.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tr.RoundTrip(req); !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, netx.ErrUnresolved) {
			t.Errorf("error %v", err)
		}
		// The first lookup still runs.
		if _, err := fetch(t, tr, "http://b.example.com/"); !errors.Is(err, netx.ErrTooManyLookups) {
			t.Errorf("error %v", err)
		}
		if _, err := fetch(t, tr, "http://"+public4+"/"); !errors.Is(err, refused) {
			t.Errorf("error %v", err)
		}
		close(release)
		synctest.Wait()
		if _, err := fetch(t, tr, "http://b.example.com/"); !errors.Is(err, refused) {
			t.Errorf("error %v", err)
		}
	})
}

// TestPublicTransportCanceled checks that a connection attempt ends with its
// request.
func TestPublicTransportCanceled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tr := &netx.PublicTransport{Lookup: zone, Base: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}}}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://b.example.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tr.RoundTrip(req); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error %v", err)
		}
	})
}

// TestPublicTransportStopsDialing makes sure that no further address is tried for a
// request that has ended.
func TestPublicTransportStopsDialing(t *testing.T) {
	t.Parallel()
	for name, refusal := range map[string]error{"attempts end with the request": nil, "attempts fail for another reason": syscall.ECONNREFUSED} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var dialed atomic.Int32
				tr := &netx.PublicTransport{
					Lookup: names(map[string]string{"a.example.com": "93.184.216.1 93.184.216.2 93.184.216.3 93.184.216.4"}),
					Base: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						dialed.Add(1)
						<-ctx.Done()
						return nil, cmp.Or(refusal, ctx.Err())
					}},
				}
				// Long enough for the first address and the second one next to it.
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://a.example.com/", nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tr.RoundTrip(req); !errors.Is(err, context.DeadlineExceeded) {
					t.Errorf("error %v", err)
				}
				time.Sleep(time.Minute)
				if n := dialed.Load(); n != 2 {
					t.Errorf("%d connections", n)
				}
			})
		})
	}
}
