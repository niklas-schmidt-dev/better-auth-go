package cimd_test

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	publicIPv4 = "93.184.216.34"
	publicIPv6 = "2606:2800:220:1:248:1893:25c8:1946"
)

func addresses(list ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// internet is a server with a certificate that a transport reaches at every
// address it may connect to.
type internet struct {
	transport *cimd.Transport
	server    *httptest.Server

	mu      sync.Mutex
	lookups []string
	dialed  []string
	hosts   []string // of the requests
	names   []string // of the handshakes (SNI)
	closed  chan struct{}
}

// connectTo starts the server. The certificate is for the names, and every host
// resolves to the addresses.
func connectTo(t *testing.T, names []string, resolved []netip.Addr, h http.HandlerFunc) *internet {
	t.Helper()
	n := &internet{closed: make(chan struct{}, 10)}
	certificate, roots := certificateFor(t, names)
	n.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.hosts = append(n.hosts, r.Host)
		n.mu.Unlock()
		h(w, r)
	}))
	n.server.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.names = append(n.names, hello.ServerName)
		return nil, nil
	}}
	n.server.Config.ErrorLog = discard
	n.server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed || s == http.StateHijacked {
			n.closed <- struct{}{}
		}
	}
	n.server.StartTLS()
	t.Cleanup(n.server.Close)
	n.transport = &cimd.Transport{TLS: &tls.Config{RootCAs: roots}, Lookup: func(_ context.Context, host string) ([]netip.Addr, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.lookups = append(n.lookups, host)
		return resolved, nil
	}}
	n.transport.SetConnect(func(ctx context.Context, network, address string) (net.Conn, error) {
		n.mu.Lock()
		n.dialed = append(n.dialed, address)
		n.mu.Unlock()
		return new(net.Dialer).DialContext(ctx, network, n.server.Listener.Addr().String())
	})
	return n
}

func certificateFor(t *testing.T, names []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, name := range names {
		if ip := net.ParseIP(name); ip != nil {
			c.IPAddresses = append(c.IPAddresses, ip)
		} else {
			c.DNSNames = append(c.DNSNames, name)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

func send(ctx context.Context, tr http.RoundTripper, method, address string, headers ...string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, nil)
	if err != nil {
		return nil, err
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	return tr.RoundTrip(req)
}

func read(t *testing.T, res *http.Response, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hello(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }

func TestTransport(t *testing.T) {
	t.Parallel()
	const page = "https://client.example.com/client.json"
	t.Run("name", func(t *testing.T) {
		t.Parallel()
		n := connectTo(t, []string{"client.example.com"}, addresses(publicIPv4, publicIPv6), hello)
		var traced atomic.Int32
		ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{ConnectStart: func(string, string) { traced.Add(1) }})
		res, err := send(ctx, n.transport, "GET", page)
		if body := read(t, res, err); body != "ok" || traced.Load() != 1 {
			t.Errorf("body %q, %d connections", body, traced.Load())
		}
		// One lookup, one of its addresses, and the name everywhere else.
		if !slices.Equal(n.lookups, []string{"client.example.com"}) || !slices.Equal(n.dialed, []string{publicIPv4 + ":443"}) ||
			!slices.Equal(n.hosts, []string{"client.example.com"}) || !slices.Equal(n.names, []string{"client.example.com"}) {
			t.Errorf("lookups %q, dialed %q, hosts %q, names %q", n.lookups, n.dialed, n.hosts, n.names)
		}
	})
	t.Run("with a port", func(t *testing.T) {
		t.Parallel()
		n := connectTo(t, []string{"client.example.com"}, addresses(publicIPv4), hello)
		res, err := send(t.Context(), n.transport, "GET", "https://client.example.com:8443/client.json")
		read(t, res, err)
		if !slices.Equal(n.dialed, []string{publicIPv4 + ":8443"}) || !slices.Equal(n.hosts, []string{"client.example.com:8443"}) {
			t.Errorf("dialed %q, hosts %q", n.dialed, n.hosts)
		}
	})
	for name, tc := range map[string]struct{ host, address string }{
		"IPv4 address": {publicIPv4, publicIPv4 + ":443"},
		"IPv6 address": {"[" + publicIPv6 + "]", "[" + publicIPv6 + "]:443"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := connectTo(t, []string{strings.Trim(tc.host, "[]")}, nil, hello)
			res, err := send(t.Context(), n.transport, "GET", "https://"+tc.host+"/client.json")
			if body := read(t, res, err); body != "ok" {
				t.Errorf("body %q", body)
			}
			// No server name is sent for an address, but the certificate is checked.
			if len(n.lookups) != 0 || !slices.Equal(n.dialed, []string{tc.address}) || !slices.Equal(n.hosts, []string{tc.host}) || !slices.Equal(n.names, []string{""}) {
				t.Errorf("lookups %q, dialed %q, hosts %q, names %q", n.lookups, n.dialed, n.hosts, n.names)
			}
		})
	}
	t.Run("certificate for another address", func(t *testing.T) {
		t.Parallel()
		n := connectTo(t, []string{"93.184.216.35"}, nil, hello)
		_, err := send(t.Context(), n.transport, "GET", "https://"+publicIPv4+"/client.json")
		if _, ok := errors.AsType[x509.HostnameError](err); !ok || len(n.hosts) != 0 {
			t.Errorf("error %v, requests %q", err, n.hosts)
		}
	})
	t.Run("certificate for another name", func(t *testing.T) {
		t.Parallel()
		n := connectTo(t, []string{"other.example.com"}, addresses(publicIPv4), hello)
		if _, err := send(t.Context(), n.transport, "GET", page); err == nil || len(n.hosts) != 0 {
			t.Errorf("error %v, requests %q", err, n.hosts)
		}
	})
	t.Run("redirect", func(t *testing.T) {
		t.Parallel()
		n := connectTo(t, []string{"client.example.com"}, addresses(publicIPv4), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://other.example/client.json", http.StatusFound)
		})
		res, err := send(t.Context(), n.transport, "GET", page)
		read(t, res, err)
		if res.StatusCode != 302 || res.Header.Get("Location") != "https://other.example/client.json" || len(n.hosts) != 1 {
			t.Errorf("status %d, headers %v, %d requests", res.StatusCode, res.Header, len(n.hosts))
		}
	})
	t.Run("no body", func(t *testing.T) {
		t.Parallel()
		for method, status := range map[string]int{"GET": 304, "HEAD": 200} {
			n := connectTo(t, []string{"client.example.com"}, addresses(publicIPv4), func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Accept") != "application/oauth-client-metadata+json" {
					status = 500
				}
				w.Header().Set("Etag", `"current"`)
				w.WriteHeader(status)
			})
			res, err := send(t.Context(), n.transport, method, page, "Accept", "application/oauth-client-metadata+json")
			if body := read(t, res, err); res.StatusCode != status || body != "" || res.Header.Get("ETag") != `"current"` {
				t.Errorf("%s: status %d, body %q, headers %v", method, res.StatusCode, body, res.Header)
			}
			<-n.closed // the connection is not kept
		}
	})
	t.Run("upgrade", func(t *testing.T) {
		t.Parallel()
		n := connectTo(t, []string{"client.example.com"}, addresses(publicIPv4), raw("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: example\r\n\r\n"))
		if _, err := send(t.Context(), n.transport, "GET", page); err == nil || !strings.Contains(err.Error(), "101") {
			t.Errorf("error %v", err)
		}
		<-n.closed
	})
	for name, tc := range map[string]struct{ answer, want string }{
		"status that does not exist": {"HTTP/1.1 700 Odd\r\nContent-Length: 0\r\n\r\n", "status 700"},
		"no answer":                  {"", "EOF"},
		"long header":                {"HTTP/1.1 200 OK\r\nX: " + strings.Repeat("x", 40<<10) + "\r\n\r\n", "exceeded"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := connectTo(t, []string{"client.example.com"}, addresses(publicIPv4), raw(tc.answer))
			if _, err := send(t.Context(), n.transport, "GET", page); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
		})
	}
}

// raw answers with text and closes the connection.
func raw(answer string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			panic(err)
		}
		_, _ = io.WriteString(conn, answer)
		_ = conn.Close()
	}
}

// TestTransportRefuses covers what is refused before there is a connection.
func TestTransportRefuses(t *testing.T) {
	t.Parallel()
	const public = "not public"
	for name, tc := range map[string]struct {
		method, address string
		resolved        []netip.Addr
		lookupError     error
		want            string
		lookups         int
	}{
		"private address next to a public": {address: "https://client.example.com/", resolved: addresses(publicIPv4, "127.0.0.1"), want: public, lookups: 1},
		"private address":                  {address: "https://client.example.com/", resolved: addresses("10.0.0.7"), want: public, lookups: 1},
		"cloud metadata":                   {address: "https://client.example.com/", resolved: addresses("169.254.169.254"), want: public, lookups: 1},
		"unique local address":             {address: "https://client.example.com/", resolved: addresses("fd00::1"), want: public, lookups: 1},
		"mapped loopback":                  {address: "https://client.example.com/", resolved: addresses("::ffff:127.0.0.1"), want: public, lookups: 1},
		"translated loopback":              {address: "https://client.example.com/", resolved: addresses("::ffff:0:7f00:1"), want: public, lookups: 1},
		"NAT64 of a private address":       {address: "https://client.example.com/", resolved: addresses("64:ff9b::a00:1"), want: public, lookups: 1},
		"zone":                             {address: "https://client.example.com/", resolved: []netip.Addr{netip.MustParseAddr("fe80::1").WithZone("eth0")}, want: public, lookups: 1},
		"no address":                       {address: "https://client.example.com/", want: "no address", lookups: 1},
		"failed lookup":                    {address: "https://client.example.com/", lookupError: errNetwork, want: "network failed", lookups: 1},
		"private IPv6 literal":             {address: "https://[fd00::1]/client.json", want: public},
		"private IPv4 literal":             {address: "https://192.168.0.1/client.json", want: public},
		"loopback literal":                 {address: "https://127.0.0.1/client.json", want: public},
		"localhost":                        {address: "https://localhost/client.json", want: public},
		"name of a cloud service":          {address: "https://metadata.google.internal/", want: public},
		"POST":                             {method: "POST", address: "https://client.example.com/", want: "GET and HEAD"},
		"http":                             {address: "http://client.example.com/", want: "HTTPS"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lookups, dialed := 0, 0
			tr := &cimd.Transport{Lookup: func(context.Context, string) ([]netip.Addr, error) {
				lookups++
				return tc.resolved, tc.lookupError
			}}
			tr.SetConnect(func(context.Context, string, string) (net.Conn, error) { dialed++; return nil, errNetwork })
			method := tc.method
			if method == "" {
				method = "GET"
			}
			req, err := http.NewRequestWithContext(t.Context(), method, tc.address, io.NopCloser(strings.NewReader("body")))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tr.RoundTrip(req); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
			if lookups != tc.lookups || dialed != 0 {
				t.Errorf("%d lookups, %d connections", lookups, dialed)
			}
		})
	}
}

// conn is a connection that is only closed.
type conn struct {
	net.Conn
	name   string
	closed *[]string
	mu     *sync.Mutex
}

func (c *conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	*c.closed = append(*c.closed, c.name)
	return nil
}

func (c *conn) Read([]byte) (int, error)         { return 0, errors.New("read from " + c.name) }
func (c *conn) Write(p []byte) (int, error)      { return 0, errors.New("sent to " + c.name) }
func (c *conn) SetDeadline(time.Time) error      { return nil }
func (c *conn) SetReadDeadline(time.Time) error  { return nil }
func (c *conn) SetWriteDeadline(time.Time) error { return nil }

func TestTransportAddresses(t *testing.T) {
	t.Parallel()
	const a, b, c = "93.184.216.1:443", "93.184.216.2:443", "93.184.216.3:443"
	type answer struct {
		after time.Duration
		err   error
	}
	for name, tc := range map[string]struct {
		answers map[string]answer
		want    string
		took    time.Duration
		closed  []string // that were not needed
	}{
		"first answers":         {map[string]answer{a: {100 * time.Millisecond, nil}}, "sent to " + a, 100 * time.Millisecond, nil},
		"first is refused":      {map[string]answer{a: {0, syscall.ECONNREFUSED}, b: {0, nil}}, "sent to " + b, 0, nil},
		"first is silent":       {map[string]answer{a: {time.Hour, nil}, b: {100 * time.Millisecond, nil}}, "sent to " + b, 350 * time.Millisecond, nil},
		"first is slow":         {map[string]answer{a: {300 * time.Millisecond, nil}, b: {200 * time.Millisecond, nil}}, "sent to " + a, 300 * time.Millisecond, nil},
		"both answer at last":   {map[string]answer{a: {400 * time.Millisecond, nil}, b: {100 * time.Millisecond, nil}}, "sent to " + b, 350 * time.Millisecond, nil},
		"second gets its time":  {map[string]answer{a: {100 * time.Millisecond, syscall.ECONNREFUSED}, b: {200 * time.Millisecond, nil}, c: {0, nil}}, "sent to " + b, 300 * time.Millisecond, nil},
		"all are refused":       {map[string]answer{a: {0, syscall.ECONNREFUSED}, b: {0, syscall.ENETUNREACH}, c: {0, errNetwork}}, syscall.ECONNREFUSED.Error(), 0, nil},
		"all are silent":        {map[string]answer{a: {time.Hour, nil}, b: {time.Hour, nil}, c: {time.Hour, nil}}, context.DeadlineExceeded.Error(), 5 * time.Second, nil},
		"last one is reachable": {map[string]answer{a: {time.Hour, nil}, b: {time.Hour, nil}, c: {0, nil}}, "sent to " + c, 500 * time.Millisecond, nil},
	} {
		inTime(t, name, func(t *testing.T) {
			var mu sync.Mutex
			var closed []string
			tr := &cimd.Transport{Lookup: func(context.Context, string) ([]netip.Addr, error) {
				return addresses("93.184.216.1", "93.184.216.2", "93.184.216.3"), nil
			}}
			tr.SetConnect(func(ctx context.Context, _, address string) (net.Conn, error) {
				answer := tc.answers[address]
				select {
				case <-time.After(answer.after):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				if answer.err != nil {
					return nil, answer.err
				}
				return &conn{name: address, closed: &closed, mu: &mu}, nil
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			begin := time.Now()
			_, err := send(ctx, tr, "GET", "https://client.example.com/")
			if err == nil || !strings.Contains(err.Error(), tc.want) || time.Since(begin) != tc.took {
				t.Errorf("error %v after %s, want %q after %s", err, time.Since(begin), tc.want, tc.took)
			}
		})
	}
}

// TestTransportStopsDialing makes sure that no further address is tried for a
// request that has ended.
func TestTransportStopsDialing(t *testing.T) {
	t.Parallel()
	for name, refusal := range map[string]error{"attempts end with the request": nil, "attempts fail for another reason": syscall.ECONNREFUSED} {
		inTime(t, name, func(t *testing.T) {
			tr := &cimd.Transport{Lookup: func(context.Context, string) ([]netip.Addr, error) {
				return addresses("93.184.216.1", "93.184.216.2", "93.184.216.3", "93.184.216.4", "93.184.216.5"), nil
			}}
			var dialed atomic.Int32
			tr.SetConnect(func(ctx context.Context, _, _ string) (net.Conn, error) {
				dialed.Add(1)
				<-ctx.Done()
				return nil, cmp.Or(refusal, ctx.Err())
			})
			// Long enough for the first address and the second one next to it.
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			if _, err := send(ctx, tr, "GET", "https://client.example.com/"); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("error %v", err)
			}
			time.Sleep(time.Minute)
			if n := dialed.Load(); n != 2 {
				t.Errorf("%d connections", n)
			}
		})
	}
}

// stalled is a resolver that answers when it is told to.
type stalled struct {
	mu      sync.Mutex
	waiting []chan error
}

func (s *stalled) lookup(context.Context, string) ([]netip.Addr, error) {
	c := make(chan error)
	s.mu.Lock()
	s.waiting = append(s.waiting, c)
	s.mu.Unlock()
	if err := <-c; err != nil {
		return nil, err
	}
	return addresses(publicIPv4), nil
}

func (s *stalled) answer(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.waiting {
		c <- err
	}
	s.waiting = nil
}

// abandon begins n lookups and gives them up.
func abandon(t *testing.T, tr *cimd.Transport, n int) {
	t.Helper()
	reason := errors.New("deadline exceeded")
	for range n {
		ctx, cancel := context.WithCancelCause(t.Context())
		done := make(chan error)
		go func() {
			_, err := send(ctx, tr, "GET", "https://filler.example.com/client.json")
			done <- err
		}()
		synctest.Wait()
		cancel(reason)
		if err := <-done; !errors.Is(err, reason) || oauthprovider.IsTransientFetchError(err) {
			t.Fatalf("error %v", err)
		}
	}
}

func TestTransportLookups(t *testing.T) {
	t.Parallel()
	const page = "https://client.example.com/client.json"
	inTime(t, "given up before", func(t *testing.T) {
		tr := &cimd.Transport{Lookup: func(context.Context, string) ([]netip.Addr, error) { t.Error("lookup"); return nil, nil }}
		tr.SetConnect(func(context.Context, string, string) (net.Conn, error) { t.Error("connection"); return nil, nil })
		ctx, cancel := context.WithCancelCause(t.Context())
		reason := errors.New("deadline exceeded")
		cancel(reason)
		for _, address := range []string{page, "https://" + publicIPv4 + "/client.json"} {
			if _, err := send(ctx, tr, "GET", address); !errors.Is(err, reason) {
				t.Errorf("%s: error %v", address, err)
			}
		}
	})
	for name, late := range map[string]error{"late answer": nil, "late failure": errNetwork} {
		inTime(t, name, func(t *testing.T) {
			var s stalled
			dialed := 0
			tr := &cimd.Transport{Lookup: s.lookup}
			tr.SetConnect(func(context.Context, string, string) (net.Conn, error) { dialed++; return nil, errNetwork })
			abandon(t, tr, 16)
			if _, err := send(t.Context(), tr, "GET", page); !errors.Is(err, oauthprovider.ErrFetchRefused) {
				t.Errorf("error %v", err)
			}
			// An address needs no lookup.
			if _, err := send(t.Context(), tr, "GET", "https://"+publicIPv4+"/"); !errors.Is(err, errNetwork) || dialed != 1 {
				t.Errorf("error %v, %d connections", err, dialed)
			}
			s.answer(late)
			synctest.Wait()
			if dialed != 1 {
				t.Errorf("%d connections", dialed)
			}
			done := make(chan error)
			go func() {
				_, err := send(t.Context(), tr, "GET", page)
				done <- err
			}()
			synctest.Wait()
			s.answer(nil)
			if err := <-done; !errors.Is(err, errNetwork) || dialed != 2 {
				t.Errorf("error %v, %d connections", err, dialed)
			}
		})
	}
}

// TestPluginWithTransport is about what the errors of the transport mean for the
// clients.
func TestPluginWithTransport(t *testing.T) {
	t.Parallel()
	// open is a server with a client, whose document the web has. Requests go
	// through the transport as far as dial.
	open := func(t *testing.T, change func(c *cimd.Config)) (e *env, tr *cimd.Transport, s *stalled) {
		s = &stalled{}
		tr = &cimd.Transport{Lookup: s.lookup}
		tr.SetConnect(func(ctx context.Context, _, _ string) (net.Conn, error) { return nil, syscall.ECONNREFUSED })
		var w *web
		e = start(t, func(c *cimd.Config) {
			w = c.Transport.(*web)
			change(c)
			c.Transport = roundTripper(func(req *http.Request) (*http.Response, error) {
				w.mu.Lock()
				_, answers := w.pages[req.URL.String()]
				w.mu.Unlock()
				if answers {
					return w.RoundTrip(req)
				}
				return tr.RoundTrip(req)
			})
		})
		return e, tr, s
	}
	through := func(e *env) { // to the transport
		e.web.mu.Lock()
		defer e.web.mu.Unlock()
		e.web.pages = nil
	}
	inTime(t, "stalled lookup gives its place back", func(t *testing.T) {
		e, _, s := open(t, func(c *cimd.Config) { c.Limits.Concurrent = 1 })
		e.web.set(otherID, named("Healthy"))
		if r := e.authorize(t, clientID, nil).Want(t, 400); !strings.Contains(string(r.Body), timedOut) {
			t.Errorf("answer %s", r.Body)
		}
		e.wantName(t, otherID, "Healthy")
		s.answer(nil)
	})
	inTime(t, "too many lookups are no reason to pause", func(t *testing.T) {
		e, tr, s := open(t, func(c *cimd.Config) { c.Limits.RetryInterval = minute })
		abandon(t, tr, 16)
		r := e.authorize(t, clientID, nil).Want(t, 429)
		if got := r.Decode[object](t); got["error"] != "temporarily_unavailable" || got["error_description"] != lookupsFull {
			t.Errorf("answer %s", r.Body)
		}
		s.answer(nil)
		e.web.set(clientID, named("Healthy"))
		e.wantName(t, clientID, "Healthy")
	})
	inTime(t, "pause of a failed save stays", func(t *testing.T) {
		e, tr, s := open(t, func(c *cimd.Config) { c.Limits.RetryInterval = minute })
		e.web.set(clientID, named("Client", "Cache-Control", "no-store"))
		saving := make(chan struct{})
		e.tap.next(func(context.Context) error { <-saving; return errDatabase })
		first := e.begin(t.Context(), clientID)
		e.web.set(clientID, func(req *http.Request) (*http.Response, error) {
			<-saving
			synctest.Wait()
			return tr.RoundTrip(req)
		})
		abandon(t, tr, 16)
		second := e.begin(t.Context(), clientID)
		close(saving)
		<-first.done
		<-second.done
		wantRefused(t, second.err, 429, "temporarily_unavailable", lookupsFull)
		e.busy(t, clientID, paused)
		s.answer(nil)
	})
	inTime(t, "stalled lookup does not end standing in", func(t *testing.T) {
		e, _, s := open(t, staleFor(time.Hour))
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		through(e)
		e.refused(t, clientID, timedOut)
		s.answer(nil)
		e.web.set(clientID, status(503))
		e.want(t, clientID)
	})
	inTime(t, "refused connection", func(t *testing.T) {
		e, tr, _ := open(t, staleFor(time.Hour))
		tr.Lookup = func(context.Context, string) ([]netip.Addr, error) { return addresses(publicIPv4), nil }
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		through(e)
		e.want(t, clientID)
	})
	inTime(t, "timeout after the connection was begun", func(t *testing.T) {
		e, tr, _ := open(t, staleFor(time.Hour))
		tr.Lookup = func(context.Context, string) ([]netip.Addr, error) { return addresses(publicIPv4), nil }
		tr.SetConnect(func(ctx context.Context, network, address string) (net.Conn, error) {
			httptrace.ContextClientTrace(ctx).ConnectStart(network, address) // as net.Dialer does
			<-ctx.Done()
			return nil, ctx.Err()
		})
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		through(e)
		begin := time.Now()
		e.want(t, clientID)
		e.logs.want(t, "timed out")
		if d := time.Since(begin); d != 5*time.Second {
			t.Errorf("after %s", d)
		}
	})
	inTime(t, "address that is not public", func(t *testing.T) {
		e, tr, _ := open(t, staleFor(time.Hour))
		tr.Lookup = func(context.Context, string) ([]netip.Addr, error) { return addresses("10.0.0.1"), nil }
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		through(e)
		e.refused(t, clientID, noAnswer)
	})
	inTime(t, "too many lookups without an outage", func(t *testing.T) {
		e, tr, s := open(t, staleFor(time.Hour))
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		through(e)
		abandon(t, tr, 16)
		e.busy(t, clientID, lookupsFull)
		s.answer(nil)
	})
	inTime(t, "too many lookups after an outage", func(t *testing.T) {
		e, tr, s := open(t, staleFor(time.Hour))
		e.web.set(clientID, named("Client"))
		e.want(t, clientID)
		e.web.set(clientID, status(503))
		e.want(t, clientID)
		through(e)
		abandon(t, tr, 16)
		time.Sleep(minute)
		e.want(t, clientID)
		s.answer(nil)
	})
}

const lookupsFull = "metadata DNS lookup capacity exceeded"

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
