package sso

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Names of endpoints in messages, which are those of the configuration.
const (
	discoveryEndpoint     = "discoveryEndpoint"
	authorizationEndpoint = "authorizationEndpoint"
	tokenEndpoint         = "tokenEndpoint"
	userInfoEndpoint      = "userInfoEndpoint"
	jwksEndpoint          = "jwksEndpoint"
)

// fetcher sends the requests to identity providers. Their URLs come from users,
// so a request must not reach a host that only this server can reach, such as
// the metadata service of a cloud. There are two checks: of the host in the URL
// before anything else, and of the address when the connection is made, because
// a public name can point anywhere, and to something else a moment later.
//
// If something else than a http.Transport makes the connection, or a proxy, the
// name is looked up before the request instead.
//
// Origins that the application trusts are exempt.
type fetcher struct {
	client *http.Client
	// guarded refuses connections to internal addresses. It is nil if the
	// transport of the client is no http.Transport.
	guarded *http.Transport
	proxied func(*http.Request) bool
	lookup  func(ctx context.Context, host string) ([]netip.Addr, error)
}

func newFetcher(client *http.Client, lookup func(context.Context, string) ([]netip.Addr, error)) *fetcher {
	f := &fetcher{client: client, lookup: lookup, proxied: func(*http.Request) bool { return false }}
	if lookup == nil {
		f.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	t, ok := base.(*http.Transport)
	if !ok {
		return f
	}
	f.guarded = t.Clone()
	if t.Proxy != nil {
		// The proxy makes the connection, and its own address may be internal.
		f.proxied = func(req *http.Request) bool { u, err := t.Proxy(req); return u != nil || err != nil }
	}
	connect, connectTLS := t.DialContext, t.DialTLSContext
	//lint:ignore SA1019 http.Transport still uses the old fields
	dial, dialTLS := t.Dial, t.DialTLS
	if connect == nil && dial != nil {
		connect = func(_ context.Context, network, address string) (net.Conn, error) { return dial(network, address) }
	}
	if connectTLS == nil && dialTLS != nil {
		connectTLS = func(_ context.Context, network, address string) (net.Conn, error) { return dialTLS(network, address) }
	}
	if connect == nil || base == http.DefaultTransport {
		dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, ControlContext: func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			return checkAddress(ctx, address)
		}}
		f.guarded.DialContext = dialer.DialContext
	} else {
		f.guarded.DialContext = f.guardDial(connect)
	}
	if connectTLS != nil {
		f.guarded.DialTLSContext = f.guardDial(connectTLS)
	}
	return f
}

func (f *fetcher) close() {
	if f != nil && f.guarded != nil {
		f.guarded.CloseIdleConnections()
	}
}

type dialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

// guardDial looks a name up before a custom dialer connects to it. The dialer may
// know names that the lookup does not, or other addresses, so the one it has
// connected to is checked as well, before anything is sent.
func (f *fetcher) guardDial(dial dialFunc) dialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if err := f.checkHost(ctx, host); err != nil && !unanswered(err) {
			return nil, err
		}
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		if err := checkAddress(ctx, conn.RemoteAddr().String()); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
}

type targetKey struct{}

// target is the endpoint a connection is for.
type target struct{ name, url, host string }

func checkAddress(ctx context.Context, address string) error {
	to, _ := ctx.Value(targetKey{}).(target)
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	if ip, err := netip.ParseAddr(host); err == nil && netx.IsPublicAddr(ip) {
		return nil
	}
	return &DiscoveryError{Code: DiscoveryPrivateHost, Message: fmt.Sprintf(
		"The %s host %q resolves to a non-publicly-routable address (%s). If this is an internal IdP, add its origin to trustedOrigins.", to.name, to.host, host)}
}

// checkHost looks a name up and refuses it if any of its addresses is internal. It
// returns a networkError if there is no answer.
func (f *fetcher) checkHost(ctx context.Context, host string) error {
	if _, err := netip.ParseAddr(host); err == nil {
		return checkAddress(ctx, host)
	}
	addresses, err := f.lookup(ctx, host)
	if err != nil {
		return networkError{err}
	}
	if len(addresses) == 0 {
		return networkError{errors.New("the host has no address")}
	}
	for _, a := range addresses {
		if err := checkAddress(ctx, a.String()); err != nil {
			return err
		}
	}
	return nil
}

// checkEndpoint refuses a URL that no request may be sent to and no user either.
func checkEndpoint(name, endpoint string, trusts func(string) bool) error {
	u, err := parseEndpoint(name, endpoint)
	if err != nil {
		return err
	}
	if netx.IsPublicHost(u.Hostname) || trusts(u.String()) {
		return nil
	}
	return &DiscoveryError{Code: DiscoveryPrivateHost, Message: fmt.Sprintf(
		"The %s URL (%s) is not publicly routable: %s. If this is an internal IdP, add its origin to trustedOrigins.", name, u, u.Hostname)}
}

// clientFor returns an HTTP client for one endpoint. Besides refusing internal
// hosts it does not follow redirects, which could lead there with the
// credentials of the request.
func (f *fetcher) clientFor(name string, trusts func(string) bool) *http.Client {
	c := *f.client
	c.Transport = &endpointTransport{f, name, trusts}
	return &c
}

// networkError is a request without an answer.
type networkError struct{ error }

func (e networkError) Unwrap() error { return e.error }

func unanswered(err error) bool { _, ok := errors.AsType[networkError](err); return ok }

type endpointTransport struct {
	f      *fetcher
	name   string
	trusts func(string) bool
}

// RoundTrip implements http.RoundTripper.
func (t *endpointTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	url := req.URL.String()
	if err := checkEndpoint(t.name, url, t.trusts); err != nil {
		return nil, err
	}
	req = req.WithContext(context.WithValue(req.Context(), targetKey{}, target{t.name, url, req.URL.Hostname()}))
	transport, err := t.f.transport(req, t.trusts(url))
	if err != nil {
		return nil, err
	}
	res, err := transport.RoundTrip(req)
	if err != nil {
		return nil, networkError{err}
	}
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		_ = res.Body.Close()
		return nil, &DiscoveryError{Code: DiscoveryRedirect, Message: fmt.Sprintf(
			"The %s (%s) returned an HTTP %d redirect. Configure the final OIDC endpoint URL instead of a redirecting URL.", t.name, url, res.StatusCode)}
	}
	return res, nil
}

func (f *fetcher) transport(req *http.Request, trusted bool) (http.RoundTripper, error) {
	own := f.client.Transport
	if own == nil {
		own = http.DefaultTransport
	}
	if trusted {
		return own, nil
	}
	if f.guarded != nil && !f.proxied(req) {
		return f.guarded, nil
	}
	// Somebody else makes the connection. What the name resolves to here is the
	// best there is to go by. A name without an answer is refused, unless there is
	// a proxy, which often resolves names that this server cannot.
	proxied := f.guarded != nil
	if err := f.checkHost(req.Context(), req.URL.Hostname()); err != nil && !(proxied && unanswered(err)) {
		return nil, err
	}
	return own, nil
}

// keySets keeps the signing keys of providers, by URL.
type keySets struct {
	mu   sync.Mutex
	sets map[keySetID]*jose.RemoteKeySet
}

type keySetID struct {
	url     string
	trusted bool
}

// maxKeySets bounds the memory that users can claim by registering providers.
const maxKeySets = 1000

// get returns the key set at a URL. Its requests outlive the one that asks for
// it, so trusted is decided now.
func (k *keySets) get(f *fetcher, url string, trusted bool) *jose.RemoteKeySet {
	id := keySetID{url, trusted}
	k.mu.Lock()
	defer k.mu.Unlock()
	if s := k.sets[id]; s != nil {
		return s
	}
	if k.sets == nil || len(k.sets) >= maxKeySets {
		k.sets = map[keySetID]*jose.RemoteKeySet{}
	}
	client := f.clientFor(jwksEndpoint, func(string) bool { return trusted })
	s := jose.NewRemoteKeySet(url, jose.RemoteOptions{Client: client})
	k.sets[id] = s
	return s
}
