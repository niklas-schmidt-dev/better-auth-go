package netx

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"
)

// ErrTooManyLookups is the reason of a request that [PublicTransport.MaxLookups]
// has refused.
var ErrTooManyLookups = errors.New("too many DNS lookups")

// PublicTransport sends requests to URLs that strangers have named, and only to
// hosts that everybody can reach: it must not become a way into the network
// behind this server.
//
// It resolves a name once and refuses it if any of its addresses is not public,
// see [ResolvePublic]. The connection then goes to one of these addresses, so
// that the name cannot lead somewhere else a moment later. The name stays that
// of the request and of the certificate.
//
// The zero value is ready to use. Like every http.RoundTripper it does not follow
// redirects; a client that does has each of them checked. Do not change the
// fields after the first request.
type PublicTransport struct {
	// Base is the transport to build on, by default http.DefaultTransport. Its
	// DialContext gets an address with a port, never a name.
	//
	// A DialTLSContext gets the name. The address it has connected to is checked
	// before the request is sent.
	//
	// If somebody else makes the connection, which is so for a proxy and
	// everything that is no *http.Transport, the host is checked before the
	// request, and the other side resolves it again. It can get another answer
	// then. To observe requests, wrap the PublicTransport and not its base.
	Base http.RoundTripper
	// Lookup resolves names. The default is that of net.DefaultResolver.
	Lookup LookupFunc
	// Trusts names URLs that the operator of the server vouches for. Their names
	// may have an internal address. Internal addresses as such and names like
	// localhost are refused all the same.
	Trusts func(u *url.URL) bool
	// MaxLookups bounds the lookups at a time, and with them the threads that the
	// resolver of the system may block. A lookup counts until it ends, also when
	// nobody waits for it any more. 0 is no limit.
	MaxLookups int
	// AllowUnresolved leaves a name that does not resolve here to a proxy or to a
	// DialTLSContext. A proxy may be the only one that can resolve names, and it then
	// has to refuse internal hosts itself. If Base is no *http.Transport, such names
	// are refused all the same, since nothing is known about its connections.
	AllowUnresolved bool

	once    sync.Once
	base    http.RoundTripper
	pinned  *http.Transport // connects to checked addresses. nil if it cannot.
	checked *http.Transport // checks where the base's own TLS dialer arrives. nil if it has none.
	proxy   func(*http.Request) (*url.URL, error)
	connect func(ctx context.Context, network, address string) (net.Conn, error)
	lookup  LookupFunc
}

func (t *PublicTransport) init() {
	t.base, t.lookup = t.Base, t.Lookup
	if t.base == nil {
		t.base = http.DefaultTransport
	}
	if t.lookup == nil {
		t.lookup = lookupHost
	}
	if t.MaxLookups > 0 {
		lookup, places := t.lookup, make(chan struct{}, t.MaxLookups)
		t.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			select {
			case places <- struct{}{}:
			default:
				return nil, ErrTooManyLookups
			}
			defer func() { <-places }()
			return lookup(ctx, host)
		}
	}
	base, ok := t.base.(*http.Transport)
	if !ok {
		return
	}
	t.pinned, t.proxy, t.connect = base.Clone(), base.Proxy, base.DialContext
	//lint:ignore SA1019 http.Transport still uses the old fields
	dial, dialTLS := base.Dial, base.DialTLS
	connectTLS := base.DialTLSContext
	if connectTLS == nil && dialTLS != nil {
		connectTLS = func(_ context.Context, network, address string) (net.Conn, error) { return dialTLS(network, address) }
	}
	if connectTLS != nil {
		t.checked = base.Clone()
		t.checked.Proxy, t.checked.DialTLSContext = nil, checkRemote(connectTLS)
	}
	switch {
	case t.connect != nil:
	case dial != nil:
		t.connect = func(_ context.Context, network, address string) (net.Conn, error) { return dial(network, address) }
	default:
		t.connect = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	t.pinned.Proxy, t.pinned.DialContext = nil, t.dial
}

// RoundTrip implements http.RoundTripper. The error matches [NotPublicError] or
// [ErrUnresolved] if the request was not sent because of its host.
func (t *PublicTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.once.Do(t.init)
	ctx := req.Context()
	if t.Trusts != nil && t.Trusts(req.URL) {
		if !IsPublicHost(req.URL.Hostname()) {
			closeBody(req)
			return nil, &NotPublicError{Host: req.URL.Hostname()}
		}
		return t.base.RoundTrip(req)
	}
	pins := t.pins(req)
	addrs, err := ResolvePublic(ctx, t.lookup, req.URL.Hostname())
	if t.AllowUnresolved && t.pinned != nil && !pins && errors.Is(err, ErrUnresolved) {
		err = nil
	}
	if err != nil {
		closeBody(req)
		return nil, err
	}
	switch {
	case pins:
	case t.checked != nil && req.URL.Scheme == "https" && t.direct(req):
		return t.checked.RoundTrip(req)
	default:
		return t.base.RoundTrip(req)
	}
	return t.pinned.RoundTrip(req.WithContext(context.WithValue(ctx, targetKey{}, &target{ctx, addrs})))
}

// pins reports whether this transport makes the connection for a request.
func (t *PublicTransport) pins(req *http.Request) bool {
	return t.pinned != nil && (t.checked == nil || req.URL.Scheme != "https") && t.direct(req)
}

// direct reports whether a request goes to its host and not to a proxy.
func (t *PublicTransport) direct(req *http.Request) bool {
	if t.proxy == nil {
		return true
	}
	proxy, err := t.proxy(req)
	return proxy == nil && err == nil
}

// checkRemote refuses a connection that has not arrived at a public address.
func checkRemote(dial func(ctx context.Context, network, address string) (net.Conn, error)) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err == nil && IsPublicAddr(remote.Addr()) {
			return conn, nil
		}
		_ = conn.Close()
		host, _, _ := net.SplitHostPort(address)
		return nil, &NotPublicError{Host: host, Addr: remote.Addr()}
	}
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}

// CloseIdleConnections closes the connections to checked addresses that no
// request uses, but not those that Base has made.
func (t *PublicTransport) CloseIdleConnections() {
	t.once.Do(t.init)
	if t.pinned != nil {
		t.pinned.CloseIdleConnections()
	}
	if t.checked != nil {
		t.checked.CloseIdleConnections()
	}
}

type targetKey struct{}

// target says where the connection for a request goes. http.Transport hides the
// end of the request's context from its dialer, since others could use the
// connection. Here it must end with the request.
type target struct {
	ctx   context.Context
	addrs []netip.Addr
}

// fallbackDelay is how long an address may take before the next one is tried
// next to it (RFC 8305).
const fallbackDelay = 250 * time.Millisecond

// dial connects to the first address of the target that answers.
func (t *PublicTransport) dial(ctx context.Context, network, hostPort string) (net.Conn, error) {
	to, _ := ctx.Value(targetKey{}).(*target)
	_, port, err := net.SplitHostPort(hostPort)
	if err != nil || to == nil {
		return nil, errors.Join(errors.New("netx: a connection to an address that was not checked"), err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(to.ctx, cancel)()
	type attempt struct {
		conn net.Conn
		err  error
	}
	attempts := make(chan attempt, len(to.addrs))
	pending, next := 0, 0
	start := func() {
		address := net.JoinHostPort(to.addrs[next].String(), port)
		pending, next = pending+1, next+1
		go func() {
			conn, err := t.connect(ctx, network, address)
			attempts <- attempt{conn, err}
		}()
	}
	// more reports whether there is an address left to try, and somebody who waits
	// for it. The end of the request may reach ctx a moment later.
	more := func() bool { return next < len(to.addrs) && to.ctx.Err() == nil && ctx.Err() == nil }
	start()
	delay := time.NewTicker(fallbackDelay)
	defer delay.Stop()
	for {
		select {
		case <-delay.C:
			if more() {
				start()
			}
		case a := <-attempts:
			pending--
			if a.err == nil {
				go func() { // those that were slower
					for range pending {
						if a := <-attempts; a.conn != nil {
							_ = a.conn.Close()
						}
					}
				}()
				return a.conn, nil
			}
			if err == nil {
				err = a.err
			}
			switch {
			case more():
				start()
				delay.Reset(fallbackDelay)
			case pending == 0:
				return nil, err
			}
		}
	}
}
