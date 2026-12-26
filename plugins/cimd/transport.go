package cimd

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// Transport sends requests to servers that strangers have named, and only to
// those that everybody can reach: it must not become a way into the network
// behind this server.
//
// It resolves a name once and refuses it if any of its addresses is not public.
// The connection then goes to one of these addresses, so that the name cannot
// lead somewhere else a moment later. Only HTTPS and the methods GET and HEAD are
// allowed. It uses no proxy, keeps no connections, and like every
// http.RoundTripper it does not follow redirects.
//
// The zero value is ready to use. Use it with an http.Client for other requests
// of this kind, and set CheckRedirect there.
type Transport struct {
	// Lookup resolves host names. The default is that of net.DefaultResolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// TLS changes the TLS configuration, for example the root certificates.
	TLS *tls.Config

	once    sync.Once
	http    *http.Transport
	lookups chan struct{} // holds an element for each lookup under way
	connect dialFunc
}

type dialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

const (
	// maxLookups bounds the threads that the resolver of the system may block. A
	// lookup counts until it ends, also when nobody waits for it any more.
	maxLookups     = 16
	maxHeaderBytes = 16 << 10
	// fallbackDelay is how long an address may take before the next one is tried
	// next to it (RFC 8305).
	fallbackDelay = 250 * time.Millisecond
)

var errNotPublic = errors.New("cimd: the host has an address that is not public")

func (t *Transport) init() {
	t.lookups = make(chan struct{}, maxLookups)
	if t.connect == nil {
		t.connect = new(net.Dialer).DialContext
	}
	t.http = &http.Transport{
		DialContext: t.dial, TLSClientConfig: t.TLS.Clone(), TLSHandshakeTimeout: fetchTimeout,
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: maxHeaderBytes,
	}
}

// RoundTrip implements http.RoundTripper. The error matches
// oauthprovider.ErrFetchRefused if too many lookups are under way.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.once.Do(t.init)
	if req.Body != nil {
		defer req.Body.Close()
	}
	ctx := req.Context()
	switch {
	case req.URL.Scheme != "https":
		return nil, errors.New("cimd: the URL must use HTTPS")
	case req.Method != http.MethodGet && req.Method != http.MethodHead && req.Method != "":
		return nil, errors.New("cimd: only GET and HEAD requests are allowed")
	case ctx.Err() != nil:
		return nil, context.Cause(ctx)
	}
	addresses, err := t.resolve(ctx, req.URL.Hostname())
	if err != nil {
		return nil, err
	}
	req = req.WithContext(context.WithValue(ctx, targetKey{}, &target{ctx, addresses}))
	req.Body = nil
	res, err := t.http.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 599 { // 101 is an upgrade nobody has asked for
		_ = res.Body.Close()
		return nil, fmt.Errorf("cimd: the server has answered with status %d", res.StatusCode)
	}
	return res, nil
}

// resolve returns the addresses of a host, all of which are public.
func (t *Transport) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if !netx.IsPublicHost(host) {
		return nil, errNotPublic
	}
	if addr, ok := netx.ParseIP(strings.Trim(host, "[]")); ok {
		return []netip.Addr{addr}, nil
	}
	select {
	case t.lookups <- struct{}{}:
	default:
		return nil, fmt.Errorf("cimd: too many DNS lookups: %w", oauthprovider.ErrFetchRefused)
	}
	lookup := t.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	type answer struct {
		addresses []netip.Addr
		err       error
	}
	done := make(chan answer, 1)
	go func() {
		addresses, err := lookup(ctx, host)
		<-t.lookups
		done <- answer{addresses, err}
	}()
	var a answer
	select {
	case a = <-done:
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		// Not the error of the lookup: it says nothing about the host, since the
		// lookup may have waited for those of others.
		return nil, fmt.Errorf("cimd: the lookup of the host has not finished: %w", context.Cause(ctx))
	}
	if a.err != nil {
		return nil, a.err
	}
	if len(a.addresses) == 0 {
		return nil, errors.New("cimd: the host has no address")
	}
	for _, address := range a.addresses {
		if !netx.IsPublicAddr(address) {
			return nil, errNotPublic
		}
	}
	return a.addresses, nil
}

type targetKey struct{}

// target says where the connection for a request goes. http.Transport hides the
// end of the request's context from its dialer, since others could use the
// connection. Here it must end with the request.
type target struct {
	ctx       context.Context
	addresses []netip.Addr
}

// dial connects to the first address of the target that answers.
func (t *Transport) dial(ctx context.Context, network, hostPort string) (net.Conn, error) {
	to, _ := ctx.Value(targetKey{}).(*target)
	_, port, err := net.SplitHostPort(hostPort)
	if err != nil || to == nil {
		return nil, errors.Join(errNotPublic, err)
	}
	addresses := to.addresses
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(to.ctx, cancel)()
	type attempt struct {
		conn net.Conn
		err  error
	}
	attempts := make(chan attempt, len(addresses))
	pending, next := 0, 0
	start := func() {
		address := net.JoinHostPort(addresses[next].String(), port)
		pending, next = pending+1, next+1
		go func() {
			conn, err := t.connect(ctx, network, address)
			attempts <- attempt{conn, err}
		}()
	}
	// more reports whether there is an address left to try, and somebody who waits
	// for it. The end of the request may reach ctx a moment later.
	more := func() bool { return next < len(addresses) && to.ctx.Err() == nil && ctx.Err() == nil }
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
