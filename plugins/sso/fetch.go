package sso

import (
	"errors"
	"fmt"
	"net/http"
	"sync"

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
// before anything else, and of its addresses when the request is sent, because a
// public name can point anywhere, and to something else a moment later.
//
// If something else than a http.Transport makes the connection, or a proxy, the
// addresses are only those of the lookup before the request. A name without an
// answer is refused then, unless there is a proxy, which often resolves names that
// this server cannot.
//
// Origins that the application trusts are exempt.
type fetcher struct {
	client *http.Client
	public *netx.PublicTransport
}

func newFetcher(client *http.Client, lookup netx.LookupFunc) *fetcher {
	return &fetcher{client: client, public: &netx.PublicTransport{Base: client.Transport, Lookup: lookup, AllowUnresolved: true}}
}

func (f *fetcher) close() {
	if f != nil {
		f.public.CloseIdleConnections()
	}
}

// transport returns the one for a request.
func (f *fetcher) transport(trusted bool) http.RoundTripper {
	switch {
	case !trusted:
		return f.public
	case f.client.Transport != nil:
		return f.client.Transport
	}
	return http.DefaultTransport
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

func notPublic(name string, e *netx.NotPublicError) error {
	reason := "is not publicly routable"
	if e.Addr.IsValid() {
		reason = fmt.Sprintf("resolves to a non-publicly-routable address (%s)", e.Addr)
	}
	return &DiscoveryError{Code: DiscoveryPrivateHost, Message: fmt.Sprintf(
		"The %s host %q %s. If this is an internal IdP, add its origin to trustedOrigins.", name, e.Host, reason)}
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
	res, err := t.f.transport(t.trusts(url)).RoundTrip(req)
	if e, ok := errors.AsType[*netx.NotPublicError](err); ok {
		return nil, notPublic(t.name, e)
	}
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
