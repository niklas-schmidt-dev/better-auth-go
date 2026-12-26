package betterauthtest

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// Network is an http.RoundTripper that answers requests with handlers in the
// same process, by host name. A request to any other host fails, so that a test
// never reaches the real internet. It is safe for concurrent use.
type Network struct {
	mu    sync.Mutex
	hosts map[string]http.Handler
	log   []OutgoingRequest
}

// OutgoingRequest is a request that was sent through a Network.
type OutgoingRequest struct {
	Method string
	URL    *url.URL
	Header http.Header
	Body   []byte
}

// Form parses the body as a form.
func (r OutgoingRequest) Form() url.Values {
	v, _ := url.ParseQuery(string(r.Body))
	return v
}

// NewNetwork returns a network without hosts.
func NewNetwork() *Network { return &Network{hosts: map[string]http.Handler{}} }

// Handle lets h answer for a host, such as "api.example.com". It replaces an
// earlier handler.
func (n *Network) Handle(host string, h http.Handler) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.hosts[strings.ToLower(host)] = h
}

// Add makes an identity provider reachable at its issuer and endpoints.
func (n *Network) Add(p *IdentityProvider) {
	for _, raw := range []string{p.Issuer, p.Endpoints.AuthorizationURL, p.Endpoints.TokenURL, p.Endpoints.UserInfoURL, p.Endpoints.KeysURL, p.Endpoints.PushedAuthorizationURL} {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			n.Handle(u.Host, p)
		}
	}
}

func (n *Network) handler(host string) http.Handler {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.hosts[strings.ToLower(host)]
}

// Client returns an HTTP client that uses the network, for
// betterauth.Config.HTTPClient and the clients of providers.
func (n *Network) Client() *http.Client { return &http.Client{Transport: n} }

// LookupHost gives every host with a handler the same public address, for
// betterauth.Config.LookupHost.
func (n *Network) LookupHost(_ context.Context, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for known := range n.hosts {
		if name, _, err := net.SplitHostPort(known); known == strings.ToLower(host) || err == nil && name == strings.ToLower(host) {
			return []netip.Addr{netip.AddrFrom4([4]byte{93, 184, 215, 14})}, nil
		}
	}
	return nil, &net.DNSError{Err: "betterauthtest: no handler for the host", Name: host, IsNotFound: true}
}

// Requests returns the requests to a host, or all with "", oldest first.
func (n *Network) Requests(host string) []OutgoingRequest {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(n.log), func(r OutgoingRequest) bool {
		return host != "" && !strings.EqualFold(r.URL.Host, host)
	})
}

// RoundTrip implements http.RoundTripper.
func (n *Network) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	n.mu.Lock()
	n.log = append(n.log, OutgoingRequest{req.Method, req.URL, req.Header.Clone(), body})
	n.mu.Unlock()
	h := n.handler(req.URL.Host)
	if h == nil {
		return nil, fmt.Errorf("betterauthtest: no handler for %s, tests have no network access", req.URL.Host)
	}
	in := req.Clone(req.Context())
	in.Host, in.RequestURI = req.URL.Host, req.URL.RequestURI()
	in.Body = io.NopCloser(bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, in)
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	res := w.Result()
	res.Request = req
	return res, nil
}
