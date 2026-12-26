package cimd

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// Transport is a [netx.PublicTransport] for the documents of clients: it only
// connects to servers that everybody can reach. Only HTTPS and the methods GET
// and HEAD are allowed. It uses no proxy, keeps no connections, and like every
// http.RoundTripper it does not follow redirects.
//
// The zero value is ready to use. Use it with an http.Client for other requests
// of this kind, and set CheckRedirect there.
type Transport struct {
	// Lookup resolves host names. The default is that of net.DefaultResolver.
	Lookup netx.LookupFunc
	// TLS changes the TLS configuration, for example the root certificates.
	TLS *tls.Config

	once   sync.Once
	http   http.Transport
	public netx.PublicTransport
}

const (
	maxLookups     = 16
	maxHeaderBytes = 16 << 10
)

func (t *Transport) init() {
	t.http.TLSClientConfig, t.http.TLSHandshakeTimeout = t.TLS.Clone(), fetchTimeout
	t.http.DisableKeepAlives, t.http.DisableCompression, t.http.MaxResponseHeaderBytes = true, true, maxHeaderBytes
	t.public.Base, t.public.Lookup, t.public.MaxLookups = &t.http, t.Lookup, maxLookups
}

// RoundTrip implements http.RoundTripper. The error matches
// oauthprovider.ErrFetchRefused if too many lookups are under way.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.once.Do(t.init)
	if req.Body != nil {
		defer req.Body.Close()
	}
	switch {
	case req.URL.Scheme != "https":
		return nil, errors.New("cimd: the URL must use HTTPS")
	case req.Method != http.MethodGet && req.Method != http.MethodHead && req.Method != "":
		return nil, errors.New("cimd: only GET and HEAD requests are allowed")
	}
	req = req.WithContext(req.Context()) // a copy
	req.Body = nil
	res, err := t.public.RoundTrip(req)
	if errors.Is(err, netx.ErrTooManyLookups) {
		return nil, fmt.Errorf("cimd: %w: %w", err, oauthprovider.ErrFetchRefused)
	} else if err != nil {
		return nil, err
	}
	if res.StatusCode < 200 || res.StatusCode > 599 { // 101 is an upgrade nobody has asked for
		_ = res.Body.Close()
		return nil, fmt.Errorf("cimd: the server has answered with status %d", res.StatusCode)
	}
	return res, nil
}
