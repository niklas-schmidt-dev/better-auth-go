package oauth

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// ErrRedirect is returned when an endpoint answers with an HTTP redirect.
// Following it would let the endpoint point server-side requests, with their
// credentials, at internal hosts.
var ErrRedirect = errors.New("oauth: endpoint returned an HTTP redirect, configure the final URL")

const (
	defaultTimeout  = 10 * time.Second
	defaultMaxBytes = 1 << 20
)

// Fetcher sends the server-side requests of OAuth flows. The zero Fetcher uses
// a client with a timeout, refuses redirects and reads at most 1 MiB.
type Fetcher struct {
	// Client sends the requests. If it has no timeout, ten seconds apply.
	Client *http.Client
	// FollowRedirects applies the redirect policy of Client instead of failing
	// with ErrRedirect. On the way to another scheme, host or port a request loses
	// its credentials. The policy runs after that.
	FollowRedirects bool
	// MaxBytes limits the response body. Zero means 1 MiB.
	MaxBytes int64
}

// Response is a fully read HTTP response.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// OK reports whether the status is in the 2xx range.
func (r *Response) OK() bool { return r.StatusCode >= 200 && r.StatusCode <= 299 }

// Do sends req and reads the response, whatever its status. Errors name the
// endpoint without its query, which may hold credentials.
func (f Fetcher) Do(req *http.Request) (*Response, error) {
	var client http.Client
	if f.Client != nil {
		client = *f.Client
	}
	if client.Timeout == 0 {
		client.Timeout = defaultTimeout
	}
	if f.FollowRedirects {
		client.CheckRedirect = withoutCredentials(client.CheckRedirect)
	} else {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	endpoint := endpointName(req.URL)
	res, err := client.Do(req)
	if err != nil {
		if e, ok := errors.AsType[*url.Error](err); ok {
			err = e.Err
		}
		return nil, fmt.Errorf("oauth: request to %s: %w", endpoint, err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return nil, fmt.Errorf("%w: %s", ErrRedirect, endpoint)
	}
	limit := f.MaxBytes
	if limit <= 0 {
		limit = defaultMaxBytes
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("oauth: response of %s: %w", endpoint, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("oauth: response of %s exceeds %d bytes", endpoint, limit)
	}
	return &Response{StatusCode: res.StatusCode, Header: res.Header, Body: body}, nil
}

// credentialHeaders are not sent to another origin. The URL in Referer may have a
// token in its query.
var credentialHeaders = []string{"Authorization", "Proxy-Authorization", "Cookie", "Referer"}

// withoutCredentials removes the credentials of a request that leaves its origin and
// applies policy, by default that of http.Client. The client itself passes them on to
// other ports and subdomains of the host, and from https to http.
func withoutCredentials(policy func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(next *http.Request, via []*http.Request) error {
		// The client takes the headers from the first request every time, so the way
		// back to the origin counts as well.
		if slices.ContainsFunc(via, func(r *http.Request) bool { return !sameOrigin(r.URL, next.URL) }) {
			for _, name := range credentialHeaders {
				next.Header.Del(name)
			}
		}
		if policy != nil {
			return policy(next, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
}

func sameOrigin(a, b *url.URL) bool {
	x, xErr := netx.ParseURL(a.String())
	y, yErr := netx.ParseURL(b.String())
	return xErr == nil && yErr == nil && x.Origin() == y.Origin()
}

// JSON sends req and decodes a successful response into out. Any other status
// is a [*ResponseError].
func (f Fetcher) JSON(req *http.Request, out any) error {
	res, err := f.Do(req)
	if err != nil {
		return err
	}
	if !res.OK() {
		return newResponseError(req.URL, res)
	}
	if err := unmarshal(res.Body, out); err != nil {
		return fmt.Errorf("oauth: response of %s is not valid JSON: %w", endpointName(req.URL), err)
	}
	return nil
}

// unmarshal accepts what JavaScript clients accept, since providers are only tested
// against those. That includes one byte order mark at the beginning.
func unmarshal(body []byte, out any) error {
	return json.Unmarshal(bytes.TrimPrefix(body, []byte("\ufeff")), out, lenientJSON)
}

var lenientJSON = json.JoinOptions(jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))

// GetBearer builds a GET request that carries an access token.
func GetBearer(ctx context.Context, endpoint, accessToken string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	return req, nil
}

func postForm(ctx context.Context, endpoint string, body netx.Query) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body.String()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req, nil
}

// ResponseError is an error answer of an OAuth endpoint.
type ResponseError struct {
	// Endpoint is the URL without its query.
	Endpoint   string
	StatusCode int
	// Code and Description are the OAuth error and error_description members,
	// if the body had them.
	Code        string
	Description string
	// Body is the response as received.
	Body []byte
}

func (e *ResponseError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "oauth: %s answered with status %d", e.Endpoint, e.StatusCode)
	if e.Code != "" {
		b.WriteString(": " + e.Code)
	}
	if e.Description != "" {
		b.WriteString(" (" + e.Description + ")")
	}
	return b.String()
}

func newResponseError(u *url.URL, res *Response) *ResponseError {
	e := &ResponseError{Endpoint: endpointName(u), StatusCode: res.StatusCode, Body: bytes.Clone(res.Body)}
	var body map[string]any
	if unmarshal(res.Body, &body) == nil {
		e.Code, _ = body["error"].(string)
		e.Description, _ = body["error_description"].(string)
	}
	return e
}

func endpointName(u *url.URL) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}
