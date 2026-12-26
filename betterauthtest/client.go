package betterauthtest

import (
	"bytes"
	"cmp"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Client acts like one browser: it keeps cookies and sends the headers browsers
// add to requests, among them Origin. It is safe for concurrent use.
//
// Paths are relative to the base URL of the server, as in "/sign-in/email". A
// full URL reaches other paths of the server and the hosts of the Network.
type Client struct {
	baseURL *url.URL
	server  http.Handler
	network *Network
	jar     *cookiejar.Jar

	mu     sync.Mutex
	header http.Header
}

// NewClient returns a browser for a server that has the public URL baseURL. The
// handler may be any that contains the auth server, such as the one of a whole
// application. The network may be nil.
func NewClient(server http.Handler, baseURL string, network *Network) *Client {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		panic("betterauthtest: invalid base URL " + baseURL)
	}
	jar, _ := cookiejar.New(nil) // never fails without options
	if network == nil {
		network = NewNetwork()
	}
	return &Client{baseURL: u, server: server, network: network, jar: jar, header: http.Header{"User-Agent": {"betterauthtest"}}}
}

// RequestOption changes a request before it is sent.
type RequestOption func(*http.Request)

// WithHeader sets a header of one request. An empty value removes the header,
// also one the client adds itself.
func WithHeader(name, value string) RequestOption {
	return func(r *http.Request) {
		switch {
		case value == "":
			r.Header.Del(name)
		case strings.EqualFold(name, "Host"):
			r.Host = value
		default:
			r.Header.Set(name, value)
		}
	}
}

// Raw is a request body that is sent as it is.
type Raw struct {
	ContentType string // not sent if empty
	Data        string
}

// SetHeader sets a header of all later requests. An empty value removes it.
func (c *Client) SetHeader(name, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.header.Del(name)
	if value != "" {
		c.header.Set(name, value)
	}
}

// Header returns the headers a request to the server carries, among them Cookie
// and Host. Pass it to betterauth.WithHeader to call an endpoint from Go on
// behalf of this browser.
func (c *Client) Header() http.Header {
	c.mu.Lock()
	h := c.header.Clone()
	c.mu.Unlock()
	h.Set("Host", c.baseURL.Host)
	if cookies := c.cookieHeader(c.baseURL); cookies != "" {
		h.Set("Cookie", cookies)
	}
	return h
}

// Get sends a GET request like fetch does.
func (c *Client) Get(tb testing.TB, path string, opts ...RequestOption) *Reply {
	tb.Helper()
	return c.Do(tb, http.MethodGet, path, nil, opts...)
}

// Post sends a POST request like fetch does. A nil body is none, url.Values are
// sent as a form, [Raw] as it is, and everything else as JSON.
func (c *Client) Post(tb testing.TB, path string, body any, opts ...RequestOption) *Reply {
	tb.Helper()
	return c.Do(tb, http.MethodPost, path, body, opts...)
}

// Open navigates to a URL like a click on a link. Redirects are not followed,
// see [Client.Follow].
func (c *Client) Open(tb testing.TB, target string, opts ...RequestOption) *Reply {
	tb.Helper()
	navigate := func(r *http.Request) {
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Sec-Fetch-Site", "none")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
	}
	return c.Do(tb, http.MethodGet, target, nil, append([]RequestOption{navigate}, opts...)...)
}

// Follow opens a URL and the redirects from there, through the fake identity
// providers and the server. It returns the redirect that leaves for a page of
// the application, or the first reply that is no redirect.
func (c *Client) Follow(tb testing.TB, target string) *Reply {
	tb.Helper()
	for range 10 {
		r := c.Open(tb, target)
		next := r.Location()
		if next == "" {
			return r
		}
		u, err := r.url.Parse(next)
		if err != nil {
			tb.Fatalf("%s: invalid location %q", r.name(), next)
		}
		own := u.Host == c.baseURL.Host && strings.HasPrefix(u.Path, strings.TrimSuffix(c.baseURL.Path, "/")+"/")
		if !own && c.network.handler(u.Host) == nil {
			return r
		}
		target = u.String()
	}
	tb.Fatalf("too many redirects from %s", target)
	return nil
}

// Do sends any request, see [Client.Post] for the body.
func (c *Client) Do(tb testing.TB, method, target string, body any, opts ...RequestOption) *Reply {
	tb.Helper()
	contentType, data, err := encodeBody(body)
	if err != nil {
		tb.Fatal(err)
	}
	address := target
	if target == "" || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "?") {
		address = strings.TrimSuffix(c.baseURL.String(), "/") + target
	}
	u, err := url.Parse(address)
	if err != nil {
		tb.Fatal(err)
	}
	var content io.Reader
	if body != nil {
		content = bytes.NewReader(data)
	}
	req := httptest.NewRequestWithContext(tb.Context(), method, address, content)
	c.mu.Lock()
	maps.Copy(req.Header, c.header.Clone())
	c.mu.Unlock()
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if cookies := c.cookieHeader(u); cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
	defaults := map[string]string{"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}
	if method != http.MethodGet && method != http.MethodHead {
		defaults["Origin"] = c.baseURL.Scheme + "://" + c.baseURL.Host
	}
	for name, value := range defaults {
		if req.Header.Get(name) == "" {
			req.Header.Set(name, value)
		}
	}
	for _, opt := range opts {
		opt(req)
	}

	handler := c.server
	if u.Host == c.baseURL.Host {
		// A server gets the path only.
		req.URL.Scheme, req.URL.Host = "", ""
	} else if handler = c.network.handler(u.Host); handler == nil {
		tb.Fatalf("%s is neither the server nor a host of the network", address)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	reply := &Reply{Status: w.Code, Header: w.Header(), Body: w.Body.Bytes(), method: method, url: u}
	if err := c.store(u, reply.Header["Set-Cookie"]); err != nil {
		tb.Errorf("%s: %v", reply.name(), err)
	}
	return reply
}

func encodeBody(body any) (contentType string, data []byte, err error) {
	switch b := body.(type) {
	case nil:
		return "", nil, nil
	case Raw:
		return b.ContentType, []byte(b.Data), nil
	case url.Values:
		return "application/x-www-form-urlencoded", []byte(b.Encode()), nil
	}
	data, err = jsonx.Marshal(body)
	return "application/json", data, err
}

// jarURL is the URL cookies are stored under. Browsers treat localhost like a
// secure origin, a cookiejar.Jar does not.
func jarURL(u *url.URL) *url.URL {
	if !netx.IsLoopbackHost(u.Hostname()) {
		return u
	}
	secure := *u
	secure.Scheme = "https"
	return &secure
}

func (c *Client) store(u *url.URL, headers []string) error {
	var cookies []*http.Cookie
	var errs []error
	for _, h := range headers {
		parsed, err := http.ParseSetCookie(h)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		cookies = append(cookies, parsed)
	}
	c.jar.SetCookies(jarURL(u), cookies)
	return errors.Join(errs...)
}

func (c *Client) cookieHeader(u *url.URL) string {
	var parts []string
	for _, k := range c.jar.Cookies(jarURL(u)) {
		parts = append(parts, k.Name+"="+k.Value)
	}
	return strings.Join(parts, "; ")
}

// Cookie returns the value of a cookie as it is sent to the server, or "".
func (c *Client) Cookie(name string) string {
	for _, k := range c.jar.Cookies(jarURL(c.baseURL)) {
		if k.Name == name {
			return k.Value
		}
	}
	return ""
}

// CookieNames returns the sorted names of the cookies sent to the server.
func (c *Client) CookieNames() []string {
	var names []string
	for _, k := range c.jar.Cookies(jarURL(c.baseURL)) {
		names = append(names, k.Name)
	}
	slices.Sort(names)
	return names
}

// SetCookie adds or replaces a cookie. The value is sent as it is; an empty one
// deletes the cookie.
func (c *Client) SetCookie(name, value string) {
	k := &http.Cookie{Name: name, Value: value, Path: "/", Secure: strings.HasPrefix(name, cookie.SecurePrefix)}
	if value == "" {
		k.MaxAge = -1
	}
	c.jar.SetCookies(jarURL(c.baseURL), []*http.Cookie{k})
}

// Clone returns another browser with the same cookies and headers.
func (c *Client) Clone() *Client {
	other := NewClient(c.server, c.baseURL.String(), c.network)
	c.mu.Lock()
	other.header = c.header.Clone()
	c.mu.Unlock()
	for _, k := range c.jar.Cookies(jarURL(c.baseURL)) {
		other.SetCookie(k.Name, k.Value)
	}
	return other
}

// SignIn signs in with a password and fails the test if that is refused.
func (c *Client) SignIn(tb testing.TB, email, password string) *Reply {
	tb.Helper()
	return c.Post(tb, "/sign-in/email", map[string]any{"email": email, "password": password}).Want(tb, http.StatusOK)
}

// SignUp creates a user, which also signs it in unless the configuration says
// otherwise. It fails the test if that is refused.
func (c *Client) SignUp(tb testing.TB, u Credentials) *Reply {
	tb.Helper()
	return c.Post(tb, "/sign-up/email", map[string]any{"name": u.Name, "email": u.Email, "password": u.Password}).Want(tb, http.StatusOK)
}

// SignInSocial goes through the whole flow at a social provider and returns the
// redirect to callbackURL, or to an error page.
func (c *Client) SignInSocial(tb testing.TB, provider, callbackURL string) *Reply {
	tb.Helper()
	r := c.Post(tb, "/sign-in/social", map[string]any{"provider": provider, "callbackURL": callbackURL}).Want(tb, http.StatusOK)
	return c.Follow(tb, r.Decode[struct {
		URL string `json:"url"`
	}](tb).URL)
}

// Reply is a response the client received.
type Reply struct {
	Status int
	Header http.Header
	Body   []byte

	method string
	url    *url.URL
}

func (r *Reply) name() string { return r.method + " " + r.url.Path }

// Want fails the test if the status is another one. It returns r.
func (r *Reply) Want(tb testing.TB, status int) *Reply {
	tb.Helper()
	if r.Status != status {
		tb.Fatalf("%s: status %d, want %d: %s", r.name(), r.Status, status, cmp.Or(string(r.Body), r.Location()))
	}
	return r
}

// WantError fails the test unless the reply has this status and error code. It
// returns r.
func (r *Reply) WantError(tb testing.TB, status int, want *betterauth.Error) *Reply {
	tb.Helper()
	r.Want(tb, status)
	if got := r.Code(); got != want.Code {
		tb.Fatalf("%s: error code %q, want %q: %s", r.name(), got, want.Code, r.Body)
	}
	return r
}

// Decode reads the JSON body into a T and fails the test if it does not fit.
func (r *Reply) Decode[T any](tb testing.TB) T {
	tb.Helper()
	var v T
	if err := jsonx.Unmarshal(r.Body, &v); err != nil {
		tb.Fatalf("%s: status %d: decode %q: %v", r.name(), r.Status, r.Body, err)
	}
	return v
}

func (r *Reply) member(name string) string {
	var body map[string]any
	if jsonx.Unmarshal(r.Body, &body) != nil {
		return ""
	}
	s, _ := body[name].(string)
	return s
}

// Code returns the error code of the body, or "".
func (r *Reply) Code() string { return r.member("code") }

// Message returns the error message of the body, or "".
func (r *Reply) Message() string { return r.member("message") }

// Location returns the target of a redirect, or "".
func (r *Reply) Location() string { return r.Header.Get("Location") }

// Cookies returns the cookies the response sets or deletes, in order.
func (r *Reply) Cookies() []cookie.Cookie {
	var out []cookie.Cookie
	for _, h := range r.Header["Set-Cookie"] {
		out = append(out, cookie.ParseSetCookie(h)...)
	}
	return out
}

// Cookie returns the last cookie with the name that the response sets.
func (r *Reply) Cookie(name string) (cookie.Cookie, bool) {
	for _, c := range slices.Backward(r.Cookies()) {
		if c.Name == name {
			return c, true
		}
	}
	return cookie.Cookie{}, false
}
