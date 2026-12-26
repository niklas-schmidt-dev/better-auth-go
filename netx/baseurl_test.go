package netx

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
)

func request(rawURL string, headers ...string) *http.Request {
	r := httptest.NewRequest("GET", rawURL, nil)
	for i := 0; i+1 < len(headers); i += 2 {
		if headers[i] == "Host" {
			r.Host = headers[i+1]
			continue
		}
		r.Header.Set(headers[i], headers[i+1])
	}
	return r
}

func TestBaseURL(t *testing.T) {
	t.Parallel()
	const local = "http://localhost:3000/test"
	proxied := BaseURL{Path: "/auth", TrustProxyHeaders: true}
	allowed := []string{"myapp.com", "*.vercel.app", "preview-*.myapp.com"}
	for _, c := range []struct {
		name string
		base BaseURL
		r    *http.Request
		want string
	}{
		{"static", BaseURL{URL: "https://myapp.com", Path: "/api/auth"}, request(local), "https://myapp.com/api/auth"},
		{"static with slashes", BaseURL{URL: "https://example.com////", Path: "/auth"}, request(local), "https://example.com/auth"},
		{"static with a path", BaseURL{URL: "https://example.com/x/", Path: "/auth"}, request(local), "https://example.com/x/"},
		{"from the request", BaseURL{Path: "/api/auth"}, request("http://example.com:3000/test"), "http://example.com:3000/api/auth"},
		{"from a TLS request", BaseURL{Path: "/api/auth"}, request("https://example.com/test"), "https://example.com/api/auth"},
		{"root path", BaseURL{Path: "/"}, request(local), "http://localhost:3000"},

		{"proxy name with port", proxied, request(local, "X-Forwarded-Host", "example.com:8080", "X-Forwarded-Proto", "https"), "https://example.com:8080/auth"},
		{"proxy IPv4", proxied, request(local, "X-Forwarded-Host", "192.168.1.1:3000", "X-Forwarded-Proto", "http"), "http://192.168.1.1:3000/auth"},
		{"proxy IPv6", proxied, request(local, "X-Forwarded-Host", "[2001:db8::1]", "X-Forwarded-Proto", "https"), "https://[2001:db8::1]/auth"},
		{"proxy localhost", proxied, request(local, "X-Forwarded-Host", "localhost:8080", "X-Forwarded-Proto", "http"), "http://localhost:8080/auth"},
		{"proxy subdomain", proxied, request(local, "X-Forwarded-Host", "api.v1.staging.example.com", "X-Forwarded-Proto", "https"), "https://api.v1.staging.example.com/auth"},
		{"proxy with a bad scheme", proxied, request(local, "X-Forwarded-Host", "example.com", "X-Forwarded-Proto", "javascript"), "http://localhost:3000/auth"},
		{"proxy with a path as host", proxied, request(local, "X-Forwarded-Host", "../../../etc/passwd", "X-Forwarded-Proto", "http"), "http://localhost:3000/auth"},
		{"proxy with a null byte", proxied, request(local, "X-Forwarded-Host", "evil.com\x00.example.com", "X-Forwarded-Proto", "http"), "http://localhost:3000/auth"},
		{"proxy with markup as host", proxied, request(local, "X-Forwarded-Host", "<script>alert('xss')</script>", "X-Forwarded-Proto", "http"), "http://localhost:3000/auth"},
		{"proxy with an empty host", proxied, request(local, "X-Forwarded-Host", "", "X-Forwarded-Proto", "http"), "http://localhost:3000/auth"},
		{"proxy with a blank host", proxied, request(local, "X-Forwarded-Host", "   ", "X-Forwarded-Proto", "http"), "http://localhost:3000/auth"},
		{"proxy with a bad port", proxied, request(local, "X-Forwarded-Host", "example.com:999999", "X-Forwarded-Proto", "http"), "http://localhost:3000/auth"},
		{"proxy with only a host", proxied, request(local, "X-Forwarded-Host", "example.com"), "http://localhost:3000/auth"},
		{"proxy with only a scheme", proxied, request(local, "X-Forwarded-Proto", "https"), "http://localhost:3000/auth"},
		{"proxy not trusted", BaseURL{Path: "/auth"}, request(local, "X-Forwarded-Host", "evil.com", "X-Forwarded-Proto", "https"), "http://localhost:3000/auth"},

		{"allowed by proxy header", BaseURL{Path: "/api/auth", AllowedHosts: allowed, Scheme: "https", TrustProxyHeaders: true}, request(local, "X-Forwarded-Host", "preview-123.vercel.app", "X-Forwarded-Proto", "https"), "https://preview-123.vercel.app/api/auth"},
		{"allowed exactly", BaseURL{Path: "/api/auth", AllowedHosts: allowed, Scheme: "https"}, request(local, "Host", "myapp.com"), "https://myapp.com/api/auth"},
		{"allowed by a wildcard", BaseURL{Path: "/api/auth", AllowedHosts: allowed, Scheme: "https"}, request(local, "Host", "preview-abc123.myapp.com"), "https://preview-abc123.myapp.com/api/auth"},
		{"proxy header ignored", BaseURL{Path: "/api/auth", AllowedHosts: allowed, Scheme: "https"}, request(local, "Host", "preview.vercel.app", "X-Forwarded-Host", "myapp.com"), "https://preview.vercel.app/api/auth"},
		{"fallback", BaseURL{Path: "/api/auth", AllowedHosts: []string{"myapp.com"}, Fallback: "https://myapp.com"}, request(local, "Host", "evil.com"), "https://myapp.com/api/auth"},
		{"scheme of the proxy", BaseURL{Path: "/api/auth", AllowedHosts: []string{"*.vercel.app"}, TrustProxyHeaders: true}, request(local, "X-Forwarded-Host", "preview.vercel.app", "X-Forwarded-Proto", "https"), "https://preview.vercel.app/api/auth"},
		{"scheme of an untrusted proxy", BaseURL{AllowedHosts: []string{"localhost:3000"}, Scheme: "auto"}, request(local, "X-Forwarded-Proto", "https"), "http://localhost:3000"},
		{"scheme of the connection", BaseURL{AllowedHosts: []string{"example.com"}, Scheme: "auto"}, request("https://example.com/test"), "https://example.com"},
		{"scheme of the configuration", BaseURL{AllowedHosts: []string{"localhost:3000"}, Scheme: "https"}, request(local), "https://localhost:3000"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got, err := c.base.Resolve(c.r); err != nil || got != c.want {
				t.Errorf("Resolve = %q, %v; want %q", got, err, c.want)
			}
		})
	}
	t.Run("proxy with any other scheme", func(t *testing.T) {
		t.Parallel()
		for _, scheme := range []string{"ftp", "ws", "wss", "data", "blob", "file", "javascript", "HTTPS", "https,http", ""} {
			r := request(local, "X-Forwarded-Host", "example.com", "X-Forwarded-Proto", scheme)
			if got, err := proxied.Resolve(r); err != nil || got != "http://localhost:3000/auth" {
				t.Errorf("Resolve with scheme %q = %q, %v", scheme, got, err)
			}
		}
	})
	t.Run("host not allowed", func(t *testing.T) {
		t.Parallel()
		base := BaseURL{AllowedHosts: allowed}
		for _, host := range []string{"evil.com", "evil.com/.vercel.app", "a b"} {
			if got, err := base.Resolve(request(local, "Host", host)); !errors.Is(err, ErrHostNotAllowed) {
				t.Errorf("Resolve for %q = %q, %v", host, got, err)
			}
		}
	})
	t.Run("malformed", func(t *testing.T) {
		t.Parallel()
		if got, err := new(BaseURL{}).Resolve(request(local, "Host", "a b")); !errors.Is(err, ErrInvalidURL) {
			t.Errorf("Resolve = %q, %v", got, err)
		}
		for _, bad := range []string{"example.com", "ftp://example.com", "/x"} {
			if got, err := new(BaseURL{URL: bad}).Resolve(request(local)); !errors.Is(err, ErrInvalidURL) {
				t.Errorf("Resolve(%q) = %q, %v", bad, got, err)
			}
		}
	})
	t.Run("without a request", func(t *testing.T) {
		t.Parallel()
		if got, err := new(BaseURL{AllowedHosts: allowed, Fallback: "https://a.com", Path: "/x"}).Static(); err != nil || got != "https://a.com/x" {
			t.Errorf("Static = %q, %v", got, err)
		}
		for _, base := range []*BaseURL{{}, {AllowedHosts: allowed}} {
			if got, err := base.Static(); !errors.Is(err, ErrNoBaseURL) || !base.Dynamic() {
				t.Errorf("Static = %q, %v", got, err)
			}
		}
		if new(BaseURL{URL: "https://a.com"}).Dynamic() {
			t.Error("a fixed URL is dynamic")
		}
	})
}

func TestBaseURLHost(t *testing.T) {
	t.Parallel()
	trusting, plain := BaseURL{TrustProxyHeaders: true}, BaseURL{}
	const local = "http://localhost:3000/test"
	for _, c := range []struct {
		name string
		base BaseURL
		r    *http.Request
		want string
	}{
		{"trusted proxy header", trusting, request(local, "X-Forwarded-Host", "myapp.vercel.app"), "myapp.vercel.app"},
		{"untrusted proxy header", plain, request(local, "X-Forwarded-Host", "myapp.vercel.app"), "localhost:3000"},
		{"no proxy header", trusting, request(local), "localhost:3000"},
		{"malicious proxy header", trusting, request(local, "X-Forwarded-Host", "../../../etc/passwd"), "localhost:3000"},
		{"from the URL", plain, &http.Request{URL: &url.URL{Host: "example.com:8080"}}, "example.com:8080"},
		{"normalized by the URL parser", plain, &http.Request{Host: "a_b.com:443", TLS: &tls.ConnectionState{}}, "a_b.com"},
		{"malformed", plain, &http.Request{Host: "a b"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := c.base.Host(c.r); got != c.want {
				t.Errorf("Host = %q, want %q", got, c.want)
			}
		})
	}
}

func TestBaseURLOrigins(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		base BaseURL
		r    *http.Request
		want []string
	}{
		{"static", BaseURL{URL: "https://App.example.com:443/api"}, nil, []string{"https://app.example.com"}},
		{"from the request", BaseURL{}, request("http://localhost:3000/x"), []string{"http://localhost:3000"}},
		{"nothing known", BaseURL{}, nil, nil},
		{"http", BaseURL{AllowedHosts: []string{"staging.example.com", "dev.example.local"}, Scheme: "http", Fallback: "https://app.example.com"}, nil, []string{"http://staging.example.com", "http://dev.example.local", "https://app.example.com"}},
		{"https", BaseURL{AllowedHosts: []string{"staging.example.com", "app.example.com"}, Scheme: "https"}, nil, []string{"https://staging.example.com", "https://app.example.com"}},
		{"auto", BaseURL{AllowedHosts: []string{"staging.example.com"}, Scheme: "auto"}, nil, []string{"https://staging.example.com", "http://staging.example.com"}},
		{"default with loopback", BaseURL{AllowedHosts: []string{"staging.example.com", "localhost:3000"}}, nil, []string{"https://staging.example.com", "https://localhost:3000", "http://localhost:3000"}},
		{"explicit scheme in the host", BaseURL{AllowedHosts: []string{"http://already.example.com", "staging.example.com"}, Scheme: "http"}, nil, []string{"http://already.example.com", "http://staging.example.com"}},
		{"https with loopback", BaseURL{AllowedHosts: []string{"localhost:3000", "127.0.0.1:8080"}, Scheme: "https"}, nil, []string{"https://localhost:3000", "http://localhost:3000", "https://127.0.0.1:8080", "http://127.0.0.1:8080"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := c.base.Origins(c.r); !slices.Equal(got, c.want) {
				t.Errorf("Origins = %q, want %q", got, c.want)
			}
		})
	}
}

func TestMatchHost(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, host, pattern string
		want                bool
	}{
		{"exact", "myapp.com", "myapp.com", true},
		{"with port", "localhost:3000", "localhost:3000", true},
		{"case of the host", "MyApp.COM", "myapp.com", true},
		{"case of the pattern", "myapp.com", "MyApp.COM", true},
		{"different", "evil.com", "myapp.com", false},
		{"subdomain wildcard", "preview-123.vercel.app", "*.vercel.app", true},
		{"wildcard needs a subdomain", "vercel.app", "*.vercel.app", false},
		{"prefix wildcard", "preview-abc.myapp.com", "preview-*.myapp.com", true},
		{"prefix wildcard, other prefix", "staging-123.myapp.com", "preview-*.myapp.com", false},
		{"middle wildcard", "api-v1-staging.myapp.com", "api-*-staging.myapp.com", true},
		{"question mark", "api1.myapp.com", "api?.myapp.com", true},
		{"question mark is one character", "api12.myapp.com", "api?.myapp.com", false},
		{"scheme in the host", "https://myapp.com", "myapp.com", true},
		{"scheme in the pattern", "myapp.com", "https://myapp.com", true},
		{"path in the host", "myapp.com/api/auth", "myapp.com", true},
		{"empty host", "", "myapp.com", false},
		{"empty pattern", "myapp.com", "", false},
		{"both empty", "", "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := MatchHost(c.host, c.pattern); got != c.want {
				t.Errorf("MatchHost(%q, %q) = %v", c.host, c.pattern, got)
			}
		})
	}
}

func TestBaseURLFromEnv(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		env  map[string]string
		want string
	}{
		{nil, ""},
		{map[string]string{"BASE_URL": "/"}, ""},
		{map[string]string{"BASE_URL": "https://c.com"}, "https://c.com"},
		{map[string]string{"BASE_URL": "https://c.com", "NUXT_PUBLIC_AUTH_URL": "https://b.com"}, "https://b.com"},
		{map[string]string{"NEXT_PUBLIC_BETTER_AUTH_URL": "https://b.com", "BETTER_AUTH_URL": "https://a.com"}, "https://a.com"},
	} {
		if got := BaseURLFromEnv(func(name string) string { return c.env[name] }); got != c.want {
			t.Errorf("BaseURLFromEnv(%v) = %q, want %q", c.env, got, c.want)
		}
	}
}

func TestRoutePath(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, url, base, want string }{
		{"base path", "http://localhost:3000/api/auth/sign-in", "/api/auth", "/sign-in"},
		{"base path with trailing slash", "http://localhost:3000/api/auth/sign-in", "/api/auth/", "/sign-in"},
		{"the base path itself", "http://localhost:3000/api/auth", "/api/auth/", "/"},
		{"root", "http://localhost:3000/sign-in/", "/", "/sign-in"},
		{"no base path", "http://localhost:3000/sign-in", "", "/sign-in"},
		{"only a string prefix", "http://localhost:3000/api/authevil/x", "/api/auth", "/api/authevil/x"},
		{"malformed", "not a url", "/api/auth", "/"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got := RoutePath(c.url, c.base); got != c.want {
				t.Errorf("RoutePath(%q, %q) = %q, want %q", c.url, c.base, got, c.want)
			}
		})
	}
}
