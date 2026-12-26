package netx

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// BaseURL decides under which URL the server is reached. Set one of:
//
//   - URL, a fixed address. This is the safest choice.
//   - AllowedHosts, for a server with several names such as preview
//     deployments: the address follows the Host header of each request, if it
//     is on the list.
//   - Neither, to take whatever host a request names. Links in mails then point
//     to a host the client chose, so use it only in development.
type BaseURL struct {
	// URL is the origin with an optional path. A path in it replaces Path.
	URL string
	// Path is where the server is mounted, for example "/api/auth". It is empty
	// or "/" for the root.
	Path string

	// AllowedHosts are hosts with an optional port. They may contain the
	// wildcards of [Glob], as in "*.vercel.app".
	AllowedHosts []string
	// Scheme is "http" or "https" to force one for AllowedHosts. When it is
	// empty or "auto" the scheme of the request is used.
	Scheme string
	// Fallback is the URL to use for a request whose host is not allowed.
	// Without it such requests are an error.
	Fallback string

	// TrustProxyHeaders accepts X-Forwarded-Host and X-Forwarded-Proto. Enable
	// it only behind a proxy that overwrites both.
	TrustProxyHeaders bool

	hosts []hostPattern // AllowedHosts after Compile
}

// Compile parses AllowedHosts, which [BaseURL.Resolve] otherwise does for every
// request. Call it again after changing them.
func (b *BaseURL) Compile() {
	b.hosts = make([]hostPattern, len(b.AllowedHosts))
	for i, pattern := range b.AllowedHosts {
		b.hosts[i] = parseHostPattern(pattern)
	}
}

var (
	// ErrHostNotAllowed reports a request for a host that is not in
	// BaseURL.AllowedHosts.
	ErrHostNotAllowed = errors.New("host is not in the allowed hosts list")
	// ErrNoBaseURL reports that no URL is configured and there is no request
	// that names one.
	ErrNoBaseURL = errors.New("no base URL is configured")
)

// Dynamic reports whether the URL depends on the request.
func (b *BaseURL) Dynamic() bool { return b.URL == "" || len(b.AllowedHosts) > 0 }

// Static returns the URL that is known without a request: URL, or Fallback.
func (b *BaseURL) Static() (string, error) {
	switch {
	case b.URL != "" && len(b.AllowedHosts) == 0:
		return withPath(b.URL, b.Path)
	case b.Fallback != "":
		return withPath(b.Fallback, b.Path)
	}
	return "", ErrNoBaseURL
}

// Resolve returns the URL for a request.
func (b *BaseURL) Resolve(r *http.Request) (string, error) {
	if len(b.AllowedHosts) > 0 {
		return b.resolveAllowed(r)
	}
	if b.URL != "" {
		return withPath(b.URL, b.Path)
	}
	if b.TrustProxyHeaders {
		host, proto := forwarded(r, "X-Forwarded-Host"), forwarded(r, "X-Forwarded-Proto")
		if validProto(proto) && validHost(host) {
			if u, err := withPath(proto+"://"+host, b.Path); err == nil {
				return u, nil
			}
		}
	}
	u, err := ParseURL(requestOrigin(r))
	if err != nil {
		return "", fmt.Errorf("netx: request for host %q: %w", r.Host, err)
	}
	return withPath(u.Origin(), b.Path)
}

func (b *BaseURL) resolveAllowed(r *http.Request) (string, error) {
	host := b.Host(r)
	bare := bareHost(host)
	for i := range b.AllowedHosts {
		var p hostPattern
		if len(b.hosts) == len(b.AllowedHosts) {
			p = b.hosts[i]
		} else {
			p = parseHostPattern(b.AllowedHosts[i])
		}
		if p.match(bare) {
			return withPath(b.scheme(r)+"://"+host, b.Path)
		}
	}
	if b.Fallback != "" {
		return withPath(b.Fallback, b.Path)
	}
	return "", fmt.Errorf("netx: %w: %q; allowed are %s", ErrHostNotAllowed, host, strings.Join(b.AllowedHosts, ", "))
}

// Host returns the host a request is for, or "" when it is malformed.
func (b *BaseURL) Host(r *http.Request) string {
	if b.TrustProxyHeaders {
		if host := forwarded(r, "X-Forwarded-Host"); validHost(host) {
			return host
		}
	}
	if validHost(r.Host) {
		return r.Host
	}
	if u, err := ParseURL(requestOrigin(r)); err == nil {
		return u.Host()
	}
	return ""
}

func (b *BaseURL) scheme(r *http.Request) string {
	if validProto(b.Scheme) {
		return b.Scheme
	}
	if b.TrustProxyHeaders {
		if proto := forwarded(r, "X-Forwarded-Proto"); validProto(proto) {
			return proto
		} else if proto != "" && !IsLoopbackHost(b.Host(r)) {
			return "https" // malformed, but there is a proxy
		}
	}
	return requestScheme(r)
}

// Origins returns the origin patterns this configuration implies, for
// [ParseOrigins]. The request may be nil.
func (b *BaseURL) Origins(r *http.Request) []string {
	var origins []string
	if len(b.AllowedHosts) == 0 {
		base, err := b.Static()
		if r != nil {
			base, err = b.Resolve(r)
		}
		if u, parseErr := ParseURL(base); err == nil && parseErr == nil {
			origins = append(origins, u.Origin())
		}
		return origins
	}
	for _, host := range b.AllowedHosts {
		if strings.Contains(host, "://") {
			origins = append(origins, host)
			continue
		}
		if b.Scheme != "http" {
			origins = append(origins, "https://"+host)
		}
		if b.Scheme == "http" || b.Scheme == "auto" || IsLoopbackHost(host) {
			origins = append(origins, "http://"+host)
		}
	}
	if u, err := ParseURL(b.Fallback); err == nil && u.Origin() != "" {
		origins = append(origins, u.Origin())
	}
	return origins
}

// BaseURLFromEnv returns the first URL set in the environment variables that
// Better Auth reads. Pass [os.Getenv].
func BaseURLFromEnv(getenv func(string) string) string {
	for _, name := range []string{
		"BETTER_AUTH_URL", "NEXT_PUBLIC_BETTER_AUTH_URL", "PUBLIC_BETTER_AUTH_URL",
		"NUXT_PUBLIC_BETTER_AUTH_URL", "NUXT_PUBLIC_AUTH_URL", "BASE_URL",
	} {
		if v := getenv(name); v != "" && (name != "BASE_URL" || v != "/") {
			return v
		}
	}
	return ""
}

func requestScheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func requestOrigin(r *http.Request) string {
	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	return requestScheme(r) + "://" + host
}

// forwarded returns a proxy header. Several values are joined, which makes them
// invalid.
func forwarded(r *http.Request, name string) string {
	return strings.Join(r.Header.Values(name), ", ")
}

func validProto(s string) bool { return s == "http" || s == "https" }

var (
	hostName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*(:[0-9]{1,5})?$`)
	hostIPv6 = regexp.MustCompile(`^\[[0-9a-fA-F:]+\](:[0-9]{1,5})?$`)
)

// validHost accepts names, IPv4 addresses and bracketed IPv6 addresses, each
// with an optional port. It is stricter than a URL parser, since the value ends
// up in links. Like upstream it also rejects names that end like a scheme, so
// "data:80" is no host.
func validHost(s string) bool {
	if !hostName.MatchString(s) && !hostIPv6.MatchString(s) {
		return false
	}
	name, _, hasPort := strings.Cut(strings.ToLower(s), ":")
	return !hasPort || !strings.HasSuffix(name, "javascript") && !strings.HasSuffix(name, "file") && !strings.HasSuffix(name, "data")
}

// withPath appends path to a URL that has none.
func withPath(raw, path string) (string, error) {
	u, err := ParseURL(raw)
	if err != nil {
		return "", fmt.Errorf("netx: base URL %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("netx: base URL %q: %w: it must start with http:// or https://", raw, ErrInvalidURL)
	}
	if strings.Trim(u.Path, "/") != "" {
		return raw, nil
	}
	raw = strings.TrimRight(raw, "/")
	if path == "" || path == "/" {
		return raw, nil
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return raw + path, nil
}

// hostPattern is a host, possibly with wildcards. Case, a scheme and a path do not
// matter.
type hostPattern struct {
	text string
	glob *Glob // nil without a wildcard
}

func parseHostPattern(pattern string) hostPattern {
	p := hostPattern{text: bareHost(pattern)}
	if hasWildcard(p.text) {
		p.glob = ParseGlob(p.text)
	}
	return p
}

// match takes the result of bareHost.
func (p hostPattern) match(host string) bool {
	switch {
	case host == "" || p.text == "":
		return false
	case p.glob != nil:
		return p.glob.Match(host)
	default:
		return host == p.text
	}
}

func bareHost(s string) string {
	if after, ok := strings.CutPrefix(s, "https://"); ok {
		s = after
	} else {
		s = strings.TrimPrefix(s, "http://")
	}
	s, _, _ = strings.Cut(s, "/")
	return strings.ToLower(s)
}
