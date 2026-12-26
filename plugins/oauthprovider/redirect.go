package oauthprovider

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// RedirectResult tells the browser where to go. Scripts get it as JSON and
// navigate by themselves, since fetch cannot follow a redirect to another
// origin.
type RedirectResult struct {
	Redirect bool   `json:"redirect" doc:"Always true. Indicates the caller should redirect to url."`
	URL      string `json:"url" doc:"The absolute or relative URI to redirect to next."`
}

type jsonKey struct{}

// answerJSON makes redirectTo answer with JSON whatever the browser accepts.
func answerJSON(r *betterauth.Request) { r.SetValue(jsonKey{}, true) }

func redirectTo(r *betterauth.Request, url string) (RedirectResult, error) {
	forced, _ := r.Value(jsonKey{}).(bool)
	if forced || r.HTTP != nil && netx.IsBrowserFetch(r.HTTP.Header) || strings.Contains(r.Header.Get("Accept"), "application/json") {
		return RedirectResult{Redirect: true, URL: url}, nil
	}
	return RedirectResult{}, betterauth.Redirect(url)
}

// isNavigation reports whether a browser shows the response to the user.
func isNavigation(h http.Header) bool {
	accept := h.Get("Accept")
	return !netx.IsBrowserFetch(h) && (h.Get("Sec-Fetch-Mode") == "navigate" ||
		strings.Contains(accept, "text/html") || strings.Contains(accept, "application/xhtml+xml"))
}

// errorURL adds an error to a redirect URI (RFC 6749 §4.1.2.1, RFC 9207).
func errorURL(target, code, description string, state *string, issuer string, fragment bool) string {
	q := netx.Params("error", code, "error_description", description)
	if text(state) != "" {
		q.Add("state", *state)
	}
	if issuer != "" {
		q.Add("iss", issuer)
	}
	if fragment {
		return target + "#" + q.String()
	}
	if u, err := netx.AppendQuery(target, q); err == nil {
		return u
	}
	return target
}

// errorPage is where errors go that must not reach the client, because nobody
// knows whether the redirect URI is the client's.
func (p *Plugin) errorPage(r *betterauth.Request, code, description string) (RedirectResult, error) {
	return redirectTo(r, errorURL(p.errorPageURL(r), code, description, nil, "", false))
}

func (p *Plugin) errorPageURL(r *betterauth.Request) string {
	if u := p.Auth().Config().OnError.URL; u != "" {
		return u
	}
	return baseURL(r) + "/error"
}

// allowsTransport applies the rule that redirects use HTTPS. Native clients may
// use HTTP on the loopback interface (RFC 8252 §7.3).
func (p *Plugin) allowsTransport(ctx context.Context, uri string, webClient bool) bool {
	u, err := netx.ParseURL(uri)
	switch {
	case err != nil:
		return false
	case u.Scheme != "http", !webClient && netx.IsLoopbackHost(u.Host()):
		return true
	}
	return p.allowsHTTP(ctx, u)
}

func (p *Plugin) allowsHTTP(ctx context.Context, u *netx.URL) bool {
	if p.config.AllowHTTPRedirect == nil || u.Username != "" || u.Password != "" {
		return false
	}
	ok, err := p.config.AllowHTTPRedirect(ctx, u)
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "AllowHTTPRedirect failed, so the redirect URI is refused", "error", err)
	}
	return ok && err == nil
}

// registered reports whether a redirect URI is one of the client's: equal, except
// that native apps may choose the port of a loopback address (RFC 8252 §7.3, RFC
// 9700 §4.1.3).
func registered(uris []string, requested string, webClient bool) bool {
	u, err := netx.ParseURL(requested)
	if err != nil || strings.Contains(requested, "#") || u.Username != "" || u.Password != "" {
		return false
	}
	portless, loopback := "", false
	if !webClient {
		portless, loopback = withoutLoopbackPort(requested)
	}
	return slices.ContainsFunc(uris, func(uri string) bool {
		if uri == requested {
			return true
		}
		other, ok := withoutLoopbackPort(uri)
		return loopback && ok && other == portless
	})
}

var authorityWithPort = regexp.MustCompile(`^([^/?#]*?//(?:\[[^\]]*\]|[^/?#:]*))(:\d*)?((?:[/?#].*)?)$`)

// withoutLoopbackPort removes the port of an HTTP URL on the loopback interface
// and leaves every other character as it is.
func withoutLoopbackPort(uri string) (string, bool) {
	u, err := netx.ParseURL(uri)
	if err != nil || u.Scheme != "http" || u.Hostname != "localhost" && !netx.IsLoopbackIP(u.Hostname) {
		return "", false
	}
	m := authorityWithPort.FindStringSubmatch(uri)
	if m == nil {
		return "", false
	}
	return m[1] + m[3], true
}

func safeRedirect(uri string) bool {
	if netx.CheckRedirectURI(uri) != nil {
		return false
	}
	u, err := netx.ParseURL(uri)
	return err == nil && u.Username == "" && u.Password == ""
}

// checkRedirect decides whether the authorization response may go to a URI whose
// transport is allowed.
func (p *Plugin) checkRedirect(ctx context.Context, c *Client, uri string) bool {
	matches := registered(c.RedirectURIs, uri, text(c.ApplicationType) == ApplicationWeb)
	if p.config.CheckRedirect == nil {
		return matches
	}
	if !safeRedirect(uri) {
		return false
	}
	ok, err := p.config.CheckRedirect(ctx, RedirectCheck{URI: uri, Registered: slices.Clone(c.RedirectURIs), Matches: matches})
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "CheckRedirect failed, so the redirect URI is refused", "error", err)
		return false
	}
	return ok
}

// trustedRedirect returns the redirect URI of a request that is wrong in another
// way, or "" if the error must not be sent there.
func (p *Plugin) trustedRedirect(ctx context.Context, clientID, uri string) string {
	if clientID == "" || uri == "" {
		return ""
	}
	c, err := p.Client(ctx, clientID)
	if err != nil || c == nil || is(c.Disabled) || !p.allowsTransport(ctx, uri, text(c.ApplicationType) == ApplicationWeb) || !p.checkRedirect(ctx, c, uri) {
		return ""
	}
	return uri
}
