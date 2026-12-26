package betterauth

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// originSet holds the trusted origins of a request.
type originSet struct {
	netx.Origins
	// configured are those without the origin of the request itself. It is nil if they
	// are the same.
	configured *netx.Origins
}

type originFunc = func(ctx context.Context) ([]string, error)

// TrustsURL reports whether url belongs to a trusted origin.
func (r *Request) TrustsURL(url string) bool { return r.origins.Trusts(url) }

// TrustsTarget reports whether the server may send a request of its own to url, even if
// the host is internal. That is TrustsURL, except that a server without a base URL does
// not trust the origin that it has taken from the request: the client chooses the
// header Host.
func (r *Request) TrustsTarget(url string) bool {
	if c := r.origins.configured; c != nil {
		return c.Trusts(url)
	}
	return r.origins.Trusts(url)
}

// ListsOrigin reports whether an origin is trusted by name and not only through a
// wildcard. That is needed where any page of a trusted domain could act for the
// others.
func (r *Request) ListsOrigin(origin string) bool { return r.origins.Lists(origin) }

// TrustsRedirect reports whether the browser may be sent to target: a trusted
// origin or a path on this one.
func (r *Request) TrustsRedirect(target string) bool { return r.origins.TrustsRedirect(target) }

// setupOrigins compiles the origins that are the same for all requests.
func (a *Auth) setupOrigins(env string) {
	list := append(a.base.Origins(nil), a.config.TrustedOrigins...)
	for origin := range strings.SplitSeq(env, ",") {
		list = append(list, strings.TrimSpace(origin))
	}
	for _, origin := range list {
		if effect := originPath(origin); effect != "" {
			a.log.Warn("a trusted origin has a path, "+effect+"; use scheme, host and port only", "origin", origin)
		}
	}
	a.origins = netx.ParseOrigins(list...)
	a.exempt = newPathSet(a.config.Advanced.OriginCheckExempt)
	if a.config.Advanced.DisableOriginCheck {
		a.log.Warn("Advanced.DisableOriginCheck turns off the protection against forged requests and open redirects")
	}
	if a.config.TrustedOriginsFunc != nil {
		a.originFuncs = append([]originFunc{a.config.TrustedOriginsFunc}, a.originFuncs...)
	}
}

// originPath says what the path in an entry for a web origin does, or "" if there is
// none. An origin is compared without a path, so all segments but the host have to
// match nothing.
func originPath(entry string) string {
	scheme, rest, ok := strings.Cut(entry, "://")
	if !ok || scheme != "http" && scheme != "https" || !strings.Contains(rest, "/") {
		return ""
	}
	names := slices.DeleteFunc(strings.Split(rest, "/"), func(s string) bool { return s == "" || s == "**" })
	if strings.ContainsAny(rest, "*?") && len(names) <= 1 && !strings.HasSuffix(rest, "/") {
		return "which is ignored, so it trusts the whole origin"
	}
	return "so it never matches"
}

// resolveOrigins computes the trusted origins of a request, which may be nil. ctx
// belongs to its [Request].
func (a *Auth) resolveOrigins(ctx context.Context, req *http.Request) (originSet, error) {
	var own, more []string
	if a.staticBaseURL == "" && a.config.DynamicBaseURL == nil && req != nil {
		own = a.base.Origins(req)
	}
	for _, f := range a.originFuncs {
		found, err := f(ctx)
		if err != nil {
			return originSet{}, err
		}
		more = append(more, found...)
	}
	set := originSet{Origins: a.origins}
	if len(more) > 0 {
		set.Origins = a.origins.With(more...)
	}
	if len(own) > 0 {
		configured := set.Origins
		set.Origins, set.configured = configured.With(own...), &configured
	}
	return set, nil
}

// TrustsProvider reports whether the provider may link accounts without
// confirming the address, see AccountLinking.TrustedProviders.
func (f OAuthFlow) TrustsProvider(ctx context.Context, id string) (bool, error) {
	r := f.r
	linking := &r.auth.config.Account.Linking
	if slices.Contains(linking.TrustedProviders, id) {
		return true, nil
	}
	if linking.TrustedProvidersFunc == nil || id == "" {
		return false, nil
	}
	ids, err := linking.TrustedProvidersFunc(ctx)
	return slices.Contains(ids, id), err
}

// originCheckOff reports whether the path of the request is exempt from all
// origin checks.
func (r *Request) originCheckOff() bool {
	c := &r.auth.config.Advanced
	if c.DisableOriginCheck {
		return true
	}
	if len(c.OriginCheckExempt) == 0 {
		return false
	}
	return r.auth.exempt.match(routePath(requestPath(r.HTTP.URL), basePath(r.baseURL)))
}

// redirectFields are the members of a request body that name redirect targets.
var redirectFields = []struct {
	name, label string
	err         *Error
}{
	{"callbackURL", "callbackURL", ErrInvalidCallbackURL},
	{"redirectTo", "redirectURL", ErrInvalidRedirectURL},
	{"errorCallbackURL", "errorCallbackURL", ErrInvalidErrorCallbackURL},
	{"newUserCallbackURL", "newUserCallbackURL", ErrInvalidNewUserCallbackURL},
}

// checkOrigin guards requests that may change something against cross-site
// request forgery and open redirects. It runs before the input is decoded.
func (a *Auth) checkOrigin(ctx context.Context, r *Request) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil
	}
	if err := r.checkSender(ctx, false); err != nil {
		return err
	}
	if r.originCheckOff() {
		return nil
	}
	body := r.Body()
	for _, f := range redirectFields {
		value := body[f.name]
		if f.name == "callbackURL" && !js.Bool(value) {
			switch list := r.Query[f.name]; len(list) {
			case 0:
			case 1:
				value = list[0]
			default:
				value = list
			}
		}
		if !js.Bool(value) {
			continue
		}
		target, ok := value.(string)
		if !ok {
			return StatusError(http.StatusBadRequest, "Invalid "+f.label+": expected a string")
		}
		if !r.TrustsRedirect(target) {
			r.logUntrusted(ctx, f.label, target)
			return f.err.WithStatus(http.StatusForbidden)
		}
	}
	return nil
}

func (r *Request) logUntrusted(ctx context.Context, what, value string) {
	// The rest of a URL may hold a token.
	if u, err := netx.ParseURL(value); err == nil && u.Origin() != "" {
		value = u.Origin()
	}
	value, _, _ = strings.Cut(value, "?")
	r.auth.log.WarnContext(ctx, "refused an untrusted "+what+"; if it belongs to the application, add its origin to TrustedOrigins", "value", value[:min(len(value), 200)])
}

// checkSender compares the Origin or Referer header with the trusted origins if
// the request carries cookies or force is set.
func (r *Request) checkSender(ctx context.Context, force bool) error {
	h := r.HTTP.Header
	if r.auth.config.Advanced.DisableCSRFCheck || r.originCheckOff() || !force && !hasHeader(h, "Cookie") {
		return nil
	}
	sender := h.Get("Origin")
	if sender == "null" && h.Get("Sec-Fetch-Site") == "same-origin" {
		// A form with the referrer policy no-referrer sends this. The browser
		// vouches for the origin being the one the request is for.
		base := netx.BaseURL{TrustProxyHeaders: r.auth.config.Advanced.TrustProxyHeaders}
		if own, err := base.Resolve(r.HTTP); err == nil {
			sender = own
			if host, plain := strings.CutPrefix(own, "http://"); plain && !r.TrustsURL(own) {
				sender = "https://" + host // behind a proxy that ends TLS
			}
		}
	}
	if sender == "" {
		sender = h.Get("Referer")
	}
	if sender == "" || sender == "null" {
		return ErrMissingOrNullOrigin.WithStatus(http.StatusForbidden)
	}
	if !r.TrustsURL(sender) {
		r.logUntrusted(ctx, "origin", sender)
		return ErrInvalidOrigin.WithStatus(http.StatusForbidden)
	}
	return nil
}

func hasHeader(h http.Header, name string) bool { return len(h[name]) > 0 }

// CheckFormOrigin is endpoint middleware for operations that sign in without an
// earlier session, such as POST /sign-in/email. A foreign site could otherwise
// sign its visitors in to an account of its own with a form (login CSRF).
// Requests without cookies are refused if the browser reports a cross-site
// navigation or a foreign origin. Clients that are no browsers send neither.
func CheckFormOrigin(ctx context.Context, r *Request) error {
	if r.HTTP == nil || r.auth.config.Advanced.DisableCSRFCheck || r.auth.config.Advanced.DisableOriginCheck {
		return nil
	}
	h := r.HTTP.Header
	if hasHeader(h, "Cookie") {
		return r.checkSender(ctx, false)
	}
	site, mode, dest := h.Get("Sec-Fetch-Site"), h.Get("Sec-Fetch-Mode"), h.Get("Sec-Fetch-Dest")
	switch {
	case site == "cross-site" && mode == "navigate":
		r.auth.log.WarnContext(ctx, "refused a cross-site navigation to a sign-in endpoint", "path", r.Path)
		return ErrCrossSiteNavigationLoginBlocked.WithStatus(http.StatusForbidden)
	case strings.TrimSpace(site+mode+dest) != "", h.Get("Origin") != "", h.Get("Referer") != "":
		return r.checkSender(ctx, true)
	}
	return nil
}

// CheckRedirects returns endpoint middleware that refuses requests with an
// untrusted redirect target. The redirect members of a POST body are checked
// without it, so it is for GET requests and for other names. pick gets the
// targets from the decoded [Request.Input]; empty ones are fine. Calls from Go
// without an HTTP request are trusted.
func CheckRedirects(pick func(r *Request) []string) Middleware {
	return func(ctx context.Context, r *Request) error {
		if r.HTTP == nil || r.originCheckOff() {
			return nil
		}
		for _, target := range pick(r) {
			if target != "" && !r.TrustsRedirect(target) {
				r.logUntrusted(ctx, "callbackURL", target)
				return ErrInvalidCallbackURL.WithStatus(http.StatusForbidden)
			}
		}
		return nil
	}
}
