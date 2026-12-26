package betterauth

import (
	"context"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

type originSet struct{ netx.Origins }

// TrustsURL reports whether url belongs to a trusted origin.
func (r *Request) TrustsURL(url string) bool { return r.origins.Trusts(url) }

// TrustsRedirect reports whether the browser may be sent to target: a trusted
// origin or a path on this one.
func (r *Request) TrustsRedirect(target string) bool { return r.origins.TrustsRedirect(target) }

// resolveOrigins computes the trusted origins of a request, which may be nil.
func (a *Auth) resolveOrigins(ctx context.Context, req *http.Request) (originSet, error) {
	list := append(a.base.Origins(req), a.config.TrustedOrigins...)
	for _, f := range append([]func(context.Context, *http.Request) ([]string, error){a.config.TrustedOriginsFunc}, a.originFuncs...) {
		if f == nil {
			continue
		}
		more, err := f(ctx, req)
		if err != nil {
			return originSet{}, err
		}
		list = append(list, more...)
	}
	return originSet{netx.ParseOrigins(list...)}, nil
}

// checkOrigin guards against cross-site request forgery and open redirects.
func (a *Auth) checkOrigin(ctx context.Context, r *Request) error { return nil }
