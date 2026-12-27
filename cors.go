package betterauth

import (
	"context"
	"net/http"
	"strings"
)

// CORS lets browsers on the trusted origins call next with cookies. It is for
// applications whose frontend has another origin than this server:
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		BaseURL:        "https://api.example.com",
//		TrustedOrigins: []string{"https://app.example.com"},
//		...
//	})
//	mux.Handle("/api/auth/", auth)
//	mux.Handle("/api/", auth.RequireSession(api))
//	http.ListenAndServe(addr, auth.CORS(mux))
//
// The frontend creates its client with the base URL of this server; it sends
// credentials by default. Cookies reach a server on the same site, such as
// app.example.com and api.example.com, without further settings. For unrelated
// domains the cookies also need SameSite=None, see CookieConfig.Customize, and
// browsers may still block them as third-party cookies.
//
// A preflight request of a trusted origin is answered, any other one refused.
// Requests of other origins reach next unchanged, but the browser does not show
// the response to the page. That is no protection against forged requests: this
// server checks origins itself, other handlers have to do so, too. See
// [http.CrossOriginProtection].
func (a *Auth) CORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		preflight := r.Method == http.MethodOptions && origin != "" && r.Header.Get("Access-Control-Request-Method") != ""
		trusted := origin != "" && a.trustsOrigin(r, origin)
		if trusted {
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set(exposeHeaders, "X-Retry-After")
		}
		if !preflight {
			next.ServeHTTP(w, r)
			return
		}
		h.Add("Vary", "Access-Control-Request-Method")
		h.Add("Vary", "Access-Control-Request-Headers")
		if !trusted {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		h.Del(exposeHeaders)
		h.Set("Access-Control-Allow-Methods", r.Header.Get("Access-Control-Request-Method"))
		if names := r.Header.Values("Access-Control-Request-Headers"); len(names) > 0 {
			h.Set("Access-Control-Allow-Headers", strings.Join(names, ", "))
		}
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
	})
}

func (a *Auth) trustsOrigin(r *http.Request, origin string) bool {
	ctx := r.Context()
	if len(a.originFuncs) > 0 {
		state := &Request{auth: a, baseURL: a.foreignBaseURL(r)}
		state.setHTTP(r)
		state.Path = routePath(requestPath(r.URL), a.config.BasePath)
		ctx = context.WithValue(ctx, requestKey{}, state)
	}
	origins, err := a.resolveOrigins(ctx, r)
	if err != nil {
		a.log.ErrorContext(r.Context(), "could not determine the trusted origins", "error", err)
		return false
	}
	return origins.Trusts(origin)
}
