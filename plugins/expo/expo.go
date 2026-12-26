// Package expo lets Expo and other React Native apps use the server through the
// official client.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		TrustedOrigins: []string{"myapp://"},
//		Plugins:        []betterauth.Plugin{expo.New(expo.Config{})},
//		...
//	})
//
// An app has no origin and no cookie jar of its own. The plugin accepts the
// scheme of the app as its origin, helps the system browser to take part in a
// social sign-in that the app has started, and hands the cookies of the new
// session to the app in the link that opens it again.
//
// During development, with betterauth.Advanced.Development, Expo Go is trusted
// as well.
package expo

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Config configures the plugin.
type Config struct {
	// DisableOriginOverride ignores the header expo-origin. Requests of the app
	// then need another way to have a trusted Origin.
	DisableOriginOverride bool
}

// API holds the endpoints of the plugin.
type API struct {
	// AuthorizationProxy is where the app opens the system browser. It gives the
	// browser the state cookie and sends it on to the provider.
	AuthorizationProxy *betterauth.Endpoint[AuthorizationProxyInput, betterauth.None]
}

// Plugin is the Expo plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config

	mu      sync.Mutex
	origins map[oauth.Provider]providerOrigin
}

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin {
	p := &Plugin{config: c, origins: map[oauth.Provider]providerOrigin{}}
	p.API.AuthorizationProxy = betterauth.NewEndpoint(betterauth.Spec{
		Name: "expoAuthorizationProxy", Methods: []string{http.MethodGet}, Path: "/expo-authorization-proxy",
		Doc: betterauth.Doc{Hidden: true},
	}, p.authorizationProxy)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "expo" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if reg.Config().Advanced.Development {
		reg.TrustedOrigins(func(context.Context) ([]string, error) { return []string{"exp://"}, nil })
	}
	if !p.config.DisableOriginOverride {
		reg.Wrap(adoptOrigin)
	}
	reg.After(betterauth.Paths("/sign-in/sso"), p.rememberIssuer)
	reg.After(leavesForApp, passCookies)
	reg.Endpoints(&p.API)
	return nil
}

// adoptOrigin takes the origin of an app from the header its client sends. A
// website cannot use that to pass for an app: browsers set Origin themselves, and
// ask before they send a header like this to another site.
func adoptOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if origin := req.Header.Get("Expo-Origin"); origin != "" && req.Header.Get("Origin") == "" {
			req = req.Clone(req.Context())
			req.Header.Set("Origin", origin)
		}
		next.ServeHTTP(w, req)
	})
}

func leavesForApp(r *betterauth.Request) bool {
	return strings.HasPrefix(r.Path, "/callback") || strings.HasPrefix(r.Path, "/magic-link/verify") || strings.HasPrefix(r.Path, "/verify-email")
}

// passCookies adds the cookies of the response to a link that opens a trusted
// app, since the browser that got them is not the app.
func passCookies(_ context.Context, r *betterauth.Request) error {
	h := r.ResponseHeader()
	location, cookies := h.Get("Location"), h.Values("Set-Cookie")
	if location == "" || len(cookies) == 0 || strings.Contains(location, "/oauth-proxy-callback") {
		return nil
	}
	u, err := netx.ParseURL(location)
	if err != nil || u.Scheme == "http" || u.Scheme == "https" || !r.TrustsURL(location) {
		return nil
	}
	query := netx.ParseQuery(strings.TrimPrefix(u.Search(), "?"))
	query.Set("cookie", strings.Join(cookies, ", "))
	h.Set("Location", u.WithQuery(query.String()).String())
	return nil
}

// issuerTTL is that of the state in the authorization URL.
const issuerTTL = 10 * time.Minute

func issuerIdentifier(state string) string { return "expo-authorization-origin:" + state }

// rememberIssuer keeps the origin of the provider a single sign-on begins at,
// which is not known beforehand. Users can add such providers, so only trusted
// origins count.
func (p *Plugin) rememberIssuer(ctx context.Context, r *betterauth.Request) error {
	if r.Result() == nil {
		return nil
	}
	b, err := jsonx.Marshal(r.Result())
	if err != nil {
		return err
	}
	var issued struct {
		URL      string `json:"url"`
		Redirect bool   `json:"redirect"`
	}
	if jsonx.Unmarshal(b, &issued) != nil || !issued.Redirect {
		return nil
	}
	u, err := netx.ParseURL(issued.URL)
	if err != nil {
		return nil
	}
	state := stateOf(u)
	if u.Scheme != "https" || state == "" || !r.TrustsURL(u.String()) {
		return nil
	}
	err = p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: issuerIdentifier(state), Value: u.Origin(), ExpiresAt: time.Now().Add(issuerTTL),
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil
	}
	return err
}

func stateOf(u *netx.URL) string {
	state, _ := netx.ParseQuery(strings.TrimPrefix(u.Search(), "?")).Get("state")
	return state
}

// AuthorizationProxyInput is the query of the page that the app opens in the
// browser.
type AuthorizationProxyInput struct {
	// AuthorizationURL is where the server told the app to go.
	AuthorizationURL string `query:"authorizationURL"`
	// OAuthState is the state cookie the app got, if the server keeps state in
	// cookies.
	OAuthState string `query:"oauthState" check:"optional"`
}

// statePacker is a plugin that replaces the state parameter of flows.
type statePacker interface {
	betterauth.Plugin
	FlowState(parameter string) (state string, ok bool)
}

var errInvalidURL = betterauth.StatusError(http.StatusBadRequest, "Invalid authorizationURL")

func (p *Plugin) authorizationProxy(ctx context.Context, r *betterauth.Request, in *AuthorizationProxyInput) (none betterauth.None, err error) {
	// This sets a state cookie, so it must only lead to a provider. If it led back
	// here, a website could sign users in to the account of somebody else.
	if strings.ContainsAny(in.AuthorizationURL, "#\r\n\t") {
		return none, errInvalidURL
	}
	u, err := netx.ParseURL(in.AuthorizationURL)
	if err != nil {
		return none, errInvalidURL
	}
	base, err := netx.ParseURL(r.BaseURL())
	if err != nil {
		return none, err
	}
	state := stateOf(u)
	if u.Scheme != "https" || u.Origin() == base.Origin() || state == "" {
		return none, errInvalidURL
	}
	if ok, err := p.isProvider(ctx, r, u.Origin(), state); err != nil {
		return none, err
	} else if !ok {
		return none, errInvalidURL
	}
	next := betterauth.Redirect(in.AuthorizationURL)

	if in.OAuthState != "" {
		c := r.NewCookie("oauth_state", 10*time.Minute)
		c.Value = in.OAuthState
		if err := r.SetCookie(c); err != nil {
			return none, err
		}
		return none, next
	}
	// The oauth-proxy plugin packs the state for another server. The browser will
	// be asked for the one inside when it comes back here.
	if packed, ok := p.Auth().Plugin[statePacker](); ok {
		if inner, ok := packed.FlowState(state); ok {
			state = inner
		}
	}
	// A signature would make a foreign state look like one of this server.
	if known, err := p.valid(ctx, "auth-state:"+state); known == nil {
		if err != nil {
			return none, err
		}
		return none, next
	}
	c := r.NewCookie("state", 5*time.Minute)
	c.Value = state
	if err := r.SetSignedCookie(c); err != nil {
		return none, err
	}
	return none, next
}

// valid returns a verification value that has not expired, or nil.
func (p *Plugin) valid(ctx context.Context, identifier string) (*betterauth.Verification, error) {
	v, err := p.Auth().Verifications.Get(ctx, identifier)
	if errors.Is(err, db.ErrNotFound) || err == nil && v.ExpiresAt.Before(time.Now()) {
		return nil, nil
	}
	return v, err
}

// isProvider reports whether users may be sent to an origin to sign in.
func (p *Plugin) isProvider(ctx context.Context, r *betterauth.Request, origin, state string) (bool, error) {
	for _, provider := range p.Auth().Providers() {
		if p.originOf(ctx, r, provider) == origin {
			return true, nil
		}
	}
	issued, err := p.valid(ctx, issuerIdentifier(state))
	return issued != nil && issued.Value == origin, err
}

// providerOrigin is the origin of the authorization endpoint of a provider, or
// "" if it has none.
type providerOrigin struct {
	origin string
	at     time.Time
}

// retryAfter is how long a provider without an authorization URL is left alone.
// It may lack a secret, or its discovery document may have been out of reach.
const retryAfter = time.Minute

func (p *Plugin) originOf(ctx context.Context, r *betterauth.Request, provider oauth.Provider) string {
	p.mu.Lock()
	known, ok := p.origins[provider]
	p.mu.Unlock()
	if ok && (known.origin != "" || time.Since(known.at) < retryAfter) {
		return known.origin
	}
	found := providerOrigin{at: time.Now()}
	// The answer is for later requests, too, so it must not depend on this one.
	u, err := provider.AuthorizationURL(context.WithoutCancel(ctx), oauth.AuthorizationRequest{
		State: "state", CodeVerifier: "code-verifier", RedirectURI: r.OAuth().RedirectURI(provider),
	})
	if err != nil {
		p.Auth().Logger().WarnContext(ctx, "a provider has no authorization URL", "provider", provider.ID(), "error", err)
	} else if parsed, err := netx.ParseURL(u.String()); err == nil {
		found.origin = parsed.Origin()
	}
	p.mu.Lock()
	p.origins[provider] = found
	p.mu.Unlock()
	return found.origin
}
