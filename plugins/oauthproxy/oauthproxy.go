// Package oauthproxy lets preview deployments and development servers use
// social sign-in although the provider only knows the callback URL of the
// production server.
//
//	betterauth.Config{
//		Plugins: []betterauth.Plugin{oauthproxy.New(oauthproxy.Config{
//			ProductionURL: "https://example.com",
//			Secret:        os.Getenv("OAUTH_PROXY_SECRET"),
//		})},
//		...
//	}
//
// Both servers need the plugin, the same providers and the same Secret. A
// sign-in that begins on a preview leads to the production server, which trades
// the code for the profile of the user, creates nothing, and sends the browser
// back with the encrypted profile. The preview then signs the user in. It
// accepts a profile only for a flow it has started itself in the same browser,
// and once.
//
// The production server must trust the origins of the previews.
package oauthproxy

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures the plugin.
type Config struct {
	// ProductionURL is the origin of the server the providers know. Sign-ins
	// that begin there are not changed. It defaults to the environment variable
	// BETTER_AUTH_URL and then to the URL of this server.
	ProductionURL string
	// CurrentURL is the origin of this server. By default it is that of the
	// request if it is trusted, then that of the hosting platform (VERCEL_URL,
	// NETLIFY_URL, RENDER_URL), then the URL of this server. If it has another host
	// than the one a sign-in begins on, nothing can tell whether the browser that
	// comes back is the one that left.
	CurrentURL string
	// MaxAge is how old a profile from the production server may be. The default
	// is one minute. A negative value turns the limit off; the flow still has to
	// end within ten minutes.
	MaxAge time.Duration
	// Secret encrypts what the servers send each other. Without it they need the
	// same server secret, which a preview should not have. Secrets are for a
	// rotation, as in betterauth.Config.
	Secret  string
	Secrets []secret.Version
}

// maxSkew is how far the clock of the production server may be ahead.
const maxSkew = 10 * time.Second

// API holds the endpoints of the plugin.
type API struct {
	// Complete finishes a sign-in with the profile the production server has
	// sent along. CompleteLegacy is its former path.
	Complete       *betterauth.Endpoint[CompleteInput, betterauth.None]
	CompleteLegacy *betterauth.Endpoint[CompleteLegacyInput, betterauth.None]
}

// Plugin is the oauth-proxy plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config     Config
	production string // of the configuration, or ""
	platform   string // URL of this server according to the platform, or ""

	state, pack, profile *secret.Keyring
}

// New returns the plugin.
func New(c Config) *Plugin {
	c.MaxAge = cmp.Or(c.MaxAge, time.Minute)
	p := &Plugin{config: c}
	trusted := betterauth.CheckRedirects(func(r *betterauth.Request) []string {
		switch in := r.Input().(type) {
		case *CompleteInput:
			return []string{in.CallbackURL}
		case *CompleteLegacyInput:
			return []string{in.CallbackURL}
		}
		return nil
	})
	p.API.Complete = betterauth.NewEndpoint(betterauth.Spec{
		Name: "oAuthProxyCompletion", Methods: []string{http.MethodGet}, Path: "/callback/{id}/oauth-proxy",
		Use: []betterauth.Middleware{trusted},
		Doc: betterauth.Doc{OperationID: "oauthProxyCompletion", Hidden: true},
	}, func(ctx context.Context, r *betterauth.Request, in *CompleteInput) (betterauth.None, error) {
		return betterauth.None{}, p.complete(ctx, r, in.Profile, in.Provider)
	})
	p.API.CompleteLegacy = betterauth.NewEndpoint(betterauth.Spec{
		Name: "oAuthProxy", Methods: []string{http.MethodGet}, Path: "/oauth-proxy-callback",
		Use: []betterauth.Middleware{trusted},
		Doc: betterauth.Doc{OperationID: "oauthProxyCallback", Description: "OAuth Proxy Callback"},
	}, func(ctx context.Context, r *betterauth.Request, in *CompleteLegacyInput) (betterauth.None, error) {
		return betterauth.None{}, p.complete(ctx, r, in.Profile, "")
	})
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "oauth-proxy" }

// CompleteInput is what the server with the registered callback URL sends along.
type CompleteInput struct {
	Provider string `path:"id"`
	CompleteLegacyInput
}

// CompleteLegacyInput is the same without the provider, which then is in the profile.
type CompleteLegacyInput struct {
	CallbackURL string `query:"callbackURL" doc:"The URL to redirect to after the proxy"`
	Profile     string `query:"profile" check:"optional" doc:"Encrypted OAuth profile data"`
}

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	c := &p.config
	for name, raw := range map[string]string{"ProductionURL": c.ProductionURL, "CurrentURL": c.CurrentURL} {
		if raw != "" && origin(raw) == "" {
			return errors.New(name + " must be an absolute URL")
		}
	}
	p.production = cmp.Or(c.ProductionURL, os.Getenv("BETTER_AUTH_URL"))
	p.platform = platformURL(os.Getenv)

	keys := p.Auth().Keys()
	switch {
	case len(c.Secrets) > 0:
		own, err := secret.NewVersioned(c.Secrets, c.Secret)
		if err != nil {
			return err
		}
		keys = own
	case c.Secret != "":
		own, err := secret.New(c.Secret)
		if err != nil {
			return err
		}
		keys = own
	}
	p.state, p.pack, p.profile = keys.Derive(secret.PurposeOAuthProxyState), keys.Derive(secret.PurposeOAuthProxyPackage), keys.Derive(secret.PurposeOAuthProxyProfile)

	reg.Endpoints(&p.API)

	starts := betterauth.Paths("/sign-in/social", "/link-social")
	callback := betterauth.Paths("/callback/{id}")
	reg.Before(starts, p.redirectToProduction)
	reg.Before(callback, p.handOver)
	reg.After(starts, p.packState)
	reg.After(callback, p.unwrapCallback)
	return nil
}

// platformURL returns the URL hosting platforms announce. Those that only tell
// the name of a function are of no use.
func platformURL(getenv func(string) string) string {
	if host := getenv("VERCEL_URL"); host != "" {
		return "https://" + host
	}
	for _, name := range []string{"NETLIFY_URL", "RENDER_URL"} {
		if u := getenv(name); origin(u) != "" {
			return u
		}
	}
	return ""
}

func origin(raw string) string {
	u, err := netx.ParseURL(raw)
	if err != nil {
		return ""
	}
	return u.Origin()
}

// requestOrigin returns the origin the request names, which anybody can choose.
func (p *Plugin) requestOrigin(r *betterauth.Request) string {
	if r.HTTP == nil {
		return ""
	}
	base := netx.BaseURL{TrustProxyHeaders: p.Auth().Config().Advanced.TrustProxyHeaders}
	own, err := base.Resolve(r.HTTP)
	if err != nil {
		return ""
	}
	return origin(own)
}

// skip reports whether this server is the production server, or the client does
// not want the proxy.
func (p *Plugin) skip(r *betterauth.Request) bool {
	if r.HTTP != nil && r.HTTP.Header.Get("X-Skip-Oauth-Proxy") != "" {
		return true
	}
	current := cmp.Or(origin(p.config.CurrentURL), p.requestOrigin(r), origin(p.platform))
	production := origin(cmp.Or(p.production, r.BaseURL()))
	return current != "" && current == production
}

// current returns the origin that gets the profile back. It must not come from
// an untrusted header.
func (p *Plugin) current(r *betterauth.Request) string {
	if o := origin(p.config.CurrentURL); o != "" {
		return o
	}
	if o := p.requestOrigin(r); o != "" && r.TrustsURL(o) {
		return o
	}
	return cmp.Or(origin(p.platform), origin(r.BaseURL()))
}

// otherHost is set in the server data of a flow that ends on another host than it
// begins on, so that the browser cannot send the cookie of the state.
const otherHost = "oauthProxyOtherHost"

// leavesHost reports whether the flow that r starts comes back to another host.
// Only the configuration or the hosting platform can cause that. A request that
// names some other host does not.
func (p *Plugin) leavesHost(r *betterauth.Request) bool {
	from := p.requestOrigin(r)
	if from == "" || hostname(from) == hostname(p.current(r)) {
		return false
	}
	if p.config.CurrentURL != "" {
		return r.TrustsURL(from)
	}
	return origin(p.platform) != ""
}

func hostname(raw string) string {
	u, err := netx.ParseURL(raw)
	if err != nil {
		return ""
	}
	return u.Hostname
}

// redirectToProduction makes the provider send the user to the production server
// and that server send the user back here.
func (p *Plugin) redirectToProduction(_ context.Context, r *betterauth.Request) error {
	body := r.Body()
	provider, _ := body["provider"].(string)
	if provider == "" || p.skip(r) {
		return nil
	}
	target, _ := body["callbackURL"].(string)
	target = cmp.Or(target, r.BaseURL())
	basePath := strings.TrimSuffix(p.Auth().Config().BasePath, "/")
	body["callbackURL"] = p.current(r) + basePath + "/callback/" + provider + "/oauth-proxy?callbackURL=" + netx.EscapeComponent(target)
	if p.leavesHost(r) {
		r.OAuth().AddData(otherHost, true)
	}
	if p.config.ProductionURL != "" {
		r.SetBaseURL(strings.TrimRight(p.config.ProductionURL, "/") + basePath)
	}
	return nil
}

// statePackage replaces the state parameter. The production server cannot read
// the store of this one, so it carries the whole state.
type statePackage struct {
	State  string `json:"state"`
	Sealed string `json:"stateCookie"`
	Proxy  bool   `json:"isOAuthProxy"`
}

// packState puts the state of the flow into the URL of the provider.
func (p *Plugin) packState(ctx context.Context, r *betterauth.Request) error {
	if p.skip(r) {
		return nil
	}
	var target string
	switch res := r.Result().(type) {
	case betterauth.SignInSocialResult:
		target = res.URL
	case betterauth.LinkSocialResult:
		target = res.URL
	}
	st := r.OAuth().State()
	if target == "" || st == nil {
		return nil
	}
	target, err := p.withPackage(target, st)
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to prepare the OAuth state for the proxy", "error", err)
		return nil
	}
	switch res := r.Result().(type) {
	case betterauth.SignInSocialResult:
		res.URL = target
		r.SetResult(res)
	case betterauth.LinkSocialResult:
		res.URL = target
		r.SetResult(res)
	}
	return nil
}

func (p *Plugin) withPackage(target string, st *betterauth.OAuthState) (string, error) {
	u, err := netx.ParseURL(target)
	if err != nil {
		return "", err
	}
	query := netx.ParseQuery(u.Query)
	if state, _ := query.Get("state"); state != st.State {
		return "", errors.New("the URL has another state")
	}
	plain, err := st.MarshalJSON()
	if err != nil {
		return "", err
	}
	pack, err := jsonx.Marshal(statePackage{State: st.State, Sealed: p.state.Encrypt(string(plain)), Proxy: true})
	if err != nil {
		return "", err
	}
	query.Set("state", p.pack.Encrypt(string(pack)))
	return u.WithQuery(query.String()).String(), nil
}

// openPackage returns nil for a state that did not come from another server.
func (p *Plugin) openPackage(ctx context.Context, state string) (*statePackage, *betterauth.OAuthState) {
	log := p.Auth().Logger()
	plain, err := p.pack.Decrypt(state)
	if err != nil {
		log.DebugContext(ctx, "the state is not that of a proxied sign-in, or the servers have different secrets")
		return nil, nil
	}
	pack := &statePackage{}
	if err := jsonx.Unmarshal([]byte(plain), pack); err != nil || !pack.Proxy || pack.State == "" || pack.Sealed == "" {
		log.WarnContext(ctx, "the state of a proxied sign-in is not valid")
		return nil, nil
	}
	st := &betterauth.OAuthState{}
	if plain, err = p.state.Decrypt(pack.Sealed); err == nil {
		err = st.UnmarshalJSON([]byte(plain))
	}
	if err != nil {
		log.ErrorContext(ctx, "failed to open the state of a proxied sign-in", "error", err)
		return nil, nil
	}
	return pack, st
}

// FlowState returns the state of the flow whose state parameter this plugin has
// replaced, for plugins that remember it in another browser. ok is false for any
// other parameter.
func (p *Plugin) FlowState(parameter string) (state string, ok bool) {
	plain, err := p.pack.Decrypt(parameter)
	if err != nil {
		return "", false
	}
	var pack statePackage
	err = jsonx.Unmarshal([]byte(plain), &pack)
	return pack.State, err == nil && pack.Proxy && pack.State != ""
}

// sameBrowser reports whether the flow began in the browser of r.
func (p *Plugin) sameBrowser(r *betterauth.Request, st *betterauth.OAuthState, state string) bool {
	account := &p.Auth().Config().Account
	if account.StoreStateInCookie || account.DisableStateCookieCheck {
		return true // the state itself comes from the browser, or nobody wants to know
	}
	if other, _ := st.ServerData[otherHost].(bool); other {
		return true // which cannot be checked
	}
	own, ok := r.SignedCookie(r.NewCookie("state", 0).Name)
	return ok && secret.Equal(own, state)
}

// callbackParams returns the parameters of a callback, which arrive in the query
// or in a form. ok is false if one of them is not a text.
func callbackParams(r *betterauth.Request) (params map[string]string, ok bool) {
	body := r.Body()
	params = map[string]string{}
	for _, name := range []string{"state", "code", "error", "user", "iss", "device_id"} {
		v := body[name]
		switch given := r.Query[name]; len(given) {
		case 0:
		case 1:
			v = given[0]
		default:
			return nil, false
		}
		if v == nil {
			continue
		}
		text, isText := v.(string)
		if !isText {
			return nil, false
		}
		params[name] = text
	}
	return params, true
}

// handOver runs on the production server. It answers callbacks of flows that
// other servers have started.
func (p *Plugin) handOver(ctx context.Context, r *betterauth.Request) error {
	params, ok := callbackParams(r)
	if !ok || params["state"] == "" {
		return nil
	}
	pack, st := p.openPackage(ctx, params["state"])
	if pack == nil {
		return nil
	}
	fail := func(code betterauth.OAuthCode) error {
		return r.OAuth().RedirectError(st.ErrorURL, &betterauth.OAuthError{Code: code})
	}
	switch {
	case st.State != "" && !secret.Equal(st.State, pack.State):
		return fail(betterauth.OAuthStateMismatch)
	case params["error"] != "":
		return fail(betterauth.OAuthCode(params["error"]))
	case params["code"] == "":
		return fail(betterauth.OAuthNoCode)
	}
	provider, ok := p.Auth().Provider(r.Params["id"])
	if !ok {
		p.Auth().Logger().WarnContext(ctx, "OAuth provider not found", "provider", r.Params["id"])
		return fail(betterauth.OAuthProviderNotFound)
	}
	id, err := r.OAuth().Exchange(ctx, provider, st, betterauth.OAuthCallback{
		Code: params["code"], Issuer: params["iss"], DeviceID: params["device_id"], User: params["user"],
	})
	if err != nil {
		return r.OAuth().RedirectError(st.ErrorURL, err)
	}
	if id.Profile.Email == "" {
		p.Auth().Logger().ErrorContext(ctx, "the provider did not return an email", "provider", provider.ID())
		return fail(betterauth.OAuthEmailNotFound)
	}
	back, err := netx.ParseURL(st.CallbackURL)
	if err != nil {
		return err
	}
	query := netx.ParseQuery(back.Query)
	h := newHandoff(id, provider.Policy(), st)
	h.State = pack.State
	if target, _ := query.Get("callbackURL"); target != "" {
		h.CallbackURL = target
	}
	sealed, err := p.seal(h)
	if err != nil {
		return err
	}
	query.Set("profile", sealed)
	return betterauth.Redirect(back.WithQuery(query.String()).String())
}

// complete runs on the server that started the flow.
func (p *Plugin) complete(ctx context.Context, r *betterauth.Request, sealed, provider string) error {
	log := p.Auth().Logger()
	fail := func(errorURL string, code betterauth.OAuthCode) error {
		if errorURL != "" && !r.TrustsRedirect(errorURL) {
			errorURL = ""
		}
		return r.OAuth().RedirectError(errorURL, &betterauth.OAuthError{Code: code})
	}
	if sealed == "" {
		log.ErrorContext(ctx, "the callback of a proxied sign-in has no profile")
		return fail("", "missing_profile")
	}
	plain, err := p.profile.Decrypt(sealed)
	if err != nil {
		log.ErrorContext(ctx, "failed to decrypt the profile of a proxied sign-in", "error", err)
		return fail("", "invalid_profile")
	}
	h, err := parseHandoff(plain)
	if err != nil {
		log.ErrorContext(ctx, "the profile of a proxied sign-in is not valid", "error", err)
		return fail("", "invalid_payload")
	}
	if provider != "" && provider != h.Account.ProviderID {
		log.WarnContext(ctx, "the profile of a proxied sign-in belongs to another provider")
		return fail(h.ErrorURL, "provider_mismatch")
	}
	if age := time.Since(time.UnixMilli(int64(h.Timestamp))); p.config.MaxAge > 0 && age > p.config.MaxAge || age < -maxSkew {
		log.ErrorContext(ctx, "the profile of a proxied sign-in is too old", "age", age)
		return fail(h.ErrorURL, "payload_expired")
	}
	// The profile went through the browser. Its target is the one that the request
	// names, which has been checked, unless somebody has put them together.
	if !r.TrustsRedirect(h.CallbackURL) {
		log.WarnContext(ctx, "the profile of a proxied sign-in leads to an untrusted URL")
		return betterauth.ErrInvalidCallbackURL.WithStatus(http.StatusForbidden)
	}
	// The state proves that the flow began here, and it can be used once.
	st, err := r.OAuth().Load(ctx, h.State, betterauth.OAuthStateOptions{Provider: h.Account.ProviderID, DisableCookieCheck: true})
	if err != nil {
		return fail(h.ErrorURL, betterauth.OAuthStateMismatch)
	}
	if !p.sameBrowser(r, st, h.State) {
		log.WarnContext(ctx, "a proxied sign-in has come back to another browser than it began in")
		return fail(h.ErrorURL, betterauth.OAuthStateMismatch)
	}
	id := h.identity()
	if st.Link != nil {
		if err := r.OAuth().Link(ctx, st.Link, id); err != nil {
			return r.OAuth().RedirectError(st.ErrorURL, err)
		}
		return betterauth.Redirect(h.CallbackURL)
	}
	s, err := r.OAuth().SignIn(ctx, betterauth.ExternalSignIn{Identity: id, CallbackURL: h.CallbackURL, DisableSignUp: h.DisableSignUp})
	if err != nil {
		return r.OAuth().RedirectError(st.ErrorURL, err)
	}
	if err := r.StartSession(ctx, &s.SessionUser); err != nil {
		return err
	}
	if s.Created {
		return betterauth.Redirect(cmp.Or(st.NewUserURL, h.CallbackURL))
	}
	return betterauth.Redirect(h.CallbackURL)
}

// unwrapCallback spares the detour over the completion if a flow has ended on
// the server it began on.
func (p *Plugin) unwrapCallback(ctx context.Context, r *betterauth.Request) error {
	location := r.ResponseHeader().Get("Location")
	if !strings.HasPrefix(location, "http") || !strings.Contains(location, "/oauth-proxy?callbackURL") && !strings.Contains(location, "/oauth-proxy-callback?callbackURL") {
		return nil
	}
	u, err := url.Parse(location)
	if err != nil {
		return nil
	}
	if origin(location) != origin(cmp.Or(p.config.ProductionURL, r.BaseURL())) {
		// handOver answers these unless the state could not be read.
		p.Auth().Logger().DebugContext(ctx, "the callback of a proxied sign-in leads to another server")
		return nil
	}
	// The completion checks a target itself, so one that is not trusted stays there.
	if target := u.Query().Get("callbackURL"); target != "" && u.Query().Get("profile") == "" && r.TrustsRedirect(target) {
		r.ResponseHeader().Set("Location", target)
	}
	return nil
}

// handoff is what the production server sends back, in the format of the
// TypeScript server.
type handoff struct {
	User          user           `json:"userInfo"`
	Account       account        `json:"account"`
	Profile       map[string]any `json:"profile,omitzero"`
	Scopes        []string       `json:"scopes,omitzero"`
	State         string         `json:"state"`
	CallbackURL   string         `json:"callbackURL"`
	NewUserURL    string         `json:"newUserURL,omitzero"`
	ErrorURL      string         `json:"errorURL,omitzero"`
	DisableSignUp bool           `json:"disableSignUp,omitzero"`
	Timestamp     float64        `json:"timestamp"`
}

type user struct {
	ID            string  `json:"id"`
	Email         string  `json:"email"`
	Name          *string `json:"name"`
	Image         string  `json:"image,omitzero"`
	EmailVerified bool    `json:"emailVerified"`
}

type account struct {
	ProviderID            string     `json:"providerId"`
	AccountID             string     `json:"accountId"`
	AccessToken           *string    `json:"accessToken,omitzero"`
	RefreshToken          *string    `json:"refreshToken,omitzero"`
	IDToken               *string    `json:"idToken,omitzero"`
	AccessTokenExpiresAt  *time.Time `json:"accessTokenExpiresAt,omitzero"`
	RefreshTokenExpiresAt *time.Time `json:"refreshTokenExpiresAt,omitzero"`
	Scope                 *string    `json:"scope,omitzero"`
}

func newHandoff(id *betterauth.ExternalIdentity, policy oauth.Policy, st *betterauth.OAuthState) *handoff {
	p, acc := &id.Profile, &id.Account
	return &handoff{
		User: user{ID: acc.AccountID, Email: p.Email, Name: &p.Name, Image: p.Image, EmailVerified: p.EmailVerified},
		Account: account{
			acc.ProviderID, acc.AccountID, acc.AccessToken, acc.RefreshToken, acc.IDToken,
			acc.AccessTokenExpiresAt, acc.RefreshTokenExpiresAt, acc.Scope,
		},
		Profile: p.Raw, Scopes: id.Scopes, CallbackURL: st.CallbackURL, NewUserURL: st.NewUserURL, ErrorURL: st.ErrorURL,
		DisableSignUp: policy.DisableSignUp || policy.DisableImplicitSignUp && !st.RequestSignUp,
	}
}

func (p *Plugin) seal(h *handoff) (string, error) {
	h.Timestamp = float64(time.Now().UnixMilli())
	raw, err := jsonx.Marshal(h)
	if err != nil {
		return "", err
	}
	return p.profile.Encrypt(string(raw)), nil
}

func parseHandoff(plain string) (*handoff, error) {
	h := &handoff{}
	if err := jsonx.Unmarshal([]byte(plain), h); err != nil {
		return nil, err
	}
	if h.User.ID == "" || h.User.Email == "" || h.User.Name == nil || h.Account.ProviderID == "" || h.Account.AccountID == "" ||
		h.State == "" || h.CallbackURL == "" || h.Timestamp == 0 {
		return nil, errors.New("a required member is missing")
	}
	return h, nil
}

func (h *handoff) identity() *betterauth.ExternalIdentity {
	a := &h.Account
	scopes := h.Scopes
	if scopes == nil && a.Scope != nil {
		scopes = strings.Split(*a.Scope, ",")
	}
	return &betterauth.ExternalIdentity{
		Profile: oauth.Profile{
			Subject: a.AccountID, Email: h.User.Email, EmailVerified: h.User.EmailVerified, Name: *h.User.Name, Image: h.User.Image, Raw: h.Profile,
		},
		Account: betterauth.Account{
			ProviderID: a.ProviderID, AccountID: a.AccountID, AccessToken: a.AccessToken, RefreshToken: a.RefreshToken, IDToken: a.IDToken,
			AccessTokenExpiresAt: a.AccessTokenExpiresAt, RefreshTokenExpiresAt: a.RefreshTokenExpiresAt, Scope: a.Scope,
		},
		Scopes: scopes,
	}
}
