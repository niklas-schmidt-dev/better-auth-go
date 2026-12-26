// Package oauthpopup signs users in at a provider in a popup window, for
// applications that cannot leave their page, such as those embedded in an iframe
// of another site.
//
//	betterauth.Config{
//		Plugins: []betterauth.Plugin{oauthpopup.New(oauthpopup.Config{}), bearer.New(bearer.Config{})},
//		...
//	}
//
// signIn.popup of the JavaScript client opens the window. It ends on a page that
// hands the session token to the window that opened it. An embedded application
// has no access to the cookies and sends the token as a bearer token, which
// needs the bearer plugin.
//
// The origin of the application must be trusted by the server.
package oauthpopup

import (
	"cmp"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Error codes the client of the plugin knows.
var (
	ErrSignInFailed = betterauth.NewError("POPUP_SIGN_IN_FAILED", "Popup sign-in failed")
	ErrBlocked      = betterauth.NewError("POPUP_BLOCKED", "Sign-in popup was blocked by the browser")
	ErrClosed       = betterauth.NewError("POPUP_CLOSED", "Sign-in popup was closed before completing")
	ErrTimeout      = betterauth.NewError("POPUP_TIMEOUT", "Sign-in popup timed out")
)

const (
	markerCookie = "oauth_popup"
	markerMaxAge = 10 * time.Minute
	messageType  = "better-auth:oauth-popup"
	// elementID is also in complete.js.
	elementID = "better-auth-oauth-popup"
)

// script runs on the last page. Its hash is the only one the page allows.
//
//go:embed complete.js
var script string

var scriptHash = sync.OnceValue(func() string {
	sum := sha256.Sum256([]byte(script))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
})

// API holds the endpoints of the plugin.
type API struct {
	// Start is where the popup goes first. It sends the browser on to the
	// provider.
	Start *betterauth.Endpoint[StartInput, *betterauth.Response]
}

// Plugin is the oauth-popup plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	warnBearer sync.Once
}

// Config configures the plugin, which has no settings yet.
type Config struct{}

// New returns the plugin.
func New(Config) *Plugin {
	p := &Plugin{}
	p.API.Start = betterauth.NewEndpoint(betterauth.Spec{
		Name: "oauthPopupStart", Methods: []string{http.MethodGet}, Path: "/oauth-popup/start",
		Doc: betterauth.Doc{Hidden: true},
	}, p.start)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "oauth-popup" }

// StartInput is the input of the start of a popup.
type StartInput struct {
	Provider string `query:"provider"`
	// Origin is that of the window that has opened the popup.
	Origin string `query:"popupOrigin"`
	// Nonce comes back with the result, so that the application can tell it
	// from that of another attempt.
	Nonce string `query:"popupNonce" check:"optional"`

	CallbackURL        string `query:"callbackURL" check:"optional"`
	ErrorCallbackURL   string `query:"errorCallbackURL" check:"optional"`
	NewUserCallbackURL string `query:"newUserCallbackURL" check:"optional"`
	// Scopes are separated by commas.
	Scopes        string `query:"scopes" check:"optional"`
	RequestSignUp string `query:"requestSignUp" check:"optional"`
	// AdditionalData is a JSON object, see betterauth.OAuthState.ClientData.
	AdditionalData string `query:"additionalData" check:"optional"`
}

// message is what the opener receives, and the origin that may read it.
type message struct {
	Type         string        `json:"type"`
	TargetOrigin string        `json:"targetOrigin"`
	Nonce        string        `json:"nonce"`
	Token        string        `json:"token,omitzero"`
	RedirectTo   string        `json:"redirectTo,omitzero"`
	Error        *messageError `json:"error,omitzero"`
}

type messageError struct {
	Code        string `json:"code"`
	Description string `json:"description,omitzero"`
}

// marker is the content of the cookie that tells a flow in a popup from others.
type marker struct {
	Origin string `json:"popupOrigin"`
	Nonce  string `json:"popupNonce"`
}

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	reg.Endpoints(&p.API)
	reg.Errors(ErrSignInFailed, ErrBlocked, ErrClosed, ErrTimeout)
	reg.After(func(r *betterauth.Request) bool {
		return strings.HasPrefix(r.Path, "/callback/") || strings.HasPrefix(r.Path, "/oauth2/callback/")
	}, p.complete)
	return nil
}

func (p *Plugin) start(ctx context.Context, r *betterauth.Request, in *StartInput) (*betterauth.Response, error) {
	log := p.Auth().Logger()
	if !r.TrustsURL(in.Origin) {
		log.ErrorContext(ctx, "the origin of an OAuth popup is not trusted; add it to TrustedOrigins", "origin", in.Origin)
		return nil, betterauth.ErrInvalidOrigin.WithStatus(http.StatusForbidden)
	}
	// From here on the opener learns about failures. It would have to wait for a
	// timeout otherwise.
	fail := func(code, description string) (*betterauth.Response, error) {
		return p.page(ctx, message{TargetOrigin: in.Origin, Nonce: in.Nonce, Error: &messageError{code, description}})
	}
	for _, target := range []struct{ url, code string }{
		{in.CallbackURL, "invalid_callback_url"}, {in.ErrorCallbackURL, "invalid_error_callback_url"},
		{in.NewUserCallbackURL, "invalid_new_user_callback_url"},
	} {
		if target.url != "" && !r.TrustsRedirect(target.url) {
			log.ErrorContext(ctx, "an OAuth popup asked for a redirect to an untrusted URL", "reason", target.code)
			return fail(target.code, "Untrusted URL: "+target.url)
		}
	}
	provider, ok := p.Auth().Provider(in.Provider)
	if !ok {
		return fail("provider_not_found", "Unknown provider: "+in.Provider)
	}

	st := &betterauth.OAuthState{
		CallbackURL: cmp.Or(in.CallbackURL, r.BaseURL()), ErrorURL: in.ErrorCallbackURL, NewUserURL: in.NewUserCallbackURL,
		RequestSignUp: in.RequestSignUp == "true",
	}
	if in.AdditionalData != "" {
		data, _ := jsonx.Decode([]byte(in.AdditionalData))
		st.ClientData, _ = data.(map[string]any)
	}
	var req oauth.AuthorizationRequest
	if in.Scopes != "" {
		req.Scopes = strings.Split(in.Scopes, ",")
	}
	target, err := r.OAuth().Start(ctx, provider, st, req)
	if err == nil {
		err = p.mark(r, marker{in.Origin, in.Nonce})
	}
	if err != nil {
		log.ErrorContext(ctx, "an OAuth popup failed to start", "error", err)
		return fail("popup_sign_in_failed", "Failed to start the OAuth flow.")
	}
	return nil, betterauth.Redirect(target.String())
}

func (p *Plugin) mark(r *betterauth.Request, m marker) error {
	value, err := jsonx.Marshal(m)
	if err != nil {
		return err
	}
	c := r.NewCookie(markerCookie, markerMaxAge)
	c.Value = string(value)
	return r.SetSignedCookie(c)
}

// complete replaces the redirect at the end of a flow by the page that reports
// to the opener. The cookies of the callback stay on the response.
func (p *Plugin) complete(ctx context.Context, r *betterauth.Request) error {
	redirect := r.ResponseHeader().Get("Location")
	// A form post is only sent on to the same URL as a GET request.
	if redirect == "" || r.Method == http.MethodPost {
		return nil
	}
	c := r.NewCookie(markerCookie, 0)
	value, ok := r.SignedCookie(c.Name)
	if !ok {
		return nil // not in a popup
	}
	if err := r.ExpireCookie(c); err != nil {
		return err
	}
	var m marker
	if err := jsonx.Unmarshal([]byte(value), &m); err != nil {
		return nil
	}
	result := message{TargetOrigin: m.Origin, Nonce: m.Nonce}
	if token := p.sessionToken(r); token != "" {
		result.Token, result.RedirectTo = token, redirect
		p.checkBearer(ctx)
	} else if result.Error = redirectError(r, redirect); result.Error == nil {
		return nil // an outcome of another plugin
	}
	page, err := p.page(ctx, result)
	if err != nil {
		return err
	}
	r.SetResult(page)
	return nil
}

// sessionToken returns the signed token of the session the callback has started.
func (p *Plugin) sessionToken(r *betterauth.Request) string {
	name := r.NewCookie("session_token", 0).Name
	for _, header := range r.ResponseHeader()["Set-Cookie"] {
		for _, c := range cookie.ParseSetCookie(header) {
			if c.Name == name {
				return c.Value
			}
		}
	}
	return ""
}

func redirectError(r *betterauth.Request, target string) *messageError {
	base, err := netx.ParseURL(r.BaseURL())
	if err != nil {
		return nil
	}
	u, err := base.Resolve(target)
	if err != nil {
		return nil
	}
	query := netx.ParseQuery(u.Query)
	code, _ := query.Get("error")
	if code == "" {
		return nil
	}
	description, _ := query.Get("error_description")
	return &messageError{code, description}
}

func (p *Plugin) checkBearer(ctx context.Context) {
	if slices.ContainsFunc(p.Auth().Config().Plugins, func(o betterauth.Plugin) bool { return o.ID() == "bearer" }) {
		return
	}
	p.warnBearer.Do(func() {
		p.Auth().Logger().WarnContext(ctx, "an OAuth popup hands the session token to the application, but the bearer plugin is missing, so an application embedded in another site cannot use it")
	})
}

// escaper keeps JSON from ending the script element or a line of a script.
var escaper = strings.NewReplacer("<", `\u003c`, "\u2028", `\u2028`, "\u2029", `\u2029`)

func (p *Plugin) page(_ context.Context, m message) (*betterauth.Response, error) {
	m.Type = messageType
	data, err := jsonx.Marshal(m)
	if err != nil {
		return nil, err
	}
	html := `<!doctype html>
<html>
<head><meta charset="utf-8"><title>Completing sign-in</title></head>
<body>
<script type="application/json" id="` + elementID + `">` + escaper.Replace(string(data)) + `</script>
<script>` + script + `</script>
</body>
</html>`
	return &betterauth.Response{Status: http.StatusOK, Body: []byte(html), Header: http.Header{
		"Content-Type":            {"text/html; charset=utf-8"},
		"Content-Security-Policy": {"default-src 'none'; script-src '" + scriptHash() + "'; base-uri 'none'"},
		// The page contains the session token.
		"Cache-Control": {"no-store"},
		"Pragma":        {"no-cache"},
	}}, nil
}
