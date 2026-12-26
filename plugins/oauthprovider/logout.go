package oauthprovider

import (
	"context"
	"errors"
	"html"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// EndSessionInput is a request to sign the user out (OpenID Connect RP-Initiated
// Logout 1.0), in the query of a GET or the body of a POST.
type EndSessionInput struct {
	_                     struct{} `check:"optional"`
	IDTokenHint           *string  `json:"id_token_hint" query:"id_token_hint"`
	ClientID              *string  `json:"client_id" query:"client_id"`
	PostLogoutRedirectURI *string  `json:"post_logout_redirect_uri" query:"post_logout_redirect_uri" check:"redirecturi"`
	State                 *string  `json:"state" query:"state"`
}

// ConfirmEndSessionInput is the form with which a user confirms the sign-out.
type ConfirmEndSessionInput struct {
	Action string `json:"action" check:"oneof=confirm"`
}

// endSession signs the user out on request of a client. The ID token of the
// current session is proof enough. Without one the user has to confirm, since any
// website can send the browser here.
func (p *Plugin) endSession(ctx context.Context, r *betterauth.Request, in *EndSessionInput) (any, error) {
	l := &logout{p: p, r: r, hint: in.IDTokenHint, clientID: text(in.ClientID), redirectURI: text(in.PostLogoutRedirectURI), state: in.State}
	if l.redirectURI != "" && !p.allowsTransport(ctx, l.redirectURI, false) {
		return l.refuse(http.StatusBadRequest, codeInvalidRequest, netx.ErrInsecureRedirect.Error())
	}
	if err := l.loadSession(ctx); err != nil {
		return nil, err
	}
	if l.hint == nil {
		return l.withoutHint(ctx)
	}
	return l.withHint(ctx)
}

// logout is a request to end a session.
type logout struct {
	p           *Plugin
	r           *betterauth.Request
	hint        *string
	clientID    string
	redirectURI string
	state       *string
	current     *betterauth.Session // of the browser
}

func (l *logout) loadSession(ctx context.Context) error {
	token, ok := l.r.SignedCookie(l.r.NewCookie("session_token", 0).Name)
	if !ok || token == "" {
		return nil
	}
	s, err := l.p.Auth().Sessions.Get(ctx, token)
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		return l.failure(ctx, "Unable to read the current session", err)
	}
	l.current = &s.Session
	return nil
}

func (l *logout) failure(ctx context.Context, description string, err error) error {
	l.p.Auth().Logger().ErrorContext(ctx, "OAuth logout failed", "error", err)
	return Error(http.StatusInternalServerError, codeServerError, description)
}

func (l *logout) navigation() bool { return isNavigation(l.r.Header) }

// refuse answers with a page or an error, depending on who asks.
func (l *logout) refuse(status int, code, description string) (any, error) {
	if l.navigation() {
		return logoutPage(status, "Logout error", page{
			main: `<h1>Logout error</h1><p data-oidc-logout-state="error">` + escape(description) + `</p>`, policy: strictPolicy,
		}), nil
	}
	return nil, Error(status, code, description)
}

// client returns the client if it may end sessions. Otherwise the result is the
// answer.
func (l *logout) client(ctx context.Context, id string) (c *Client, answer any, err error) {
	if c, err = l.p.Client(ctx, id); err != nil {
		return nil, nil, l.failure(ctx, "Unable to resolve the logout client", err)
	}
	refuse := func(status int, description string) (*Client, any, error) {
		answer, err := l.refuse(status, codeInvalidClient, description)
		return nil, answer, err
	}
	switch {
	case c == nil:
		return nil, nil, nil
	case is(c.Disabled):
		return refuse(http.StatusBadRequest, "The logout client is disabled")
	case !is(c.EnableEndSession):
		return refuse(http.StatusUnauthorized, "The client is not allowed to initiate logout")
	}
	return c, nil, nil
}

func (l *logout) unknownClient() (any, error) {
	return l.refuse(http.StatusBadRequest, codeInvalidClient, "The logout client does not exist")
}

func (l *logout) withoutHint(ctx context.Context) (any, error) {
	if l.clientID == "" {
		return l.askUser(confirmation{})
	}
	c, answer, err := l.client(ctx, l.clientID)
	switch {
	case answer != nil || err != nil:
		return answer, err
	case c == nil:
		return l.unknownClient()
	}
	return l.askUser(l.confirmation(c))
}

func (l *logout) withHint(ctx context.Context) (any, error) {
	id := l.clientID
	if id == "" {
		id = hintedClient(*l.hint)
	}
	var c *Client
	if id != "" {
		var answer any
		var err error
		if c, answer, err = l.client(ctx, id); answer != nil || err != nil {
			return answer, err
		}
	}
	if c == nil {
		if l.current != nil && l.navigation() {
			return l.askUser(confirmation{})
		}
		return l.unknownClient()
	}
	sessionID := l.verifyHint(ctx, c)
	if sessionID == "" {
		if l.current == nil || !l.navigation() {
			return l.refuse(http.StatusUnauthorized, codeInvalidToken, "The id_token_hint is invalid")
		}
		if l.clientID == "" {
			return l.askUser(confirmation{})
		}
		return l.askUser(l.confirmation(c))
	}
	if l.current != nil && l.current.ID != sessionID {
		return l.askUser(l.confirmation(c))
	}
	session := l.current
	if session == nil {
		var err error
		session, err = l.p.Auth().DB().First[betterauth.Session](ctx, db.Eq("id", sessionID))
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			return nil, l.failure(ctx, "Unable to read the hinted session", err)
		}
	}
	if err := l.end(ctx, session, l.current != nil); err != nil {
		return nil, err
	}
	uri, ok := registeredLogoutURI(c, l.redirectURI, l.state)
	return l.done(uri, ok, false)
}

// hintedClient reads the client id from an ID token that is not verified yet. It
// returns one at most, so that a forged token cannot cause many lookups.
func hintedClient(hint string) string {
	t, err := jose.DecodeUnverified[map[string]any](hint)
	if err != nil {
		return ""
	}
	if id, ok := t.Claims["aud"].(string); ok && id != "" {
		return id
	}
	if id, ok := t.Claims["azp"].(string); ok && id != "" {
		return id
	}
	if list := audienceOf(t.Claims["aud"]); len(list) == 1 {
		return list[0]
	}
	return ""
}

// verifyHint returns the session an ID token of the client belongs to, or "". The
// token may have expired.
func (l *logout) verifyHint(ctx context.Context, c *Client) string {
	var keys jose.KeySource
	if l.p.config.OpaqueTokens {
		if text(c.Secret) == "" {
			return ""
		}
		plain, err := l.p.openSecret(ctx, *c.Secret)
		if err != nil {
			return ""
		}
		key, err := jose.NewHMACKey(jose.HS256, []byte(plain))
		if err != nil {
			return ""
		}
		keys = key
	} else {
		keys = l.p.jwt.PublishedKeys()
	}
	t, err := jose.Verify[map[string]any](ctx, *l.hint, keys, jose.Expect{
		Issuers: l.p.acceptedIssuers(l.r), Audiences: []string{c.ClientID}, AllowExpired: true,
	})
	if err != nil {
		return ""
	}
	sessionID, _ := t.Claims["sid"].(string)
	if subject, _ := t.Claims["sub"].(string); subject == "" {
		return ""
	}
	return sessionID
}

// end deletes the session, which revokes its tokens and tells the clients that
// want to know, see sessionEnded.
func (l *logout) end(ctx context.Context, s *betterauth.Session, isCurrent bool) error {
	if s != nil {
		if err := l.p.Auth().Sessions.Delete(ctx, s.Token); err != nil {
			return l.failure(ctx, "Unable to complete logout", err)
		}
	}
	if isCurrent {
		if err := l.r.EndSession(); err != nil {
			return err
		}
	}
	return l.r.ExpireCookie(l.cookie())
}

// done sends the user back to the client, or shows that the logout worked. A
// redirect URI that is not registered does not prevent the logout.
func (l *logout) done(uri string, ok, nothingToDo bool) (any, error) {
	message := "Logged out."
	if !ok {
		message += " The requested post-logout redirect was not registered."
	}
	frames, _ := l.r.Value(frontchannelKey{}).([]string)
	switch {
	case len(frames) > 0 && l.navigation():
		return frontchannelPage(frames, uri, message), nil
	case uri != "":
		res, err := redirectTo(l.r, uri)
		if err != nil {
			return nil, err
		}
		return res, nil
	case l.navigation():
		return logoutPage(http.StatusOK, "Logged out", page{
			main: `<p data-oidc-logout-state="logged-out">` + escape(message) + `</p>`, policy: strictPolicy,
		}), nil
	case nothingToDo:
		return l.noSession()
	}
	return nil, nil
}

func (l *logout) noSession() (any, error) {
	return l.refuse(http.StatusBadRequest, codeInvalidRequest, "No active session is available for logout")
}

// registeredLogoutURI adds the state to a redirect URI. It reports false for one
// that is not registered for the client.
func registeredLogoutURI(c *Client, uri string, state *string) (string, bool) {
	if uri == "" {
		return "", true
	}
	if !slices.Contains(c.PostLogoutRedirectURIs, uri) {
		return "", false
	}
	if text(state) == "" {
		return uri, true
	}
	u, err := netx.ParseURL(uri)
	if err != nil {
		return "", false
	}
	q := netx.ParseQuery(u.Query)
	q.Set("state", *state)
	return u.WithQuery(q.String()).String(), true
}

const confirmationTTL = 5 * time.Minute

// confirmation is kept in a signed cookie while the user is asked, so that the
// form itself says nothing an attacker could change.
type confirmation struct {
	SessionID string  `json:"sessionId,omitzero"`
	ClientID  string  `json:"clientId,omitzero"`
	Redirect  string  `json:"postLogoutRedirectUri,omitzero"`
	State     *string `json:"state,omitzero"`
	Invalid   bool    `json:"redirectInvalid,omitzero"`
	ExpiresAt int64   `json:"expiresAt"` // in milliseconds
}

func (l *logout) confirmation(c *Client) confirmation {
	if l.redirectURI == "" {
		return confirmation{}
	}
	if _, ok := registeredLogoutURI(c, l.redirectURI, l.state); !ok {
		return confirmation{Invalid: true}
	}
	return confirmation{ClientID: c.ClientID, Redirect: l.redirectURI, State: l.state}
}

func (l *logout) confirmURL() string { return baseURL(l.r) + pathConfirmEndSession }

func (l *logout) cookie() cookie.Cookie {
	c := l.r.NewCookie("session_token", confirmationTTL)
	c.Name += ".oauth_logout_confirmation"
	c.Path = pathConfirmEndSession
	if u, err := netx.ParseURL(l.confirmURL()); err == nil {
		c.Path = u.Path
	}
	c.HTTPOnly, c.SameSite = true, http.SameSiteLaxMode
	return c
}

// askUser shows a page with a form. Scripts cannot ask, so they get an error.
func (l *logout) askUser(state confirmation) (any, error) {
	if !l.navigation() {
		if l.current == nil {
			return l.noSession()
		}
		return l.refuse(http.StatusBadRequest, codeInvalidRequest, "User confirmation is required to complete logout")
	}
	if l.current != nil {
		state.SessionID = l.current.ID
	}
	state.ExpiresAt = time.Now().Add(confirmationTTL).UnixMilli()
	value, err := jsonx.Marshal(state)
	if err != nil {
		return nil, err
	}
	c := l.cookie()
	c.Value = string(value)
	if err := l.r.SetSignedCookie(c); err != nil {
		return nil, err
	}
	return logoutPage(http.StatusOK, "Confirm logout", page{
		main: `<h1>Confirm logout</h1><p>Do you want to log out of this account?</p>` +
			`<form method="post" data-oidc-logout-confirmation action="` + escape(l.confirmURL()) + `">` +
			`<button type="submit" name="action" value="confirm">Confirm logout</button></form>`,
		policy: formPolicy,
	}), nil
}

// readConfirmation returns nil if the cookie is missing, forged or too old.
func (l *logout) readConfirmation() *confirmation {
	value, ok := l.r.SignedCookie(l.cookie().Name)
	if !ok {
		return nil
	}
	var c confirmation
	if err := jsonx.Unmarshal([]byte(value), &c); err != nil || c.ExpiresAt <= time.Now().UnixMilli() || c.Redirect != "" && c.ClientID == "" {
		return nil
	}
	return &c
}

// confirmEndSession receives the form.
func (p *Plugin) confirmEndSession(ctx context.Context, r *betterauth.Request, _ *ConfirmEndSessionInput) (any, error) {
	l := &logout{p: p, r: r}
	state := l.readConfirmation()
	if err := l.loadSession(ctx); err != nil {
		return nil, err
	}
	const expired = "The logout confirmation is invalid or expired"
	if state == nil {
		return l.refuse(http.StatusBadRequest, codeInvalidRequest, expired)
	}
	uri, ok, err := l.confirmedRedirect(ctx, state)
	if err != nil {
		return nil, err
	}
	if l.current == nil {
		if err := r.ExpireCookie(l.cookie()); err != nil {
			return nil, err
		}
		return l.done(uri, ok, true)
	}
	if state.SessionID != "" && state.SessionID != l.current.ID {
		return l.refuse(http.StatusBadRequest, codeInvalidRequest, expired)
	}
	if err := l.end(ctx, l.current, true); err != nil {
		return nil, err
	}
	return l.done(uri, ok, false)
}

// confirmedRedirect checks the redirect URI again, since the client may have
// changed while the user was asked.
func (l *logout) confirmedRedirect(ctx context.Context, state *confirmation) (uri string, ok bool, err error) {
	if state.Invalid {
		return "", false, nil
	}
	if state.Redirect == "" {
		return "", true, nil
	}
	if !l.p.allowsTransport(ctx, state.Redirect, false) {
		return "", false, nil
	}
	c, err := l.p.Client(ctx, state.ClientID)
	if err != nil {
		return "", false, l.failure(ctx, "Unable to resolve the logout client", err)
	}
	if c == nil || is(c.Disabled) || !is(c.EnableEndSession) {
		return "", false, nil
	}
	uri, ok = registeredLogoutURI(c, state.Redirect, state.State)
	return uri, ok, nil
}

const (
	strictPolicy = "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	// Browsers apply form-action to every redirect after the form, which would
	// block the way back to the client.
	formPolicy = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)

var apostrophes = strings.NewReplacer("&#34;", "&quot;")

func escape(s string) string { return apostrophes.Replace(html.EscapeString(s)) }

// page holds the parts of a page of the logout, as HTML.
type page struct{ head, main, end, policy string }

func logoutPage(status int, title string, p page) *betterauth.Response {
	res := betterauth.HTML(status, `<!doctype html><html><head><meta charset="utf-8"><title>`+escape(title)+`</title>`+p.head+
		`</head><body><main>`+p.main+`</main>`+p.end+`</body></html>`)
	res.Header = http.Header{
		"Cache-Control": {"no-store"}, "Content-Security-Policy": {p.policy}, "Content-Type": {"text/html; charset=utf-8"},
		"Pragma": {"no-cache"}, "X-Content-Type-Options": {"nosniff"},
		"Referrer-Policy": {"no-referrer"}, // the URL may have an ID token
	}
	return res
}
