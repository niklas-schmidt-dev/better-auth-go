package betterauth

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	oauthStateTTL = 10 * time.Minute
	// The cookie that ties a stored state to the browser lives shorter than the
	// state itself.
	oauthStateCookieTTL = 5 * time.Minute
)

// OAuthState is what the server remembers while a user is at an identity
// provider. It is encoded in the format of the TypeScript server, so a flow may
// begin on one and end on the other.
type OAuthState struct {
	// CallbackURL is where the user goes afterwards. NewUserURL replaces it for
	// users that did not exist before, and ErrorURL after a failure.
	CallbackURL string
	NewUserURL  string
	ErrorURL    string
	// RequestSignUp allows new users at providers that otherwise only let
	// existing ones in, see [oauth.Policy].
	RequestSignUp bool
	// Link is set if the flow adds an account to a signed-in user.
	Link *OAuthLink
	// Provider names the provider that the user was sent to: its id, or with a
	// prefix one that has a callback endpoint of its own, such as "sso:acme". It is
	// empty for a flow that began on a TypeScript server.
	Provider string

	// State, CodeVerifier, Nonce and ExpiresAt belong to the protocol. They are
	// filled in when the state is saved.
	State        string
	CodeVerifier string
	Nonce        string
	ExpiresAt    time.Time

	// ServerData was set with [OAuthFlow.AddData] and can be trusted.
	ServerData map[string]any
	// ClientData came with the request of the browser. It must not be trusted.
	ClientData map[string]any
}

// OAuthLink names the user an external account is added to.
type OAuthLink struct {
	UserID string
	Email  string
	// SealedSession is the encrypted token of the session that asked for the
	// link, see [OAuthFlow.NewLink]. If sessions are in a store, it is required and
	// the session must still be valid when the user returns.
	SealedSession string
}

type (
	oauthStateJSON struct {
		CallbackURL   string         `json:"callbackURL"`
		CodeVerifier  string         `json:"codeVerifier"`
		ErrorURL      string         `json:"errorURL,omitzero"`
		NewUserURL    string         `json:"newUserURL,omitzero"`
		ExpiresAt     float64        `json:"expiresAt"`
		State         string         `json:"oauthState,omitzero"`
		Link          *oauthLinkJSON `json:"link,omitzero"`
		RequestSignUp bool           `json:"requestSignUp,omitzero"`
		Nonce         string         `json:"idTokenNonce,omitzero"`
		ServerData    map[string]any `json:"serverContext,omitzero"`
		ClientData    map[string]any `json:",embed"`
	}
	oauthLinkJSON struct {
		Email         string `json:"email"`
		UserID        any    `json:"userId"`
		SealedSession string `json:"encryptedSessionToken,omitzero"`
	}
)

// stateProvider is the member of the server data that holds OAuthState.Provider.
// The TypeScript server keeps members it does not know, and a client cannot set
// them.
const stateProvider = "oauthProvider"

// oauthStateMembers cannot be set through client data.
var oauthStateMembers = map[string]bool{
	"callbackURL": true, "codeVerifier": true, "errorURL": true, "newUserURL": true, "expiresAt": true,
	"oauthState": true, "link": true, "requestSignUp": true, "idTokenNonce": true, "serverContext": true,
}

// MarshalJSON implements json.Marshaler.
func (st *OAuthState) MarshalJSON() ([]byte, error) {
	v := oauthStateJSON{
		CallbackURL: st.CallbackURL, CodeVerifier: st.CodeVerifier, ErrorURL: st.ErrorURL, NewUserURL: st.NewUserURL,
		ExpiresAt: float64(st.ExpiresAt.UnixMilli()), State: st.State, RequestSignUp: st.RequestSignUp, Nonce: st.Nonce,
		ServerData: st.ServerData, ClientData: maps.Clone(st.ClientData),
	}
	if st.Provider != "" {
		v.ServerData = map[string]any{}
		maps.Copy(v.ServerData, st.ServerData)
		v.ServerData[stateProvider] = st.Provider
	}
	if l := st.Link; l != nil {
		v.Link = &oauthLinkJSON{l.Email, l.UserID, l.SealedSession}
	}
	maps.DeleteFunc(v.ClientData, func(name string, _ any) bool { return oauthStateMembers[name] })
	return jsonx.Marshal(v)
}

// UnmarshalJSON implements json.Unmarshaler.
func (st *OAuthState) UnmarshalJSON(b []byte) error {
	var v oauthStateJSON
	if err := jsonx.Unmarshal(b, &v); err != nil {
		return err
	}
	*st = OAuthState{
		CallbackURL: v.CallbackURL, NewUserURL: v.NewUserURL, ErrorURL: v.ErrorURL, RequestSignUp: v.RequestSignUp,
		State: v.State, CodeVerifier: v.CodeVerifier, Nonce: v.Nonce, ExpiresAt: time.UnixMilli(int64(v.ExpiresAt)).UTC(),
		ServerData: v.ServerData, ClientData: v.ClientData,
	}
	if provider, ok := st.ServerData[stateProvider].(string); ok {
		st.Provider = provider
		if delete(st.ServerData, stateProvider); len(st.ServerData) == 0 {
			st.ServerData = nil
		}
	}
	if v.Link != nil {
		st.Link = &OAuthLink{UserID: js.String(v.Link.UserID), Email: v.Link.Email, SealedSession: v.Link.SealedSession}
	}
	return nil
}

// OAuthFlow holds the steps of a sign-in or link at an identity provider, for
// plugins with flows of their own and for hooks around those of the core.
// [Request.OAuth] returns it.
//
// An endpoint that begins a flow calls Start. A callback endpoint looks like
// this:
//
//	flow := r.OAuth()
//	st, err := flow.Load(ctx, in.State, betterauth.OAuthStateOptions{Provider: provider.ID()})
//	if err != nil {
//		return nil, flow.RedirectError("", err)
//	}
//	id, err := flow.Exchange(ctx, provider, st, betterauth.OAuthCallback{Code: in.Code})
//	if err != nil {
//		return nil, flow.RedirectError(st.ErrorURL, err)
//	}
//	return nil, flow.Complete(ctx, st, betterauth.ExternalSignIn{Identity: id})
type OAuthFlow struct{ r *Request }

// OAuth returns the OAuth flow of the request.
func (r *Request) OAuth() OAuthFlow { return OAuthFlow{r} }

type (
	oauthStateKey struct{}
	oauthDataKey  struct{}
)

// State returns the state of the flow that this request starts or
// finishes, or nil. Hooks use it to see what the flow is for.
func (f OAuthFlow) State() *OAuthState {
	r := f.r
	st, _ := r.Value(oauthStateKey{}).(*OAuthState)
	return st
}

// AddData attaches data to the flow this request is going to start. It is
// available as OAuthState.ServerData when the user returns, and the browser can
// neither read nor change it. Values must survive encoding as JSON. Call it from
// a before hook of an endpoint that sends the user to a provider.
func (f OAuthFlow) AddData(name string, value any) {
	r := f.r
	data, _ := r.Value(oauthDataKey{}).(map[string]any)
	data = maps.Clone(data)
	if data == nil {
		data = map[string]any{}
	}
	data[name] = value
	r.SetValue(oauthDataKey{}, data)
}

// OAuthStateOptions say how a state is kept and checked.
type OAuthStateOptions struct {
	// Provider makes Load refuse the state of a flow with another provider, see
	// [OAuthState.Provider]. A callback that leaves it empty, because its URL does
	// not name a provider, has to look at the state itself.
	Provider string
	// Cookie replaces the key of the cookie, such as "relay_state".
	Cookie string
	// DisableCookieCheck accepts a user whose browser did not send the cookie of a
	// stored state. Without it anybody can finish the flow of somebody else, so
	// use it only if browsers cannot send the cookie and the answer of the
	// provider is protected in another way.
	DisableCookieCheck bool
}

// accepts reports whether the flow of st may end at the callback that asks.
func (o *OAuthStateOptions) accepts(st *OAuthState) bool {
	return o.Provider == "" || st.Provider == "" || o.Provider == st.Provider
}

// Save stores st until the user returns. It sets State and, if they are empty,
// CodeVerifier and ExpiresAt, and adds the data of AddData. Pass State on to the
// provider, and set st.Provider, so that no other callback accepts the state.
func (f OAuthFlow) Save(ctx context.Context, st *OAuthState, opts OAuthStateOptions) error {
	r := f.r
	st.State = secret.RandomString(32)
	if st.CodeVerifier == "" {
		st.CodeVerifier = secret.RandomString(128)
	}
	if st.ExpiresAt.IsZero() {
		st.ExpiresAt = now().Add(oauthStateTTL)
	}
	if data, _ := r.Value(oauthDataKey{}).(map[string]any); len(data) > 0 {
		merged := maps.Clone(st.ServerData)
		if merged == nil {
			merged = map[string]any{}
		}
		maps.Copy(merged, data)
		st.ServerData = merged
	}
	r.SetValue(oauthStateKey{}, st)
	if err := r.storeOAuthState(ctx, st, opts); err != nil {
		r.auth.log.ErrorContext(ctx, "Failed to create verification", "error", err)
		return StatusError(http.StatusInternalServerError, "Unable to create verification").Because(err)
	}
	return nil
}

func (r *Request) storeOAuthState(ctx context.Context, st *OAuthState, opts OAuthStateOptions) error {
	a := r.auth
	value, err := st.MarshalJSON()
	if err != nil {
		return err
	}
	if a.config.Account.StoreStateInCookie {
		c := r.NewCookie(cmp.Or(opts.Cookie, "oauth_state"), oauthStateTTL)
		c.Value = a.keys.Derive(secret.PurposeOAuthStateCookie).Encrypt(string(value))
		return r.SetCookie(c)
	}
	v := &Verification{Identifier: oauthStateIdentifier(st.State), Value: string(value), ExpiresAt: now().Add(oauthStateTTL)}
	if err := a.Verifications.Create(ctx, v); err != nil {
		return err
	}
	c := r.NewCookie(cmp.Or(opts.Cookie, "state"), oauthStateCookieTTL)
	c.Value = st.State
	return r.SetSignedCookie(c)
}

func oauthStateIdentifier(state string) string { return "auth-state:" + state }

// Load returns the state a provider sent the user back with, and
// removes it, so that it works once. ErrorURL is the error page of the server if
// the flow has none of its own. The error is an [*OAuthError]; pass it to
// [OAuthFlow.RedirectError].
func (f OAuthFlow) Load(ctx context.Context, state string, opts OAuthStateOptions) (*OAuthState, error) {
	r := f.r
	st, err := r.takeOAuthState(ctx, state, opts)
	if err != nil {
		r.auth.log.ErrorContext(ctx, "Failed to parse state", "error", err)
		if _, ok := errors.AsType[*OAuthError](err); !ok {
			err = &OAuthError{Code: OAuthServerError, Err: err}
		}
		return nil, err
	}
	st.ErrorURL = cmp.Or(st.ErrorURL, r.errorPageURL())
	r.SetValue(oauthStateKey{}, st)
	return st, nil
}

func (r *Request) takeOAuthState(ctx context.Context, state string, opts OAuthStateOptions) (*OAuthState, error) {
	if state == "" {
		return nil, &OAuthError{Code: OAuthStateNotFound}
	}
	if r.auth.config.Account.StoreStateInCookie {
		return r.takeOAuthStateCookie(state, opts)
	}
	refuse := func(st *OAuthState, reason string) (*OAuthState, error) {
		e := &OAuthError{Code: OAuthStateMismatch, Err: errors.New(reason)}
		if st != nil {
			e.ErrorURL = st.ErrorURL
		}
		return nil, e
	}
	a, id := r.auth, oauthStateIdentifier(state)
	stored, err := a.Verifications.Get(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		return refuse(nil, "the state is unknown")
	}
	if err != nil {
		return nil, err
	}
	st := &OAuthState{}
	if err := st.UnmarshalJSON([]byte(stored.Value)); err != nil {
		return nil, fmt.Errorf("stored state: %w", err)
	}
	if st.State != "" && !secret.Equal(st.State, state) || !opts.accepts(st) {
		return refuse(st, "the state belongs to another flow")
	}
	c := r.NewCookie(cmp.Or(opts.Cookie, "state"), 0)
	if !opts.DisableCookieCheck && !a.config.Account.DisableStateCookieCheck {
		// The state stays valid, or a third party could end the flow of a user.
		if own, ok := r.SignedCookie(c.Name); !ok || !secret.Equal(own, state) {
			return refuse(st, "the flow was not started by this browser")
		}
	}
	if err := r.ExpireCookie(c); err != nil {
		return nil, err
	}
	// Of concurrent callbacks with one state a single one gets past this.
	_, err = a.Verifications.Take(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		if err := a.Verifications.Delete(ctx, id); err != nil {
			return nil, err
		}
		return refuse(st, "the state has expired or was used")
	}
	if err != nil {
		return nil, err
	}
	if st.ExpiresAt.Before(time.Now()) {
		return refuse(st, "the state has expired")
	}
	return st, nil
}

func (r *Request) takeOAuthStateCookie(state string, opts OAuthStateOptions) (*OAuthState, error) {
	a := r.auth
	c := r.NewCookie(cmp.Or(opts.Cookie, "oauth_state"), 0)
	sealed := r.Cookie(c.Name)
	if sealed == "" {
		return nil, &OAuthError{Code: OAuthStateMismatch, Err: errors.New("the state cookie is missing")}
	}
	st := &OAuthState{}
	value, err := a.keys.Derive(secret.PurposeOAuthStateCookie).Decrypt(sealed)
	if err == nil {
		err = st.UnmarshalJSON([]byte(value))
	}
	if err != nil {
		return nil, &OAuthError{Code: OAuthStateInvalid, Err: err}
	}
	if st.State == "" || !secret.Equal(st.State, state) || !opts.accepts(st) {
		return nil, &OAuthError{Code: OAuthStateMismatch, ErrorURL: st.ErrorURL, Err: errors.New("the state belongs to another flow")}
	}
	if err := r.ExpireCookie(c); err != nil {
		return nil, err
	}
	if st.ExpiresAt.Before(time.Now()) {
		return nil, &OAuthError{Code: OAuthStateMismatch, ErrorURL: st.ErrorURL, Err: errors.New("the state has expired")}
	}
	return st, nil
}

// Start saves st and returns the URL of the provider to send the user to.
// An empty CallbackURL becomes the origin of the server. Of req, set only what
// this sign-in needs, such as Scopes, LoginHint and Extra; the rest is filled in.
//
//	target, err := r.OAuth().Start(ctx, provider, &betterauth.OAuthState{CallbackURL: in.CallbackURL}, oauth.AuthorizationRequest{})
//	if err != nil {
//		return nil, err
//	}
//	return nil, betterauth.Redirect(target.String())
//
// The URLs in st must come from the application or have passed
// [Request.TrustsRedirect], as those with the usual names in a request body
// have.
//
// The provider sends the user to [OAuthFlow.RedirectURI]. For providers
// without a CallbackPath of their own that is the endpoint callbackOAuth, which
// finishes the flow.
func (f OAuthFlow) Start(ctx context.Context, p oauth.Provider, st *OAuthState, req oauth.AuthorizationRequest) (*url.URL, error) {
	r := f.r
	if st.CallbackURL == "" {
		st.CallbackURL = r.Origin()
	}
	if st.CallbackURL == "" {
		return nil, ErrCallbackURLRequired.WithStatus(http.StatusBadRequest)
	}
	st.Provider = p.ID()
	if p.Policy().RequireNonce {
		st.Nonce = secret.RandomString(32)
	}
	if err := f.Save(ctx, st, OAuthStateOptions{}); err != nil {
		return nil, err
	}
	req.State, req.CodeVerifier, req.Nonce, req.RedirectURI = st.State, st.CodeVerifier, st.Nonce, f.RedirectURI(p)
	return p.AuthorizationURL(ctx, req)
}

// RedirectURI returns the URL at which p has to send users back.
func (f OAuthFlow) RedirectURI(p oauth.Provider) string {
	r := f.r
	path := cmp.Or(p.Policy().CallbackPath, "/callback/"+p.ID())
	return r.baseURL + "/" + strings.TrimPrefix(path, "/")
}

// SetBaseURL replaces what BaseURL returns from here on. It is for plugins that
// let another server receive the users a provider sends back.
func (r *Request) SetBaseURL(url string) { r.baseURL = url }
