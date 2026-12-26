// Package electron signs users of an Electron app in through their browser.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		TrustedOrigins: []string{"com.example.app:/"},
//		Plugins:        []betterauth.Plugin{electron.New(electron.Config{})},
//		...
//	})
//
// The app opens the sign-in page of the website with its client id, a state and
// a PKCE challenge. Once the user is signed in there, the server issues an
// authorization code, which the website passes to the app through a link. The app
// exchanges it for a session of its own at /electron/token.
package electron

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures the plugin.
type Config struct {
	// ClientID identifies the app, "electron" by default. It has to be the one
	// the client in the app uses.
	ClientID string
	// CodeExpiresIn is the lifetime of an authorization code, 5 minutes by
	// default.
	CodeExpiresIn time.Duration
	// RedirectCookieExpiresIn is how long the website can read the code from the
	// cookie "<CookiePrefix>.<ClientID>", 2 minutes by default.
	RedirectCookieExpiresIn time.Duration
	CookiePrefix            string // default "better-auth"
}

// Error codes of the plugin.
var (
	ErrInvalidClientID      = betterauth.NewError("INVALID_CLIENT_ID", "Invalid client ID")
	ErrInvalidToken         = betterauth.NewError("INVALID_TOKEN", "Invalid or expired token.")
	ErrStateMismatch        = betterauth.NewError("STATE_MISMATCH", "state mismatch")
	ErrMissingCodeChallenge = betterauth.NewError("MISSING_CODE_CHALLENGE", "missing code challenge")
	ErrInvalidCodeVerifier  = betterauth.NewError("INVALID_CODE_VERIFIER", "Invalid code verifier")
	ErrMissingState         = betterauth.NewError("MISSING_STATE", "state is required")
	ErrMissingPKCE          = betterauth.NewError("MISSING_PKCE", "pkce is required")
)

// Plugin is the Electron plugin.
type Plugin struct {
	// Token exchanges an authorization code for a session.
	Token *betterauth.Endpoint[TokenInput, *TokenResult]
	// InitOAuthProxy starts a social sign-in for the app in the browser.
	InitOAuthProxy *betterauth.Endpoint[InitOAuthProxyInput, *InitOAuthProxyResult]
	// TransferUser issues a code for the user who is signed in already.
	TransferUser *betterauth.Endpoint[TransferUserInput, *TransferUserResult]

	config Config
	auth   *betterauth.Auth
}

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin { return &Plugin{config: c} }

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "electron" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	c := &p.config
	if c.ClientID == "" {
		c.ClientID = "electron"
	}
	if c.CookiePrefix == "" {
		c.CookiePrefix = "better-auth"
	}
	if c.CodeExpiresIn == 0 {
		c.CodeExpiresIn = 5 * time.Minute
	}
	if c.RedirectCookieExpiresIn == 0 {
		c.RedirectCookieExpiresIn = 2 * time.Minute
	}
	if c.CodeExpiresIn < 0 || c.RedirectCookieExpiresIn < 0 {
		return errors.New("durations must not be negative")
	}
	p.auth = reg.Auth()

	p.Token = betterauth.NewEndpoint(betterauth.Spec{
		Name: "electronToken", Methods: []string{http.MethodPost}, Path: "/electron/token",
		Doc: betterauth.Doc{Description: "Exchange the electron token for a session"},
	}, p.token)
	p.InitOAuthProxy = betterauth.NewEndpoint(betterauth.Spec{
		Name: "electronInitOAuthProxy", Methods: []string{http.MethodGet}, Path: "/electron/init-oauth-proxy",
		Doc: betterauth.Doc{Description: "Initialize the OAuth proxy for the electron app"},
	}, p.initOAuthProxy)
	p.TransferUser = betterauth.NewEndpoint(betterauth.Spec{
		Name: "electronTransferUser", Methods: []string{http.MethodPost}, Path: "/electron/transfer-user", NeedsHeader: true,
		Use: []betterauth.Middleware{betterauth.RequireSession},
		Doc: betterauth.Doc{Description: "Transfer the user to the electron app"},
	}, p.transferUser)
	reg.Endpoints(p.Token, p.InitOAuthProxy, p.TransferUser)
	reg.Errors(ErrInvalidClientID, ErrInvalidToken, ErrStateMismatch, ErrMissingCodeChallenge, ErrInvalidCodeVerifier, ErrMissingState, ErrMissingPKCE)
	reg.After(func(r *betterauth.Request) bool { return !signsIn(r) }, p.keepRequest)
	reg.After(signsIn, p.answerRequest)
	return nil
}

// signInPaths are the routes that may end a sign-in.
var signInPaths = []string{
	"/sign-in", "/sign-up", "/callback", "/magic-link/verify", "/email-otp/verify-email", "/verify-email", "/one-tap/callback",
	"/passkey/verify-authentication", "/phone-number/verify",
}

func signsIn(r *betterauth.Request) bool {
	return slices.ContainsFunc(signInPaths, func(prefix string) bool { return strings.HasPrefix(r.Path, prefix) })
}

// request is what the app asks for. It travels in the query and, while the user
// signs in, in a signed cookie.
type request struct {
	ClientID      string `json:"client_id"`
	CodeChallenge string `json:"code_challenge"`
	State         string `json:"state"`
}

func requestFrom(query map[string]any) (q request, ok bool) {
	var valid [3]bool
	q.ClientID, valid[0] = query["client_id"].(string)
	q.CodeChallenge, valid[1] = query["code_challenge"].(string)
	q.State, valid[2] = query["state"].(string)
	return q, valid[0] && valid[1] && valid[2] && q.CodeChallenge != "" && q.State != ""
}

const requestCookie = "transfer_token"

// keepRequest renews the cookie when a session begins on a route that is not
// among signInPaths, such as a step in between.
func (p *Plugin) keepRequest(_ context.Context, r *betterauth.Request) error {
	if r.NewSession() == nil {
		return nil
	}
	c := r.NewCookie(requestCookie, p.config.CodeExpiresIn)
	value, ok := r.SignedCookie(c.Name)
	if !ok || value == "" {
		return nil
	}
	c.Value = value
	return r.SetSignedCookie(c)
}

// answerRequest issues a code when a user the app has sent signs in.
func (p *Plugin) answerRequest(ctx context.Context, r *betterauth.Request) error {
	c := r.NewCookie(requestCookie, p.config.CodeExpiresIn)
	asked, complete := requestFrom(r.Query)
	complete = complete && asked.ClientID == p.config.ClientID
	if complete && (strings.HasPrefix(r.Path, "/sign-in") || strings.HasPrefix(r.Path, "/sign-up")) {
		// The sign-in may end with another request.
		value, err := jsonx.Marshal(asked)
		if err != nil {
			return err
		}
		c.Value = string(value)
		if err := r.SetSignedCookie(c); err != nil {
			return err
		}
	}
	s := r.NewSession()
	if s == nil {
		return nil
	}
	if stored, ok := r.SignedCookie(c.Name); ok && stored != "" {
		// Other cookies are signed with the same key, so it may be anything.
		var members map[string]any
		complete = false
		if jsonx.Unmarshal([]byte(stored), &members) == nil {
			asked, complete = requestFrom(members)
		}
	}
	if err := r.SetCookie(c.Expired()); err != nil {
		return err
	}
	if !complete || asked.ClientID != p.config.ClientID {
		return nil
	}
	if current := r.Session(); current != nil {
		s = current
	}
	code, err := p.issue(ctx, r, s, asked)
	if err != nil || r.Err() != nil {
		return err // a redirect stays one; the website finds the code in the cookie
	}
	var members map[string]any
	b, err := jsonx.Marshal(r.Result())
	if err == nil {
		err = jsonx.Unmarshal(b, &members)
	}
	if err != nil {
		return nil // not an object
	}
	if members == nil {
		members = map[string]any{}
	}
	members["electron_authorization_code"] = code
	r.SetResult(members)
	return nil
}

// grant is what an authorization code stands for. It names the session that
// issued it by a hash, since hooks and exports can read stored values.
type grant struct {
	UserID        string `json:"userId"`
	SourceSession string `json:"sourceSessionTokenHash"`
	CodeChallenge string `json:"codeChallenge"`
	State         string `json:"state"`
}

func hash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func identifier(code string) string { return "electron:" + code }

// issue stores a code for the user of s and puts it into the redirect cookie.
func (p *Plugin) issue(ctx context.Context, r *betterauth.Request, s *betterauth.SessionUser, asked request) (string, error) {
	if asked.State == "" {
		return "", ErrMissingState.With(http.StatusBadRequest)
	}
	if asked.CodeChallenge == "" {
		return "", ErrMissingPKCE.With(http.StatusBadRequest)
	}
	code := secret.RandomStringFrom(32, secret.Alphanumeric)
	value, err := jsonx.Marshal(grant{s.User.ID, hash(s.Session.Token), asked.CodeChallenge, asked.State})
	if err != nil {
		return "", err
	}
	err = p.auth.Verifications.Create(ctx, &betterauth.Verification{
		Identifier: identifier(code), Value: string(value), ExpiresAt: time.Now().Add(p.config.CodeExpiresIn),
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return "", betterauth.ErrFailedToCreateVerification.With(http.StatusInternalServerError)
	}
	if err != nil {
		return "", err
	}
	token, err := jsonx.Marshal(struct {
		Identifier string `json:"identifier"`
		State      string `json:"state"`
	}{code, asked.State})
	if err != nil {
		return "", err
	}
	c := r.NewCookie("session_token", p.config.RedirectCookieExpiresIn)
	c.Name, c.Value, c.HTTPOnly = p.config.CookiePrefix+"."+p.config.ClientID, base64.URLEncoding.EncodeToString(token), false
	return code, r.SetCookie(c)
}

// TokenInput is the input of Token.
type TokenInput struct {
	Token        string `json:"token" check:"nonempty"`
	State        string `json:"state" check:"nonempty"`
	CodeVerifier string `json:"code_verifier" check:"nonempty"`
}

// TokenResult is the new session of the app.
type TokenResult struct {
	Token string                 `json:"token"`
	User  *betterauth.PublicUser `json:"user"`
}

func (p *Plugin) token(ctx context.Context, r *betterauth.Request, in *TokenInput) (*TokenResult, error) {
	// Taken before anything else, so that a code gets one attempt and concurrent
	// exchanges one session.
	v, err := p.auth.Verifications.Take(ctx, identifier(in.Token))
	if errors.Is(err, db.ErrNotFound) {
		return nil, ErrInvalidToken.With(http.StatusNotFound)
	}
	if err != nil {
		return nil, err
	}
	var g grant
	if err := jsonx.Unmarshal([]byte(v.Value), &g); err != nil {
		return nil, ErrInvalidToken.With(http.StatusInternalServerError)
	}
	switch {
	case !secret.Equal(g.State, in.State):
		return nil, ErrStateMismatch.With(http.StatusBadRequest)
	case g.CodeChallenge == "":
		return nil, ErrMissingCodeChallenge.With(http.StatusBadRequest)
	case !secret.Equal(oauth.CodeChallenge(in.CodeVerifier), g.CodeChallenge):
		return nil, ErrInvalidCodeVerifier.With(http.StatusBadRequest)
	}
	// The session in the browser may have been revoked since, for example because
	// a second factor is missing.
	sessions, err := p.auth.Sessions.ByUser(ctx, g.UserID, true)
	if err != nil {
		return nil, err
	}
	if g.SourceSession == "" || !slices.ContainsFunc(sessions, func(s betterauth.Session) bool { return secret.Equal(hash(s.Token), g.SourceSession) }) {
		return nil, ErrInvalidToken.With(http.StatusNotFound)
	}
	user, err := p.auth.Users.Get(ctx, g.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return nil, betterauth.ErrUserNotFound.With(http.StatusInternalServerError)
	}
	if err != nil {
		return nil, err
	}
	session, err := p.auth.Sessions.Create(ctx, betterauth.CreateSession{UserID: user.ID})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, betterauth.ErrFailedToCreateSession.With(http.StatusInternalServerError)
	}
	if err != nil {
		return nil, err
	}
	if err := r.StartSession(ctx, &betterauth.SessionUser{Session: *session, User: *user}); err != nil {
		return nil, err
	}
	return &TokenResult{Token: session.Token, User: p.auth.PublicUser(user)}, nil
}

// TransferUserInput is the input of TransferUser.
type TransferUserInput struct {
	ClientID      string `query:"client_id"`
	State         string `query:"state"`
	CodeChallenge string `query:"code_challenge"`
	// CallbackURL is returned to the client, which goes there.
	CallbackURL string `json:"callbackURL" check:"optional"`
}

// TransferUserResult tells the website where to go and the code for the app.
type TransferUserResult struct {
	URL      *string `json:"url"`
	Redirect bool    `json:"redirect"`
	Code     string  `json:"electron_authorization_code"`
}

func (p *Plugin) transferUser(ctx context.Context, r *betterauth.Request, in *TransferUserInput) (*TransferUserResult, error) {
	if in.ClientID != p.config.ClientID {
		return nil, ErrInvalidClientID.With(http.StatusBadRequest)
	}
	code, err := p.issue(ctx, r, r.Session(), request{in.ClientID, in.CodeChallenge, in.State})
	if err != nil {
		return nil, err
	}
	res := &TransferUserResult{Code: code}
	if in.CallbackURL != "" {
		res.URL, res.Redirect = &in.CallbackURL, true
	}
	return res, nil
}
