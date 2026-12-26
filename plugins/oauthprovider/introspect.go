package oauthprovider

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// Introspection says what is known about a token (RFC 7662). An inactive one has
// only the member "active".
type Introspection map[string]any

var inactive = Introspection{"active": false}

// Active reports whether the token is valid.
func (i Introspection) Active() bool { b, _ := i["active"].(bool); return b }

// Text returns a member that is a string, such as "sub" or "client_id".
func (i Introspection) Text(name string) string { s, _ := i[name].(string); return s }

// Scopes returns the scopes of the token.
func (i Introspection) Scopes() []string {
	s, ok := i["scope"].(string)
	if !ok {
		return nil
	}
	return splitScopes(s)
}

// TokenActionInput names the token that a client asks about or revokes.
type TokenActionInput struct {
	ClientCredentials
	Token string `json:"token" doc:"The token (access or refresh token)"`
	// Hint is "access_token" or "refresh_token". Everything else is ignored.
	Hint *string `json:"token_type_hint" doc:"Hint about the token type. Recognized values: access_token, refresh_token."`
}

// tokenClient authenticates a client that asks about a token or revokes it, and
// returns the bare token.
func (p *Plugin) tokenClient(ctx context.Context, r *betterauth.Request, in *TokenActionInput, path string, public bool) (*Client, string, error) {
	c, err := p.credentials(ctx, r, in.ClientCredentials, endpointURL(r, path))
	if err != nil {
		return nil, "", err
	}
	if c.clientID == "" || !public && c.secret == "" && !c.proven {
		return nil, "", challenged(Error(http.StatusUnauthorized, codeInvalidClient, "missing required credentials"), basicChallenge)
	}
	token := bareToken(in.Token)
	if token == "" {
		return nil, "", badRequest(codeInvalidRequest, "missing a required token for introspection")
	}
	client, err := p.authenticate(ctx, c, "")
	return client, token, err
}

// bareToken removes the scheme of an Authorization header, which some clients
// send along.
func bareToken(s string) string {
	for _, scheme := range []string{oauth.SchemeBearer, oauth.SchemeDPoP} {
		if len(s) > len(scheme) && strings.EqualFold(s[:len(scheme)], scheme) && (s[len(scheme)] == ' ' || s[len(scheme)] == '\t') {
			return strings.TrimSpace(s[len(scheme):])
		}
	}
	return s
}

func (in *TokenActionInput) hinted(kind TokenKind) bool { return text(in.Hint) == string(kind) }

func (p *Plugin) introspect(ctx context.Context, r *betterauth.Request, in *TokenActionInput) (Introspection, error) {
	client, token, err := p.tokenClient(ctx, r, in, pathIntrospect, false)
	if err != nil {
		return nil, err
	}
	info, err := p.introspectToken(ctx, r, in, client, token)
	if isAnswer(err) || err == nil && !info.Active() {
		return maps.Clone(inactive), nil // which a hook may change
	}
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "OAuth introspection failed", "error", err)
		return nil, bare(http.StatusInternalServerError)
	}
	return info, nil
}

// introspectToken returns nil for an unknown token.
func (p *Plugin) introspectToken(ctx context.Context, r *betterauth.Request, in *TokenActionInput, client *Client, token string) (Introspection, error) {
	if !in.hinted(KindRefreshToken) {
		found, err := p.accessToken(ctx, r, token, client.ClientID)
		if err != nil {
			return nil, err
		}
		if found != nil {
			return p.withSubject(ctx, found.claims, client)
		}
		if in.hinted(KindAccessToken) {
			return nil, nil
		}
	}
	plain, err := p.decodeRefreshToken(ctx, token)
	if isAnswer(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t, err := p.findRefreshToken(ctx, plain)
	if t == nil || err != nil {
		return nil, err
	}
	if t.ClientID != client.ClientID || t.RevokedAt != nil || t.ExpiresAt.Before(time.Now()) {
		return inactive, nil
	}
	sessionID, ended, err := p.refreshSession(ctx, t)
	if err != nil {
		return nil, err
	}
	if ended {
		return inactive, nil
	}
	info := Introspection{
		"active": true, "client_id": client.ClientID, "iss": p.configuredIssuer(r), "exp": t.ExpiresAt.Unix(), "iat": t.CreatedAt.Unix(),
		"scope": strings.Join(t.Scopes, " "), "token_type": t.Confirmation.tokenType(),
	}
	if sessionID != "" {
		info["sid"] = sessionID
	}
	if t.Confirmation != nil {
		info["cnf"] = t.Confirmation
	}
	if user, err := p.user(ctx, t.UserID); err != nil {
		return nil, err
	} else if user != nil {
		info["sub"] = user.ID
	}
	return p.withSubject(ctx, info, client)
}

// user returns nil for a user that no longer exists.
func (p *Plugin) user(ctx context.Context, id string) (*betterauth.User, error) {
	u, err := p.Auth().Users.Get(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return u, err
}

// withSubject replaces the user id by the pairwise subject of the client that
// the token was issued to. It runs at the end, since the server itself needs the
// id.
func (p *Plugin) withSubject(ctx context.Context, info Introspection, asking *Client) (Introspection, error) {
	userID, issuedTo := info.Text("sub"), info.Text("client_id")
	if !info.Active() || userID == "" || issuedTo == "" || userID == issuedTo { // a client is no user
		return info, nil
	}
	client := asking
	if issuedTo != asking.ClientID {
		var err error
		if client, err = p.Client(ctx, issuedTo); err != nil || client == nil {
			return info, err
		}
	}
	subject, err := p.subject(userID, client)
	if err != nil {
		return nil, err
	}
	info = maps.Clone(info)
	info["sub"] = subject
	return info, nil
}

// foundToken is an access token that exists. The requested claims are for the
// UserInfo endpoint only.
type foundToken struct {
	claims    Introspection
	requested []string
}

// accessToken looks up a JWT or opaque access token. It returns nil if there is
// none, and an inactive one if the asking client must not learn about it: that is
// allowed for the client it was issued to and for those that serve one of its
// resources (RFC 7662 §4). An empty id stands for the server itself.
func (p *Plugin) accessToken(ctx context.Context, r *betterauth.Request, token, askingClient string) (*foundToken, error) {
	claims, err := p.jwtAccessToken(ctx, r, token)
	switch {
	case errors.Is(err, errNotJWT):
		return p.opaqueAccessToken(ctx, r, token, askingClient)
	case err != nil:
		return nil, err
	case claims == nil:
		return &foundToken{claims: inactive}, nil
	}
	issuedTo := claims.Text("azp")
	if issuedTo == "" { // a token of the jwt plugin, not of this one
		return &foundToken{claims: inactive}, nil
	}
	client, err := p.Client(ctx, issuedTo)
	if err != nil {
		return nil, err
	}
	audience := slices.DeleteFunc(audienceOf(claims["aud"]), func(s string) bool { return s == p.userInfoURL(r) })
	if ok, err := p.mayIntrospect(ctx, client, askingClient, audience); !ok || err != nil {
		return &foundToken{claims: inactive}, err
	}
	if sid := claims.Text("sid"); sid != "" {
		if live, err := p.liveSession(ctx, sid); live == "" || err != nil {
			return &foundToken{claims: inactive}, err
		}
	}
	claims["client_id"], claims["active"], claims["token_type"] = issuedTo, true, oauth.SchemeBearer
	if oauth.ConfirmationThumbprint(claims["cnf"]) != "" {
		claims["token_type"] = oauth.SchemeDPoP
	}
	return &foundToken{claims: claims}, nil
}

func (p *Plugin) mayIntrospect(ctx context.Context, client *Client, askingClient string, resources []string) (bool, error) {
	switch {
	case client == nil || is(client.Disabled):
		return false, nil
	case askingClient == "" || askingClient == client.ClientID:
		return true, nil
	}
	return p.linkedToAny(ctx, askingClient, resources)
}

var errNotJWT = errors.New("oauthprovider: not a JWT access token of this server")

// jwtAccessToken verifies a JWT access token. It returns nil without an error for
// one that is no longer valid, and errNotJWT for anything that may be an opaque
// token.
func (p *Plugin) jwtAccessToken(ctx context.Context, r *betterauth.Request, token string) (Introspection, error) {
	if p.config.OpaqueTokens {
		return nil, errNotJWT
	}
	t, err := jose.Verify[map[string]any](ctx, token, p.jwt.PublishedKeys(), jose.Expect{Issuers: []string{p.configuredIssuer(r)}})
	switch {
	case errors.Is(err, jose.ErrExpired):
		return nil, nil
	case err != nil && isInvalidJWT(err):
		return nil, errNotJWT
	case err != nil:
		return nil, err
	}
	// All of them have to exist, or the URL of the UserInfo endpoint, which is
	// always there, would hide that the resource was deleted.
	ok, err := p.audienceExists(ctx, audienceOf(t.Claims["aud"]), p.userInfoURL(r))
	if !ok || err != nil {
		return nil, err
	}
	return t.Claims, nil
}

func (p *Plugin) findOpaqueToken(ctx context.Context, token string) (*AccessToken, error) {
	plain, ok := strings.CutPrefix(token, p.config.Prefix.AccessToken)
	if !ok {
		return nil, nil
	}
	stored, err := p.StoredToken(ctx, Token{KindAccessToken, plain})
	if err != nil {
		return nil, err
	}
	t, err := p.Auth().DB().First[AccessToken](ctx, db.Eq("token", stored))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return t, err
}

func (p *Plugin) opaqueAccessToken(ctx context.Context, r *betterauth.Request, token, askingClient string) (*foundToken, error) {
	t, err := p.findOpaqueToken(ctx, token)
	if t == nil || err != nil {
		return nil, err
	}
	dead := &foundToken{claims: inactive}
	if t.ExpiresAt.Before(time.Now()) || t.RevokedAt != nil {
		return dead, nil
	}
	client, err := p.Client(ctx, t.ClientID)
	if err != nil {
		return nil, err
	}
	if ok, err := p.mayIntrospect(ctx, client, askingClient, t.Resources); !ok || err != nil {
		return dead, err
	}
	// A session that was deleted leaves NULL here; its tokens are marked as
	// revoked, see sessionEnded.
	sessionID := text(t.SessionID)
	if sessionID != "" {
		if live, err := p.liveSession(ctx, sessionID); live == "" || err != nil {
			return dead, err
		}
	}
	userInfo := p.userInfoURL(r)
	if ok, err := p.audienceExists(ctx, t.Resources, userInfo); !ok || err != nil {
		return dead, err
	}
	resourceClaims, err := p.resourceClaims(ctx, t.Resources)
	if err != nil {
		return nil, err
	}
	in := ClaimsInput{Client: client, Scopes: t.Scopes, Resources: t.Resources, ReferenceID: text(t.ReferenceID)}
	if t.UserID != nil {
		if in.User, err = p.user(ctx, *t.UserID); err != nil {
			return nil, err
		}
	}
	custom, err := p.accessTokenClaims(ctx, in, nil, resourceClaims)
	if err != nil {
		return nil, err
	}
	claims := Introspection(custom)
	for _, name := range []string{"sid", "azp", "active", "token_type"} {
		delete(claims, name)
	}
	claims["active"], claims["iss"] = true, p.configuredIssuer(r)
	claims["client_id"], claims["azp"] = t.ClientID, t.ClientID
	claims["exp"], claims["iat"] = t.ExpiresAt.Unix(), t.CreatedAt.Unix()
	claims["scope"], claims["token_type"] = strings.Join(t.Scopes, " "), t.Confirmation.tokenType()
	if len(t.Resources) > 0 {
		audience := slices.Clone([]string(t.Resources))
		if slices.Contains(t.Scopes, scopeOpenID) && !slices.Contains(audience, userInfo) {
			audience = append(audience, userInfo)
		}
		claims["aud"] = audienceClaim(audience)
	}
	if in.User != nil {
		claims["sub"] = in.User.ID
	}
	if sessionID != "" {
		claims["sid"] = sessionID
	}
	if t.Confirmation != nil {
		claims["cnf"] = map[string]any{"jkt": t.Confirmation.Thumbprint}
		if t.Confirmation.Certificate != "" {
			claims["cnf"] = map[string]any{"x5t#S256": t.Confirmation.Certificate}
		}
	}
	return &foundToken{claims: claims, requested: t.UserInfo}, nil
}

const invalidAccessToken = "Invalid access token"

func invalidTokenError() *betterauth.Error {
	return challenged(Error(http.StatusUnauthorized, codeInvalidToken, invalidAccessToken),
		`Bearer error="invalid_token", error_description="`+invalidAccessToken+`"`)
}

// IntrospectAccessToken returns what is known about an access token of this
// server. If clientID is not empty, a token the client must not know about is
// inactive. An unknown token is an error with status 401.
func (p *Plugin) IntrospectAccessToken(ctx context.Context, r *betterauth.Request, token, clientID string) (Introspection, error) {
	found, err := p.accessToken(ctx, r, token, clientID)
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, invalidTokenError()
	}
	return maps.Clone(found.claims), nil // that of an inactive token is shared
}

// RequireAccessToken returns the claims of an access token, or an error with
// status 401 and a challenge if it is not active. "sub" is the id of the user.
//
// It checks the token, not the request: a token with a cnf claim also needs the
// check of oauth.DPoPPolicy.EnforceBinding.
func (p *Plugin) RequireAccessToken(ctx context.Context, r *betterauth.Request, token string) (Introspection, error) {
	found, err := p.requireAccessToken(ctx, r, token)
	if err != nil {
		return nil, err
	}
	return found.claims, nil
}

func (p *Plugin) requireAccessToken(ctx context.Context, r *betterauth.Request, token string) (*foundToken, error) {
	found, err := p.accessToken(ctx, r, token, "")
	if err == nil && (found == nil || !found.claims.Active()) {
		err = invalidTokenError()
	}
	return found, err
}
