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

func (p *Plugin) introspect(ctx context.Context, r *betterauth.Request, in *TokenActionInput) (Introspection, error) {
	client, token, err := p.tokenClient(ctx, r, in, pathIntrospect, false)
	if err != nil {
		return nil, err
	}
	info, err := p.introspectToken(ctx, r, client, token, TokenKind(text(in.Hint)))
	if err != nil && !isAnswer(err) {
		p.Auth().Logger().ErrorContext(ctx, "OAuth introspection failed", "error", err)
		err = bare(http.StatusInternalServerError)
	}
	return info, err
}

func (p *Plugin) introspectToken(ctx context.Context, r *betterauth.Request, client *Client, token string, hint TokenKind) (Introspection, error) {
	t, err := p.findToken(ctx, r, token, hint)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return maps.Clone(inactive), nil
	}
	if t.refresh != nil {
		info, err := p.introspectRefreshToken(ctx, r, t.refresh, client.ClientID)
		if err != nil {
			return nil, err
		}
		return p.presentToken(ctx, info, client)
	}
	found, err := p.checkAccessToken(ctx, r, t, client.ClientID)
	if err != nil {
		return nil, err
	}
	return p.presentToken(ctx, found.claims, client)
}

// introspectRefreshToken answers only the client that the token belongs to.
func (p *Plugin) introspectRefreshToken(ctx context.Context, r *betterauth.Request, t *RefreshToken, askingClient string) (Introspection, error) {
	if t.ClientID != askingClient || t.RevokedAt != nil || t.ExpiresAt.Before(time.Now()) {
		return maps.Clone(inactive), nil
	}
	sessionID, ended, err := p.refreshSession(ctx, t)
	if err != nil {
		return nil, err
	}
	if ended {
		return maps.Clone(inactive), nil
	}
	info := Introspection{
		"active": true, "client_id": t.ClientID, "iss": p.issuer(r), "exp": t.ExpiresAt.Unix(), "iat": t.CreatedAt.Unix(),
		"scope": strings.Join(t.Scopes, " "), "token_type": t.Confirmation.tokenType(),
	}
	if sessionID != "" {
		info["sid"] = sessionID
	}
	if text(t.ReferenceID) != "" {
		info["reference_id"] = *t.ReferenceID
	}
	if t.Confirmation != nil {
		info["cnf"] = t.Confirmation
	}
	user, err := p.user(ctx, t.UserID)
	if user != nil {
		info["sub"] = user.ID
	}
	return info, err
}

// user returns nil for a user that no longer exists.
func (p *Plugin) user(ctx context.Context, id string) (*betterauth.User, error) {
	u, err := p.Auth().Users.Get(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return u, err
}

// presentToken shows persons as the client that the token was issued to knows them, and
// not as the one that asks: two clients must not learn that they have the same user. It
// comes at the end, since the server itself needs the ids.
func (p *Plugin) presentToken(ctx context.Context, info Introspection, asking *Client) (Introspection, error) {
	issuedTo := info.Text("client_id")
	if !info.Active() || info.Text("sub") == "" || issuedTo == "" {
		return info, nil
	}
	client := asking
	if asking == nil || issuedTo != asking.ClientID {
		var err error
		if client, err = p.Client(ctx, issuedTo); err != nil {
			return nil, err
		}
		if client == nil {
			return maps.Clone(inactive), nil
		}
	}
	return p.present(info, client)
}

// foundToken is an access token with what is known about it. Its claims have the ids of
// users.
type foundToken struct {
	claims Introspection
	// requested are the claims for the UserInfo endpoint. They are no claims of the
	// token.
	requested []string
	grantID   string
}

func inactiveToken() *foundToken { return &foundToken{claims: maps.Clone(inactive)} }

// accessToken looks up an access token, which is inactive if there is none.
func (p *Plugin) accessToken(ctx context.Context, r *betterauth.Request, token, askingClient string) (*foundToken, error) {
	t, err := p.findAccessToken(ctx, r, token)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return inactiveToken(), nil
	}
	return p.checkAccessToken(ctx, r, t, askingClient)
}

// checkAccessToken checks everything that verifying or finding the token has not. A
// token is also inactive if the asking client must not learn about it: that is allowed
// for the client it was issued to and for those that serve one of its resources
// (RFC 7662 §4). An empty id stands for the server itself.
func (p *Plugin) checkAccessToken(ctx context.Context, r *betterauth.Request, t *ownToken, askingClient string) (*foundToken, error) {
	if t.opaque != nil {
		return p.checkOpaqueToken(ctx, r, t.opaque, askingClient)
	}
	claims := t.jwt
	// All of them have to exist, or the URL of the UserInfo endpoint, which is
	// always there, would hide that the resource was deleted.
	userInfo := p.userInfoURL(r)
	audience := audienceOf(claims["aud"])
	if ok, err := p.audienceExists(ctx, audience, userInfo); !ok || err != nil {
		return inactiveToken(), err
	}
	issuedTo := claims.Text("azp")
	client, err := p.Client(ctx, issuedTo)
	if err != nil {
		return nil, err
	}
	resources := slices.DeleteFunc(slices.Clone(audience), func(s string) bool { return s == userInfo })
	if ok, err := p.mayIntrospect(ctx, client, askingClient, resources); !ok || err != nil {
		return inactiveToken(), err
	}
	if sid := claims.Text("sid"); sid != "" {
		if live, err := p.liveSession(ctx, sid); live == "" || err != nil {
			return inactiveToken(), err
		}
	}
	if !p.restoreUsers(claims) {
		return inactiveToken(), nil
	}
	claims["client_id"], claims["active"], claims["token_type"] = issuedTo, true, oauth.SchemeBearer
	if oauth.ConfirmationThumbprint(claims["cnf"]) != "" {
		claims["token_type"] = oauth.SchemeDPoP
	}
	found := &foundToken{claims: claims}
	if p.config.RevocableJWTs {
		found.grantID = claims.Text("grant_id")
	}
	return found, nil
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

// grant returns the id of the grant. It is stored only with a refresh token; otherwise
// it follows from the code, as when the token was issued.
func (t *AccessToken) grant() string {
	if t.GrantID == nil && text(t.CodeID) != "" {
		return codeGrantID(*t.CodeID)
	}
	return text(t.GrantID)
}

func (p *Plugin) checkOpaqueToken(ctx context.Context, r *betterauth.Request, t *AccessToken, askingClient string) (*foundToken, error) {
	if t.ExpiresAt.Before(time.Now()) || t.RevokedAt != nil {
		return inactiveToken(), nil
	}
	client, err := p.Client(ctx, t.ClientID)
	if err != nil {
		return nil, err
	}
	if ok, err := p.mayIntrospect(ctx, client, askingClient, t.Resources); !ok || err != nil {
		return inactiveToken(), err
	}
	// A session that was deleted leaves NULL here; its tokens are marked as
	// revoked, see sessionEnded.
	sessionID := text(t.SessionID)
	if sessionID != "" {
		if live, err := p.liveSession(ctx, sessionID); live == "" || err != nil {
			return inactiveToken(), err
		}
	}
	in := ClaimsInput{Client: client, Scopes: t.Scopes, Resources: t.Resources, ReferenceID: text(t.ReferenceID), GrantID: t.grant()}
	if t.UserID != nil {
		// Without a subject the token would look like one of the client itself.
		if in.User, err = p.user(ctx, *t.UserID); in.User == nil || err != nil {
			return inactiveToken(), err
		}
	}
	userInfo := p.userInfoURL(r)
	if ok, err := p.audienceExists(ctx, t.Resources, userInfo); !ok || err != nil {
		return inactiveToken(), err
	}
	resourceClaims, err := p.resourceClaims(ctx, t.Resources)
	if err != nil {
		return nil, err
	}
	custom, err := p.accessTokenClaims(ctx, in, t.Claims, resourceClaims)
	if err != nil {
		return nil, err
	}
	claims := Introspection(custom)
	for _, name := range []string{"sid", "azp", "active", "token_type"} {
		delete(claims, name)
	}
	claims["active"], claims["iss"] = true, p.issuer(r)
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
	if in.ReferenceID != "" {
		claims["reference_id"] = in.ReferenceID
	}
	if t.Actor != nil {
		claims["act"] = asObject(t.Actor)
	}
	if t.Confirmation != nil {
		claims["cnf"] = asObject(t.Confirmation)
	}
	return &foundToken{claims: claims, requested: t.UserInfo, grantID: in.GrantID}, nil
}

const invalidAccessToken = "Invalid access token"

func invalidTokenError() *betterauth.Error {
	return challenged(Error(http.StatusUnauthorized, codeInvalidToken, invalidAccessToken),
		`Bearer error="invalid_token", error_description="`+invalidAccessToken+`"`)
}

// IntrospectAccessToken returns what is known about an access token of this
// server. If clientID is not empty, a token the client must not know about is
// inactive, as an unknown one is. "sub" is the id of the user, also where the client
// knows the user by another one.
func (p *Plugin) IntrospectAccessToken(ctx context.Context, r *betterauth.Request, token, clientID string) (Introspection, error) {
	found, err := p.accessToken(ctx, r, token, clientID)
	if err != nil {
		return nil, err
	}
	return found.claims, nil
}

// RequireAccessToken returns the claims of an access token, or an error with
// status 401 and a challenge if it is not active. "sub" is the id of the user.
//
// It checks the token, not the request, and therefore refuses one that is bound to a
// key. [Plugin.VerifyRequest] accepts those.
func (p *Plugin) RequireAccessToken(ctx context.Context, r *betterauth.Request, token string) (Introspection, error) {
	found, err := p.accessToken(ctx, r, token, "")
	switch {
	case err != nil:
		return nil, err
	case !found.claims.Active():
		return nil, invalidTokenError()
	case oauth.ConfirmationThumbprint(found.claims["cnf"]) != "":
		return nil, p.refused(r, &oauth.TokenError{
			Status: http.StatusUnauthorized, Code: oauth.CodeInvalidToken, Description: "DPoP-bound access token requires verification of the whole request",
		}, oauth.SchemeBearer, nil)
	}
	return found.claims, nil
}

// Introspect returns what is known about an access token, for the Introspect of
// oauth.AccessTokenConfig: an API in this process then sees at once that a token was
// revoked, and accepts opaque ones. The server needs Config.BaseURL if ctx belongs to no
// request to it.
//
// The subjects are those the token has, or for an opaque one those that its client
// knows. Use [Plugin.IntrospectAccessToken] for the ids of users.
func (p *Plugin) Introspect(ctx context.Context, token string) (map[string]any, error) {
	r, _ := betterauth.RequestFrom(ctx)
	t, err := p.findAccessToken(ctx, r, token)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return maps.Clone(inactive), nil
	}
	carried := maps.Clone(t.jwt)
	found, err := p.checkAccessToken(ctx, r, t, "")
	if err != nil {
		return nil, err
	}
	if !found.claims.Active() {
		return maps.Clone(inactive), nil
	}
	if carried == nil {
		claims, err := p.presentToken(ctx, found.claims, nil)
		return asObject(claims), err // with the types of decoded JSON, like those of a JWT
	}
	for _, name := range subjectClaims {
		delete(found.claims, name)
		if v, ok := carried[name]; ok {
			found.claims[name] = v
		}
	}
	return found.claims, nil
}
