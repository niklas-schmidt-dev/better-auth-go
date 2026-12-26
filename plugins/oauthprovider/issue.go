package oauthprovider

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	_ "crypto/sha256" // for crypto.Hash
	_ "crypto/sha512"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// acr says that nothing is known about how strong the sign-in was (ISO/IEC 29115
// level 0).
const acr = "0"

const accessTokenType = "at+jwt" // RFC 9068

// Issue describes the tokens a grant results in. The caller is responsible for
// the authorization: scopes, user and resources are issued as given.
type Issue struct {
	Client *Client
	// User is nil for the client itself.
	User   *betterauth.User
	Scopes []string
	// Resources limit the access token. GrantedResources are all that the refresh
	// token may be used for, Resources by default.
	Resources        []string
	GrantedResources []string
	ReferenceID      string
	SessionID        string
	Nonce            string
	AuthTime         time.Time
	// UserInfoClaims were requested by name.
	UserInfoClaims []string
	// AccessTokenClaims and IDTokenClaims are added to these tokens. Opaque access
	// tokens lose theirs; use Extension.AccessTokenClaims for claims that
	// introspection shall return.
	AccessTokenClaims map[string]any
	IDTokenClaims     map[string]any
	// Response is added to the token response.
	Response map[string]any
	// Confirmation binds the tokens to a key that the client has proven to have.
	// Without it a DPoP proof of the request does.
	Confirmation *Confirmation

	grantType string
	code      *CodeGrant
	codeID    string
	parent    *RefreshToken // which is rotated
	// claim takes the code in the transaction that stores the tokens.
	claim func(ctx context.Context) error
}

// TokenResponse holds issued tokens (RFC 6749 §5.1).
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	ExpiresAt    int64  `json:"expires_at"`
	RefreshToken string `json:"refresh_token,omitzero"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token,omitzero"`
	// Extra holds further members.
	Extra map[string]any `json:",embed"`
}

var responseMembers = []string{"access_token", "token_type", "expires_in", "expires_at", "refresh_token", "scope", "id_token"}

// issuance is the work of issue: everything is computed before anything is
// written.
type issuance struct {
	*Issue
	p      *Plugin
	r      *betterauth.Request
	policy *policy

	now, expires, refreshExpires time.Time
	confirmation                 *Confirmation
	userInfo                     Strings
	jwt                          bool // the access token is one

	accessToken  string // as stored if it is opaque
	refreshToken string // as stored
	refreshID    string // of the row
	response     TokenResponse
}

func (p *Plugin) issue(ctx context.Context, r *betterauth.Request, in *Issue) (TokenResponse, error) {
	if in.User != nil {
		if err := p.checkUser(ctx, in.User); err != nil {
			return TokenResponse{}, err
		}
	}
	i := &issuance{Issue: in, p: p, r: r, now: seconds()}
	if err := i.resolve(ctx); err != nil {
		return TokenResponse{}, err
	}
	idClaims, err := i.extensionIDClaims(ctx)
	if err != nil {
		return TokenResponse{}, err
	}
	if p.config.ResponseFields != nil {
		fields, err := p.config.ResponseFields(ctx, ResponseInput{
			GrantType: in.grantType, Client: in.Client, User: in.User, Scopes: i.policy.scopes, Code: in.code,
		})
		if err != nil {
			return TokenResponse{}, err
		}
		i.addToResponse(fields)
	}
	i.addToResponse(in.Response)
	if i.confirmation == nil {
		b, err := p.bind(ctx, r, i.bindingRequest())
		if err != nil {
			return TokenResponse{}, err
		}
		if err := b.claim(ctx); err != nil {
			return TokenResponse{}, err
		}
		i.confirmation = b.confirmation
	}
	if err := i.createAccessToken(ctx); err != nil {
		return TokenResponse{}, err
	}
	if err := i.createRefreshToken(ctx); err != nil {
		return TokenResponse{}, err
	}
	if in.User != nil && slices.Contains(i.policy.scopes, scopeOpenID) {
		if i.response.IDToken, err = i.idToken(ctx, idClaims); err != nil {
			return TokenResponse{}, err
		}
	}
	i.response.TokenType = i.confirmation.tokenType()
	i.response.ExpiresAt, i.response.ExpiresIn = i.expires.Unix(), i.expires.Unix()-i.now.Unix()
	i.response.Scope = strings.Join(i.policy.scopes, " ")
	if err := i.store(ctx); err != nil {
		return TokenResponse{}, err
	}
	if err := i.confirm(ctx); err != nil {
		return TokenResponse{}, err
	}
	return i.response, nil
}

// resolve decides scopes and lifetimes.
func (i *issuance) resolve(ctx context.Context) error {
	l := &i.p.config.Lifetimes
	ttl := l.AccessToken
	if i.User == nil {
		ttl = l.MachineToken
	}
	for _, scope := range i.Scopes {
		if d := l.Scopes[scope]; d > 0 {
			ttl = min(ttl, d)
		}
	}
	var err error
	if i.policy, err = i.p.policy(ctx, i.r, i.Client.ClientID, i.Resources, i.Scopes); err != nil {
		return err
	}
	if i.policy.hasAccessTTL {
		ttl = min(ttl, i.policy.accessTokenTTL)
	}
	refresh := l.RefreshToken
	if i.policy.hasRefreshTTL {
		refresh = min(refresh, i.policy.refreshTokenTTL)
	}
	i.expires, i.refreshExpires = i.now.Add(ttl), i.now.Add(refresh)
	i.jwt = len(i.policy.audience) > 0 && !i.p.config.OpaqueTokens
	i.confirmation = i.Confirmation
	i.userInfo = i.UserInfoClaims
	if i.userInfo == nil && i.parent != nil {
		i.userInfo = i.parent.UserInfo
	}
	if len(i.userInfo) == 0 {
		i.userInfo = nil
	}
	// Refused before the rotation, so that the token stays usable: a session that
	// has ended cannot be the basis of a grant that would end with it.
	if i.refreshable() && i.parent != nil && i.SessionID == "" && i.parent.sessionBound(i.policy.scopes) {
		return badRequest(codeInvalidGrant, "invalid refresh token")
	}
	return nil
}

// refreshable reports whether the grant comes with a refresh token.
func (i *issuance) refreshable() bool {
	return i.User != nil && i.Client.Allows(oauth.GrantRefreshToken) &&
		(i.parent != nil && slices.Contains(i.parent.Scopes, scopeOffline) || slices.Contains(i.Scopes, scopeOffline))
}

func (i *issuance) bindingRequest() bindingRequest {
	b := bindingRequest{client: i.Client, required: i.policy.dpopRequired}
	if i.code != nil {
		b.code = text(i.code.Request.DPoPThumbprint)
	}
	if i.parent != nil {
		b.refresh = i.parent.Confirmation.thumbprint()
	}
	return b
}

func (i *issuance) claimsInput() ClaimsInput {
	return ClaimsInput{
		Client: i.Client, User: i.User, Scopes: i.policy.scopes, Resources: i.Resources, GrantType: i.grantType,
		SessionID: i.SessionID, ReferenceID: i.ReferenceID,
	}
}

func (i *issuance) extensionIDClaims(ctx context.Context) (map[string]any, error) {
	if i.User == nil || !slices.Contains(i.policy.scopes, scopeOpenID) {
		return nil, nil
	}
	claims, err := i.p.extensionClaims(ctx, func(e *Extension) (map[string]any, error) {
		if e.IDTokenClaims == nil {
			return nil, nil
		}
		return e.IDTokenClaims(ctx, i.claimsInput())
	})
	if err == nil {
		maps.Copy(claims, i.IDTokenClaims)
	}
	return claims, err
}

func (i *issuance) addToResponse(fields map[string]any) {
	for name, v := range fields {
		if slices.Contains(responseMembers, name) {
			continue
		}
		if i.response.Extra == nil {
			i.response.Extra = map[string]any{}
		}
		i.response.Extra[name] = v
	}
}

func (i *issuance) createAccessToken(ctx context.Context) error {
	if !i.jwt {
		plain, err := generated(ctx, i.p.config.GenerateAccessToken)
		if err != nil {
			return err
		}
		i.response.AccessToken = i.p.config.Prefix.AccessToken + plain
		i.accessToken, err = i.p.StoredToken(ctx, Token{KindAccessToken, plain})
		return err
	}
	claims, err := i.p.accessTokenClaims(ctx, i.claimsInput(), i.AccessTokenClaims, i.policy.claims)
	if err != nil {
		return err
	}
	claims["sub"] = i.Client.ClientID // the client acts for itself (RFC 9068 §2.2)
	if i.User != nil {
		claims["sub"] = i.User.ID
	}
	claims["iss"], claims["aud"] = i.p.configuredIssuer(i.r), audienceClaim(i.policy.audience)
	claims["client_id"], claims["azp"] = i.Client.ClientID, i.Client.ClientID
	claims["scope"] = strings.Join(i.policy.scopes, " ")
	claims["iat"], claims["exp"], claims["jti"] = i.now.Unix(), i.expires.Unix(), secret.RandomString(32)
	delete(claims, "sid")
	if i.SessionID != "" {
		claims["sid"] = i.SessionID
	}
	if i.confirmation != nil {
		claims["cnf"] = i.confirmation
	}
	i.response.AccessToken, err = i.p.jwt.Sign(ctx, claims, jwt.SignOptions{
		KeySelector: jwt.KeySelector{ID: i.policy.keyID, Algorithm: i.policy.algorithm}, Type: accessTokenType,
	})
	return err
}

func audienceClaim(list []string) any {
	switch len(list) {
	case 0:
		return nil
	case 1:
		return list[0]
	}
	return list
}

func (i *issuance) createRefreshToken(ctx context.Context) error {
	if !i.refreshable() {
		return nil
	}
	plain, err := generated(ctx, i.p.config.GenerateRefreshToken)
	if err != nil {
		return err
	}
	if i.refreshToken, err = i.p.StoredToken(ctx, Token{KindRefreshToken, plain}); err != nil {
		return err
	}
	outside := plain
	if f := i.p.config.RefreshFormat; f != nil {
		if outside, err = f.Encode(ctx, SessionToken{Token: plain, SessionID: i.refreshSession()}); err != nil {
			return err
		}
	}
	i.response.RefreshToken = i.p.config.Prefix.RefreshToken + outside
	return nil
}

// refreshSession is the session a refresh token belongs to. A rotated one stays
// with that of its parent, also when it has ended, so that deleting the session
// still ends the grant.
func (i *issuance) refreshSession() string {
	if i.parent != nil && text(i.parent.SessionID) != "" {
		return *i.parent.SessionID
	}
	return i.SessionID
}

// store writes the tokens in one transaction, together with what they replace.
func (i *issuance) store(ctx context.Context) error {
	err := i.p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		if i.claim != nil {
			if err := i.claim(ctx); err != nil {
				return err
			}
		}
		if err := i.storeRefreshToken(ctx); err != nil || i.jwt {
			return err
		}
		return i.storeAccessToken(ctx)
	})
	if err == nil || isAnswer(err) || errors.Is(err, errCodeTaken) {
		return err
	}
	if gone, ok := errors.AsType[*betterauth.Error](i.missing(ctx)); ok {
		return gone.Because(err)
	}
	return err
}

// missing explains why a database has refused the tokens: a row that they refer to may be
// gone. It returns nil if that is not the reason.
func (i *issuance) missing(ctx context.Context) error {
	if n, err := i.p.Auth().DB().Count[Client](ctx, db.Eq("clientId", i.Client.ClientID)); err != nil {
		return err
	} else if n == 0 {
		return grantEnded()
	}
	if i.User != nil {
		if user, err := i.p.user(ctx, i.User.ID); err != nil {
			return err
		} else if user == nil {
			return grantEnded()
		}
	}
	id := i.refreshSession()
	if id == "" {
		return nil
	}
	switch live, err := i.p.liveSession(ctx, id); {
	case live != "" || err != nil:
		return err
	case i.code != nil:
		return sessionGone()
	}
	// The grant may go on without it, but these tokens were made for it. Nothing is used
	// up, so the client can try again.
	return Error(http.StatusServiceUnavailable, codeUnavailable, "the session has ended while the tokens were being issued, try again")
}

// confirm looks whether the session of a code has ended while its tokens were being
// stored, and removes them if so. Whoever has ended it may also end all grants of the user,
// see forgetGrants, and has not found these. It cannot come first, since then the session
// could end in between. Databases with foreign keys have refused the tokens already.
//
// Without a refresh token there is nothing to do: access tokens end with their session.
// A client that has hung up does not stop it.
func (i *issuance) confirm(ctx context.Context) error {
	if i.code == nil || i.refreshID == "" {
		return nil
	}
	ctx = context.WithoutCancel(ctx)
	live, err := i.p.liveSession(ctx, i.SessionID)
	if live != "" {
		return nil
	}
	conn := i.p.Auth().DB()
	_, failed := conn.Delete[AccessToken](ctx, db.Eq("refreshId", i.refreshID))
	if failed == nil {
		_, failed = conn.Delete[RefreshToken](ctx, db.Eq("id", i.refreshID))
	}
	if failed != nil { // nobody gets to know them
		i.p.Auth().Logger().ErrorContext(ctx, "failed to remove the tokens of an ended session", "error", failed)
	}
	if err == nil {
		err = sessionGone()
	}
	return err
}

func sessionGone() error { return badRequest(codeInvalidRequest, "session no longer exists") }

func grantEnded() error { return badRequest(codeInvalidGrant, "grant revoked during token issuance") }

func (i *issuance) storeRefreshToken(ctx context.Context) error {
	if i.refreshToken == "" {
		return nil
	}
	if i.parent != nil {
		if err := i.rotate(ctx); err != nil {
			return err
		}
	}
	row := &RefreshToken{
		Token: i.refreshToken, ClientID: i.Client.ClientID, SessionID: ptr(i.refreshSession()), UserID: i.User.ID,
		ReferenceID: ptr(i.ReferenceID), CodeID: ptr(i.codeID), Resources: i.refreshResources(), UserInfo: i.userInfo,
		CreatedAt: i.now, ExpiresAt: i.refreshExpires, Confirmation: i.confirmation, Scopes: i.policy.scopes,
	}
	if !i.AuthTime.IsZero() {
		row.AuthTime = &i.AuthTime
	}
	err := i.p.Auth().DB().Insert(ctx, row)
	i.refreshID = row.ID
	return err
}

func (i *issuance) refreshResources() Strings {
	switch {
	case i.parent != nil && i.parent.Resources != nil:
		return i.parent.Resources
	case i.GrantedResources != nil:
		return i.GrantedResources
	}
	return i.Resources
}

// rotate retires the refresh token that was used. Of concurrent requests one
// succeeds.
func (i *issuance) rotate(ctx context.Context) error {
	set := db.Patch{"revoked": i.now, "rotatedAt": i.now}
	if interval := i.p.config.ReuseInterval; interval > 0 {
		replay, err := i.p.sealReplay(&replayRecord{
			Request:  newReplayRequest(i.policy.scopes, i.Resources, i.confirmation),
			Response: &i.response,
		})
		if err != nil {
			return err
		}
		set["rotationReplayResponse"], set["rotationReplayExpiresAt"] = replay, i.now.Add(interval)
	}
	_, err := i.p.Auth().DB().Update[RefreshToken](ctx, set, db.Eq("id", i.parent.ID), db.Eq("revoked", nil))
	if errors.Is(err, db.ErrNotFound) {
		return badRequest(codeInvalidGrant, "invalid refresh token")
	}
	return err
}

func (i *issuance) storeAccessToken(ctx context.Context) error {
	conn := i.p.Auth().DB()
	row := &AccessToken{
		Token: i.accessToken, ClientID: i.Client.ClientID, SessionID: ptr(i.SessionID), ReferenceID: ptr(i.ReferenceID),
		CodeID: ptr(i.codeID), Resources: i.Resources, UserInfo: i.userInfo, RefreshID: ptr(i.refreshID), CreatedAt: i.now,
		ExpiresAt: i.expires, Confirmation: i.confirmation, Scopes: i.policy.scopes,
	}
	if i.User != nil {
		row.UserID = &i.User.ID
	}
	if err := conn.Insert(ctx, row); err != nil {
		return err
	}
	if i.refreshID == "" || db.CanRollBack(ctx) {
		return nil
	}
	// Without transactions the grant may have been revoked in between. The
	// revocation deletes access tokens again at its end, so one of the two finds
	// this row.
	if n, err := conn.Count[RefreshToken](ctx, db.Eq("id", i.refreshID)); err != nil || n > 0 {
		return err
	}
	if _, err := conn.Delete[AccessToken](ctx, db.Eq("id", row.ID)); err != nil {
		return err
	}
	return grantEnded()
}

// idToken returns "" for a client that could not verify one.
func (i *issuance) idToken(ctx context.Context, additional map[string]any) (string, error) {
	p, claims := i.p, map[string]any{"acr": acr}
	if !i.AuthTime.IsZero() {
		claims["auth_time"] = i.AuthTime.Unix()
	}
	if p.config.IDTokenClaims != nil {
		custom, err := p.config.IDTokenClaims(ctx, i.claimsInput())
		if err != nil {
			return "", err
		}
		maps.Copy(claims, p.withoutReserved(ctx, "ID token", custom, reservedIDTokenClaims))
	}
	if p.config.OpaqueTokens && text(i.Client.Secret) == "" {
		return "", nil
	}

	signer, err := i.idTokenSigner(ctx)
	if err != nil {
		return "", err
	}
	claims["at_hash"] = tokenHash(i.response.AccessToken, signer.algorithm)
	claims["iss"], claims["aud"] = p.configuredIssuer(i.r), i.Client.ClientID
	if claims["sub"], err = p.subject(i.User.ID, i.Client); err != nil {
		return "", err
	}
	claims["iat"], claims["exp"] = i.now.Unix(), i.now.Add(p.config.Lifetimes.IDToken).Unix()
	if i.code != nil && i.code.Request.Nonce != nil {
		claims["nonce"] = *i.code.Request.Nonce
	} else if i.Nonce != "" {
		claims["nonce"] = i.Nonce
	}
	if i.SessionID != "" && (is(i.Client.EnableEndSession) || text(i.Client.BackchannelLogoutURI) != "") {
		claims["sid"] = i.SessionID
	}
	// Identity claims come from the UserInfo endpoint. Only the application may
	// put them into the ID token, no extension.
	for name, v := range p.withoutReserved(ctx, "ID token", additional, reservedIDTokenClaims) {
		if _, taken := claims[name]; !taken && !isStandardClaim(name) {
			claims[name] = v
		}
	}
	return signer.sign(claims)
}

type idTokenSigner struct {
	algorithm jose.Algorithm
	sign      func(claims map[string]any) (string, error)
}

func (i *issuance) idTokenSigner(ctx context.Context) (*idTokenSigner, error) {
	p := i.p
	if p.config.OpaqueTokens {
		plain, err := p.openSecret(ctx, *i.Client.Secret)
		if err != nil {
			return nil, fmt.Errorf("oauthprovider: secret of client %s: %w", i.Client.ClientID, err)
		}
		key, err := jose.NewHMACKey(jose.HS256, []byte(plain))
		if err != nil {
			return nil, err
		}
		return &idTokenSigner{jose.HS256, func(claims map[string]any) (string, error) {
			payload, err := jsonx.Marshal(claims)
			if err != nil {
				return "", err
			}
			return jose.Sign(key, jose.Header{}, rawJSON(payload))
		}}, nil
	}
	key, err := p.jwt.SigningKey(ctx, jwt.KeySelector{})
	if err != nil {
		return nil, err
	}
	s := &idTokenSigner{algorithm: p.jwt.Algorithms()[0]}
	if key != nil {
		s.algorithm = key.Algorithm()
	}
	s.sign = func(claims map[string]any) (string, error) {
		token, err := p.jwt.Sign(ctx, claims, jwt.SignOptions{Key: key})
		if err != nil || key != nil {
			return token, err
		}
		// A signer of the application decides by itself. at_hash is wrong if it
		// does not use the algorithm it has announced.
		header, err := jose.ParseHeader(token)
		if err == nil && header.Algorithm != s.algorithm {
			return "", Error(http.StatusInternalServerError, codeServerError, fmt.Sprintf(
				"ID token signed with %q but at_hash was computed for %q. Ensure the signer uses the configured algorithm.", header.Algorithm, s.algorithm))
		}
		return token, err
	}
	return s, nil
}

// tokenHash is the at_hash claim: the left half of the hash that belongs to the
// signature algorithm (OpenID Connect Core §3.1.3.6).
func tokenHash(token string, alg jose.Algorithm) string {
	h := crypto.SHA256
	switch {
	case alg == jose.EdDSA || strings.HasSuffix(string(alg), "512"):
		h = crypto.SHA512
	case strings.HasSuffix(string(alg), "384"):
		h = crypto.SHA384
	}
	d := h.New()
	d.Write([]byte(token))
	sum := d.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}
