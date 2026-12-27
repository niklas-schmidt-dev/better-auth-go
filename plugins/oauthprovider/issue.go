package oauthprovider

import (
	"cmp"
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
	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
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
	// AccessTokenClaims and IDTokenClaims are added to these tokens. Those of an opaque
	// access token are stored and returned at introspection.
	AccessTokenClaims map[string]any
	IDTokenClaims     map[string]any
	// Response is added to the token response.
	Response map[string]any
	// Confirmation binds the tokens to a key that the client has proven to have.
	// Without it a DPoP proof of the request does.
	Confirmation *Confirmation
	// AuthContext is that of the approval. The zero value means that nothing is known.
	AuthContext AuthContext
	// Actor is who acts for the user. Tokens with an actor or with details come
	// without a refresh token, since the next ones would have neither. The access token
	// gets only the details without Locations and those for one of its Resources.
	Actor   *Actor
	Details []Detail
	// NotAfter ends the access token earlier than the configuration says, for a
	// grant that is derived from another token.
	NotAfter time.Time
	// DisableIDToken issues neither an ID token nor a refresh token, for a grant that
	// is no sign-in.
	DisableIDToken bool
	// Request is what the user has approved, for BeforeIssue.
	Request any
	// Consume uses up what the client has presented, such as a device code. It is
	// called once BeforeIssue has agreed, and an error stops everything. Without it
	// the caller has to do that before.
	Consume func(ctx context.Context) error
	// Recheck looks whether what the user has approved is still so, such as a consent.
	// The caller has checked that before. It is called again when the tokens are stored,
	// for a revocation at the same time that did not find them yet: an error removes
	// them and is the answer.
	Recheck func(ctx context.Context) error

	grantType string
	code      *CodeGrant
	codeID    string
	parent    *RefreshToken // which is rotated
	policy    *policy       // of Resources and Scopes, if the caller has needed it
	// started is when the code was used up, now by default.
	started time.Time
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

var (
	responseMembers = []string{"access_token", "token_type", "expires_in", "expires_at", "refresh_token", "scope", "id_token"}
	// Extensions cannot set those of the grants either.
	reservedMembers = append(slices.Clip(responseMembers), "issued_token_type", claimDetails)
)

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
	details                      []Detail // for this access token
	grantID                      string
	jwt                          bool // the access token is one
	refreshable                  bool // the grant comes with a refresh token

	idClaims     map[string]any // of extensions and the grant
	accessToken  string         // as stored if it is opaque
	refreshToken string         // as stored
	accessID     string         // of the rows
	refreshID    string
	response     TokenResponse
}

// errRunningTx is about a call from Go. See the order of writes in grants.go.
var errRunningTx = errors.New("oauthprovider: tokens cannot be issued or revoked inside a transaction")

// issue checks what is left to check, uses up the credential, and stores the tokens.
// The order can be observed by callbacks and clients.
func (p *Plugin) issue(ctx context.Context, r *betterauth.Request, in *Issue) (TokenResponse, error) {
	if db.InTransaction(ctx) {
		return TokenResponse{}, errRunningTx
	}
	i := &issuance{Issue: in, p: p, r: r, now: seconds()}
	if i.started.IsZero() {
		i.started = time.Now()
	}
	for _, step := range []func(ctx context.Context) error{
		i.check, i.resolve, i.bind, i.beforeIssue, i.consume,
		i.extendIDToken, i.addFields, i.createAccessToken, i.createRefreshToken, i.createIDToken,
		i.store, i.confirm,
	} {
		if err := step(ctx); err != nil {
			return TokenResponse{}, err
		}
	}
	return i.response, nil
}

func serverError(description string) error {
	return Error(http.StatusInternalServerError, codeServerError, description)
}

// check refuses what a grant of an extension must not ask for.
func (i *issuance) check(ctx context.Context) error {
	if err := i.Confirmation.check("Issue"); err != nil {
		return err
	}
	if i.DisableIDToken && i.IDTokenClaims != nil {
		return serverError("Issue.IDTokenClaims needs an ID token, which Issue.DisableIDToken turns off")
	}
	if i.User != nil {
		return i.p.checkUser(ctx, i.User)
	}
	return nil
}

const defaultLifetime = time.Hour

// lifetime returns how long the access token lives before scopes and resources have
// their say.
func (i *issuance) lifetime(ctx context.Context) (time.Duration, error) {
	l := &i.p.config.Lifetimes
	switch {
	case i.User == nil:
		return l.MachineToken, nil
	case l.ForGrant == nil:
		return l.AccessToken, nil
	}
	user := *i.User
	ttl, err := l.ForGrant(ctx, LifetimeInput{GrantType: i.grantType, Client: i.Client.clone(), User: &user, Scopes: slices.Clone(i.Scopes)})
	if err != nil {
		return 0, err
	}
	switch ttl = ttl.Truncate(time.Second); {
	case ttl <= 0:
		i.p.Auth().Logger().WarnContext(ctx, "Lifetimes.ForGrant has returned no usable lifetime, so the default applies")
		return min(defaultLifetime, l.MaxAccessToken), nil
	case ttl > l.MaxAccessToken:
		i.p.Auth().Logger().WarnContext(ctx, "Lifetimes.ForGrant has returned more than Lifetimes.MaxAccessToken, which applies", "lifetime", ttl, "maximum", l.MaxAccessToken)
		return l.MaxAccessToken, nil
	}
	return ttl, nil
}

// resolve decides scopes and lifetimes.
func (i *issuance) resolve(ctx context.Context) error {
	l := &i.p.config.Lifetimes
	ttl, err := i.lifetime(ctx)
	if err != nil {
		return err
	}
	expires := i.now.Add(ttl)
	if !i.NotAfter.IsZero() && i.NotAfter.Before(expires) {
		expires = i.NotAfter.Truncate(time.Second)
	}
	if !expires.After(i.now) {
		return badRequest(codeInvalidRequest, "the token this grant derives from has expired")
	}
	shorten := func(ttl time.Duration) {
		if at := i.now.Add(ttl); at.Before(expires) {
			expires = at
		}
	}
	for _, scope := range i.Scopes {
		if d := l.Scopes[scope]; d > 0 {
			shorten(d)
		}
	}
	if i.policy = i.Issue.policy; i.policy == nil {
		if i.policy, err = i.p.policy(ctx, i.r, i.Client.ClientID, i.Resources, i.Scopes); err != nil {
			return err
		}
	}
	if i.policy.hasAccessTTL {
		shorten(i.policy.accessTokenTTL)
	}
	refresh := l.RefreshToken
	if i.policy.hasRefreshTTL {
		refresh = min(refresh, i.policy.refreshTokenTTL)
	}
	i.expires, i.refreshExpires = expires, i.now.Add(refresh)
	i.jwt = len(i.policy.audience) > 0 && i.policy.format == FormatJWT
	i.userInfo = i.UserInfoClaims
	if i.userInfo == nil && i.parent != nil {
		i.userInfo = i.parent.UserInfo
	}
	if len(i.userInfo) == 0 {
		i.userInfo = nil
	}
	for _, d := range i.Details {
		// Another resource shall not learn about it (RFC 9396 §9.1).
		if d.Locations == nil || slices.ContainsFunc(d.Locations, func(l string) bool { return slices.Contains(i.Resources, l) }) {
			i.details = append(i.details, d)
		}
	}
	i.refreshable = i.User != nil && i.Actor == nil && !i.DisableIDToken && len(i.Details) == 0 && i.Client.Allows(oauth.GrantRefreshToken) &&
		(i.parent != nil && slices.Contains(i.parent.Scopes, scopeOffline) || slices.Contains(i.Scopes, scopeOffline))
	// Refused before the rotation, so that the token stays usable: a session that
	// has ended cannot be the basis of a grant that would end with it.
	if i.refreshable && i.parent != nil && i.SessionID == "" && i.parent.sessionBound(i.policy.scopes) {
		return badRequest(codeInvalidGrant, "invalid refresh token")
	}
	switch {
	case i.parent != nil && text(i.parent.GrantID) != "":
		i.grantID = *i.parent.GrantID
	case i.codeID != "":
		i.grantID = codeGrantID(i.codeID)
	case i.refreshable:
		i.grantID = secret.RandomString(32)
	}
	return nil
}

// bind decides which key the tokens are bound to.
func (i *issuance) bind(ctx context.Context) (err error) {
	b := bindingRequest{client: i.Client, required: i.policy.dpopRequired, refresh: i.parent.thumbprint()}
	if i.code != nil {
		b.code = text(i.code.Request.DPoPThumbprint)
	}
	if i.Confirmation != nil {
		i.confirmation = i.Confirmation
		return b.accepts(i.Confirmation)
	}
	i.confirmation, err = i.p.bindToProof(ctx, i.r, b)
	return err
}

// input describes the tokens to a callback. Each gets a copy of its own, so that none
// can change what is issued.
func (i *issuance) input() Issuance {
	in := Issuance{
		GrantType: i.grantType, Client: i.Client.clone(), Scopes: slices.Clone(i.policy.scopes), Resources: slices.Clone(i.Resources),
		ReferenceID: i.ReferenceID, SessionID: i.SessionID, GrantID: i.grantID, AuthTime: i.AuthTime,
		AuthContext: AuthContext{ACR: i.AuthContext.ACR, AMR: slices.Clone(i.AuthContext.AMR)},
		Actor:       i.Actor.clone(), Request: i.Request,
	}
	if i.User != nil {
		user := *i.User
		in.User = &user
	}
	if i.confirmation != nil {
		c := *i.confirmation
		in.Confirmation = &c
	}
	if i.code != nil {
		code := *i.code
		in.Code = &code
	}
	for _, d := range i.details {
		in.Details = append(in.Details, d.clone())
	}
	return in
}

func (i *issuance) beforeIssue(ctx context.Context) error {
	for _, e := range i.p.extensions {
		if e.BeforeIssue != nil {
			if err := e.BeforeIssue(ctx, i.input()); err != nil {
				return err
			}
		}
	}
	if i.p.config.BeforeIssue != nil {
		return i.p.config.BeforeIssue(ctx, i.input())
	}
	return nil
}

func (i *issuance) consume(ctx context.Context) error {
	if i.Consume == nil {
		return nil
	}
	return i.Consume(ctx)
}

func (i *issuance) claimsInput() ClaimsInput {
	return ClaimsInput{
		Client: i.Client, User: i.User, Scopes: slices.Clone(i.policy.scopes), Resources: slices.Clone(i.Resources), GrantType: i.grantType,
		SessionID: i.SessionID, ReferenceID: i.ReferenceID, GrantID: i.grantID,
	}
}

// hasIDToken reports whether the client gets an ID token, if it can verify one.
func (i *issuance) hasIDToken() bool {
	return i.User != nil && !i.DisableIDToken && slices.Contains(i.policy.scopes, scopeOpenID)
}

func (i *issuance) extendIDToken(ctx context.Context) (err error) {
	if !i.hasIDToken() {
		return nil
	}
	i.idClaims, err = i.p.extensionClaims(ctx, func(e *Extension) (map[string]any, error) {
		if e.IDTokenClaims == nil {
			return nil, nil
		}
		return e.IDTokenClaims(ctx, i.claimsInput())
	})
	if err == nil {
		maps.Copy(i.idClaims, i.IDTokenClaims)
	}
	return err
}

// addFields collects further members of the response. Later ones win.
func (i *issuance) addFields(ctx context.Context) error {
	fields, err := i.p.extensionClaims(ctx, func(e *Extension) (map[string]any, error) {
		if e.ResponseFields == nil {
			return nil, nil
		}
		return e.ResponseFields(ctx, i.input())
	})
	if err != nil {
		return err
	}
	i.addToResponse(i.p.withoutReserved(ctx, "token response", fields, reservedMembers))
	if i.p.config.ResponseFields != nil {
		if fields, err = i.p.config.ResponseFields(ctx, i.input()); err != nil {
			return err
		}
		i.addToResponse(fields)
	}
	i.addToResponse(i.Response)
	if len(i.details) > 0 {
		i.addToResponse(map[string]any{claimDetails: i.details})
	}
	i.response.TokenType = i.confirmation.tokenType()
	i.response.ExpiresAt, i.response.ExpiresIn = i.expires.Unix(), i.expires.Unix()-i.now.Unix()
	i.response.Scope = strings.Join(i.policy.scopes, " ")
	return nil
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

// grantClaims are the claims of the access token that belong to this issuance.
func (i *issuance) grantClaims() (map[string]any, error) {
	claims := maps.Clone(i.AccessTokenClaims)
	if len(i.Details) > 0 {
		if claims == nil {
			claims = map[string]any{}
		}
		// Also an empty list, so that no callback adds details that the user has not
		// approved for this token.
		claims[claimDetails] = append([]Detail{}, i.details...)
	}
	if len(claims) == 0 {
		return nil, nil
	}
	// In the form that a token has them, whether it is stored or not.
	b, err := jsonx.Marshal(claims)
	if err != nil {
		return nil, err
	}
	tree, err := jsonx.Decode(b)
	claims, _ = tree.(map[string]any)
	return claims, err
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
	own, err := i.grantClaims()
	if err != nil {
		return err
	}
	claims, err := i.p.accessTokenClaims(ctx, i.claimsInput(), own, i.policy.claims)
	if err != nil {
		return err
	}
	claims["sub"] = i.Client.ClientID // the client acts for itself (RFC 9068 §2.2)
	if i.User != nil {
		claims["sub"] = i.User.ID
	}
	if i.Actor != nil {
		claims["act"] = asObject(i.Actor)
	}
	if i.User != nil {
		if claims, err = i.p.hideUsers(claims, i.Client); err != nil {
			return err
		}
	}
	claims["iss"], claims["aud"] = i.p.issuer(i.r), audienceClaim(i.policy.audience)
	claims["client_id"], claims["azp"] = i.Client.ClientID, i.Client.ClientID
	claims["scope"] = strings.Join(i.policy.scopes, " ")
	claims["iat"], claims["exp"], claims["jti"] = i.now.Unix(), i.expires.Unix(), secret.RandomString(32)
	delete(claims, "sid")
	if i.SessionID != "" {
		claims["sid"] = i.SessionID
	}
	if i.ReferenceID != "" {
		claims["reference_id"] = i.ReferenceID
	} else if i.parent != nil {
		claims["reference_id"] = nil // as in tokens of Better Auth after a refresh
	}
	if i.p.config.RevocableJWTs && i.grantID != "" {
		claims["grant_id"] = i.grantID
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
	if !i.refreshable {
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
		rotated := false
		err := i.storeRefreshToken(ctx, &rotated)
		if err == nil && !i.jwt {
			err = i.storeAccessToken(ctx)
		}
		if err != nil && rotated && !db.CanRollBack(ctx) {
			err = errors.Join(err, i.dropReplay(context.WithoutCancel(ctx)))
		}
		return err
	})
	if err != nil {
		if isAnswer(err) || errors.As(err, new(*rotatedError)) {
			return err
		}
		if gone, ok := errors.AsType[*betterauth.Error](i.missing(ctx)); ok {
			return gone.Because(err)
		}
		return err
	}
	if i.parent != nil && i.codeID != "" && i.refreshID != "" {
		i.p.keepCode(ctx, i.codeID)
	}
	return nil
}

func (i *issuance) storeRefreshToken(ctx context.Context, rotated *bool) error {
	if i.refreshToken == "" {
		return nil
	}
	if i.parent != nil {
		if err := i.rotate(ctx); err != nil {
			return err
		}
		*rotated = true
	}
	row := &RefreshToken{
		Token: i.refreshToken, ClientID: i.Client.ClientID, SessionID: ptr(i.refreshSession()), UserID: i.User.ID,
		ReferenceID: ptr(i.ReferenceID), CodeID: ptr(i.codeID), GrantID: ptr(i.grantID), Resources: i.refreshResources(), UserInfo: i.userInfo,
		CreatedAt: i.now, ExpiresAt: i.refreshExpires, Confirmation: i.confirmation, Scopes: i.policy.scopes,
		ACR: ptr(i.AuthContext.ACR), AMR: i.AuthContext.AMR,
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

// rotatedError says that another request was faster to use the refresh token.
type rotatedError struct{ request replayRequest }

func (*rotatedError) Error() string {
	return "oauthprovider: another request has used the refresh token"
}

// rotate retires the refresh token that was used. Of concurrent requests one
// succeeds.
func (i *issuance) rotate(ctx context.Context) error {
	request := newReplayRequest(i.policy.scopes, i.Resources, i.confirmation)
	set := db.Patch{"revoked": i.now, "rotatedAt": i.now}
	if i.parent.GrantID == nil {
		// So that a second use of it ends the grant that begins here.
		set["grantId"] = i.grantID
	}
	if interval := i.p.config.ReuseInterval; interval > 0 {
		replay, err := i.p.sealReplay(&replayRecord{Request: request, Response: &i.response})
		if err != nil {
			return err
		}
		set["rotationReplayResponse"], set["rotationReplayExpiresAt"] = replay, i.now.Add(interval)
	}
	_, err := i.p.Auth().DB().Update[RefreshToken](ctx, set, db.Eq("id", i.parent.ID), db.Eq("revoked", nil))
	if errors.Is(err, db.ErrNotFound) {
		return &rotatedError{request}
	}
	return err
}

func (i *issuance) storeAccessToken(ctx context.Context) error {
	own, err := i.grantClaims()
	if err != nil {
		return err
	}
	row := &AccessToken{
		Token: i.accessToken, ClientID: i.Client.ClientID, SessionID: ptr(i.SessionID), ReferenceID: ptr(i.ReferenceID),
		CodeID: ptr(i.codeID), Resources: i.Resources, UserInfo: i.userInfo, RefreshID: ptr(i.refreshID), CreatedAt: i.now,
		ExpiresAt: i.expires, Confirmation: i.confirmation, Scopes: i.policy.scopes, Actor: i.Actor,
	}
	if len(own) > 0 {
		row.Claims = i.p.withoutReservedAccess(ctx, own)
	}
	if i.refreshable {
		row.GrantID = ptr(i.grantID)
	}
	if i.User != nil {
		row.UserID = &i.User.ID
	}
	err = i.p.Auth().DB().Insert(ctx, row)
	i.accessID = row.ID
	return err
}

var errGrantEnded = badRequest(codeInvalidGrant, "grant revoked during token issuance")

// confirm looks whether the grant has ended while its tokens were being stored, and
// removes them if so. See the beginning of grants.go for why it comes last. A client
// that has hung up does not stop it.
func (i *issuance) confirm(ctx context.Context) error {
	ctx = context.WithoutCancel(ctx)
	ended := i.ended(ctx, true)
	if ended == nil {
		return nil
	}
	if err := i.remove(ctx); err != nil {
		// Nobody gets to know them.
		i.p.Auth().Logger().ErrorContext(ctx, "failed to remove the tokens of a revoked OAuth grant", "error", err)
	}
	return ended
}

// ended returns an error if the grant is no longer valid, or if that cannot be found
// out. stored says whether the tokens are there.
func (i *issuance) ended(ctx context.Context, stored bool) error {
	conn := i.p.Auth().DB()
	var checks group.Group
	if (i.parent != nil || i.codeID != "") && i.grantID != "" {
		checks.Go(func() error {
			ended, err := i.p.marked(ctx, revokedGrant+i.grantID)
			// A mark that was written when the code was used up may be gone after this time.
			if err == nil && (ended || time.Since(i.started) >= i.p.longestAccessToken()) {
				err = errGrantEnded
			}
			return err
		})
	}
	if stored && i.refreshID != "" {
		checks.Go(func() error {
			// Not every revocation leaves a mark. All of them delete the token that was
			// rotated, or this one.
			rows := []string{i.refreshID}
			if i.parent != nil {
				rows = append(rows, i.parent.ID)
			}
			n, err := conn.Count[RefreshToken](ctx, db.In("id", rows))
			if err == nil && n < len(rows) {
				err = errGrantEnded
			}
			return err
		})
	}
	if !stored || i.refreshID != "" || i.accessID != "" {
		checks.Go(func() error {
			n, err := conn.Count[Client](ctx, db.Eq("clientId", i.Client.ClientID))
			if err == nil && n == 0 {
				err = errGrantEnded
			}
			return err
		})
	}
	if i.Recheck != nil {
		checks.Go(func() error { return i.Recheck(ctx) })
	}
	return checks.Wait()
}

// missing explains why a database has refused the tokens: a row that they refer to may be
// gone. It returns nil if that is not the reason.
func (i *issuance) missing(ctx context.Context) error {
	if err := i.ended(ctx, false); err != nil {
		return err
	}
	if i.User != nil {
		if user, err := i.p.user(ctx, i.User.ID); user == nil {
			return cmp.Or(err, error(errGrantEnded))
		}
	}
	if id := i.refreshSession(); id != "" {
		if live, err := i.p.liveSession(ctx, id); live == "" {
			// The grant may go on without it, but these tokens were made for it. Nothing
			// is used up, so the client can try again.
			return cmp.Or(err, error(Error(http.StatusServiceUnavailable, codeUnavailable, "the session has ended while the tokens were being issued, try again")))
		}
	}
	return nil
}

func (i *issuance) remove(ctx context.Context) error {
	var selected []selection
	if i.accessID != "" {
		selected = append(selected, selection{access: []db.Query{db.Eq("id", i.accessID)}})
	}
	if i.refreshID != "" {
		selected = append(selected, selection{refresh: []db.Query{db.Eq("id", i.refreshID)}})
	}
	err := i.p.deleteTokens(ctx, selected...)
	if i.parent != nil && i.refreshID != "" {
		err = errors.Join(err, i.dropReplay(ctx))
	}
	return err
}

// dropReplay removes the answer that rotate has kept, since its tokens do not exist.
func (i *issuance) dropReplay(ctx context.Context) error {
	if i.p.config.ReuseInterval <= 0 {
		return nil
	}
	_, err := i.p.Auth().DB().UpdateAll[RefreshToken](ctx, db.Patch{"rotationReplayResponse": replayUnavailable}, db.Eq("id", i.parent.ID))
	return err
}

// createIDToken makes none for a client that could not verify it.
func (i *issuance) createIDToken(ctx context.Context) error {
	if !i.hasIDToken() {
		return nil
	}
	p := i.p
	claims := map[string]any{"acr": i.AuthContext.acr()}
	if len(i.AuthContext.AMR) > 0 {
		claims["amr"] = i.AuthContext.AMR
	}
	if !i.AuthTime.IsZero() {
		claims["auth_time"] = i.AuthTime.Unix()
	}
	if p.config.IDTokenClaims != nil {
		custom, err := p.config.IDTokenClaims(ctx, i.claimsInput())
		if err != nil {
			return err
		}
		maps.Copy(claims, p.withoutReserved(ctx, "ID token", custom, reservedIDTokenClaims))
	}
	if p.config.OpaqueTokens && text(i.Client.Secret) == "" {
		return nil
	}

	signer, err := i.idTokenSigner(ctx)
	if err != nil {
		return err
	}
	claims["at_hash"] = tokenHash(i.response.AccessToken, signer.algorithm)
	claims["iss"], claims["aud"] = p.issuer(i.r), i.Client.ClientID
	if claims["sub"], err = p.subject(i.User.ID, i.Client); err != nil {
		return err
	}
	claims["iat"], claims["exp"] = i.now.Unix(), i.now.Add(p.config.Lifetimes.IDToken).Unix()
	if i.code != nil && i.code.Request.Nonce != nil {
		claims["nonce"] = *i.code.Request.Nonce
	} else if i.Nonce != "" {
		claims["nonce"] = i.Nonce
	}
	if i.SessionID != "" && i.Client.hearsOfLogouts() {
		claims["sid"] = i.SessionID
	}
	// Identity claims come from the UserInfo endpoint. Only the application may
	// put them into the ID token, no extension.
	for name, v := range p.withoutReserved(ctx, "ID token", i.idClaims, reservedIDTokenClaims) {
		if _, taken := claims[name]; !taken && !isStandardClaim(name) {
			claims[name] = v
		}
	}
	i.response.IDToken, err = signer.sign(claims)
	return err
}

// hearsOfLogouts reports whether the client needs to know which session its tokens are
// from.
func (c *Client) hearsOfLogouts() bool {
	return is(c.EnableEndSession) || text(c.BackchannelLogoutURI) != "" || text(c.FrontchannelLogoutURI) != ""
}

// idTokenAlgorithms are those a client may register for its ID tokens. The first
// one is the default.
func (p *Plugin) idTokenAlgorithms() []jose.Algorithm {
	if p.config.OpaqueTokens {
		return []jose.Algorithm{jose.HS256}
	}
	return p.jwt.Algorithms()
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
	selector := jwt.KeySelector{Algorithm: text(i.Client.IDTokenAlgorithm)}
	if selector.Algorithm == jose.HS256 { // from a time without the jwt plugin
		selector.Algorithm = ""
	}
	key, err := p.jwt.SigningKey(ctx, selector)
	if err != nil {
		return nil, err
	}
	s := &idTokenSigner{algorithm: cmp.Or(selector.Algorithm, p.jwt.Algorithms()[0])}
	if key != nil {
		s.algorithm = key.Algorithm()
	}
	s.sign = func(claims map[string]any) (string, error) {
		token, err := p.jwt.Sign(ctx, claims, jwt.SignOptions{Key: key, KeySelector: selector})
		if err != nil || key != nil {
			return token, err
		}
		// A signer of the application decides by itself. at_hash is wrong if it does
		// not use the algorithm that was asked for, or else the one of the configuration.
		header, err := jose.ParseHeader(token)
		if err == nil && header.Algorithm != s.algorithm {
			return "", serverError(fmt.Sprintf(
				"ID token signed with %q but at_hash was computed for %q. Ensure the signer uses the requested algorithm, or the configured one.", header.Algorithm, s.algorithm))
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
