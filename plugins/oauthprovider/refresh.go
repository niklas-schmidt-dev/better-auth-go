package oauthprovider

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// refreshGrant exchanges a refresh token. Every use replaces the token; see
// Config.ReuseInterval for what happens to the old one.
func (p *Plugin) refreshGrant(ctx context.Context, r *betterauth.Request, in *TokenInput) (TokenResponse, error) {
	c, err := p.credentials(ctx, r, in.ClientCredentials, endpointURL(r, pathToken))
	if err != nil {
		return TokenResponse{}, err
	}
	switch {
	case c.clientID == "":
		return TokenResponse{}, badRequest(codeInvalidRequest, "Missing required client_id")
	case text(in.RefreshToken) == "":
		return TokenResponse{}, badRequest(codeInvalidRequest, "Missing a required refresh_token for refresh_token grant")
	}
	client, err := p.authenticate(ctx, c, oauth.GrantRefreshToken)
	if err != nil {
		return TokenResponse{}, err
	}
	plain, err := p.decodeRefreshToken(ctx, *in.RefreshToken)
	if err != nil {
		return TokenResponse{}, err
	}
	token, err := p.findRefreshToken(ctx, plain)
	if err != nil {
		return TokenResponse{}, err
	}
	refused := badRequest(codeInvalidGrant, "invalid refresh token")
	switch {
	case token == nil:
		return TokenResponse{}, badRequest(codeInvalidGrant, "session not found")
	case token.ClientID != client.ClientID || token.ExpiresAt.Before(time.Now()):
		return TokenResponse{}, refused
	}

	resources := in.Resource.list()
	if resources == nil {
		resources = token.Resources
	} else if token.Resources != nil && !containsAll(token.Resources, resources) {
		return TokenResponse{}, badRequest(codeInvalidTarget, "requested resource invalid")
	}
	scopes := token.Scopes
	if in.Scope != nil {
		scopes = splitScopes(*in.Scope)
		for _, s := range scopes {
			if !slices.Contains(token.Scopes, s) {
				return TokenResponse{}, badRequest(codeInvalidScope, "unable to issue scope "+s)
			}
		}
	}
	if err := client.allowScopes(scopes); err != nil {
		return TokenResponse{}, err
	}

	// A token that ends with its session was never rotated. Presenting one after
	// the user has signed out is no theft.
	sessionID, ended, err := p.refreshSession(ctx, token)
	if err != nil {
		return TokenResponse{}, err
	}
	if ended {
		return TokenResponse{}, refused
	}
	issue := &Issue{
		Client: client, Scopes: scopes, Resources: resources, ReferenceID: text(token.ReferenceID), SessionID: sessionID,
		UserInfoClaims: token.UserInfo, grantType: oauth.GrantRefreshToken, codeID: text(token.CodeID), parent: token,
	}
	if token.AuthTime != nil {
		issue.AuthTime = *token.AuthTime
	}
	if token.RevokedAt != nil {
		return p.reused(ctx, r, issue)
	}
	if issue.User, err = p.Auth().Users.Get(ctx, token.UserID); errors.Is(err, db.ErrNotFound) {
		return TokenResponse{}, badRequest(codeInvalidRequest, "user not found")
	} else if err != nil {
		return TokenResponse{}, err
	}
	return p.issue(ctx, r, issue)
}

// reused answers a refresh token that was used before. Within the reuse interval
// the same request gets the same answer. Otherwise either the client or a thief
// has an old token, so all grants of the user to the client end (RFC 9700
// §4.14.2). A bound token does that only together with its key: without it
// anybody who sees the token could sign the user out.
func (p *Plugin) reused(ctx context.Context, r *betterauth.Request, in *Issue) (TokenResponse, error) {
	refused, token := badRequest(codeInvalidGrant, "invalid refresh token"), in.parent
	b := bindingRequest{client: in.Client, refresh: token.Confirmation.thumbprint()}
	if token.replayable() {
		user, err := p.Auth().Users.Get(ctx, token.UserID)
		if errors.Is(err, db.ErrNotFound) {
			return TokenResponse{}, refused
		} else if err != nil {
			return TokenResponse{}, err
		}
		if err := p.checkUser(ctx, user); err != nil {
			return TokenResponse{}, err
		}
		policy, err := p.policy(ctx, r, in.Client.ClientID, in.Resources, in.Scopes)
		if err != nil {
			return TokenResponse{}, err
		}
		b.required = policy.dpopRequired
		proof, err := p.claimedBinding(ctx, r, b)
		if err != nil {
			return TokenResponse{}, err
		}
		if res := p.replay(ctx, token, newReplayRequest(policy.scopes, in.Resources, proof.confirmation)); res != nil {
			return *res, nil
		}
		return TokenResponse{}, refused
	}
	if _, err := p.claimedBinding(ctx, r, b); err != nil {
		return TokenResponse{}, err
	}
	if err := p.endGrants(ctx, in.Client.ClientID, token.UserID); err != nil {
		return TokenResponse{}, err
	}
	return TokenResponse{}, refused
}

func (p *Plugin) claimedBinding(ctx context.Context, r *betterauth.Request, req bindingRequest) (*binding, error) {
	b, err := p.bind(ctx, r, req)
	if err != nil {
		return nil, err
	}
	return b, b.claim(ctx)
}

// decodeRefreshToken undoes prefix and format.
func (p *Plugin) decodeRefreshToken(ctx context.Context, token string) (string, error) {
	plain, ok := strings.CutPrefix(token, p.config.Prefix.RefreshToken)
	if !ok {
		return "", badRequest(codeInvalidToken, "refresh token not found")
	}
	if p.config.RefreshFormat == nil {
		return plain, nil
	}
	plain, err := p.config.RefreshFormat.Decode(ctx, plain)
	if err != nil && isForeign(err) {
		return "", badRequest(codeInvalidToken, "refresh token not found").Because(err)
	}
	return plain, err
}

// isForeign reports whether a decoder has rejected the token itself, as opposed
// to a failure such as keys that cannot be loaded.
func isForeign(err error) bool {
	return errors.Is(err, ErrForeignToken) || isInvalidJWT(err) || errors.Is(err, jose.ErrExpired) || errors.Is(err, jose.ErrDecrypt)
}

// isInvalidJWT reports whether a verification error is about the token and not
// about the keys.
func isInvalidJWT(err error) bool {
	return slices.ContainsFunc([]error{
		jose.ErrMalformed, jose.ErrAlgorithm, jose.ErrSignature, jose.ErrInvalidClaim, jose.ErrNoKey, jose.ErrInvalidKey,
	}, func(target error) bool { return errors.Is(err, target) })
}

// findRefreshToken returns nil for an unknown token.
func (p *Plugin) findRefreshToken(ctx context.Context, plain string) (*RefreshToken, error) {
	stored, err := p.StoredToken(ctx, Token{KindRefreshToken, plain})
	if err != nil {
		return nil, err
	}
	token, err := p.Auth().DB().First[RefreshToken](ctx, db.Eq("token", stored))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return token, err
}

// liveSession returns the id if the session exists and has not expired.
func (p *Plugin) liveSession(ctx context.Context, id string) (string, error) {
	if id == "" {
		return "", nil
	}
	s, err := p.Auth().DB().First[betterauth.Session](ctx, db.Eq("id", id))
	if errors.Is(err, db.ErrNotFound) || err == nil && s.ExpiresAt.Before(time.Now()) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// refreshSession returns the session of a refresh token while it is alive, and
// whether the token has ended with it.
func (p *Plugin) refreshSession(ctx context.Context, t *RefreshToken) (id string, ended bool, err error) {
	id, err = p.liveSession(ctx, text(t.SessionID))
	return id, err == nil && id == "" && t.sessionBound(t.Scopes), err
}

// endGrants deletes all refresh tokens of a user for a client and the access
// tokens issued with them. It repeats until nothing is left, because a rotation
// that is under way may add a token after the first round.
func (p *Plugin) endGrants(ctx context.Context, clientID, userID string) error {
	return p.deleteTokens(ctx, db.Eq("clientId", clientID), db.Eq("userId", userID))
}

func (p *Plugin) deleteTokens(ctx context.Context, of ...db.Query) error {
	conn := p.Auth().DB()
	issued := append(slices.Clone(of), db.Ne("refreshId", nil))
	for range 5 {
		if _, err := conn.Delete[AccessToken](ctx, issued...); err != nil {
			return err
		}
		n, err := conn.Delete[RefreshToken](ctx, of...)
		if err != nil {
			return err
		}
		if _, err := conn.Delete[AccessToken](ctx, issued...); err != nil {
			return err
		}
		if n == 0 {
			break
		}
	}
	return nil
}

// revokeConsent ends the grants that were made under a consent. If it fails, the
// tokens are still there, and so has to be the consent.
func (p *Plugin) revokeConsent(ctx context.Context, c *Consent) error {
	reference := db.Eq("referenceId", text(c.ReferenceID))
	if text(c.ReferenceID) == "" {
		reference = db.Or(db.Eq("referenceId", nil), db.Eq("referenceId", ""))
	}
	return p.revokeGrants(ctx, db.Eq("clientId", c.ClientID), db.Eq("userId", text(c.UserID)), reference)
}

// revokeUser ends all grants of a user.
func (p *Plugin) revokeUser(ctx context.Context, userID string) error {
	return p.revokeGrants(ctx, db.Eq("userId", userID))
}

func (p *Plugin) revokeGrants(ctx context.Context, of ...db.Query) error {
	if err := p.deleteTokens(ctx, of...); err != nil {
		return err
	}
	_, err := p.Auth().DB().Delete[AccessToken](ctx, of...)
	return err
}

// forgetGrants ends everything that whoever has registered a user with the address
// of somebody else has granted to clients.
func (p *Plugin) forgetGrants(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
	user, err := u.Load(ctx)
	if err != nil {
		return err
	}
	if err := p.revokeUser(ctx, user.ID); err != nil {
		return err
	}
	_, err = p.Auth().DB().Delete[Consent](ctx, db.Eq("userId", user.ID))
	return err
}

// checkUser refuses tokens for a user who may not sign in, such as a banned one.
func (p *Plugin) checkUser(ctx context.Context, u *betterauth.User) error {
	err := p.Auth().Users.Check(ctx, u)
	if err != nil && isAnswer(err) {
		return badRequest(codeInvalidGrant, "the user is not allowed to sign in").Because(err)
	}
	return err
}

// replayRecord is the answer to a refresh with the request it was for, kept
// encrypted for Config.ReuseInterval.
type replayRecord struct {
	Request  replayRequest  `json:"request"`
	Response *TokenResponse `json:"response"`
}

type replayRequest struct {
	Scopes       []string      `json:"effectiveScopes"`
	Resources    []string      `json:"requestedResources,omitzero"`
	Confirmation *Confirmation `json:"confirmation,omitzero"`
}

func newReplayRequest(scopes, resources []string, c *Confirmation) replayRequest {
	normal := func(list []string) []string {
		if list == nil {
			return nil
		}
		return slices.Compact(slices.Sorted(slices.Values(list)))
	}
	return replayRequest{Scopes: normal(scopes), Resources: normal(resources), Confirmation: c}
}

func (a replayRequest) equal(b replayRequest) bool {
	confirmation := func(c *Confirmation) Confirmation {
		if c == nil {
			return Confirmation{}
		}
		return *c
	}
	return slices.Equal(a.Scopes, b.Scopes) && (a.Resources == nil) == (b.Resources == nil) && slices.Equal(a.Resources, b.Resources) &&
		confirmation(a.Confirmation) == confirmation(b.Confirmation)
}

func (p *Plugin) sealReplay(rec *replayRecord) (string, error) {
	b, err := jsonx.Marshal(rec)
	if err != nil {
		return "", err
	}
	return p.Auth().Keys().Encrypt(string(b)), nil
}

// replay returns the kept answer if the request is the same, or nil.
func (p *Plugin) replay(ctx context.Context, t *RefreshToken, req replayRequest) *TokenResponse {
	if text(t.Replay) == "" {
		return nil
	}
	plain, err := p.Auth().Keys().Decrypt(*t.Replay)
	var rec replayRecord
	if err == nil {
		err = jsonx.Unmarshal([]byte(plain), &rec)
	}
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "the kept answer to an OAuth refresh cannot be read", "error", err)
		return nil
	}
	if rec.Response == nil || rec.Response.AccessToken == "" || !rec.Request.equal(req) {
		return nil
	}
	rec.Response.ExpiresIn = max(rec.Response.ExpiresAt-time.Now().Unix(), 0)
	return rec.Response
}
