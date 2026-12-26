package oauthprovider

import (
	"cmp"
	"context"
	"errors"
	"net/http"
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
	token, err := p.findRefreshToken(ctx, *in.RefreshToken)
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
		UserInfoClaims: token.UserInfo, AuthContext: AuthContext{ACR: text(token.ACR), AMR: token.AMR},
		grantType: oauth.GrantRefreshToken, codeID: text(token.CodeID), parent: token,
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
	res, err := p.issue(ctx, r, issue)
	rotated, ok := errors.AsType[*rotatedError](err)
	if !ok {
		return res, err
	}
	// Another request with the same token was faster. The proof of this one is verified
	// already, and may be too old by now.
	latest, err := p.Auth().DB().First[RefreshToken](ctx, db.Eq("id", token.ID))
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return TokenResponse{}, err
	}
	if err == nil && latest.replayable() {
		if res, err := p.awaitReplay(ctx, latest, rotated.request); res != nil || err != nil {
			return *cmp.Or(res, &TokenResponse{}), err
		}
	}
	return TokenResponse{}, refused
}

// reused answers a refresh token that was used before. Within the reuse interval
// the same request gets the same answer. Otherwise either the client or a thief
// has an old token, so the grant ends (RFC 9700 §4.14.2). A bound token does that
// only together with its key: without it anybody who sees the token could sign the
// user out.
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
		confirmation, err := p.bindToProof(ctx, r, b)
		if err != nil {
			return TokenResponse{}, err
		}
		if res, err := p.awaitReplay(ctx, token, newReplayRequest(policy.scopes, in.Resources, confirmation)); res != nil || err != nil {
			return *cmp.Or(res, &TokenResponse{}), err
		}
		return TokenResponse{}, refused
	}
	// Without the policy of the resources, which may have changed.
	if _, err := p.bindToProof(ctx, r, b); err != nil {
		return TokenResponse{}, err
	}
	if err := p.endGrant(ctx, token, true); err != nil {
		return TokenResponse{}, err
	}
	return TokenResponse{}, refused
}

// isForeign reports whether a decoder has rejected the token itself, as opposed
// to a failure such as keys that cannot be loaded.
func isForeign(err error) bool {
	if e, ok := errors.AsType[*betterauth.Error](err); ok {
		return e.Status == http.StatusBadRequest
	}
	return errors.Is(err, ErrForeignToken) || isInvalidJWT(err) || errors.Is(err, jose.ErrExpired) || errors.Is(err, jose.ErrDecrypt)
}

// isInvalidJWT reports whether a verification error is about the token and not
// about the keys.
func isInvalidJWT(err error) bool {
	return slices.ContainsFunc([]error{
		jose.ErrMalformed, jose.ErrAlgorithm, jose.ErrSignature, jose.ErrInvalidClaim, jose.ErrNoKey, jose.ErrInvalidKey,
	}, func(target error) bool { return errors.Is(err, target) })
}

// findRefreshToken returns nil for anything that is no refresh token of this server.
func (p *Plugin) findRefreshToken(ctx context.Context, token string) (*RefreshToken, error) {
	plain, ok := strings.CutPrefix(token, p.config.Prefix.RefreshToken)
	if !ok {
		return nil, nil
	}
	if f := p.config.RefreshFormat; f != nil {
		var err error
		if plain, err = f.Decode(ctx, plain); err != nil {
			if isForeign(err) {
				return nil, nil
			}
			return nil, err
		}
	}
	stored, err := p.StoredToken(ctx, Token{KindRefreshToken, plain})
	if err != nil {
		return nil, err
	}
	t, err := p.Auth().DB().First[RefreshToken](ctx, db.Eq("token", stored))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return t, err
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

const (
	// replayUnavailable takes the place of an answer that will never come.
	replayUnavailable = "unavailable"

	replayPoll    = 25 * time.Millisecond
	replayPollMax = 400 * time.Millisecond
	replayWaitMax = 5 * time.Second
)

// awaitReplay returns the kept answer if the request is the same, or nil. This server
// keeps it with the rotation itself. Others write it afterwards, so it may take a
// moment to come.
func (p *Plugin) awaitReplay(ctx context.Context, t *RefreshToken, req replayRequest) (*TokenResponse, error) {
	deadline := time.Now().Add(replayWaitMax)
	pause := time.Duration(0)
	for t.replayable() && text(t.Replay) == "" {
		left := time.Until(deadline)
		if t.ReplayExpires.Before(deadline) {
			left = time.Until(*t.ReplayExpires)
		}
		if left <= 0 {
			return nil, nil
		}
		timer := time.NewTimer(min(pause, left))
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, context.Cause(ctx)
		}
		pause = min(max(2*pause, replayPoll), replayPollMax)
		var err error
		if t, err = p.Auth().DB().First[RefreshToken](ctx, db.Eq("id", t.ID)); errors.Is(err, db.ErrNotFound) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
	}
	if !t.replayable() {
		return nil, nil
	}
	return p.replay(ctx, t, req), nil
}

// replay opens the kept answer. It returns nil if there is none for the request.
func (p *Plugin) replay(ctx context.Context, t *RefreshToken, req replayRequest) *TokenResponse {
	if *t.Replay == replayUnavailable {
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
