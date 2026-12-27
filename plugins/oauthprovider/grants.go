package oauthprovider

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// A grant is what one authorization has resulted in: a refresh token with all that
// replace it later, and their access tokens. They share a grant id.
//
// Tokens may be issued while their grant is being revoked, by another server and on
// a database without transactions. So that none survives, both sides keep an order:
//
//   - A revocation first writes that the grant has ended, then deletes its tokens.
//     What it writes is a mark in the verification table or, for a consent, session
//     or client that goes away, that its row is missing.
//   - An issuance first stores the tokens and commits, then looks whether the grant
//     has ended, and removes the tokens if so. See issuance.confirm.
//
// Whichever comes second sees the work of the first. For that, marks are written and
// read outside of all transactions: nobody sees a mark that is not committed, and a
// transaction may not see one that is.

// These are identifiers in the verification table, which servers of Better Auth
// share.
const (
	revokedGrant = "oauth-revoked-grant:"
	revokedToken = "oauth-revoked-access-token:"
	consumedCode = "oauth_consumed_code:"
)

// codeGrantID is the id of the grant that begins with a code, by its stored form. It
// follows from the code, so that a second use of the code can end the grant while
// the first is still storing the tokens.
func codeGrantID(codeID string) string {
	sum := sha256.Sum256([]byte("oauth-code-grant:" + codeID))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// longestAccessToken is the longest time for which an access token of a user is
// valid. Scopes, resources and other tokens only shorten it.
func (p *Plugin) longestAccessToken() time.Duration {
	if l := &p.config.Lifetimes; l.ForGrant == nil {
		return l.AccessToken
	}
	return p.config.Lifetimes.MaxAccessToken
}

// revocationEnd is until when a mark written now has to stay: every access token of
// the grant has expired by then. The last second is for tokens that are valid until
// the end of theirs, and for storages that count whole seconds.
func (p *Plugin) revocationEnd() time.Time {
	return time.Now().Add(p.longestAccessToken() + time.Second)
}

// mark writes that something has ended.
func (p *Plugin) mark(ctx context.Context, identifier, clientID string, until time.Time) error {
	err := p.Auth().Verifications.Create(db.WithoutTx(ctx), &betterauth.Verification{Identifier: identifier, Value: clientID, ExpiresAt: until})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return Error(http.StatusInternalServerError, codeServerError, "unable to record the revocation")
	}
	return err
}

func (p *Plugin) marked(ctx context.Context, identifier string) (bool, error) {
	_, err := p.Auth().Verifications.Get(db.WithoutTx(ctx), identifier)
	if errors.Is(err, db.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// markGrants marks grants, given as grant id to client id. It goes on after a failure and
// returns the first one.
func (p *Plugin) markGrants(ctx context.Context, grants map[string]string) error {
	var work group.Group
	work.SetLimit(8)
	for id, clientID := range grants {
		work.Go(func() error { return p.mark(ctx, revokedGrant+id, clientID, p.revocationEnd()) })
	}
	return work.Wait()
}

// revokedJWT reports whether a JWT access token was revoked, by itself or with its
// grant.
func (p *Plugin) revokedJWT(ctx context.Context, claims Introspection) (bool, error) {
	if !p.config.RevocableJWTs {
		return false, nil
	}
	if id := claims.Text("jti"); id != "" {
		if revoked, err := p.marked(ctx, revokedToken+id); revoked || err != nil {
			return revoked, err
		}
	}
	if id := claims.Text("grant_id"); id != "" {
		return p.marked(ctx, revokedGrant+id)
	}
	return false, nil
}

// selection says which tokens to delete. The conditions of a list all have to hold,
// and an empty list selects nothing.
type selection struct {
	refresh, access []db.Query
	// linked also selects the access tokens that were issued with the refresh
	// tokens. Those of older versions have no grant id.
	linked bool
}

// all selects the refresh and the access tokens with the same conditions.
func all(of ...db.Query) selection { return selection{refresh: of, access: of} }

const (
	// Without transactions, or in another one, a rotation that is under way may add a
	// token after the first round.
	deletionRounds = 5
	// A deletion can lose a deadlock against somebody who is storing tokens.
	deletionAttempts = 3
	// Databases limit how many values a statement may have.
	maxValues = 100
)

// deleteTokens deletes the selected tokens. It can be repeated.
func (p *Plugin) deleteTokens(ctx context.Context, selected ...selection) (err error) {
	for _, s := range selected {
		for attempt := range deletionAttempts {
			if err = p.deleteSelection(ctx, s); err == nil || ctx.Err() != nil {
				break
			}
			p.Auth().Logger().WarnContext(ctx, "deleting OAuth tokens has failed", "attempt", attempt+1, "error", err)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *Plugin) deleteSelection(ctx context.Context, s selection) error {
	conn := p.Auth().DB()
	for range deletionRounds {
		var ids []string
		if s.linked {
			for t, err := range conn.All[RefreshToken](ctx, s.refresh...) {
				if err != nil {
					return err
				}
				ids = append(ids, t.ID)
			}
		}
		access := func() error {
			for some := range slices.Chunk(ids, maxValues) {
				if _, err := conn.Delete[AccessToken](ctx, db.In("refreshId", some)); err != nil {
					return err
				}
			}
			if len(s.access) == 0 {
				return nil
			}
			_, err := conn.Delete[AccessToken](ctx, s.access...)
			return err
		}
		// Before the refresh tokens, which they refer to.
		if err := access(); err != nil {
			return err
		}
		if len(s.refresh) == 0 {
			return nil
		}
		n, err := conn.Delete[RefreshToken](ctx, s.refresh...)
		if err != nil || n == 0 {
			return err
		}
		// Without foreign keys one may have been added in between.
		if err := access(); err != nil {
			return err
		}
	}
	return nil
}

// grantsOf returns the grants of the selected tokens for markGrants, and whether there are
// any tokens.
func (p *Plugin) grantsOf(ctx context.Context, s selection) (grants map[string]string, found bool, err error) {
	conn := p.Auth().DB()
	grants = map[string]string{}
	add := func(id *string, clientID string) {
		if found = true; id != nil {
			grants[*id] = clientID
		}
	}
	for t, err := range conn.All[RefreshToken](ctx, s.refresh...) {
		if err != nil {
			return nil, false, err
		}
		add(t.GrantID, t.ClientID)
	}
	for t, err := range conn.All[AccessToken](ctx, s.access...) {
		if err != nil {
			return nil, false, err
		}
		add(t.GrantID, t.ClientID)
	}
	return grants, found, nil
}

// of narrows a selection to tokens of the grants and tokens without one.
func (s selection) of(grants map[string]string) []selection {
	with := func(q db.Query) selection {
		return selection{refresh: append(slices.Clip(s.refresh), q), access: append(slices.Clip(s.access), q)}
	}
	none := with(db.Eq("grantId", nil))
	// Access tokens first, which refer to refresh tokens of any grant.
	list := []selection{{access: none.access}}
	for some := range slices.Chunk(slices.Collect(maps.Keys(grants)), maxValues) {
		list = append(list, with(db.In("grantId", some)))
	}
	return append(list, none)
}

// revokeAll ends all grants of the selected tokens. The tokens are the only record of the
// ids of their grants, so none is deleted before its grant is marked: one that comes in
// between waits for the next round. With keep they stay if a grant could not be marked,
// for a caller that will try again.
func (p *Plugin) revokeAll(ctx context.Context, keep bool, s selection) error {
	if db.InTransaction(ctx) {
		// Nobody sees any of this until it is committed, so it is done again after that.
		grants, _, err := p.grantsOf(ctx, s)
		if err != nil {
			return err
		}
		if err := p.deleteTokens(ctx, s.of(grants)...); err != nil {
			return err
		}
		return db.AfterCommitAlways(ctx, func(ctx context.Context) error {
			return errors.Join(p.markGrants(ctx, grants), p.revokeAll(ctx, false, s))
		})
	}
	var failed error
	for range deletionRounds {
		grants, found, err := p.grantsOf(ctx, s)
		if err != nil {
			return err
		}
		if !found {
			break
		}
		if err := p.markGrants(ctx, grants); err != nil {
			if keep {
				return err
			}
			failed = err
		}
		if err := p.deleteTokens(ctx, s.of(grants)...); err != nil {
			return err
		}
	}
	return failed
}

func (c *Consent) tokens() selection {
	reference := db.Eq("referenceId", text(c.ReferenceID))
	if text(c.ReferenceID) == "" {
		reference = db.Or(db.Eq("referenceId", nil), db.Eq("referenceId", ""))
	}
	return all(db.Eq("clientId", c.ClientID), db.Eq("userId", text(c.UserID)), reference)
}

// endConsent deletes a consent with remove, and all tokens that were issued under it.
// If they cannot be revoked, remove is not called, so that the user can try again.
//
// A code that is redeemed at the same time has no tokens yet. Its tokens are found
// after the consent is gone, or its redemption finds no consent.
func (p *Plugin) endConsent(ctx context.Context, c *Consent, remove func(ctx context.Context) error) error {
	if err := p.revokeAll(ctx, true, c.tokens()); err != nil {
		return err
	}
	if err := remove(ctx); err != nil {
		return err
	}
	return p.revokeAll(ctx, false, c.tokens())
}

// endClient deletes a client with remove, and all its tokens. Not every database does
// that by itself, and another client may get the same id, such as one that is found by
// a [ClientDiscovery].
func (p *Plugin) endClient(ctx context.Context, clientID string, remove func(ctx context.Context) error) error {
	// Without marks, since tokens without their client are worth nothing.
	tokens := all(db.Eq("clientId", clientID))
	if err := p.deleteTokens(ctx, tokens); err != nil {
		return err
	}
	if err := remove(ctx); err != nil {
		return err
	}
	return p.deleteTokens(ctx, tokens)
}

// revokeUser ends all grants of a user, also those that outlive the sessions.
func (p *Plugin) revokeUser(ctx context.Context, userID string) error {
	return p.revokeAll(ctx, false, all(db.Eq("userId", userID)))
}

// forgetGrants ends everything that whoever has registered a user with the address
// of somebody else has granted to clients.
func (p *Plugin) forgetGrants(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
	user, err := u.Load(ctx)
	if err != nil {
		return err
	}
	if _, err := p.Auth().DB().Delete[Consent](ctx, db.Eq("userId", user.ID)); err != nil {
		return err
	}
	return p.revokeUser(ctx, user.ID)
}

// endGrant ends the grant of a refresh token of the client, because the token was used
// twice or since the client asks for it. The other grants of the user stay.
//
// A token of an older version may name no grant. Then all grants of the user to the
// client end, as they did in that version.
func (p *Plugin) endGrant(ctx context.Context, t *RefreshToken, reused bool) error {
	pair := []db.Query{db.Eq("clientId", t.ClientID), db.Eq("userId", t.UserID)}
	and := func(more ...db.Query) []db.Query { return append(slices.Clip(pair), more...) }
	id := text(t.GrantID)
	event := RevokedToken{Kind: KindRefreshToken, Reused: reused, ClientID: t.ClientID, UserID: t.UserID, GrantID: id}
	if id == "" {
		if err := p.revokeAll(ctx, false, selection{refresh: pair, access: and(db.Ne("refreshId", nil))}); err != nil {
			return err
		}
		p.tokenRevoked(ctx, event)
		return nil
	}
	selected := []selection{{refresh: and(db.Eq("grantId", id)), access: and(db.Eq("grantId", id)), linked: true}}
	if code := text(t.CodeID); code != "" {
		// Tokens from before there were grant ids.
		selected = append(selected, selection{refresh: and(db.Eq("authorizationCodeId", code), db.Eq("grantId", nil)), linked: true})
	}
	failed := p.mark(ctx, revokedGrant+id, t.ClientID, p.revocationEnd())
	if err := p.deleteTokens(ctx, selected...); err != nil {
		return err
	}
	if failed == nil {
		p.tokenRevoked(ctx, event)
	}
	return failed
}

// tokenRevoked tells the application about a revocation that is done.
func (p *Plugin) tokenRevoked(ctx context.Context, t RevokedToken) {
	if p.config.OnTokenRevoked == nil {
		return
	}
	if t.ExpiresAt.IsZero() {
		t.ExpiresAt = p.revocationEnd()
	}
	if err := p.config.OnTokenRevoked(ctx, t); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "OnTokenRevoked has failed", "error", err)
	}
}

// usedCode remembers a code that was redeemed, so that a second use of it ends its
// grant.
type usedCode struct {
	ClientID        string `json:"clientId"`
	Challenge       string `json:"codeChallenge,omitzero"`
	ChallengeMethod string `json:"codeChallengeMethod,omitzero"`
}

// usedCodeEnd is as long as tokens of a code that is used now may live without a
// refresh.
func (p *Plugin) usedCodeEnd() time.Time {
	return time.Now().Add(max(p.longestAccessToken(), p.config.Lifetimes.RefreshToken))
}

// rememberCode has to come before the code is used up. Otherwise a second request at
// the same time could find neither. A failure is not that of the client.
func (p *Plugin) rememberCode(ctx context.Context, codeID string, q *AuthorizationRequest) {
	value, err := jsonx.Marshal(usedCode{q.ClientID, text(q.CodeChallenge), text(q.CodeChallengeMethod)})
	if err == nil {
		err = p.Auth().Verifications.Create(db.WithoutTx(ctx), &betterauth.Verification{
			Identifier: consumedCode + codeID, Value: string(value), ExpiresAt: p.usedCodeEnd(),
		})
	}
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to remember a used authorization code, so that using it again will not revoke its tokens", "error", err)
	}
}

// keepCode extends the record for the tokens of a rotation.
func (p *Plugin) keepCode(ctx context.Context, codeID string) {
	_, err := p.Auth().Verifications.Update(ctx, consumedCode+codeID, db.Patch{"expiresAt": p.usedCodeEnd()})
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		p.Auth().Logger().ErrorContext(ctx, "failed to extend the record of a used authorization code", "error", err)
	}
}

// reusedByOwner reports whether a used code is presented by the client that got it.
// Who has only found the code must not be able to end the grant, so a code with PKCE
// needs the verifier (OAuth 2.1 §7.5.3).
func (p *Plugin) reusedByOwner(ctx context.Context, codeID, clientID, verifier string) bool {
	v, err := p.Auth().Verifications.Get(ctx, consumedCode+codeID)
	if errors.Is(err, db.ErrNotFound) || err == nil && v.ExpiresAt.Before(time.Now()) {
		return false
	}
	var used usedCode
	if err == nil {
		err = jsonx.Unmarshal([]byte(v.Value), &used)
	}
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to read the record of a used authorization code", "error", err)
		return false
	}
	switch {
	case used.ClientID != clientID:
		return false
	case used.Challenge == "":
		return true
	}
	return verifier != "" && used.ChallengeMethod == "S256" && secret.Equal(oauth.CodeChallenge(verifier), used.Challenge)
}

// endCode ends the grant of a code that was used twice (OAuth 2.1 §4.1.3).
func (p *Plugin) endCode(ctx context.Context, codeID, clientID string) error {
	id := codeGrantID(codeID)
	failed := p.mark(ctx, revokedGrant+id, clientID, p.revocationEnd())
	if err := p.deleteTokens(ctx, all(db.Eq("authorizationCodeId", codeID))); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to revoke the tokens of a replayed authorization code", "error", err)
	}
	if failed == nil {
		p.tokenRevoked(ctx, RevokedToken{Kind: KindCode, Reused: true, ClientID: clientID, GrantID: id})
	}
	return failed
}
