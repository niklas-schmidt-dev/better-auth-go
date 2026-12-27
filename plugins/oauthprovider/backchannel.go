package oauthprovider

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	logoutTokenType = "logout+jwt"
	logoutEvent     = "http://schemas.openid.net/event/backchannel-logout"
	// Two minutes limit replays (OpenID Connect Back-Channel Logout 1.0 §4).
	logoutTokenTTL = 2 * time.Minute
	// A client gets one attempt (§2.5), and a slow one must not hold up the user.
	logoutTimeout = 5 * time.Second
)

// endedSession is what the end of a session means for the clients the user was
// signed in to.
type endedSession struct {
	sessionID     string
	userID        string
	issuer        string
	accessTokens  []string // ids
	refreshTokens []string
	clients       []endedClient // to be told
	frontchannel  []string      // URIs for the browser

	plannedAt time.Time
	// detached are access tokens that had no session before this one was deleted.
	detached []string
}

type endedClient struct {
	client  *Client
	subject string
}

type endedKey struct{ sessionID string }

// sessionEnding collects the tokens of a session before it is deleted, since the
// deletion clears their reference to it. A hook may still prevent it, so nothing
// is changed yet.
func (p *Plugin) sessionEnding(ctx context.Context, s *betterauth.Session) error {
	e, err := p.planEnd(ctx, s)
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to prepare the OAuth logout of a session", "error", err)
		return nil
	}
	if r, ok := betterauth.RequestFrom(ctx); ok {
		r.SetValue(endedKey{s.ID}, e)
	} else {
		p.ending.Store(s.ID, e)
	}
	return nil
}

func (p *Plugin) sessionEnded(ctx context.Context, s *betterauth.Session) error {
	var e *endedSession
	if r, ok := betterauth.RequestFrom(ctx); ok {
		e, _ = r.Value(endedKey{s.ID}).(*endedSession)
		r.SetValue(endedKey{s.ID}, nil)
	} else if v, ok := p.ending.LoadAndDelete(s.ID); ok {
		e = v.(*endedSession)
	}
	if e != nil {
		if r, ok := betterauth.RequestFrom(ctx); ok && len(e.frontchannel) > 0 {
			uris, _ := r.Value(frontchannelKey{}).([]string)
			r.SetValue(frontchannelKey{}, append(slices.Clip(uris), e.frontchannel...))
		}
		// The session is gone, so this must happen also if the browser does not wait
		// for the answer.
		p.Auth().Background(context.WithoutCancel(ctx), "end OAuth sessions", func(ctx context.Context) error { return p.applyEnd(ctx, e) })
	}
	return nil
}

// planEnd collects the tokens of the session and the clients that have them. Refresh
// tokens with offline_access outlive it (§2.7), access tokens never do.
func (p *Plugin) planEnd(ctx context.Context, s *betterauth.Session) (*endedSession, error) {
	conn, of := p.Auth().DB(), db.Eq("sessionId", s.ID)
	e := &endedSession{sessionID: s.ID, userID: s.UserID, issuer: p.issuerIn(ctx), plannedAt: time.Now()}
	access, err := conn.Find[AccessToken](ctx, db.Or(of, e.withoutSession()), db.NoLimit())
	if err != nil {
		return nil, err
	}
	refresh, err := conn.Find[RefreshToken](ctx, of, db.NoLimit())
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, t := range access {
		if text(t.SessionID) != s.ID {
			e.detached = append(e.detached, t.ID)
			continue
		}
		ids = append(ids, t.ClientID)
		if t.RevokedAt == nil {
			e.accessTokens = append(e.accessTokens, t.ID)
		}
	}
	for _, t := range refresh {
		ids = append(ids, t.ClientID)
		if t.RevokedAt == nil && !slices.Contains(t.Scopes, scopeOffline) {
			e.refreshTokens = append(e.refreshTokens, t.ID)
		}
	}
	if len(ids) == 0 {
		return e, nil
	}
	clients, err := conn.Find[Client](ctx, db.In("clientId", unique(ids)), db.NoLimit())
	if err != nil {
		return nil, err
	}
	for i := range clients {
		c := &clients[i]
		if is(c.Disabled) {
			continue
		}
		if text(c.FrontchannelLogoutURI) != "" {
			uri, err := c.logoutURI(e.issuer, s.ID)
			if err != nil {
				p.Auth().Logger().WarnContext(ctx, "front-channel logout: the URI of a client is not valid", "client", c.ClientID, "error", err)
			} else {
				e.frontchannel = append(e.frontchannel, uri)
			}
		}
		if text(c.BackchannelLogoutURI) == "" || p.config.OpaqueTokens { // nobody could verify the token
			continue
		}
		subject, err := p.subject(s.UserID, c)
		if err != nil {
			p.Auth().Logger().WarnContext(ctx, "back-channel logout: no subject for a client", "client", c.ClientID, "error", err)
			continue
		}
		e.clients = append(e.clients, endedClient{c, subject})
	}
	return e, nil
}

// planMargin is by how much the clocks of the servers that share a database may differ.
const planMargin = time.Minute

// withoutSession selects the recent access tokens of the user that have no session and
// may still be used.
func (e *endedSession) withoutSession() db.Query {
	return db.And(db.Eq("userId", e.userID), db.Eq("sessionId", nil), db.Eq("revoked", nil), db.Gte("createdAt", e.plannedAt.Add(-planMargin)))
}

// addLate adds the access tokens that were stored between the plan and the deletion.
// Databases with foreign keys have cleared their session, so nothing else tells that it
// has ended. None can come later: such a database refuses one for a session that is gone,
// and the others keep the session, which is looked up when the token is used.
//
// A token that a grant with offline_access gets in the same moment, but after the
// deletion, looks the same. Its client has to refresh once more.
func (p *Plugin) addLate(ctx context.Context, e *endedSession) error {
	tokens, err := p.Auth().DB().Find[AccessToken](ctx, e.withoutSession(), db.NoLimit())
	for _, t := range tokens {
		if !slices.Contains(e.detached, t.ID) && !slices.Contains(e.accessTokens, t.ID) {
			e.accessTokens = append(e.accessTokens, t.ID)
		}
	}
	return err
}

// issuerIn is issuer for work that may have no request.
func (p *Plugin) issuerIn(ctx context.Context) string {
	r, _ := betterauth.RequestFrom(ctx)
	return p.issuer(r)
}

func (p *Plugin) applyEnd(ctx context.Context, e *endedSession) error {
	conn, set, log := p.Auth().DB(), db.Patch{"revoked": time.Now()}, p.Auth().Logger()
	if err := p.addLate(ctx, e); err != nil {
		log.ErrorContext(ctx, "failed to look for access tokens that were issued while their session has ended", "error", err)
	}
	if len(e.accessTokens) > 0 {
		if _, err := conn.UpdateAll[AccessToken](ctx, set, db.In("id", e.accessTokens)); err != nil {
			log.ErrorContext(ctx, "failed to revoke the access tokens of a session", "error", err)
		}
	}
	if len(e.refreshTokens) > 0 {
		if _, err := conn.UpdateAll[RefreshToken](ctx, set, db.In("id", e.refreshTokens)); err != nil {
			log.ErrorContext(ctx, "failed to revoke the refresh tokens of a session", "error", err)
		}
	}
	if len(e.clients) == 0 {
		return nil
	}
	// One lookup of the key for all clients.
	key, err := p.jwt.SigningKey(ctx, jwt.KeySelector{})
	if err != nil {
		return err
	}
	var work group.Group
	for _, c := range e.clients {
		work.Go(func() error {
			o := jwt.SignOptions{Key: key, Type: logoutTokenType}
			if algorithm := text(c.client.IDTokenAlgorithm); algorithm != "" && algorithm != jose.HS256 {
				o.Key, o.Algorithm = nil, algorithm
			}
			switch err := p.tellClient(ctx, e, c, o); {
			case errors.Is(err, netx.ErrUnresolved), errors.As(err, new(*netx.NotPublicError)):
				log.WarnContext(ctx, "back-channel logout skipped, since not everybody can reach the backchannel_logout_uri", "client", c.client.ClientID, "error", err)
			case err != nil:
				log.WarnContext(ctx, "back-channel logout failed", "client", c.client.ClientID, "error", err)
			}
			return nil
		})
	}
	return work.Wait()
}

func (p *Plugin) tellClient(ctx context.Context, e *endedSession, c endedClient, o jwt.SignOptions) error {
	now := seconds()
	token, err := p.jwt.Sign(ctx, map[string]any{
		"iss": e.issuer, "aud": c.client.ClientID, "sub": c.subject, "sid": e.sessionID, "iat": now.Unix(),
		"exp": now.Add(logoutTokenTTL).Unix(), "jti": secret.RandomStringFrom(32, secret.Alphanumeric),
		"events": map[string]any{logoutEvent: map[string]any{}},
	}, o)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, logoutTimeout)
	defer cancel()
	body := strings.NewReader(url.Values{"logout_token": {token}}.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, *c.client.BackchannelLogoutURI, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := p.Auth().PublicClient().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.CopyN(io.Discard, res.Body, 4<<10)
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNoContent {
		return fmt.Errorf("the client answered with status %d", res.StatusCode)
	}
	return nil
}
