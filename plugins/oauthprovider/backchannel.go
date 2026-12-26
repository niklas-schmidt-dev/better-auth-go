package oauthprovider

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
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
	issuer        string
	accessTokens  []string // ids
	refreshTokens []string
	clients       []endedClient // to be told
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
	if e == nil {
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
		// The session is gone, so this must happen also if the browser does not wait
		// for the answer.
		p.Auth().Background(context.WithoutCancel(ctx), "end OAuth sessions", func(ctx context.Context) error { return p.applyEnd(ctx, e) })
	}
	return nil
}

// planEnd returns nil if no client has tokens of the session. Refresh tokens with
// offline_access outlive it (§2.7), access tokens never do.
func (p *Plugin) planEnd(ctx context.Context, s *betterauth.Session) (*endedSession, error) {
	conn, of := p.Auth().DB(), db.Eq("sessionId", s.ID)
	access, err := conn.Find[AccessToken](ctx, of, db.NoLimit())
	if err != nil {
		return nil, err
	}
	refresh, err := conn.Find[RefreshToken](ctx, of, db.NoLimit())
	if err != nil {
		return nil, err
	}
	e := &endedSession{sessionID: s.ID}
	var ids []string
	for _, t := range access {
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
		return nil, nil
	}
	if p.config.OpaqueTokens {
		return e, nil // nobody could verify a logout token
	}
	clients, err := conn.Find[Client](ctx, db.In("clientId", unique(ids)), db.NoLimit())
	if err != nil {
		return nil, err
	}
	for i := range clients {
		c := &clients[i]
		if text(c.BackchannelLogoutURI) == "" || is(c.Disabled) {
			continue
		}
		subject, err := p.subject(s.UserID, c)
		if err != nil {
			p.Auth().Logger().WarnContext(ctx, "back-channel logout: no subject for a client", "client", c.ClientID, "error", err)
			continue
		}
		e.clients = append(e.clients, endedClient{c, subject})
	}
	e.issuer = p.issuerIn(ctx)
	return e, nil
}

// issuerIn is configuredIssuer for work that may have no request.
func (p *Plugin) issuerIn(ctx context.Context) string {
	if r, ok := betterauth.RequestFrom(ctx); ok {
		return p.configuredIssuer(r)
	}
	if p.jwt != nil && p.jwt.Config().Issuer != "" {
		return p.jwt.Config().Issuer
	}
	return p.Auth().BaseURL()
}

func (p *Plugin) applyEnd(ctx context.Context, e *endedSession) error {
	conn, set, log := p.Auth().DB(), db.Patch{"revoked": time.Now()}, p.Auth().Logger()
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
	var wg sync.WaitGroup
	for _, c := range e.clients {
		wg.Go(func() {
			err := p.tellClient(ctx, e, c, jwt.SignOptions{Key: key, Type: logoutTokenType})
			if err != nil {
				log.WarnContext(ctx, "back-channel logout failed", "client", c.client.ClientID, "error", err)
			}
		})
	}
	wg.Wait()
	return nil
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
	client := *p.Auth().HTTPClient()
	// A redirect could lead to a host the registration would have refused.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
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
