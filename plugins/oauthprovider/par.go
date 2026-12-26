package oauthprovider

import (
	"context"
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

const (
	pathPush         = "/oauth2/par"
	requestURIPrefix = "urn:ietf:params:oauth:request_uri:"
	// A lifetime below ten minutes is what FAPI 2.0 asks for.
	maxPushLifetime = 10 * time.Minute

	codeInvalidRequestURI = "invalid_request_uri"
	invalidRequestURI     = "request_uri is invalid or expired"
)

func (c *PushedRequests) check() error {
	switch {
	case c.Required && !c.Enabled:
		return errors.New("PushedRequests.Required needs PushedRequests.Enabled")
	case c.ExpiresIn < time.Second || c.ExpiresIn >= maxPushLifetime:
		return errors.New("PushedRequests.ExpiresIn must be at least a second and below ten minutes")
	}
	return nil
}

// pushes reports whether clients can push authorization requests.
func (p *Plugin) pushes() bool {
	return p.config.PushedRequests.Enabled && slices.Contains(p.config.GrantTypes, oauth.GrantAuthorizationCode)
}

// PushInput has the parameters of an authorization request, see
// [AuthorizationRequest] for their names, next to the credentials of the client.
type PushInput struct {
	Parameters map[string]any `json:",embed"`
}

// PushResult refers to a pushed authorization request.
type PushResult struct {
	// RequestURI is the request_uri parameter of /oauth2/authorize. It works until a
	// code is issued for it.
	RequestURI string `json:"request_uri" doc:"Single-use reference to pass to the authorization endpoint"`
	ExpiresIn  int64  `json:"expires_in" doc:"Lifetime of request_uri in seconds"`
}

// pushedRequest is how a request is stored.
type pushedRequest struct {
	ClientID string         `json:"clientId"`
	Query    map[string]any `json:"query"`
}

// push stores an authorization request of a client (RFC 9126 §2).
func (p *Plugin) push(ctx context.Context, r *betterauth.Request, in *PushInput) (PushResult, error) {
	if !p.pushes() {
		return PushResult{}, bare(http.StatusNotFound)
	}
	params, err := p.readDirect(ctx, r, in.Parameters, "request_uri must not be pushed")
	if err != nil {
		return PushResult{}, err
	}
	req, err := decodeRequest(params)
	if err != nil {
		return PushResult{}, direct(err)
	}
	if _, err := p.validate(ctx, r, req, false); err != nil {
		return PushResult{}, direct(err)
	}
	if err := p.bindRequest(ctx, r, req); err != nil {
		return PushResult{}, err
	}
	if req.DPoPThumbprint != nil {
		params["dpop_jkt"] = *req.DPoPThumbprint
	}
	// As it was sent, since it is checked again when the browser comes with it.
	value, err := jsonx.Marshal(pushedRequest{req.ClientID, params})
	if err != nil {
		return PushResult{}, err
	}
	id, now := secret.RandomStringFrom(32, secret.Alphanumeric), time.Now()
	identifier, err := p.pushedIdentifier(ctx, requestURIPrefix+id)
	if err != nil {
		return PushResult{}, err
	}
	lifetime := p.config.PushedRequests.ExpiresIn.Truncate(time.Second)
	err = p.Auth().Verifications.Create(ctx, &betterauth.Verification{Identifier: identifier, Value: string(value), ExpiresAt: now.Add(lifetime)})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		err = Error(http.StatusInternalServerError, codeServerError, "unable to store the pushed authorization request")
	}
	if err != nil {
		return PushResult{}, err
	}
	r.SetStatus(http.StatusCreated)
	return PushResult{RequestURI: requestURIPrefix + id, ExpiresIn: int64(lifetime / time.Second)}, nil
}

// pushedIdentifier returns under which identifier a request is stored, or "" for a
// request_uri that this server has not made. Codes have others, so that none can be
// taken for the other.
func (p *Plugin) pushedIdentifier(ctx context.Context, uri string) (string, error) {
	id, ok := strings.CutPrefix(uri, requestURIPrefix)
	if !ok {
		return "", nil
	}
	stored, err := p.StoredToken(ctx, Token{KindRequestURI, id})
	return "pushed_authorization_request:" + stored, err
}

// loadedIdentifier is where a request is kept after the browser has come with it for
// the first time.
func loadedIdentifier(identifier string) string { return identifier + ":loaded" }

// loadPushed returns the parameters behind a request_uri. known is false if it is not
// one of this server, has expired or was used. Without parameters although it is
// known, it belongs to another client, and is gone now.
//
// It stays usable until a code is issued, so that the user can load the page again
// (RFC 9126 §4). The first visit moves it to a value that lives as long as the user
// may stay on the pages. Only one request can take the first value, so what it was
// moved to cannot come back after the code has used it up.
func (p *Plugin) loadPushed(ctx context.Context, uri, clientID string) (params map[string]any, known bool, err error) {
	if !p.pushes() {
		return nil, false, nil
	}
	identifier, err := p.pushedIdentifier(ctx, uri)
	if err != nil || identifier == "" {
		return nil, false, err
	}
	if params, known, err = p.loadedPush(ctx, identifier, clientID); known || err != nil {
		return params, known, err
	}
	store := p.Auth().Verifications
	v, err := store.Take(ctx, identifier)
	if errors.Is(err, db.ErrNotFound) {
		// Another first visit may have been faster.
		return p.loadedPush(ctx, identifier, clientID)
	}
	if err != nil {
		return nil, false, err
	}
	if params, err = decodePushed(v.Value, clientID); params == nil || err != nil {
		return nil, true, err
	}
	err = store.Create(ctx, &betterauth.Verification{
		Identifier: loadedIdentifier(identifier), Value: v.Value, ExpiresAt: time.Now().Add(p.config.Lifetimes.SignedQuery),
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, false, nil // no code could be issued for it
	}
	if err != nil {
		return nil, false, err
	}
	return params, true, nil
}

func (p *Plugin) loadedPush(ctx context.Context, identifier, clientID string) (params map[string]any, known bool, err error) {
	store, identifier := p.Auth().Verifications, loadedIdentifier(identifier)
	v, err := store.Get(ctx, identifier)
	if errors.Is(err, db.ErrNotFound) || err == nil && !v.ExpiresAt.After(time.Now()) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	params, err = decodePushed(v.Value, clientID)
	if err == nil && params == nil {
		err = store.Delete(ctx, identifier)
	}
	return params, true, err
}

// decodePushed returns nil for the request of another client.
func decodePushed(value, clientID string) (map[string]any, error) {
	var stored pushedRequest
	if err := jsonx.Unmarshal([]byte(value), &stored); err != nil {
		return nil, err
	}
	if stored.ClientID != clientID {
		return nil, nil
	}
	return stored.Query, nil
}

// usePushed uses a request_uri up. It returns false if another request was first.
func (p *Plugin) usePushed(ctx context.Context, uri string) (bool, error) {
	identifier, err := p.pushedIdentifier(ctx, uri)
	if err != nil || identifier == "" {
		return false, err
	}
	_, err = p.Auth().Verifications.Take(ctx, loadedIdentifier(identifier))
	if errors.Is(err, db.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}
