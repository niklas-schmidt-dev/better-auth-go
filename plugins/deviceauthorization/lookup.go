package deviceauthorization

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"mime"
	"net/http"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

// userCodeLetters leaves out letters and digits that look alike.
const userCodeLetters = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func isForm(r *http.Request) bool {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return media == "application/x-www-form-urlencoded"
}

// normalizeUserCode returns what the user means, or "" for a code that is not
// made of userCodeLetters.
func normalizeUserCode(typed string) string {
	code := strings.Map(func(c rune) rune {
		switch {
		case c >= 'a' && c <= 'z':
			return c - 'a' + 'A'
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			return c
		}
		return -1
	}, typed)
	if strings.Trim(code, userCodeLetters) != "" {
		return ""
	}
	return code
}

// FindByUserCode returns the request with the code that a user has entered, whatever
// its state is. Codes are compared as they are first, then without punctuation and in
// upper case. Without such a request the error is [ErrInvalidUserCode].
func (p *Plugin) FindByUserCode(ctx context.Context, typed string) (*DeviceCode, error) {
	for _, value := range []string{typed, normalizeUserCode(typed)} {
		if value == "" {
			continue
		}
		code, err := p.Auth().DB().First[DeviceCode](ctx, db.Eq("userCode", value))
		if errors.Is(err, db.ErrNotFound) || err == nil && code.UserCode != value { // some databases ignore case
			continue
		}
		return code, err
	}
	return nil, badRequest("invalid_request", ErrInvalidUserCode)
}

// find is FindByUserCode for the endpoints of this plugin, which do not serve codes
// that a grant lets users approve elsewhere.
func (p *Plugin) find(ctx context.Context, typed string) (*DeviceCode, error) {
	code, err := p.FindByUserCode(ctx, typed)
	if err != nil {
		return nil, err
	}
	if g := p.config.Grant; g != nil && g.CheckApproval != nil {
		if err := g.CheckApproval(ctx, code); err != nil {
			return nil, err
		}
	}
	return code, nil
}

// CheckPending returns an error unless the request still waits for a decision:
// [ErrExpiredUserCode] or [ErrAlreadyProcessed].
func (c *DeviceCode) CheckPending() error {
	if c.ExpiresAt.Before(js.Now()) {
		return badRequest("expired_token", ErrExpiredUserCode)
	}
	if c.Status != Pending {
		return badRequest("invalid_request", ErrAlreadyProcessed)
	}
	return nil
}

// LookupInput looks up a user code.
type LookupInput struct {
	UserCode string `query:"user_code" doc:"The user code to verify"`
}

// LookupResult is the state of a request. Only its owner sees the client and the
// scope.
type LookupResult struct {
	UserCode string            `json:"user_code" doc:"The user code to verify"`
	Status   Status            `json:"status" doc:"Current status of the device authorization"`
	ClientID opt.Value[string] `json:"client_id,omitzero" doc:"The client requesting authorization, returned only to the authenticated user who owns this request"`
	Scope    opt.Value[string] `json:"scope,omitzero" doc:"The requested scopes, returned only to the authenticated user who owns this request"`
}

func (p *Plugin) lookup(ctx context.Context, r *betterauth.Request, in *LookupInput) (LookupResult, error) {
	code, err := p.find(ctx, in.UserCode)
	if err != nil {
		return LookupResult{}, err
	}
	if code.ExpiresAt.Before(js.Now()) {
		return LookupResult{}, badRequest("expired_token", ErrExpiredUserCode)
	}
	s, err := r.AuthenticateStored(ctx)
	if err != nil {
		return LookupResult{}, err
	}
	if s != nil && !code.claimed() && code.Status == Pending {
		if code, err = p.claim(ctx, code, s.User.ID); err != nil {
			return LookupResult{}, err
		}
	}
	res := LookupResult{UserCode: in.UserCode, Status: code.Status}
	if s != nil && code.ownedBy(s.User.ID) {
		res.ClientID, res.Scope = opt.FromPtr(code.ClientID), opt.FromPtr(code.Scope)
	}
	return res, nil
}

// claim ties a request to the user, unless somebody was faster. It returns the
// row as it is afterwards.
func (p *Plugin) claim(ctx context.Context, code *DeviceCode, userID string) (*DeviceCode, error) {
	conn := p.Auth().DB()
	claimed, err := conn.Update[DeviceCode](ctx, db.Patch{"userId": userID}, db.Eq("id", code.ID), db.Eq("status", Pending), db.Eq("userId", code.UserID))
	if errors.Is(err, db.ErrNotFound) {
		// Perhaps this user was faster in another window.
		claimed, err = conn.First[DeviceCode](ctx, db.Eq("id", code.ID))
	}
	if errors.Is(err, db.ErrNotFound) {
		return nil, badRequest("invalid_request", ErrInvalidUserCode)
	}
	return claimed, err
}

// DecisionInput names a request by its user code.
type DecisionInput struct {
	UserCode string `json:"userCode" doc:"The user code to approve or deny"`
}

// decide approves or denies a request that the user has looked up.
func (p *Plugin) decide(ctx context.Context, r *betterauth.Request, userCode string, status Status) error {
	s, err := r.AuthenticateStored(ctx)
	if err != nil {
		return err
	}
	if s == nil {
		return protocolError(http.StatusUnauthorized, "unauthorized", ErrNotAuthenticated.Message).Because(ErrNotAuthenticated)
	}
	code, err := p.find(ctx, userCode)
	if err != nil {
		return err
	}
	if err := code.CheckPending(); err != nil {
		return err
	}
	if !code.claimed() {
		return badRequest("invalid_request", ErrNotClaimed)
	}
	return p.Decide(ctx, code, Decision{Status: status, UserID: s.User.ID})
}

// Decision is the answer of a user to a request.
type Decision struct {
	Status Status // Approved or Denied
	UserID string
	// Fields are other columns to change with it, such as those of a [Grant] or the
	// scope, if the user has narrowed it.
	Fields db.Patch
}

// Decide records a decision about a request. The request belongs to the user from
// then on, if nobody has looked it up before. If it belongs to somebody else the
// error is access_denied.
//
// Of several decisions the first one counts. The others, and one that comes too late,
// get the error of [DeviceCode.CheckPending]. The caller has to make sure that the
// user knows what the decision is about.
func (p *Plugin) Decide(ctx context.Context, code *DeviceCode, d Decision) error {
	verb := "approve"
	switch d.Status {
	case Approved:
	case Denied:
		verb = "deny"
	default:
		return fmt.Errorf("deviceauthorization: %q is no decision", d.Status)
	}
	if code.claimed() && !code.ownedBy(d.UserID) {
		return protocolError(http.StatusForbidden, "access_denied", "You are not authorized to "+verb+" this device authorization")
	}
	set := maps.Clone(d.Fields)
	if set == nil {
		set = db.Patch{}
	}
	set["userId"], set["status"] = d.UserID, d.Status
	now := js.Now()
	_, err := p.Auth().DB().Update[DeviceCode](ctx, set,
		db.Eq("id", code.ID), db.Eq("status", Pending), db.Eq("userId", code.UserID), db.Gt("expiresAt", now))
	if !errors.Is(err, db.ErrNotFound) {
		return err
	}
	if !code.ExpiresAt.After(now) {
		return badRequest("expired_token", ErrExpiredUserCode)
	}
	return badRequest("invalid_request", ErrAlreadyProcessed)
}
