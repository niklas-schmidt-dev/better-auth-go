package deviceauthorization

import (
	"context"
	"errors"
	"maps"
	"mime"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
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

// byUserCode returns the request a user has entered the code of. Codes of the
// application are compared as they are, first.
func (p *Plugin) byUserCode(ctx context.Context, typed string) (*DeviceCode, error) {
	for _, value := range []string{typed, normalizeUserCode(typed)} {
		if value == "" {
			continue
		}
		code, err := p.Auth().DB().First[DeviceCode](ctx, db.Eq("userCode", value))
		if errors.Is(err, db.ErrNotFound) || err == nil && code.UserCode != value { // some databases ignore case
			continue
		}
		if err != nil {
			return nil, err
		}
		if code.ExpiresAt.Before(time.Now()) {
			return nil, badRequest("expired_token", ErrExpiredUserCode)
		}
		return code, nil
	}
	return nil, badRequest("invalid_request", ErrInvalidUserCode)
}

// LookupInput looks up a user code.
type LookupInput struct {
	UserCode string `query:"user_code" doc:"The user code to verify"`
}

// LookupResult is the state of a request. Only its owner sees the client, the
// scope and what a [Grant] adds.
type LookupResult struct {
	UserCode string            `json:"user_code" doc:"The user code to verify"`
	Status   Status            `json:"status" doc:"Current status of the device authorization"`
	ClientID opt.Value[string] `json:"client_id,omitzero" doc:"The client requesting authorization, returned only to the authenticated user who owns this request"`
	Scope    opt.Value[string] `json:"scope,omitzero" doc:"The requested scopes, returned only to the authenticated user who owns this request"`
	Extra    map[string]any    `json:",embed"`
}

func (p *Plugin) lookup(ctx context.Context, r *betterauth.Request, in *LookupInput) (LookupResult, error) {
	code, err := p.byUserCode(ctx, in.UserCode)
	if err != nil {
		return LookupResult{}, err
	}
	s, err := r.AuthenticateStored(ctx)
	if err != nil {
		return LookupResult{}, err
	}
	if s != nil && (code.UserID == nil || *code.UserID == "") && code.Status == Pending {
		if code, err = p.claim(ctx, code, s.User.ID); err != nil {
			return LookupResult{}, err
		}
	}
	res := LookupResult{UserCode: in.UserCode, Status: code.Status}
	if s == nil || !code.ownedBy(s.User.ID) {
		return res, nil
	}
	res.ClientID, res.Scope = opt.FromPtr(code.ClientID), opt.FromPtr(code.Scope)
	if g := p.config.Grant; g != nil && g.Describe != nil {
		more, err := g.Describe(ctx, code)
		if err != nil {
			return LookupResult{}, err
		}
		res.Extra = maps.Clone(more)
		for _, own := range []string{"user_code", "status", "client_id", "scope"} {
			delete(res.Extra, own)
		}
	}
	return res, nil
}

// claim ties a request to the user, unless somebody was faster. It returns the
// row as it is afterwards.
func (p *Plugin) claim(ctx context.Context, code *DeviceCode, userID string) (*DeviceCode, error) {
	conn := p.Auth().DB()
	free := db.Eq("userId", nil)
	if code.UserID != nil {
		free = db.Eq("userId", "")
	}
	claimed, err := conn.Update[DeviceCode](ctx, db.Patch{"userId": userID}, db.Eq("id", code.ID), db.Eq("status", Pending), free)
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

// decide approves or denies a request. Only the user who has looked it up can.
func (p *Plugin) decide(ctx context.Context, r *betterauth.Request, userCode string, status Status) error {
	s, err := r.AuthenticateStored(ctx)
	if err != nil {
		return err
	}
	if s == nil {
		return protocolError(http.StatusUnauthorized, "unauthorized", ErrNotAuthenticated.Message).Because(ErrNotAuthenticated)
	}
	code, err := p.byUserCode(ctx, userCode)
	switch {
	case err != nil:
		return err
	case code.Status != Pending:
		return badRequest("invalid_request", ErrAlreadyProcessed)
	case code.UserID == nil || *code.UserID == "":
		return badRequest("invalid_request", ErrNotClaimed)
	case !code.ownedBy(s.User.ID):
		verb := "approve"
		if status == Denied {
			verb = "deny"
		}
		return protocolError(http.StatusForbidden, "access_denied", "You are not authorized to "+verb+" this device authorization")
	}
	_, err = p.Auth().DB().Update[DeviceCode](ctx, db.Patch{"status": status},
		db.Eq("id", code.ID), db.Eq("status", Pending), db.Eq("userId", s.User.ID))
	if errors.Is(err, db.ErrNotFound) {
		return badRequest("invalid_request", ErrAlreadyProcessed)
	}
	return err
}
