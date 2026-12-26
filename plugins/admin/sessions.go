package admin

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// BanUserInput is the input of BanUser.
type BanUserInput struct {
	UserID    string `json:"userId" check:"coerce" doc:"The user id"`
	BanReason string `json:"banReason" check:"optional" doc:"The reason for the ban"`
	// BanExpiresIn is in seconds. Without it Config.DefaultBanDuration applies.
	BanExpiresIn float64 `json:"banExpiresIn" check:"optional" doc:"The number of seconds until the ban expires"`
}

func (p *Plugin) banUser(ctx context.Context, r *betterauth.Request, in *BanUserInput) (*UserResult, error) {
	if err := p.require(r, UserBan, ErrNotAllowedToBanUsers); err != nil {
		return nil, err
	}
	if _, err := p.user(ctx, in.UserID); err != nil {
		return nil, err
	}
	if in.UserID == r.Session().User.ID {
		return nil, ErrCannotBanYourself.WithStatus(http.StatusBadRequest)
	}
	t := time.Now()
	set := db.Patch{"banned": true, "banReason": or(in.BanReason, p.config.DefaultBanReason), "banExpires": nil, "updatedAt": t}
	if in.BanExpiresIn != 0 {
		set["banExpires"] = t.Add(seconds(in.BanExpiresIn))
	} else if d := p.config.DefaultBanDuration; d > 0 {
		set["banExpires"] = t.Add(d)
	}
	u, err := p.change(ctx, in.UserID, set)
	if err != nil {
		return nil, err
	}
	if err := p.Auth().Sessions.DeleteByUser(ctx, in.UserID); err != nil {
		return nil, err
	}
	return &UserResult{u}, nil
}

// seconds converts a number from a client, which may be far too large for a
// time.Duration.
func seconds(n float64) time.Duration {
	const century = 100 * 365 * 24 * time.Hour
	return time.Duration(max(-1, min(n/century.Seconds(), 1)) * float64(century))
}

func notBanned() db.Patch { return db.Patch{"banned": false, "banReason": nil, "banExpires": nil} }

func (p *Plugin) unbanUser(ctx context.Context, r *betterauth.Request, in *UserInput) (*UserResult, error) {
	if err := p.require(r, UserBan, ErrNotAllowedToBanUsers); err != nil {
		return nil, err
	}
	if _, err := p.user(ctx, in.UserID); err != nil {
		return nil, err
	}
	u, err := p.change(ctx, in.UserID, notBanned())
	if err != nil {
		return nil, err
	}
	return &UserResult{u}, nil
}

// ListUserSessionsResult is the output of ListUserSessions.
type ListUserSessionsResult struct {
	Sessions []betterauth.PublicSession `json:"sessions"`
}

func (p *Plugin) listUserSessions(ctx context.Context, r *betterauth.Request, in *UserInput) (*ListUserSessionsResult, error) {
	if err := p.require(r, SessionList, ErrNotAllowedToListSessions); err != nil {
		return nil, err
	}
	sessions, err := p.Auth().Sessions.AllByUser(ctx, in.UserID)
	if err != nil {
		return nil, err
	}
	res := &ListUserSessionsResult{Sessions: make([]betterauth.PublicSession, len(sessions))}
	for i := range sessions {
		res.Sessions[i] = *p.Auth().PublicSession(&sessions[i])
	}
	return res, nil
}

// RevokeUserSessionInput is the input of RevokeUserSession.
type RevokeUserSessionInput struct {
	SessionToken string `json:"sessionToken" doc:"The session token"`
}

// revokeUserSession reports no success if a hook keeps the session.
func (p *Plugin) revokeUserSession(ctx context.Context, r *betterauth.Request, in *RevokeUserSessionInput) (res betterauth.SuccessResult, err error) {
	if err := p.require(r, SessionRevoke, ErrNotAllowedToRevokeSessions); err != nil {
		return res, err
	}
	if err := p.Auth().Sessions.Delete(ctx, in.SessionToken); err != nil {
		return res, err
	}
	_, err = p.Auth().Sessions.Get(ctx, in.SessionToken)
	if errors.Is(err, db.ErrNotFound) {
		return betterauth.SuccessResult{Success: true}, nil
	}
	return res, err
}

func (p *Plugin) revokeUserSessions(ctx context.Context, r *betterauth.Request, in *UserInput) (res betterauth.SuccessResult, err error) {
	if err := p.require(r, SessionRevoke, ErrNotAllowedToRevokeSessions); err != nil {
		return res, err
	}
	if err := p.Auth().Sessions.DeleteByUser(ctx, in.UserID); err != nil {
		return res, err
	}
	return betterauth.SuccessResult{Success: true}, nil
}

// SessionResult is the session the browser has now.
type SessionResult struct {
	Session *betterauth.PublicSession `json:"session"`
	User    *betterauth.PublicUser    `json:"user"`
}

func (p *Plugin) result(s *betterauth.SessionUser) *SessionResult {
	return &SessionResult{p.Auth().PublicSession(&s.Session), p.Auth().PublicUser(&s.User)}
}

// adminCookie keeps the session of the administrator during an impersonation, as
// "<token>:<whether it is temporary>".
const adminCookie = "admin_session"

func (p *Plugin) impersonateUser(ctx context.Context, r *betterauth.Request, in *UserInput) (*SessionResult, error) {
	if err := p.require(r, UserImpersonate, ErrNotAllowedToImpersonateUsers); err != nil {
		return nil, err
	}
	target, err := p.user(ctx, in.UserID)
	if err != nil {
		return nil, err
	}
	if p.isAdmin(target) && !p.config.AllowImpersonatingAdmins {
		if err := p.require(r, UserImpersonateAdmins, ErrCannotImpersonateAdmins); err != nil {
			return nil, err
		}
	}
	current := r.Session()
	session, err := p.Auth().Sessions.Create(ctx, betterauth.SessionParams{
		UserID: target.ID, Temporary: betterauth.On,
		Customize: func(s *betterauth.Session) {
			s.ExpiresAt = time.Now().Add(p.config.ImpersonationDuration)
			s.Extra["impersonatedBy"] = current.User.ID
		},
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, ErrFailedToCreateUser.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return nil, err
	}
	temporary := ""
	if r.Temporary() {
		temporary = "true"
	}
	if err := r.EndSession(); err != nil {
		return nil, err
	}
	c := r.NewCookie("session_token", p.Auth().Config().Session.ExpiresIn)
	c.Name = r.NewCookie(adminCookie, 0).Name
	c.Value = current.Session.Token + ":" + temporary
	if err := r.SetSignedCookie(c); err != nil {
		return nil, err
	}
	s := &betterauth.SessionUser{Session: *session, User: *target}
	if err := r.StartSession(ctx, s); err != nil {
		return nil, err
	}
	return p.result(s), nil
}

var errNoAdminSession = betterauth.StatusError(http.StatusInternalServerError, "Failed to find admin session")

func (p *Plugin) stopImpersonating(ctx context.Context, r *betterauth.Request, _ *betterauth.None) (*SessionResult, error) {
	current, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, betterauth.StatusError(http.StatusUnauthorized, "")
	}
	adminID := ImpersonatedBy(&current.Session)
	if adminID == "" {
		return nil, errNotImpersonating
	}
	admin, err := p.Auth().Users.Get(ctx, adminID)
	if errors.Is(err, db.ErrNotFound) {
		return nil, betterauth.StatusError(http.StatusInternalServerError, "Failed to find user")
	}
	if err != nil {
		return nil, err
	}
	c := r.NewCookie(adminCookie, 0)
	value, ok := r.SignedCookie(c.Name)
	if !ok || value == "" {
		return nil, errNoAdminSession
	}
	token, temporary, _ := strings.Cut(value, ":")
	own, err := p.Auth().Sessions.Get(ctx, token)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return nil, err
	}
	if own == nil || own.Session.UserID != admin.ID {
		return nil, errNoAdminSession
	}
	if err := p.Auth().Sessions.Delete(ctx, current.Session.Token); err != nil {
		return nil, err
	}
	r.SetTemporary(temporary != "")
	if err := r.StartSession(ctx, own); err != nil {
		return nil, err
	}
	if err := r.ExpireCookie(c); err != nil {
		return nil, err
	}
	return p.result(own), nil
}
