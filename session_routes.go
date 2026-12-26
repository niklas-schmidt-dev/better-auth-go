package betterauth

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

type sessionAPI struct {
	GetSession          *Endpoint[GetSessionInput, *GetSessionResult]
	ListSessions        *Endpoint[None, []PublicSession]
	RevokeSession       *Endpoint[RevokeSessionInput, StatusResult]
	RevokeSessions      *Endpoint[None, StatusResult]
	RevokeOtherSessions *Endpoint[None, StatusResult]
	UpdateSession       *Endpoint[UpdateSessionInput, *UpdateSessionResult]
}

// GetSessionInput is the input of get-session.
type GetSessionInput struct {
	DisableCookieCache bool `query:"disableCookieCache" check:"coerce,optional" doc:"Disable cookie cache and fetch session from database"`
	DisableRefresh     bool `query:"disableRefresh" check:"coerce,optional" doc:"Disable session refresh. Useful for checking session status, without updating the session"`
}

// GetSessionResult is the current session. The endpoint returns nil if the user
// is not signed in.
type GetSessionResult struct {
	Session *PublicSession `json:"session"`
	User    *PublicUser    `json:"user"`
	// NeedsRefresh asks the client to send a POST. It is only set with
	// SessionConfig.DeferRefresh.
	NeedsRefresh *bool `json:"needsRefresh,omitzero"`
}

// RevokeSessionInput is the input of revoke-session.
type RevokeSessionInput struct {
	Token string `json:"token" doc:"The token to revoke"`
}

// UpdateSessionInput holds new values for additional columns of the session.
type UpdateSessionInput struct {
	_      struct{}       `check:"record"`
	Fields map[string]any `json:",embed"`
}

// UpdateSessionResult is the updated session.
type UpdateSessionResult struct {
	Session *PublicSession `json:"session"`
}

func newSessionAPI(a *Auth) sessionAPI {
	return sessionAPI{
		GetSession: NewEndpoint(Spec{
			Name: "getSession", Methods: []string{"GET", "POST"}, Path: "/get-session",
			NeedsHeader: true, NoStore: true, IgnoreBody: true,
			Doc: Doc{Description: "Get the current session"},
		}, a.getSession),
		ListSessions: NewEndpoint(Spec{
			Name: "listSessions", Methods: []string{"GET"}, Path: "/list-sessions",
			NeedsHeader: true, Use: []Middleware{RequireFreshSession},
			Doc: Doc{OperationID: "listUserSessions", Description: "List all active sessions for the user"},
		}, a.listSessions),
		RevokeSession: NewEndpoint(Spec{
			Name: "revokeSession", Methods: []string{"POST"}, Path: "/revoke-session",
			NeedsHeader: true, Use: []Middleware{RequireStoredSession},
			Doc: Doc{Description: "Revoke a single session"},
		}, a.revokeSession),
		RevokeSessions: NewEndpoint(Spec{
			Name: "revokeSessions", Methods: []string{"POST"}, Path: "/revoke-sessions",
			NeedsHeader: true, Use: []Middleware{RequireStoredSession},
			Doc: Doc{Description: "Revoke all sessions for the user"},
		}, a.revokeSessions),
		RevokeOtherSessions: NewEndpoint(Spec{
			Name: "revokeOtherSessions", Methods: []string{"POST"}, Path: "/revoke-other-sessions",
			NeedsHeader: true, Use: []Middleware{RequireStoredSession},
			Doc: Doc{Description: "Revoke all other sessions for the user except the current one"},
		}, a.revokeOtherSessions),
		UpdateSession: NewEndpoint(Spec{
			Name: "updateSession", Methods: []string{"POST"}, Path: "/update-session",
			Use: []Middleware{RequireSession},
			Doc: Doc{Description: "Update the current session"},
		}, a.updateSession),
	}
}

func (a *Auth) getSession(ctx context.Context, r *Request, in *GetSessionInput) (*GetSessionResult, error) {
	// Hooks may read a session only if this request returns one.
	r.session = nil
	post := r.Method == http.MethodPost
	if post && !a.config.Session.DeferRefresh {
		return nil, ErrMethodNotAllowedDeferSessionRequired.With(http.StatusMethodNotAllowed)
	}
	res, err := r.lookupSession(ctx, sessionLookup{skipCache: in.DisableCookieCache, skipRefresh: in.DisableRefresh, post: post})
	if err != nil {
		if e, ok := err.(*Error); ok {
			if e.Is(ErrFailedToGetSession) {
				if err := r.EndSession(); err != nil {
					return nil, err
				}
			}
			return nil, err
		}
		a.log.ErrorContext(ctx, "failed to get the session", "error", err)
		return nil, ErrFailedToGetSession.With(http.StatusInternalServerError).Because(err)
	}
	r.session = res.session
	if res.session == nil {
		return nil, nil
	}
	return &GetSessionResult{a.PublicSession(&res.session.Session), a.PublicUser(&res.session.User), res.needsRefresh}, nil
}

func (a *Auth) listSessions(ctx context.Context, r *Request, _ *None) ([]PublicSession, error) {
	sessions, err := a.Sessions.ByUser(ctx, r.session.User.ID, true)
	if err != nil {
		a.log.ErrorContext(ctx, "failed to list sessions", "error", err)
		return nil, Status(http.StatusInternalServerError, "").Because(err)
	}
	out := make([]PublicSession, 0, len(sessions))
	for i := range sessions {
		if sessions[i].ExpiresAt.After(time.Now()) {
			out = append(out, *a.PublicSession(&sessions[i]))
		}
	}
	return out, nil
}

func (a *Auth) internalError(ctx context.Context, what string, err error) error {
	a.log.ErrorContext(ctx, "failed to "+what, "error", err)
	return &Error{Status: http.StatusInternalServerError, Code: "INTERNAL_SERVER_ERROR", Message: "Internal Server Error", Err: err}
}

func (a *Auth) revokeSession(ctx context.Context, r *Request, in *RevokeSessionInput) (StatusResult, error) {
	s, err := a.Sessions.Get(ctx, in.Token)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return StatusResult{}, err
	}
	if s != nil && s.Session.UserID == r.session.User.ID {
		if err := a.Sessions.Delete(ctx, in.Token); err != nil {
			return StatusResult{}, a.internalError(ctx, "revoke a session", err)
		}
		// A hook can keep the session.
		switch _, err := a.Sessions.Get(ctx, in.Token); {
		case err == nil:
			return StatusResult{Status: false}, nil
		case !errors.Is(err, db.ErrNotFound):
			return StatusResult{}, err
		}
	}
	if in.Token == r.session.Session.Token {
		if err := r.EndSession(); err != nil {
			return StatusResult{}, err
		}
	}
	return StatusResult{Status: true}, nil
}

func (a *Auth) revokeSessions(ctx context.Context, r *Request, _ *None) (StatusResult, error) {
	if err := a.Sessions.DeleteByUser(ctx, r.session.User.ID); err != nil {
		return StatusResult{}, a.internalError(ctx, "revoke sessions", err)
	}
	return StatusResult{Status: true}, r.EndSession()
}

func (a *Auth) revokeOtherSessions(ctx context.Context, r *Request, _ *None) (StatusResult, error) {
	sessions, err := a.Sessions.ByUser(ctx, r.session.User.ID, true)
	if err != nil {
		return StatusResult{}, err
	}
	sessions = slices.DeleteFunc(sessions, func(s Session) bool { return s.Token == r.session.Session.Token })
	// One by one, so that a hook that keeps a session keeps only that.
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(4)
	for i := range sessions {
		g.Go(func() error { return a.Sessions.Delete(ctx, sessions[i].Token) })
	}
	if err := g.Wait(); err != nil {
		return StatusResult{}, err
	}
	return StatusResult{Status: true}, nil
}

func (a *Auth) updateSession(ctx context.Context, r *Request, in *UpdateSessionInput) (*UpdateSessionResult, error) {
	fields, err := db.ParseUpdate(a.sessionColumns, in.Fields)
	if err != nil {
		return nil, InputError(err)
	}
	if len(fields) == 0 {
		return nil, Status(http.StatusBadRequest, "No fields to update")
	}
	set := db.Patch(fields)
	set["updatedAt"] = now()
	updated, err := a.Sessions.Update(ctx, r.session.Session.Token, set)
	if errors.Is(err, db.ErrNotFound) || errors.Is(err, ErrCancelWrite) {
		if a.stateful {
			// The cookie cache may still hold a session that was revoked.
			if err := r.EndSession(); err != nil {
				return nil, err
			}
			return nil, ErrFailedToGetSession.With(http.StatusUnauthorized)
		}
		s := r.session.Session
		s.Extra = maps.Clone(s.Extra)
		if err := s.apply(set, a.sessionColumns); err != nil {
			return nil, err
		}
		updated = &s
	} else if err != nil {
		return nil, err
	}
	if err := r.StartSession(ctx, &SessionUser{*updated, r.session.User}); err != nil {
		return nil, err
	}
	return &UpdateSessionResult{a.PublicSession(updated)}, nil
}
