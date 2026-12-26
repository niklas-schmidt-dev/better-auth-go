// Package loginhistory is an example of a plugin. It keeps a list of the
// sign-ins of every user and lets users see and tidy up their own.
// docs/writing-plugins.md goes through it.
package loginhistory

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Entry is one sign-in.
type Entry struct {
	ID        string    `db:"id" json:"id"`
	UserID    string    `db:"userId,index,ref=user.id" json:"userId"`
	IPAddress *string   `db:"ipAddress" json:"ipAddress"`
	UserAgent *string   `db:"userAgent" json:"userAgent"`
	CreatedAt time.Time `db:"createdAt,default=now" json:"createdAt"`
}

// TableKey implements db.Model.
func (Entry) TableKey() string { return "loginHistory" }

// ErrTooRecent refuses to forget a sign-in that the user may not have seen yet.
var ErrTooRecent = betterauth.NewError("LOGIN_HISTORY_ENTRY_TOO_RECENT", "This sign-in is too recent to be removed")

// Config configures the plugin.
type Config struct {
	// Keep is the number of entries per user, 50 by default.
	Keep int
	// MinAge is how old an entry must be to be removed, 1 day by default.
	MinAge time.Duration
}

// Plugin records sign-ins. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
}

// API holds the endpoints.
type API struct {
	// List returns the latest sign-ins of the current user.
	List *betterauth.Endpoint[ListInput, ListResult]
	// Forget removes an old one.
	Forget *betterauth.Endpoint[ForgetInput, betterauth.SuccessResult]
}

// New returns the plugin, which belongs to one server.
func New(c Config) *Plugin {
	c.Keep = cmp.Or(c.Keep, 50)
	c.MinAge = cmp.Or(c.MinAge, 24*time.Hour)
	p := &Plugin{config: c}
	p.API.List = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listLoginHistory", Methods: []string{http.MethodGet}, Path: "/login-history/list",
		Use: []betterauth.Middleware{betterauth.NeedSession},
		Doc: betterauth.Doc{Description: "List the latest sign-ins of the current user"},
	}, p.list)
	p.API.Forget = betterauth.NewEndpoint(betterauth.Spec{
		Name: "forgetLoginHistoryEntry", Methods: []string{http.MethodPost}, Path: "/login-history/forget",
		Use: []betterauth.Middleware{betterauth.NeedSession},
		Doc: betterauth.Doc{Description: "Remove an old sign-in from the history"},
	}, p.forget)
	return p
}

// ListInput selects entries.
type ListInput struct {
	Limit int `query:"limit" check:"coerce,int,min=1,max=100" default:"20" doc:"The number of sign-ins to return"`
}

// ListResult holds the latest sign-ins, newest first.
type ListResult struct {
	Entries []Entry `json:"entries"`
}

// ForgetInput names an entry.
type ForgetInput struct {
	ID string `json:"id" check:"nonempty" doc:"The id of the entry"`
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "login-history" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.config.Keep < 0 || p.config.MinAge < 0 {
		return errors.New("Keep and MinAge must not be negative")
	}
	reg.Endpoints(&p.API)
	reg.Tables(db.TableOf[Entry]())
	reg.Errors(ErrTooRecent)
	reg.RateLimit(betterauth.Paths("/login-history/**"), betterauth.RateLimitRule{Window: time.Minute, Max: 30})
	reg.DatabaseHooks(betterauth.DatabaseHooks{
		Session: betterauth.Hooks[betterauth.Session]{AfterCreate: p.record},
		User:    betterauth.Hooks[betterauth.User]{BeforeDelete: p.forgetUser},
	})
	return nil
}

// record runs after the session was stored. A failure must not undo the
// sign-in, so it goes to the log.
func (p *Plugin) record(ctx context.Context, s *betterauth.Session) error {
	p.Auth().Background(ctx, "record sign-in", func(ctx context.Context) error {
		e := &Entry{UserID: s.UserID, IPAddress: s.IPAddress, UserAgent: s.UserAgent}
		if err := p.Auth().DB().Insert(ctx, e); err != nil {
			return err
		}
		return p.prune(ctx, s.UserID)
	})
	return nil
}

// prune deletes what is older than the newest Keep entries.
func (p *Plugin) prune(ctx context.Context, userID string) error {
	old, err := p.Auth().DB().Find[Entry](ctx, db.Eq("userId", userID), db.OrderByDesc("createdAt"), db.Offset(p.config.Keep))
	if err != nil || len(old) == 0 {
		return err
	}
	ids := make([]string, len(old))
	for i, e := range old {
		ids[i] = e.ID
	}
	_, err = p.Auth().DB().Delete[Entry](ctx, db.In("id", ids))
	return err
}

// forgetUser runs in the transaction that deletes the user. SQL databases also
// cascade; MongoDB does not.
func (p *Plugin) forgetUser(ctx context.Context, u *betterauth.User) error {
	_, err := p.Auth().DB().Delete[Entry](ctx, db.Eq("userId", u.ID))
	return err
}

func (p *Plugin) list(ctx context.Context, r *betterauth.Request, in *ListInput) (ListResult, error) {
	entries, err := p.Auth().DB().Find[Entry](ctx,
		db.Eq("userId", r.Session().User.ID), db.OrderByDesc("createdAt"), db.Limit(in.Limit))
	if err != nil {
		return ListResult{}, err
	}
	return ListResult{Entries: entries}, nil
}

func (p *Plugin) forget(ctx context.Context, r *betterauth.Request, in *ForgetInput) (betterauth.SuccessResult, error) {
	// Owned answers 404 for an unknown id and 403 for the entry of somebody else.
	e, err := r.Owned(ctx, in.ID, func(e *Entry) string { return e.UserID })
	if err != nil {
		return betterauth.SuccessResult{}, err
	}
	if time.Since(e.CreatedAt) < p.config.MinAge {
		return betterauth.SuccessResult{}, ErrTooRecent.WithStatus(http.StatusBadRequest)
	}
	if _, err := p.Auth().DB().Delete[Entry](ctx, db.Eq("id", e.ID)); err != nil {
		return betterauth.SuccessResult{}, err
	}
	return betterauth.SuccessResult{Success: true}, nil
}
