package anonymous

import (
	"context"
	"errors"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// secondFactor is implemented by plugins that ask for more after a sign-in, such
// as twofactor.Plugin.
type secondFactor interface {
	betterauth.Plugin
	// RequiresSecondFactor reports whether the sign-in that r has just performed
	// waits for another step.
	RequiresSecondFactor(ctx context.Context, r *betterauth.Request) (bool, error)
}

const stateMember = "anonymousUserId"

// rememberInState keeps the anonymous user in the state of an OAuth flow. The
// browser that returns from the provider may be another one without the session
// cookie, for example the one inside a mobile app.
func (p *Plugin) rememberInState(ctx context.Context, r *betterauth.Request) error {
	s, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{DisableRefresh: true})
	if err != nil {
		return err
	}
	if s != nil && IsAnonymous(&s.User) {
		r.OAuth().AddData(stateMember, s.User.ID)
	}
	return nil
}

// previous returns the anonymous session from before the sign-in, or nil.
func (p *Plugin) previous(ctx context.Context, r *betterauth.Request) (*betterauth.SessionUser, error) {
	// Looking for the old session may delete or refresh its cookies, which must
	// not touch those of the new one.
	h := r.ResponseHeader()
	cookies := slices.Clone(h["Set-Cookie"])
	s, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{DisableRefresh: true})
	h["Set-Cookie"] = cookies
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to load the session", "error", err)
	}
	if s != nil && IsAnonymous(&s.User) {
		return s, nil
	}

	state := r.OAuth().State()
	if state == nil {
		return nil, nil
	}
	id, _ := state.ServerData[stateMember].(string)
	user, err := p.Auth().Users.Get(ctx, id)
	if errors.Is(err, db.ErrNotFound) || err == nil && !IsAnonymous(user) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sessions, err := p.Auth().Sessions.ByUser(ctx, id)
	if err != nil || len(sessions) == 0 {
		return nil, err
	}
	return &betterauth.SessionUser{Session: sessions[0], User: *user}, nil
}

// links reports whether a sign-in with the method takes over an anonymous user.
// The TypeScript plugin leaves out these methods, and a user must not depend on
// which server answers.
func links(m betterauth.SignInMethod) bool {
	switch m {
	case "", betterauth.MethodOIDC, betterauth.MethodSAML, betterauth.MethodTwoFactor:
		return false
	}
	return true
}

// link runs after a sign-in and replaces the anonymous user by the new one.
func (p *Plugin) link(ctx context.Context, r *betterauth.Request) error {
	next := r.NewSession()
	if next == nil || !links(next.Method) {
		return nil
	}
	old, err := p.previous(ctx, r)
	if err != nil || old == nil {
		return err
	}
	if p.factor != nil {
		// The user is not signed in yet.
		if waits, err := p.factor.RequiresSecondFactor(ctx, r); waits || err != nil {
			return err
		}
	}
	if p.config.OnLink != nil {
		if err := p.config.OnLink(ctx, Link{Anonymous: old, New: &next.SessionUser}); err != nil {
			return err
		}
	}
	if p.config.DisableDeletion || next.User.ID == old.User.ID || IsAnonymous(&next.User) {
		return nil
	}
	if err := p.Auth().Users.Delete(ctx, old.User.ID); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "Failed to clean up anonymous user during post-link cleanup", "user", old.User.ID, "error", err)
	}
	return nil
}
