package username

import (
	"context"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

const (
	signUpPath      = "/sign-up/email"
	updatePath      = "/update-user"
	adminUpdatePath = "/admin/update-user"
)

// checkBody checks names while they are as the user typed them. The database
// hooks only see them normalized.
func (p *Plugin) checkBody(ctx context.Context, r *betterauth.Request) error {
	body := r.Body()
	if body == nil {
		return nil
	}
	signUp := r.Path == signUpPath
	display, hasDisplay := body[displayColumn].(string)
	if _, given := body[usernameColumn]; signUp && hasDisplay && !given {
		// A display username that is also a valid username serves as both.
		refused, err := p.check(ctx, display)
		if err != nil {
			return err
		}
		if refused == nil {
			body[usernameColumn] = display
		}
	}
	name, hasName := body[usernameColumn].(string)
	if hasName {
		refused, err := p.check(ctx, name)
		if err != nil {
			return err
		}
		if refused != nil {
			return refused.WithStatus(http.StatusBadRequest)
		}
		// On an update beforeUpdate looks for the name, since only then the
		// session is known. A caller without one must not learn who has it.
		if signUp {
			if err := p.checkTaken(ctx, name, ""); err != nil {
				return err
			}
		}
	}
	if p.config.DisableDisplayUsername {
		return nil
	}
	if hasDisplay {
		if err := p.checkDisplay(ctx, display); err != nil {
			return err
		}
	}
	if signUp && name != "" && isEmpty(body[displayColumn]) {
		body[displayColumn] = name
	}
	return nil
}

func isEmpty(v any) bool { return v == nil || v == "" || v == false || v == 0.0 }

// checked reports whether checkBody has seen the names of this request.
func checked(r *betterauth.Request) bool {
	return r != nil && (r.Path == signUpPath || r.Path == updatePath)
}

func (p *Plugin) beforeCreate(ctx context.Context, u *betterauth.User) error {
	name, display := Username(u), DisplayUsername(u)
	if r, _ := betterauth.RequestFrom(ctx); name != "" && !checked(r) {
		if err := p.checkNames(ctx, name, display, ""); err != nil {
			return err
		}
	}
	if name != "" {
		u.Extra[usernameColumn] = p.config.Normalize(name)
	}
	switch {
	case p.config.DisableDisplayUsername:
	case display != "":
		u.Extra[displayColumn] = p.config.NormalizeDisplay(display)
	case name != "":
		u.Extra[displayColumn] = name
	}
	return nil
}

// checkNames checks names that did not come through checkBody. userID is the
// user who may already have the username.
func (p *Plugin) checkNames(ctx context.Context, name, display, userID string) error {
	refused, err := p.check(ctx, name)
	if err != nil {
		return err
	}
	if refused != nil {
		return refused.WithStatus(http.StatusBadRequest)
	}
	if err := p.checkTaken(ctx, name, userID); err != nil {
		return err
	}
	if display == "" {
		return nil
	}
	return p.checkDisplay(ctx, display)
}

func (p *Plugin) beforeUpdate(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
	set := u.Set
	name, hasName := set[usernameColumn].(string)
	display, _ := set[displayColumn].(string)
	r, _ := betterauth.RequestFrom(ctx)
	switch {
	case hasName && r != nil && r.Path == updatePath:
		if err := p.checkChange(ctx, r.Session(), name); err != nil {
			return err
		}
	case name != "" && !checked(r):
		if err := p.checkNames(ctx, name, display, target(r)); err != nil {
			return err
		}
	}
	if name != "" {
		set[usernameColumn] = p.config.Normalize(name)
	}
	if display != "" && !p.config.DisableDisplayUsername {
		set[displayColumn] = p.config.NormalizeDisplay(display)
	}
	return nil
}

// checkChange checks a username the current user wants. It may be empty after
// normalization.
func (p *Plugin) checkChange(ctx context.Context, s *betterauth.SessionUser, name string) error {
	current, id := "", ""
	if s != nil {
		current, id = Username(&s.User), s.User.ID
	}
	if p.config.Immutable && current != "" && current != p.config.Normalize(name) {
		return ErrImmutable.WithStatus(http.StatusBadRequest)
	}
	return p.checkTaken(ctx, name, id)
}

// target returns the id of the user a request changes, or "".
func target(r *betterauth.Request) string {
	if r == nil {
		return ""
	}
	if r.Path == adminUpdatePath {
		return js.String(r.Body()["userId"]) // numeric ids may come as numbers
	}
	if s := r.Session(); s != nil {
		return s.User.ID
	}
	return ""
}
