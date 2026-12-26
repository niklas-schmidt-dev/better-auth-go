package username

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// SignInInput is the input of Plugin.SignIn.
type SignInInput struct {
	Username string `json:"username" doc:"The username of the user"`
	Password string `json:"password" doc:"The password of the user"`
	// RememberMe keeps the user signed in after the browser is closed unless it
	// points to false.
	RememberMe *bool `json:"rememberMe" doc:"Remember the user session"`
	// CallbackURL is returned for the client to go to. It is also where the link
	// of a verification mail leads.
	CallbackURL *string `json:"callbackURL" doc:"URL to redirect to after sign in (also used as the redirect target for email verification when required)"`
}

// IsAvailableInput is the input of Plugin.IsAvailable.
type IsAvailableInput struct {
	Username string `json:"username" doc:"The username to check"`
}

// AvailableResult is the output of Plugin.IsAvailable.
type AvailableResult struct {
	Available bool `json:"available"`
}

func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, in *SignInInput) (*betterauth.SignInEmailResult, error) {
	denied := ErrInvalidUsernameOrPassword.With(http.StatusUnauthorized)
	if in.Username == "" || in.Password == "" {
		p.auth.Logger().WarnContext(ctx, "Username or password not found")
		return nil, denied
	}
	refused, err := p.check(ctx, in.Username)
	if err != nil {
		return nil, err
	}
	if refused != nil {
		return nil, refused.With(http.StatusUnprocessableEntity)
	}
	if err := p.auth.CheckPasswordLength(ctx, in.Password); err != nil {
		return nil, err
	}
	user, err := p.find(ctx, in.Username)
	if err != nil {
		return nil, err
	}
	id := "" // no user has it, so the check fails, but takes as long as others
	if user != nil {
		id = user.ID
	}
	if err := p.auth.ConfirmPassword(ctx, id, in.Password); errors.Is(err, betterauth.ErrInvalidPassword) {
		p.auth.Logger().WarnContext(ctx, "Invalid username or password")
		return nil, denied
	} else if err != nil {
		return nil, err
	}
	callbackURL := ""
	if in.CallbackURL != nil {
		callbackURL = *in.CallbackURL
	}
	if err := r.RequireVerifiedEmail(ctx, user, callbackURL); err != nil {
		return nil, err
	}
	session, err := r.SignIn(ctx, user, in.RememberMe != nil && !*in.RememberMe)
	if errors.Is(err, betterauth.ErrInvalidPassword) {
		return nil, denied
	}
	if err != nil {
		return nil, err
	}
	if callbackURL != "" {
		r.ResponseHeader().Set("Location", callbackURL)
	}
	return &betterauth.SignInEmailResult{
		Redirect: callbackURL != "", Token: session.Token, URL: in.CallbackURL, User: p.auth.PublicUser(user),
	}, nil
}

func (p *Plugin) isAvailable(ctx context.Context, _ *betterauth.Request, in *IsAvailableInput) (AvailableResult, error) {
	refused, err := ErrInvalid, error(nil)
	if in.Username != "" {
		refused, err = p.check(ctx, in.Username)
	}
	if err != nil {
		return AvailableResult{}, err
	}
	if refused != nil {
		return AvailableResult{}, refused.With(http.StatusUnprocessableEntity)
	}
	user, err := p.find(ctx, in.Username)
	return AvailableResult{Available: err == nil && user == nil}, err
}
