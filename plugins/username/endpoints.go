package username

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// SignInInput is the input of [API.SignIn].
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

// IsAvailableInput is the input of [API.IsAvailable].
type IsAvailableInput struct {
	Username string `json:"username" doc:"The username to check"`
}

// AvailableResult is the output of [API.IsAvailable].
type AvailableResult struct {
	Available bool `json:"available"`
}

func (p *Plugin) signIn(ctx context.Context, r *betterauth.Request, in *SignInInput) (betterauth.SignInEmailResult, error) {
	denied := ErrInvalidUsernameOrPassword.WithStatus(http.StatusUnauthorized)
	if in.Username == "" || in.Password == "" {
		p.Auth().Logger().WarnContext(ctx, "Username or password not found")
		return betterauth.SignInEmailResult{}, denied
	}
	refused, err := p.check(ctx, in.Username)
	if err != nil {
		return betterauth.SignInEmailResult{}, err
	}
	if refused != nil {
		return betterauth.SignInEmailResult{}, refused.WithStatus(http.StatusUnprocessableEntity)
	}
	if err := p.Auth().CheckPasswordLength(ctx, in.Password); err != nil {
		return betterauth.SignInEmailResult{}, err
	}
	user, err := p.find(ctx, in.Username)
	if err != nil {
		return betterauth.SignInEmailResult{}, err
	}
	id := "" // no user has it, so the check fails, but takes as long as others
	if user != nil {
		id = user.ID
	}
	if err := p.Auth().ConfirmPassword(ctx, id, in.Password); errors.Is(err, betterauth.ErrInvalidPassword) {
		p.Auth().Logger().WarnContext(ctx, "Invalid username or password")
		return betterauth.SignInEmailResult{}, denied
	} else if err != nil {
		return betterauth.SignInEmailResult{}, err
	}
	callbackURL := ""
	if in.CallbackURL != nil {
		callbackURL = *in.CallbackURL
	}
	if err := r.RequireVerifiedEmail(ctx, user, callbackURL); err != nil {
		return betterauth.SignInEmailResult{}, err
	}
	session, err := r.SignIn(ctx, user, betterauth.SignInOptions{
		Method: betterauth.MethodUsername, Password: true, Temporary: betterauth.SwitchOf(in.RememberMe != nil && !*in.RememberMe),
	})
	if errors.Is(err, betterauth.ErrInvalidPassword) {
		return betterauth.SignInEmailResult{}, denied
	}
	if err != nil {
		return betterauth.SignInEmailResult{}, err
	}
	if callbackURL != "" {
		r.ResponseHeader().Set("Location", callbackURL)
	}
	return betterauth.SignInEmailResult{
		Redirect: callbackURL != "", Token: session.Token, URL: in.CallbackURL, User: p.Auth().PublicUser(user),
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
		return AvailableResult{}, refused.WithStatus(http.StatusUnprocessableEntity)
	}
	user, err := p.find(ctx, in.Username)
	return AvailableResult{Available: err == nil && user == nil}, err
}
