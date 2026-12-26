package passkey

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// VerifyRegistrationInput is the input of Plugin.VerifyRegistration.
type VerifyRegistrationInput struct {
	// Response is the new credential in its JSON form.
	Response any `json:"response"`
	// Name labels the passkey.
	Name string `json:"name" check:"optional,trim" doc:"Name of the passkey"`
	// CreateSession also signs the user in.
	CreateSession bool `json:"createSession" check:"optional" doc:"Create a session after registering the passkey"`
}

// RegistrationResult is the output of Plugin.VerifyRegistration.
type RegistrationResult struct {
	Passkey
	// Session and User are only set with CreateSession.
	Session *betterauth.PublicSession `json:"session,omitzero"`
	User    *betterauth.PublicUser    `json:"user,omitzero"`
}

func (p *Plugin) verifyRegistration(ctx context.Context, r *betterauth.Request, in *VerifyRegistrationInput) (*RegistrationResult, error) {
	failed := ErrRegistrationFailed.With(http.StatusBadRequest)
	response, _ := in.Response.(map[string]any)
	origins, err := p.origins(r, reportedOrigin(response))
	if err != nil {
		return nil, err
	}
	if len(origins) == 0 {
		return nil, failed
	}
	c, err := p.take(ctx, r, registering)
	if err != nil {
		return nil, err
	}

	s := r.Session()
	if p.config.Registration.AllowSignedOut {
		if s, err = r.AuthenticateStored(ctx); err != nil {
			return nil, err
		}
		if !p.auth.Stateless() && !c.Source.matches(s) {
			return nil, ErrSessionRequired.With(http.StatusUnauthorized)
		}
	}
	if s != nil && s.User.ID != c.User.ID {
		return nil, ErrNotAllowed.With(http.StatusUnauthorized)
	}

	algorithms := p.config.Registration.Algorithms
	if algorithms == nil {
		algorithms = accepted
	}
	reg, err := checkRegistration(response, p.expectation(r, c, origins), algorithms)
	if err != nil {
		p.auth.Logger().ErrorContext(ctx, "failed to verify the registration of a passkey", "error", err)
		return nil, failed
	}

	var res *RegistrationResult
	var session *betterauth.SessionUser
	err = p.auth.DB().InTx(ctx, func(ctx context.Context) error {
		res, session, err = p.persist(ctx, s, c, reg, response, in)
		return err
	})
	if err == nil && session != nil {
		err = r.StartSession(ctx, session)
		res.Session, res.User = p.auth.PublicSession(&session.Session), p.auth.PublicUser(&session.User)
	}
	if _, public := errors.AsType[*betterauth.Error](err); err != nil && !public {
		p.auth.Logger().ErrorContext(ctx, "failed to store a passkey", "error", err)
		return nil, ErrRegistrationFailed.With(http.StatusInternalServerError).Because(err)
	}
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (p *Plugin) expectation(r *betterauth.Request, c *challenge, origins []string) *expectation {
	return &expectation{challenge: c.Expected, origins: origins, rpID: p.rpID(r), verifyUser: p.config.Selection.UserVerification == Required}
}

// persist stores the passkey in a transaction, and the session if it was asked
// for.
func (p *Plugin) persist(ctx context.Context, s *betterauth.SessionUser, c *challenge, reg *registered, response map[string]any, in *VerifyRegistrationInput) (*RegistrationResult, *betterauth.SessionUser, error) {
	invalid := ErrResolvedUserInvalid.With(http.StatusBadRequest)
	pk := reg.passkey
	pk.UserID = c.User.ID
	name := in.Name
	if after := p.config.Registration.AfterVerify; after != nil {
		user := c.User
		if user.Name == "" {
			user.Name = user.ID
		}
		v := &VerifiedRegistration{User: user, Passkey: pk, UserVerified: reg.userVerified, AttestationFormat: reg.format, Response: response}
		if name != "" {
			v.Passkey.Name = &name
		}
		if c.Context != nil && *c.Context != nil {
			v.Context = **c.Context
		}
		a, err := after(ctx, v)
		if err != nil {
			return nil, nil, err
		}
		if a.UserID != "" {
			if s != nil && a.UserID != s.User.ID {
				return nil, nil, ErrNotAllowed.With(http.StatusUnauthorized)
			}
			pk.UserID = a.UserID
		}
		if name == "" {
			name = strings.TrimSpace(a.Name)
		}
	}
	if pk.UserID == "" {
		return nil, nil, invalid
	}
	if name != "" {
		pk.Name = &name
	}

	var user *betterauth.User
	if in.CreateSession {
		var err error
		if user, err = p.auth.Users.Get(ctx, pk.UserID); errors.Is(err, db.ErrNotFound) {
			return nil, nil, ErrUserNotFound.With(http.StatusInternalServerError)
		} else if err != nil {
			return nil, nil, err
		}
	}
	created := time.Now()
	pk.CreatedAt = &created
	if err := p.auth.DB().Insert(ctx, &pk); err != nil {
		return nil, nil, err
	}
	res := &RegistrationResult{Passkey: p.public(pk)}
	if user == nil {
		return res, nil, nil
	}
	session, err := p.newSession(ctx, user)
	return res, session, err
}

// newSession creates a session for the owner of a passkey.
func (p *Plugin) newSession(ctx context.Context, u *betterauth.User) (*betterauth.SessionUser, error) {
	session, err := p.auth.Sessions.Create(ctx, betterauth.CreateSession{UserID: u.ID})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, ErrNoSession.With(http.StatusInternalServerError)
	}
	if err != nil {
		return nil, err
	}
	return &betterauth.SessionUser{Session: *session, User: *u}, nil
}
