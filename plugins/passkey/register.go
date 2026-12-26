package passkey

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// VerifyRegistrationInput is the input of [API.VerifyRegistration].
type VerifyRegistrationInput struct {
	// Response is the new credential in its JSON form.
	Response any `json:"response"`
	// Name labels the passkey.
	Name string `json:"name" check:"optional,trim" doc:"Name of the passkey"`
	// CreateSession also signs the user in.
	CreateSession bool `json:"createSession" check:"optional" doc:"Create a session after registering the passkey"`
}

// RegistrationResult is the output of [API.VerifyRegistration].
type RegistrationResult struct {
	Passkey
	// Session and User are only set with CreateSession.
	Session *betterauth.PublicSession `json:"session,omitzero"`
	User    *betterauth.PublicUser    `json:"user,omitzero"`
}

func (p *Plugin) verifyRegistration(ctx context.Context, r *betterauth.Request, in *VerifyRegistrationInput) (RegistrationResult, error) {
	failed := ErrRegistrationFailed.WithStatus(http.StatusBadRequest)
	response, _ := in.Response.(map[string]any)
	origins, err := p.origins(r, reportedOrigin(response))
	if err != nil {
		return RegistrationResult{}, err
	}
	if len(origins) == 0 {
		return RegistrationResult{}, failed
	}
	c, err := p.take(ctx, r, registering)
	if err != nil {
		return RegistrationResult{}, err
	}

	s := r.Session()
	if p.config.Registration.AllowSignedOut {
		if s, err = r.AuthenticateStored(ctx); err != nil {
			return RegistrationResult{}, err
		}
		if !p.Auth().Stateless() && !c.Source.matches(s) {
			return RegistrationResult{}, ErrSessionRequired.WithStatus(http.StatusUnauthorized)
		}
	}
	if s != nil && s.User.ID != c.User.ID {
		return RegistrationResult{}, ErrNotAllowed.WithStatus(http.StatusUnauthorized)
	}

	algorithms := p.config.Registration.Algorithms
	if algorithms == nil {
		algorithms = accepted
	}
	reg, err := checkRegistration(response, p.expectation(r, c, origins), algorithms)
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to verify the registration of a passkey", "error", err)
		return RegistrationResult{}, failed
	}

	var res *RegistrationResult
	var session *betterauth.SessionUser
	err = p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		res, session, err = p.persist(ctx, s, c, reg, response, in)
		return err
	})
	if errors.Is(err, db.ErrUnique) && p.config.Registration.UniqueCredentials {
		// Perhaps another request was faster.
		if checkErr := p.checkUnused(ctx, reg.passkey.CredentialID); errors.Is(checkErr, ErrPreviouslyRegistered) {
			err = checkErr
		}
	}
	if err == nil && session != nil {
		err = r.StartSession(ctx, session)
		res.Session, res.User = p.Auth().PublicSession(&session.Session), p.Auth().PublicUser(&session.User)
	}
	if _, public := errors.AsType[*betterauth.Error](err); err != nil && !public {
		p.Auth().Logger().ErrorContext(ctx, "failed to store a passkey", "error", err)
		return RegistrationResult{}, ErrRegistrationFailed.WithStatus(http.StatusInternalServerError).Because(err)
	}
	if err != nil {
		return RegistrationResult{}, err
	}
	return *res, nil
}

func (p *Plugin) expectation(r *betterauth.Request, c *challenge, origins []string) *expectation {
	return &expectation{challenge: c.Expected, origins: origins, rpID: p.rpID(r), verifyUser: p.config.Selection.UserVerification == Required}
}

// persist stores the passkey in a transaction, and the session if it was asked
// for.
func (p *Plugin) persist(ctx context.Context, s *betterauth.SessionUser, c *challenge, reg *registered, response map[string]any, in *VerifyRegistrationInput) (*RegistrationResult, *betterauth.SessionUser, error) {
	invalid := ErrResolvedUserInvalid.WithStatus(http.StatusBadRequest)
	pk := reg.passkey
	if p.config.Registration.UniqueCredentials {
		if err := p.checkUnused(ctx, pk.CredentialID); err != nil {
			return nil, nil, err
		}
	}
	pk.UserID = c.User.ID
	name := in.Name
	if after := p.config.Registration.AfterVerify; after != nil {
		user := c.User
		if user.Name == "" {
			user.Name = user.ID
		}
		v := VerifiedRegistration{User: user, Passkey: pk, UserVerified: reg.userVerified, AttestationFormat: reg.format, Response: response}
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
				return nil, nil, ErrNotAllowed.WithStatus(http.StatusUnauthorized)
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
		if user, err = p.Auth().Users.Get(ctx, pk.UserID); errors.Is(err, db.ErrNotFound) {
			return nil, nil, betterauth.ErrUserNotFound.WithStatus(http.StatusInternalServerError)
		} else if err != nil {
			return nil, nil, err
		}
	}
	created := time.Now()
	pk.CreatedAt = &created
	if err := p.insert(ctx, &pk); err != nil {
		return nil, nil, err
	}
	res := &RegistrationResult{Passkey: p.public(pk)}
	if user == nil {
		return res, nil, nil
	}
	// The TypeScript plugins for anonymous users and for the last method do not
	// count a registration as a sign-in, so it does not name a method.
	session, err := p.newSession(ctx, user, "")
	return res, session, err
}

// checkUnused returns ErrPreviouslyRegistered if a credential is stored, whoever it
// belongs to.
func (p *Plugin) checkUnused(ctx context.Context, credentialID string) error {
	n, err := p.Auth().DB().Count[Passkey](ctx, db.Eq("credentialID", credentialID))
	if n > 0 {
		return ErrPreviouslyRegistered.WithStatus(http.StatusBadRequest)
	}
	return err
}

// insert stores a passkey. The error is db.ErrUnique if a credential that must be
// unique has been stored since checkUnused.
func (p *Plugin) insert(ctx context.Context, pk *Passkey) error {
	conn := p.Auth().DB()
	if !p.config.Registration.UniqueCredentials || p.Auth().Config().Advanced.IDs.Serial() {
		return conn.Insert(ctx, pk)
	}
	sum := sha256.Sum256([]byte("passkey credential:" + pk.CredentialID))
	id, err := conn.DeterministicID[Passkey](sum[:24])
	if err != nil {
		return err
	}
	pk.ID = id
	return conn.InsertWithID(ctx, pk)
}

// newSession creates a session for the owner of a passkey.
func (p *Plugin) newSession(ctx context.Context, u *betterauth.User, method betterauth.SignInMethod) (*betterauth.SessionUser, error) {
	session, err := p.Auth().Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID, Method: method})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, ErrFailedToCreateSession.WithStatus(http.StatusInternalServerError)
	}
	if err != nil {
		return nil, err
	}
	return &betterauth.SessionUser{Session: *session, User: *u}, nil
}
