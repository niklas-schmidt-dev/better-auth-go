package betterauth

import (
	"context"
	"errors"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// CheckNewPassword refuses a password that a user wants to set and that is
// shorter or longer than EmailPassword allows.
func (a *Auth) CheckNewPassword(ctx context.Context, password string) error {
	if js.Len(password) < a.config.EmailPassword.MinPasswordLength {
		a.log.WarnContext(ctx, "Password is too short")
		return ErrPasswordTooShort.With(http.StatusBadRequest)
	}
	return a.CheckPasswordLength(ctx, password)
}

// CheckPasswordLength refuses a password that is longer than any user can have.
// Call it before hashing or verifying input, whose cost would otherwise be up to
// the client.
func (a *Auth) CheckPasswordLength(ctx context.Context, password string) error {
	if js.Len(password) > a.config.EmailPassword.MaxPasswordLength {
		a.log.WarnContext(ctx, "Password is too long")
		return ErrPasswordTooLong.With(http.StatusBadRequest)
	}
	return nil
}

// VerifyPassword reports whether password is that of the user. It is false for
// a user without one.
func (a *Auth) VerifyPassword(ctx context.Context, userID, password string) (bool, error) {
	if err := a.CheckPasswordLength(ctx, password); err != nil {
		return false, err
	}
	hash, err := a.passwordHash(ctx, userID)
	if hash == "" || err != nil {
		return false, err
	}
	return a.hasher.Verify(ctx, hash, password)
}

// ConfirmPassword returns [ErrInvalidPassword] unless password is that of the
// user. A user without a password is not told apart from a wrong one, neither
// by the error nor by the time it takes.
func (a *Auth) ConfirmPassword(ctx context.Context, userID, password string) error {
	if err := a.CheckPasswordLength(ctx, password); err != nil {
		return err
	}
	hash, err := a.passwordHash(ctx, userID)
	if err != nil {
		return err
	}
	ok := false
	switch {
	case password == "":
	case hash == "":
		_, err = a.hasher.Hash(ctx, password)
	default:
		ok, err = a.hasher.Verify(ctx, hash, password)
	}
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidPassword.With(http.StatusBadRequest)
	}
	if r, ok := RequestFrom(ctx); ok {
		r.SetValue(confirmedKey{userID}, hash)
	}
	return nil
}

// confirmedKey stores the hash that belongs to the password a user has confirmed.
type confirmedKey struct{ userID string }

// keepSession ends a session that began with the password behind hash if that has
// been replaced since. Checking a password takes long enough for a reset to come
// in between, which could not end a session that did not exist yet.
func (a *Auth) keepSession(ctx context.Context, s *Session, hash string) error {
	current, err := a.passwordHash(ctx, s.UserID)
	if err == nil && current == hash {
		return nil
	}
	if err == nil {
		err = ErrInvalidPassword.With(http.StatusBadRequest)
	}
	return errors.Join(err, a.Sessions.Delete(ctx, s.Token))
}

// NeedsPassword reports whether a user has to confirm an operation with a
// password. With allowPasswordless that is only so if the user has one.
func (a *Auth) NeedsPassword(ctx context.Context, userID string, allowPasswordless bool) (bool, error) {
	if !allowPasswordless {
		return true, nil
	}
	hash, err := a.passwordHash(ctx, userID)
	return hash != "", err
}

// passwordHash returns the stored password of a user, or "".
func (a *Auth) passwordHash(ctx context.Context, userID string) (string, error) {
	account, err := a.Accounts.Credential(ctx, userID)
	if errors.Is(err, db.ErrNotFound) || err == nil && account.Password == nil {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return *account.Password, nil
}

// ResetPassword stores a hash made by [Auth.Hasher] as the password of a user
// who proved to own the account in another way. It adds a password account if
// there is none and signs the user out everywhere if
// EmailPassword.RevokeSessionsOnReset is set.
//
// spend, which may be nil, consumes the token or code that proves it and returns
// an error if it is no longer valid. All of it is one transaction, so after a
// failure the token still works.
func (a *Auth) ResetPassword(ctx context.Context, userID, hash string, spend func(ctx context.Context) error) error {
	return a.conn.InTx(ctx, func(ctx context.Context) error {
		if spend != nil {
			if err := spend(ctx); err != nil {
				return err
			}
		}
		// Before the write, so that a database without transactions never keeps
		// sessions that outlived the old password.
		if a.config.EmailPassword.RevokeSessionsOnReset {
			if err := a.Sessions.DeleteByUser(ctx, userID); err != nil {
				return err
			}
		}
		_, err := a.Accounts.Credential(ctx, userID)
		switch {
		case errors.Is(err, db.ErrNotFound):
			err = a.Accounts.Link(ctx, passwordAccount(userID, hash))
		case err == nil:
			err = a.Accounts.SetPassword(ctx, userID, hash)
		}
		return unlessCanceled(err)
	})
}

func passwordAccount(userID, hash string) *Account {
	return &Account{UserID: userID, ProviderID: CredentialProvider, AccountID: userID, Password: &hash}
}

// unlessCanceled drops the error of a write that a hook skipped, where the
// operation goes on regardless.
func unlessCanceled(err error) error {
	if errors.Is(err, ErrCancelWrite) {
		return nil
	}
	return err
}

// InputError turns an error of [db.ParseCreate] or [db.ParseUpdate] into the
// answer for the client. Other errors are returned as they are.
func InputError(err error) error {
	invalid, ok := errors.AsType[*db.InputError](err)
	if !ok {
		return err
	}
	if public, ok := errors.AsType[*Error](invalid.Err); ok {
		return public
	}
	e := ErrValidationError
	switch {
	case errors.Is(err, db.ErrFieldNotAllowed):
		e = ErrFieldNotAllowed
	case errors.Is(err, db.ErrMissingField):
		e = ErrMissingField
	}
	return e.With(http.StatusBadRequest).WithMessage(invalid.Error())
}

// AfterCommit runs work that must neither fail nor undo the operation, such as
// sending mail, with [Auth.Background] as soon as the transaction of ctx has
// committed. It drops the work if the transaction rolls back.
func (a *Auth) AfterCommit(ctx context.Context, name string, f func(ctx context.Context) error) {
	err := db.AfterCommitAlways(ctx, func(ctx context.Context) error {
		a.Background(ctx, name, f)
		return nil
	})
	if err != nil {
		a.log.ErrorContext(ctx, "background task dropped", "task", name, "error", err)
	}
}
