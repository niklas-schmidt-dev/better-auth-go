package twofactor

import (
	"context"
	"errors"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Method is a way to prove the second factor.
type Method string

const (
	// MethodTOTP is a code of an authenticator app.
	MethodTOTP Method = "totp"
	// MethodOTP is a code that is sent as a message.
	MethodOTP Method = "otp"
)

// EnableInput is the input of [API.Enable].
type EnableInput struct {
	PasswordInput
	// Method is MethodTOTP by default.
	Method Method `json:"method" check:"oneof=otp totp" default:"totp" doc:"The 2FA method to enable. 'totp' generates an authenticator app secret (requires verification). 'otp' enables email/SMS-based codes immediately."`
	// Issuer replaces Config.Issuer in the URI.
	Issuer string `json:"issuer" check:"optional" doc:"Custom issuer for the TOTP URI"`
}

// EnableResult is the output of [API.Enable].
type EnableResult struct {
	Method Method `json:"method" doc:"The 2FA method that was enabled."`
	// TOTPURI and BackupCodes are only set for MethodTOTP.
	TOTPURI     string   `json:"totpURI,omitzero" doc:"TOTP URI for authenticator app setup. Only present when method is 'totp'."`
	BackupCodes []string `json:"backupCodes,omitzero" doc:"Recovery backup codes. Only present when method is 'totp'."`
}

func (p *Plugin) enable(ctx context.Context, r *betterauth.Request, in *EnableInput) (EnableResult, error) {
	s, err := requireStoredSession(ctx, r)
	if err != nil {
		return EnableResult{}, err
	}
	if err := p.checkPassword(ctx, s.User.ID, in.Password); err != nil {
		return EnableResult{}, err
	}
	if in.Method == MethodOTP {
		if p.config.OTP.Send == nil {
			return EnableResult{}, ErrOTPNotConfigured.WithStatus(http.StatusBadRequest)
		}
		if _, err := p.setEnabled(ctx, r, s, true, nil); err != nil {
			return EnableResult{}, err
		}
		return EnableResult{Method: MethodOTP}, nil
	}
	if p.config.TOTP.Disabled {
		return EnableResult{}, ErrTOTPNotConfigured.WithStatus(http.StatusBadRequest)
	}

	key, codes, err := p.setUpApp(ctx, r, s)
	if err != nil {
		return EnableResult{}, err
	}
	issuer := in.Issuer
	if issuer == "" {
		issuer = p.config.Issuer
	}
	return EnableResult{Method: MethodTOTP, TOTPURI: p.totp.uri(key, issuer, s.User.Email), BackupCodes: codes}, nil
}

// setUpApp stores a new key and backup codes for the authenticator app of a user, in
// place of those of a setup that was not completed.
func (p *Plugin) setUpApp(ctx context.Context, r *betterauth.Request, s *betterauth.SessionUser) (key []byte, codes []string, err error) {
	verified := p.config.DisableSetupVerification
	var f *Factor
	for range maxRaces {
		existing, err := p.row(ctx, s.User.ID) // one that only counts becomes that of the app
		if err != nil {
			return nil, nil, err
		}
		if existing != nil && !existing.pending() {
			return nil, nil, ErrTOTPAlreadyEnabled.WithStatus(http.StatusBadRequest)
		}
		if f != nil && existing != nil && existing.Secret != "" {
			// Another request of the user was faster. Nobody knows which answer the user
			// sees last, so both contain what is stored.
			if key, err = p.openKey(existing.Secret); err != nil {
				return nil, nil, err
			}
			codes, err = p.openBackupCodes(ctx, existing.BackupCodes)
			return key, codes, err
		}
		if f == nil {
			var sealed string
			if codes, sealed, err = p.newBackupCodes(ctx); err != nil {
				return nil, nil, err
			}
			key = []byte(secret.RandomString(32))
			f = &Factor{Secret: p.Auth().Keys().Encrypt(string(key)), BackupCodes: sealed, UserID: s.User.ID, Verified: &verified}
		}
		store := func(ctx context.Context) error {
			if existing == nil {
				return p.create(ctx, f)
			}
			// The conditions keep what others have stored in the meantime.
			n, err := p.Auth().DB().UpdateAll[Factor](ctx,
				db.Patch{"secret": f.Secret, "backupCodes": f.BackupCodes, "verified": verified},
				db.Eq("id", existing.ID), db.Eq("verified", false), db.Eq("secret", existing.Secret))
			if n == 0 && err == nil {
				err = errChanged
			}
			return err
		}
		if verified {
			_, err = p.setEnabled(ctx, r, s, true, store)
		} else {
			err = store(ctx)
		}
		if !errors.Is(err, errChanged) {
			return key, codes, err
		}
	}
	return nil, nil, db.ErrTxConflict
}

func (p *Plugin) disable(ctx context.Context, r *betterauth.Request, in *PasswordInput) (betterauth.StatusResult, error) {
	s := r.Session()
	if err := p.checkPassword(ctx, s.User.ID, in.Password); err != nil {
		return betterauth.StatusResult{}, err
	}
	_, err := p.setEnabled(ctx, r, s, false, func(ctx context.Context) error {
		_, err := p.Auth().DB().Delete[Factor](ctx, db.Eq("userId", s.User.ID))
		return err
	})
	if err != nil {
		return betterauth.StatusResult{}, err
	}
	return betterauth.StatusResult{Status: true}, p.revokeTrust(ctx, r)
}

// needsPassword reports whether a user has to confirm an operation with a
// password.
func (p *Plugin) needsPassword(ctx context.Context, userID string, allowPasswordless bool) (bool, error) {
	if !allowPasswordless {
		return true, nil
	}
	return p.Auth().Accounts.HasPassword(ctx, userID)
}

// checkPassword asks for the password of users who have one, and of all users
// unless Config.AllowPasswordless is set.
func (p *Plugin) checkPassword(ctx context.Context, userID, password string) error {
	needed, err := p.needsPassword(ctx, userID, p.config.AllowPasswordless)
	if err != nil || !needed {
		return err
	}
	if password != "" {
		ok, err := p.Auth().VerifyPassword(ctx, userID, password)
		if ok || err != nil {
			return err
		}
	}
	return betterauth.ErrInvalidPassword.WithStatus(http.StatusBadRequest)
}

// confirmPassword is checkPassword without a difference in time between a wrong
// password and none.
func (p *Plugin) confirmPassword(ctx context.Context, userID, password string, allowPasswordless bool) error {
	needed, err := p.needsPassword(ctx, userID, allowPasswordless)
	if err != nil || !needed {
		return err
	}
	return p.Auth().ConfirmPassword(ctx, userID, password)
}

// setEnabled turns the second factor of the user in s on or off and replaces the
// session, so that a token from before the change is worth nothing. The function
// more, which may be nil, joins the transaction.
func (p *Plugin) setEnabled(ctx context.Context, r *betterauth.Request, s *betterauth.SessionUser, enabled bool, more func(ctx context.Context) error) (*betterauth.SessionUser, error) {
	var next *betterauth.SessionUser
	err := p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		u, err := p.Auth().Users.Update(ctx, s.User.ID, db.Patch{enabledColumn: enabled})
		if errors.Is(err, betterauth.ErrCancelWrite) || errors.Is(err, db.ErrNotFound) {
			return betterauth.ErrFailedToUpdateUser.WithStatus(http.StatusInternalServerError).Because(err)
		}
		if err != nil {
			return err
		}
		if more != nil {
			if err := more(ctx); err != nil {
				return err
			}
		}
		next = &betterauth.SessionUser{Session: s.Session, User: *u}
		if r.IsTransient(&s.Session) {
			return nil
		}
		if !p.Auth().Stateless() {
			// Checking the password takes long enough for the session to be revoked,
			// and it must not come back under another token.
			if _, err := p.Auth().Sessions.Get(ctx, s.Session.Token); errors.Is(err, db.ErrNotFound) {
				return errUnauthorized
			} else if err != nil {
				return err
			}
		}
		session, err := p.Auth().Sessions.Create(ctx, betterauth.SessionParams{UserID: u.ID, Customize: func(v *betterauth.Session) { inherit(v, &s.Session) }})
		if errors.Is(err, betterauth.ErrCancelWrite) {
			return betterauth.ErrFailedToCreateSession.WithStatus(http.StatusInternalServerError)
		}
		if err != nil {
			return err
		}
		next.Session = *session
		return p.Auth().Sessions.Delete(ctx, s.Session.Token)
	})
	if err != nil {
		return nil, err
	}
	return next, r.StartSession(ctx, next)
}

// inherit copies what a session keeps when its token is replaced. The time of
// its creation is among it: the user has not signed in again, so the session
// must not become fresh. Columns with a default get a new value.
func inherit(v, old *betterauth.Session) {
	v.CreatedAt, v.IPAddress, v.UserAgent = old.CreatedAt, old.IPAddress, old.UserAgent
	for name, value := range old.Extra {
		if _, ok := v.Extra[name]; ok {
			continue
		}
		if v.Extra == nil {
			v.Extra = db.Values{}
		}
		v.Extra[name] = value
	}
}
