package twofactor

import (
	"context"
	"errors"
	"net/http"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// newBackupCodes returns fresh codes and their stored form.
func (p *Plugin) newBackupCodes(ctx context.Context) (codes []string, sealed string, err error) {
	c := &p.config.BackupCodes
	if c.Generate != nil {
		if codes, err = c.Generate(ctx); err != nil {
			return nil, "", err
		}
	} else {
		codes = make([]string, c.Count)
		for i := range codes {
			code := secret.RandomStringFrom(c.Length, secret.Alphanumeric)
			half := min(5, len(code))
			codes[i] = code[:half] + "-" + code[half:]
		}
	}
	sealed, err = p.sealBackupCodes(ctx, codes)
	return codes, sealed, err
}

func (p *Plugin) sealBackupCodes(ctx context.Context, codes []string) (string, error) {
	raw, err := jsonx.Marshal(codes)
	if err != nil {
		return "", err
	}
	return p.config.BackupCodes.Storage.Seal(ctx, p.Auth().Keys(), string(raw))
}

// openBackupCodes returns nil for a stored value that is no list of codes.
func (p *Plugin) openBackupCodes(ctx context.Context, sealed string) ([]string, error) {
	raw, err := p.config.BackupCodes.Storage.Open(ctx, p.Auth().Keys(), sealed)
	if err != nil {
		return nil, err
	}
	var codes []string
	if err := jsonx.Unmarshal([]byte(raw), &codes); err != nil {
		return nil, nil
	}
	return codes, nil
}

// VerifyBackupCodeInput is the input of [API.VerifyBackupCode].
type VerifyBackupCodeInput struct {
	Code string `json:"code" doc:"A backup code to verify. Eg: \"123456\""`
	// DisableSession spends the code without completing a sign-in.
	DisableSession bool `json:"disableSession" check:"optional" doc:"If true, the session cookie will not be set."`
	TrustInput
}

func (p *Plugin) verifyBackupCode(ctx context.Context, r *betterauth.Request, in *VerifyBackupCodeInput) (VerifyResult, error) {
	v, err := p.identify(ctx, r)
	if err != nil {
		return VerifyResult{}, err
	}
	f, err := p.factor(ctx, v.user.ID)
	if err != nil {
		return VerifyResult{}, err
	}
	if f == nil {
		return VerifyResult{}, ErrBackupCodesNotEnabled.WithStatus(http.StatusBadRequest)
	}
	var left []string
	err = v.guess(ctx, f, func() (bool, error) {
		codes, err := p.openBackupCodes(ctx, f.BackupCodes)
		if err != nil {
			return false, err
		}
		for _, code := range codes { // compares all, to take the same time
			if !secret.Equal(code, in.Code) {
				left = append(left, code)
			}
		}
		return len(left) < len(codes), nil
	}, ErrInvalidBackupCode.WithStatus(http.StatusUnauthorized))
	if errors.Is(err, errChanged) {
		return VerifyResult{}, ErrBackupCodesNotEnabled.WithStatus(http.StatusBadRequest)
	}
	if err != nil {
		return VerifyResult{}, err
	}
	sealed, err := p.sealBackupCodes(ctx, slices.Clip(left))
	if err == nil {
		// Of several requests that use a code at the same time only one still finds
		// the list it was read from.
		_, err = p.Auth().DB().Update[Factor](ctx, db.Patch{"backupCodes": sealed}, db.Eq("id", f.ID), db.Eq("backupCodes", f.BackupCodes))
	}
	if err != nil && v.signingIn() {
		p.release(ctx, f)
	}
	if errors.Is(err, db.ErrNotFound) {
		return VerifyResult{}, betterauth.StatusError(http.StatusConflict, "Failed to verify backup code. Please try again.")
	}
	if err != nil {
		return VerifyResult{}, err
	}
	if v.signingIn() {
		if err := p.unlock(ctx, f); err != nil {
			return VerifyResult{}, err
		}
	}
	if !in.DisableSession {
		return v.finish(ctx, in.TrustDevice)
	}
	res := VerifyResult{User: p.Auth().PublicUser(v.user)}
	if v.session != nil {
		res.Token = v.session.Token
	}
	return res, nil
}

// BackupCodesResult is the output of [API.GenerateBackupCodes] and
// [API.ViewBackupCodes].
type BackupCodesResult struct {
	Status      bool     `json:"status" doc:"Indicates if the backup codes were generated successfully"`
	BackupCodes []string `json:"backupCodes" doc:"Array of generated backup codes in plain text"`
}

func (p *Plugin) generateBackupCodes(ctx context.Context, r *betterauth.Request, in *PasswordInput) (none BackupCodesResult, err error) {
	// A copy in the cookie cache may be from before the second factor was set up.
	if err := betterauth.NeedStoredSession(ctx, r); err != nil {
		return none, err
	}
	s := r.Session()
	if !Enabled(&s.User) {
		return none, ErrNotEnabled.WithStatus(http.StatusBadRequest)
	}
	if err := p.confirmPassword(ctx, s.User.ID, in.Password, p.config.BackupCodes.AllowPasswordless.Or(p.config.AllowPasswordless)); err != nil {
		return none, err
	}
	f, err := p.factor(ctx, s.User.ID)
	if err != nil {
		return none, err
	}
	if f == nil {
		return none, ErrNotEnabled.WithStatus(http.StatusBadRequest)
	}
	codes, sealed, err := p.newBackupCodes(ctx)
	if err != nil {
		return none, err
	}
	if _, err := p.Auth().DB().Update[Factor](ctx, db.Patch{"backupCodes": sealed}, db.Eq("id", f.ID)); err != nil {
		return none, err
	}
	return BackupCodesResult{Status: true, BackupCodes: codes}, nil
}

// ViewBackupCodesInput is the input of [API.ViewBackupCodes].
type ViewBackupCodesInput struct {
	UserID string `json:"userId" check:"coerce" doc:"The user ID to view all backup codes. Eg: \"user-id\""`
}

func (p *Plugin) viewBackupCodes(ctx context.Context, _ *betterauth.Request, in *ViewBackupCodesInput) (none BackupCodesResult, err error) {
	f, err := p.factor(ctx, in.UserID)
	if err != nil {
		return none, err
	}
	if f == nil {
		return none, ErrBackupCodesNotEnabled.WithStatus(http.StatusBadRequest)
	}
	codes, err := p.openBackupCodes(ctx, f.BackupCodes)
	if err != nil {
		return none, err
	}
	if codes == nil {
		return none, ErrInvalidBackupCode.WithStatus(http.StatusBadRequest)
	}
	return BackupCodesResult{Status: true, BackupCodes: codes}, nil
}
