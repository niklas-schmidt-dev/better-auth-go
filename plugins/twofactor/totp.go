package twofactor

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// totp computes the codes of RFC 6238 with HMAC-SHA-1, the only hash all
// authenticator apps support.
type totp struct {
	digits int
	period time.Duration
}

func (o totp) step(t time.Time) uint64 { return uint64(t.Unix()) / uint64(o.period/time.Second) }

func (o totp) code(key []byte, step uint64) string {
	mac := hmac.New(sha1.New, key)
	mac.Write(binary.BigEndian.AppendUint64(nil, step))
	sum := mac.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&15:]) & 0x7fffffff
	mod := uint32(1)
	for range o.digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", o.digits, n%mod)
}

// verify accepts the current code and those of one period before and after, for
// clocks that are a bit off.
func (o totp) verify(key []byte, code string, t time.Time) bool {
	now := o.step(t)
	ok := false
	for step := now - 1; step != now+2; step++ {
		ok = secret.Equal(code, o.code(key, step)) || ok
	}
	return ok
}

var unpadded = base32.StdEncoding.WithPadding(base32.NoPadding)

// uri returns the key in the format that authenticator apps read from QR codes.
func (o totp) uri(key []byte, issuer, account string) string {
	q := netx.Params(
		"secret", unpadded.EncodeToString(key), "issuer", issuer,
		"digits", strconv.Itoa(o.digits), "period", strconv.Itoa(int(o.period/time.Second)),
	)
	return "otpauth://totp/" + netx.EscapeComponent(issuer) + ":" + netx.EscapeComponent(account) + "?" + q.String()
}

// importedPrefix marks a secret that another provider has generated.
const importedPrefix = "base32:"

// openKey decrypts Factor.Secret.
func (p *Plugin) openKey(stored string) ([]byte, error) {
	plain, err := p.Auth().Keys().Decrypt(stored)
	if err != nil {
		return nil, err
	}
	encoded, imported := strings.CutPrefix(plain, importedPrefix)
	if !imported {
		return []byte(plain), nil
	}
	key, err := unpadded.DecodeString(strings.TrimRight(strings.ToUpper(encoded), "="))
	if err != nil {
		return nil, errors.New("twofactor: an imported TOTP secret is not valid Base32")
	}
	return key, nil
}

var errTOTPDisabled = ErrTOTPNotConfigured.WithStatus(http.StatusBadRequest).WithMessage("totp isn't configured")

// GenerateTOTPInput is the input of [API.GenerateTOTP].
type GenerateTOTPInput struct {
	Secret string `json:"secret" doc:"The secret to generate the TOTP code"`
}

// GenerateTOTPResult is the output of [API.GenerateTOTP].
type GenerateTOTPResult struct {
	Code string `json:"code"`
}

func (p *Plugin) generateTOTP(_ context.Context, _ *betterauth.Request, in *GenerateTOTPInput) (GenerateTOTPResult, error) {
	if p.config.TOTP.Disabled {
		return GenerateTOTPResult{}, errTOTPDisabled
	}
	return GenerateTOTPResult{Code: p.totp.code([]byte(in.Secret), p.totp.step(time.Now()))}, nil
}

// TOTPURIResult is the output of [API.TOTPURI].
type TOTPURIResult struct {
	TOTPURI string `json:"totpURI"`
}

func (p *Plugin) totpURI(ctx context.Context, r *betterauth.Request, in *PasswordInput) (TOTPURIResult, error) {
	if p.config.TOTP.Disabled {
		return TOTPURIResult{}, errTOTPDisabled
	}
	u := &r.Session().User
	f, err := p.factor(ctx, u.ID)
	if err != nil {
		return TOTPURIResult{}, err
	}
	if f == nil {
		return TOTPURIResult{}, ErrTOTPNotEnabled.WithStatus(http.StatusBadRequest)
	}
	key, err := p.openKey(f.Secret)
	if err != nil {
		return TOTPURIResult{}, err
	}
	if err := p.confirmPassword(ctx, u.ID, in.Password, p.config.TOTP.AllowPasswordless.Or(p.config.AllowPasswordless)); err != nil {
		return TOTPURIResult{}, err
	}
	return TOTPURIResult{TOTPURI: p.totp.uri(key, p.config.Issuer, u.Email)}, nil
}

func (p *Plugin) verifyTOTP(ctx context.Context, r *betterauth.Request, in *VerifyInput) (VerifyResult, error) {
	if p.config.TOTP.Disabled {
		return VerifyResult{}, errTOTPDisabled
	}
	v, err := p.identify(ctx, r)
	if err != nil {
		return VerifyResult{}, err
	}
	f, err := p.factor(ctx, v.user.ID)
	if err != nil {
		return VerifyResult{}, err
	}
	if f == nil || v.signingIn() && f.pending() {
		return VerifyResult{}, ErrTOTPNotEnabled.WithStatus(http.StatusBadRequest)
	}
	invalid := ErrInvalidCode.WithStatus(http.StatusUnauthorized)
	err = v.guess(ctx, f, func() (bool, error) {
		key, err := p.openKey(f.Secret)
		return err == nil && p.totp.verify(key, in.Code, time.Now()), err
	}, invalid)
	if errors.Is(err, errChanged) {
		return VerifyResult{}, ErrTOTPNotEnabled.WithStatus(http.StatusBadRequest)
	}
	if err != nil {
		return VerifyResult{}, err
	}
	if v.signingIn() {
		if err := p.unlock(ctx, f); err != nil {
			return VerifyResult{}, err
		}
	}
	if f.Verified == nil || !*f.Verified {
		// The first code completes the setup. The condition refuses one for a
		// secret that was replaced in the meantime.
		complete := func(ctx context.Context) error {
			_, err := p.Auth().DB().Update[Factor](ctx, db.Patch{"verified": true}, db.Eq("id", f.ID), db.Eq("secret", f.Secret))
			if errors.Is(err, db.ErrNotFound) {
				return invalid
			}
			return err
		}
		if Enabled(v.user) || v.signingIn() {
			err = complete(ctx)
		} else {
			_, err = p.setEnabled(ctx, r, &betterauth.SessionUser{Session: *v.session, User: *v.user}, true, complete)
		}
		if err != nil {
			return VerifyResult{}, err
		}
	}
	return v.finish(ctx, in.TrustDevice)
}
