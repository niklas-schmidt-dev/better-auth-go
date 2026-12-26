package twofactor

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// withPassword matches requests that have signed a user in with a password.
func withPassword(r *betterauth.Request) bool {
	s := r.NewSession()
	return s != nil && s.Password
}

const (
	challengeCookie = "two_factor"
	trustCookie     = "trust_device"
)

// Required is the answer to a sign-in that needs a second factor. In Go it is the
// error of the call, since there is no session yet:
//
//	res, err := auth.API.SignInEmail.Call(ctx, in, betterauth.WithResponseWriter(w))
//	if second, ok := errors.AsType[*twofactor.Required](err); ok {
//		// Ask for a code of second.Methods and call one of the verify endpoints
//		// with the cookie that the response has set.
//	}
type Required struct {
	// Redirect is true. It tells the JavaScript client to show the second step.
	Redirect bool `json:"twoFactorRedirect"`
	// Methods are those the user can choose from. Backup codes always work for
	// users with an authenticator app.
	Methods []Method `json:"twoFactorMethods"`
}

// Error implements error.
func (*Required) Error() string { return "twofactor: a second factor is required" }

func (p *Plugin) newChallengeCookie(r *betterauth.Request) cookie.Cookie {
	return r.NewCookie(challengeCookie, p.config.ChallengeExpiresIn)
}

func (p *Plugin) newTrustCookie(r *betterauth.Request) cookie.Cookie {
	return r.NewCookie(trustCookie, p.config.TrustedDeviceExpiresIn)
}

// gateKey stores the *gate of a request.
type gateKey struct{}

// gate says how a new session of a request goes on.
type gate struct {
	needed bool
	// trust is the content of the cookie of a trusted device, valid or not.
	trust string
}

// RequiresSecondFactor reports whether a sign-in of this request, if it was one
// with a password, is not complete yet. Hooks that react to new sessions and run
// before this plugin's ask it.
func (p *Plugin) RequiresSecondFactor(ctx context.Context, r *betterauth.Request) (bool, error) {
	if r.Value(gateKey{}) == nil && !withPassword(r) {
		return false, nil
	}
	g, err := p.gate(ctx, r)
	return err == nil && g.needed, err
}

// gate remembers its result, since trusting the device again replaces what it
// looks at.
func (p *Plugin) gate(ctx context.Context, r *betterauth.Request) (*gate, error) {
	if g, ok := r.Value(gateKey{}).(*gate); ok {
		return g, nil
	}
	g := &gate{}
	if s := r.NewSession(); s != nil && Enabled(&s.User) {
		g.trust, _ = r.SignedCookie(p.newTrustCookie(r).Name)
		trusted, err := p.trusts(ctx, g.trust, s.User.ID)
		if err != nil {
			return nil, err
		}
		g.needed = !trusted
	}
	r.SetValue(gateKey{}, g)
	return g, nil
}

// RequireSecondFactor is an after hook for an endpoint that signs users in. If
// the user has a second factor and does not use a trusted device, it takes the
// new session back and answers with [Required]. The plugin installs it for
// sign-ins with a password.
func (p *Plugin) RequireSecondFactor(ctx context.Context, r *betterauth.Request) error {
	s := r.NewSession()
	if s == nil || !Enabled(&s.User) {
		return nil
	}
	g, err := p.gate(ctx, r)
	if err != nil {
		return err
	}
	if !g.needed {
		_, id, _ := strings.Cut(g.trust, "!")
		if err := p.Auth().Verifications.Delete(ctx, id); err != nil {
			return err
		}
		if trusted, err := p.trust(ctx, r, s.User.ID); trusted || err != nil {
			return err
		}
		return r.ExpireCookie(p.newTrustCookie(r))
	}
	if g.trust != "" {
		if err := r.ExpireCookie(p.newTrustCookie(r)); err != nil {
			return err
		}
	}
	if err := r.SuspendSession(); err != nil {
		return err
	}
	if err := p.Auth().Sessions.Delete(ctx, s.Session.Token); err != nil {
		return err
	}
	r.SetNewSession(nil)

	f, err := p.factor(ctx, s.User.ID)
	if err != nil {
		return err
	}
	id := "2fa-" + secret.RandomString(20)
	expires := time.Now().Add(p.config.ChallengeExpiresIn)
	if err := p.storeChallenge(ctx, id, s.User.ID, expires, f != nil); err != nil {
		return err
	}
	c := p.newChallengeCookie(r)
	c.Value = id
	if err := r.SetSignedCookie(c); err != nil {
		return err
	}
	methods := []Method{}
	if !p.config.TOTP.Disabled && f != nil && !f.pending() {
		methods = append(methods, MethodTOTP)
	}
	if p.config.OTP.Send != nil {
		methods = append(methods, MethodOTP)
	}
	r.SetResult(&Required{Redirect: true, Methods: methods})
	return nil
}

func attemptsOf(challenge string) string { return "2fa-attempts-" + challenge }

// storeChallenge stores who may take the second step, and the counter of
// attempts. Without an authenticator app nobody uses the counter, so it may be
// missing then.
func (p *Plugin) storeChallenge(ctx context.Context, id, userID string, expires time.Time, counted bool) error {
	refused := betterauth.ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	err := p.Auth().Verifications.Create(ctx, &betterauth.Verification{Identifier: id, Value: userID, ExpiresAt: expires})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return refused
	}
	if err != nil {
		return err
	}
	err = p.Auth().Verifications.Create(ctx, &betterauth.Verification{Identifier: attemptsOf(id), Value: "0", ExpiresAt: expires})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		if !counted {
			return nil
		}
		if err := p.Auth().Verifications.Delete(ctx, id); err != nil {
			return err
		}
		return refused
	}
	return err
}

// A trusted device has a cookie "token!id". The id names a verification value
// that holds the user, so that trust can be revoked. The token binds both.

func (p *Plugin) trustToken(userID, id string) string {
	return base64.RawURLEncoding.EncodeToString(p.Auth().Keys().Sign([]byte(userID + "!" + id)))
}

func (p *Plugin) trusts(ctx context.Context, content, userID string) (bool, error) {
	token, id, _ := strings.Cut(content, "!")
	if token == "" || id == "" || !secret.Equal(token, p.trustToken(userID, id)) {
		return false, nil
	}
	v, err := p.Auth().Verifications.Get(ctx, id)
	if errors.Is(err, db.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if v.Value != userID || !v.ExpiresAt.After(time.Now()) {
		return false, nil
	}
	since, err := p.Auth().Verifications.Get(ctx, distrustedOf(userID))
	if errors.Is(err, db.ErrNotFound) {
		return true, nil
	}
	return err == nil && v.CreatedAt.After(since.CreatedAt), err
}

func distrustedOf(userID string) string { return "trust-since-" + userID }

// distrust ends the trust in all devices of a user. The values cannot be found by the
// user, so another one says from when on they count, for as long as they could live.
func (p *Plugin) distrust(ctx context.Context, userID string) error {
	return p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: distrustedOf(userID), Value: userID, ExpiresAt: time.Now().Add(p.config.TrustedDeviceExpiresIn),
	})
}

// trust marks the browser as trusted. It reports false if a hook refuses that.
func (p *Plugin) trust(ctx context.Context, r *betterauth.Request, userID string) (bool, error) {
	id := "trust-device-" + secret.RandomString(32)
	err := p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: id, Value: userID, ExpiresAt: time.Now().Add(p.config.TrustedDeviceExpiresIn),
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	c := p.newTrustCookie(r)
	c.Value = p.trustToken(userID, id) + "!" + id
	return true, r.SetSignedCookie(c)
}

// revokeTrust makes the browser an untrusted one.
func (p *Plugin) revokeTrust(ctx context.Context, r *betterauth.Request) error {
	c := p.newTrustCookie(r)
	content, ok := r.SignedCookie(c.Name)
	if !ok {
		return nil
	}
	if _, id, _ := strings.Cut(content, "!"); id != "" {
		if err := p.Auth().Verifications.Delete(ctx, id); err != nil {
			return err
		}
	}
	return r.ExpireCookie(c)
}
