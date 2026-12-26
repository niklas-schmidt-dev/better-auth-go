package twofactor

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strconv"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// maxAttempts is the number of wrong TOTP and backup codes per sign-in.
const maxAttempts = 5

// VerifyInput is the input of [API.VerifyTOTP] and [API.VerifyOTP].
type VerifyInput struct {
	Code string `json:"code" doc:"The otp code to verify. Eg: \"012345\""`
	TrustInput
}

// TrustInput asks to trust the device after a sign-in.
type TrustInput struct {
	TrustDevice bool `json:"trustDevice" check:"optional" doc:"If true, the device will be trusted for 30 days. It'll be refreshed on every sign in request within this time. Eg: true"`
}

// VerifyResult is the output of the verify endpoints.
type VerifyResult struct {
	// Token is that of the session. It is empty after a sign-in with a backup
	// code and DisableSession.
	Token string                 `json:"token,omitzero" doc:"Session token for the authenticated session"`
	User  *betterauth.PublicUser `json:"user"`
}

// verifier is a user who has to prove the second factor.
type verifier struct {
	p    *Plugin
	r    *betterauth.Request
	user *betterauth.User
	// session is set for a user who is signed in already. Otherwise it is a
	// sign-in and challenge the value that belongs to its cookie.
	session   *betterauth.Session
	challenge *betterauth.Verification
}

func (v *verifier) signingIn() bool { return v.session == nil }

// key names the user's codes.
func (v *verifier) key() string {
	if v.signingIn() {
		return v.challenge.Identifier
	}
	return v.user.ID + "!" + v.session.ID
}

func (p *Plugin) identify(ctx context.Context, r *betterauth.Request) (*verifier, error) {
	s, err := r.AuthenticateStored(ctx)
	if err != nil {
		return nil, err
	}
	if s != nil {
		return &verifier{p: p, r: r, user: &s.User, session: &s.Session}, nil
	}
	invalid := ErrInvalidCookie.WithStatus(http.StatusUnauthorized)
	id, ok := r.SignedCookie(p.newChallengeCookie(r).Name)
	if !ok {
		return nil, invalid
	}
	challenge, err := p.Auth().Verifications.Get(ctx, id)
	if errors.Is(err, db.ErrNotFound) || err == nil && !challenge.ExpiresAt.After(time.Now()) {
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}
	u, err := p.Auth().Users.Get(ctx, challenge.Value)
	if errors.Is(err, db.ErrNotFound) {
		return nil, invalid
	}
	if err != nil {
		return nil, err
	}
	return &verifier{p: p, r: r, user: u, challenge: challenge}, nil
}

func (v *verifier) expireChallengeCookie() error {
	return v.r.ExpireCookie(v.p.newChallengeCookie(v.r))
}

// finish completes the sign-in. The challenge is taken before the session is
// created, so that it starts only one.
func (v *verifier) finish(ctx context.Context, trustDevice bool) (VerifyResult, error) {
	auth := v.p.Auth()
	if !v.signingIn() {
		return VerifyResult{Token: v.session.Token, User: auth.PublicUser(v.user)}, nil
	}
	taken, err := auth.Verifications.Take(ctx, v.challenge.Identifier)
	if errors.Is(err, db.ErrNotFound) || err == nil && taken.Value != v.user.ID {
		if err := v.expireChallengeCookie(); err != nil {
			return VerifyResult{}, err
		}
		return VerifyResult{}, ErrInvalidCookie.WithStatus(http.StatusUnauthorized)
	}
	if err != nil {
		return VerifyResult{}, err
	}
	session, err := v.r.SignIn(ctx, v.user, betterauth.SignInOptions{Method: betterauth.MethodTwoFactor, Temporary: betterauth.SwitchOf(v.r.Temporary())})
	if errors.Is(err, betterauth.ErrFailedToCreateSession) {
		return VerifyResult{}, betterauth.ErrFailedToCreateSession.WithStatus(http.StatusInternalServerError).WithMessage("failed to create session")
	}
	if err != nil {
		return VerifyResult{}, err
	}
	if err := v.expireChallengeCookie(); err != nil {
		return VerifyResult{}, err
	}
	if trustDevice {
		trusted, err := v.p.trust(ctx, v.r, v.user.ID)
		if err != nil {
			return VerifyResult{}, err
		}
		if trusted {
			if err := v.r.ExpireCookie(v.r.NewCookie("dont_remember", 0)); err != nil {
				return VerifyResult{}, err
			}
		}
	}
	return VerifyResult{Token: session.Token, User: auth.PublicUser(v.user)}, nil
}

// guess compares a code with the factor of the user and returns wrong if it does
// not match. During a sign-in the number of guesses is limited. After a right one
// the caller has to call [Plugin.unlock].
func (v *verifier) guess(ctx context.Context, f *Factor, matches func() (bool, error), wrong *betterauth.Error) error {
	if !v.signingIn() {
		if ok, err := matches(); ok || err != nil {
			return err
		}
		return wrong
	}
	if err := v.p.checkLock(ctx, f); err != nil {
		return err
	}
	used, err := v.takeAttempt(ctx)
	if err != nil {
		return err
	}
	ok, err := matches()
	if err != nil {
		v.putAttempts(ctx, used) // nothing was compared
		return err
	}
	if ok {
		return nil
	}
	v.putAttempts(ctx, used+1)
	if err := v.p.countFailure(ctx, v.user.ID, f); err != nil {
		return err
	}
	return wrong
}

// takeAttempt removes the counter of the sign-in from the store and returns how
// many attempts were used. Whoever finds none has lost a race against another
// guess, which puts it back.
func (v *verifier) takeAttempt(ctx context.Context) (int, error) {
	auth := v.p.Auth()
	counter, err := auth.Verifications.Take(ctx, attemptsOf(v.challenge.Identifier))
	if err != nil {
		if !errors.Is(err, db.ErrNotFound) {
			auth.Logger().ErrorContext(ctx, "failed to read the attempts of a two-factor challenge", "error", err)
		}
		return 0, ErrInvalidCookie.WithStatus(http.StatusUnauthorized)
	}
	used, err := strconv.Atoi(counter.Value)
	if err != nil || used < 0 {
		used = maxAttempts
	}
	if used < maxAttempts {
		return used, nil
	}
	// The user has to start over, with any method.
	_, err = auth.Verifications.Take(ctx, v.challenge.Identifier)
	if err := v.expireChallengeCookie(); err != nil {
		return 0, err
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return 0, (&betterauth.Error{
			Status: http.StatusInternalServerError, Code: "FAILED_TO_INVALIDATE_TWO_FACTOR_CHALLENGE", Message: "Failed to invalidate two-factor challenge",
		}).Because(err)
	}
	return 0, ErrTooManyAttempts.WithStatus(http.StatusBadRequest)
}

// putAttempts stores the counter again. If that fails the sign-in cannot go on,
// which is the safe outcome.
func (v *verifier) putAttempts(ctx context.Context, used int) {
	auth := v.p.Auth()
	err := auth.Verifications.Create(context.WithoutCancel(ctx), &betterauth.Verification{
		Identifier: attemptsOf(v.challenge.Identifier), Value: strconv.Itoa(used), ExpiresAt: v.challenge.ExpiresAt,
	})
	if err != nil {
		auth.Logger().ErrorContext(ctx, "failed to store the attempts of a two-factor challenge", "error", err)
	}
}

func (l *Lockout) on() bool { return l.MaxFailures > 0 }

// checkLock refuses a guess while the account is locked and removes a lock that
// has ended.
func (p *Plugin) checkLock(ctx context.Context, f *Factor) error {
	if !p.config.Lockout.on() || f.LockedUntil == nil {
		return nil
	}
	t := time.Now()
	if f.LockedUntil.After(t) {
		return ErrLocked.WithStatus(http.StatusTooManyRequests)
	}
	// The condition keeps a lock that was set since the row was read.
	return p.changeLock(ctx, db.Patch{"failedVerificationCount": 0, "lockedUntil": nil}, db.Eq("id", f.ID), db.Lte("lockedUntil", t))
}

// countFailure counts a wrong guess of a user and locks the account if it was one
// too many. f is what counts them, or nil if this is the first one of a user without
// an authenticator app.
func (p *Plugin) countFailure(ctx context.Context, userID string, f *Factor) error {
	c := &p.config.Lockout
	if !c.on() {
		return nil
	}
	ctx = context.WithoutCancel(ctx) // hanging up does not make it uncounted
	if f == nil {
		var err error
		if f, err = p.startCounter(ctx, userID); f == nil || err != nil {
			return err // or a right guess has removed it already
		}
	}
	updated, err := p.Auth().DB().Update[Factor](ctx, db.Patch{"failedVerificationCount": db.Add(1)}, db.Eq("id", f.ID))
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if n := updated.FailedVerificationCount; n == nil || *n < int64(c.MaxFailures) {
		return nil
	}
	// The condition gives way to a success in the meantime.
	return p.changeLock(ctx, db.Patch{"lockedUntil": time.Now().Add(c.ExpiresIn)}, db.Eq("id", f.ID), db.Gte("failedVerificationCount", c.MaxFailures))
}

// startCounter stores a row that counts the wrong guesses of a user without an
// authenticator app.
func (p *Plugin) startCounter(ctx context.Context, userID string) (*Factor, error) {
	conn := p.Auth().DB()
	f := &Factor{UserID: userID, Verified: new(false)}
	if p.Auth().Config().Advanced.IDs.Serial() {
		return f, conn.Insert(ctx, f)
	}
	// An id that follows from the user keeps guesses at the same time from getting
	// a counter each.
	sum := sha256.Sum256([]byte("two-factor counter:" + userID))
	id, err := conn.DeterministicID[Factor](sum[:24])
	if err != nil {
		return nil, err
	}
	f.ID = id
	if err = conn.InsertWithID(ctx, f); errors.Is(err, db.ErrUnique) {
		return p.first(ctx, db.Eq("id", id))
	}
	return f, err
}

// unlock forgets the wrong guesses after a right one. It always writes, since f
// may be older than a wrong guess at the same time.
func (p *Plugin) unlock(ctx context.Context, f *Factor) error {
	if !p.config.Lockout.on() {
		return nil
	}
	if f.Secret == "" {
		_, err := p.Auth().DB().Delete[Factor](ctx, db.Eq("id", f.ID), db.Eq("secret", ""))
		return err
	}
	return p.changeLock(ctx, db.Patch{"failedVerificationCount": 0, "lockedUntil": nil}, db.Eq("id", f.ID))
}

func (p *Plugin) changeLock(ctx context.Context, set db.Patch, where ...db.Query) error {
	_, err := p.Auth().DB().UpdateAll[Factor](ctx, set, where...)
	return err
}
