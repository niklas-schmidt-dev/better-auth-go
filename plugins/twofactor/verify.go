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
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/rowlock"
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
// not match, or errChanged if the factor was removed. During a sign-in the number
// of guesses is limited. After a right one the caller has to call [Plugin.unlock], or
// [Plugin.release] if the code cannot be used.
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
	if err := v.p.reserve(ctx, f); err != nil {
		v.putAttempts(ctx, used) // nothing was compared
		return err
	}
	ok, err := matches()
	if err != nil {
		v.putAttempts(ctx, used) // likewise
		v.p.release(ctx, f)
		return err
	}
	if ok {
		return nil
	}
	v.putAttempts(ctx, used+1)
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

// errChanged means that another request has stored, replaced or removed the row of
// the user since it was read.
var errChanged = errors.New("twofactor: the second factor has changed")

// maxRaces is how often an operation starts over because other requests of the same
// user were faster.
const maxRaces = 20

// reserve counts a guess as a wrong one before it is compared. So the limit also
// holds for guesses at the same time, and the one that uses it up locks the account
// in the same statement. After a right guess comes [Plugin.unlock], and after one that
// was not compared [Plugin.release].
func (p *Plugin) reserve(ctx context.Context, f *Factor) error {
	c := &p.config.Lockout
	if !c.on() {
		return nil
	}
	conn, id, unlocked := p.Auth().DB(), db.Eq("id", f.ID), db.Eq("lockedUntil", nil)
	last := c.MaxFailures - 1
	for range maxRaces {
		if f.FailedVerificationCount == nil { // a row from before the column existed
			if err := p.changeLock(ctx, db.Patch{"failedVerificationCount": 0}, id, db.Eq("failedVerificationCount", nil)); err != nil {
				return err
			}
		}
		n, err := conn.UpdateAll[Factor](ctx, db.Patch{"failedVerificationCount": db.Add(1)}, id, unlocked, db.Lt("failedVerificationCount", last))
		if n == 0 && err == nil {
			set := db.Patch{"failedVerificationCount": db.Add(1), "lockedUntil": time.Now().Add(c.ExpiresIn)}
			n, err = conn.UpdateAll[Factor](ctx, set, id, unlocked, db.Gte("failedVerificationCount", last))
		}
		if n > 0 || err != nil {
			return err
		}
		if f, err = p.first(ctx, id); err != nil {
			return err
		}
		if f == nil {
			return errChanged
		}
		if err := p.checkLock(ctx, f); err != nil {
			return err
		}
	}
	return ErrLocked.WithStatus(http.StatusTooManyRequests) // so many guesses are under way
}

// reserveAny is reserve for a code that needs no authenticator app. It returns the row
// that counts the guess, which is a new one for the first guess of a user without an
// app, or nil without a lockout.
func (p *Plugin) reserveAny(ctx context.Context, userID string) (*Factor, error) {
	c := &p.config.Lockout
	if !c.on() {
		return nil, nil
	}
	for range maxRaces {
		f, err := p.row(ctx, userID)
		if err != nil {
			return nil, err
		}
		if f == nil {
			f = &Factor{UserID: userID, Verified: new(false), FailedVerificationCount: new(int64(1))}
			if c.MaxFailures == 1 {
				f.LockedUntil = new(time.Now().Add(c.ExpiresIn))
			}
			err = p.create(ctx, f)
		} else if err = p.checkLock(ctx, f); err == nil {
			err = p.reserve(ctx, f)
		}
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, errChanged) {
			return nil, err
		}
	}
	return nil, ErrLocked.WithStatus(http.StatusTooManyRequests)
}

// release takes back a guess that was not compared, and the lock if there is one: it
// was set with this guess in the count. If that fails the guess stays counted, which
// is the safe outcome.
func (p *Plugin) release(ctx context.Context, f *Factor) {
	if !p.config.Lockout.on() {
		return
	}
	ctx = context.WithoutCancel(ctx)
	id := db.Eq("id", f.ID)
	err := p.changeLock(ctx, db.Patch{"failedVerificationCount": db.Add(-1), "lockedUntil": nil}, id, db.Gt("failedVerificationCount", 0))
	if err == nil && f.Secret == "" {
		_, err = p.Auth().DB().Delete[Factor](ctx, id, db.Eq("secret", ""), db.Eq("failedVerificationCount", 0))
	}
	if err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to take back the count of a two-factor code", "error", err)
	}
}

// create stores the only row of a user. The error is errChanged if there is one by now.
func (p *Plugin) create(ctx context.Context, f *Factor) error {
	conn, ids := p.Auth().DB(), p.Auth().Config().Advanced.IDs
	if ids.Random() || ids.UUID() {
		// An id that follows from the user cannot be stored twice.
		sum := sha256.Sum256([]byte("two-factor counter:" + f.UserID))
		id, err := conn.DeterministicID[Factor](sum[:24])
		if err != nil {
			return err
		}
		f.ID = id
		if err = conn.InsertWithID(ctx, f); errors.Is(err, db.ErrUnique) {
			return errChanged
		}
		return err
	}
	// Others choose the ids, so it takes a lock.
	u, err := conn.First[betterauth.User](ctx, db.Eq("id", f.UserID))
	if err != nil {
		return err
	}
	return conn.InTx(ctx, func(ctx context.Context) error {
		if err := rowlock.User(ctx, conn, u); err != nil {
			return err
		}
		n, err := conn.Count[Factor](ctx, db.Eq("userId", f.UserID))
		if err != nil {
			return err
		}
		if n > 0 {
			return errChanged
		}
		return conn.Insert(ctx, f)
	})
}

// unlock forgets the wrong guesses after a right one. It always writes, since f
// may be older than a wrong guess at the same time.
func (p *Plugin) unlock(ctx context.Context, f *Factor) error {
	if !p.config.Lockout.on() {
		return nil
	}
	if f.Secret == "" {
		// The row may have become that of an app since.
		if n, err := p.Auth().DB().Delete[Factor](ctx, db.Eq("id", f.ID), db.Eq("secret", "")); n > 0 || err != nil {
			return err
		}
	}
	return p.changeLock(ctx, db.Patch{"failedVerificationCount": 0, "lockedUntil": nil}, db.Eq("id", f.ID))
}

func (p *Plugin) changeLock(ctx context.Context, set db.Patch, where ...db.Query) error {
	_, err := p.Auth().DB().UpdateAll[Factor](ctx, set, where...)
	return err
}
