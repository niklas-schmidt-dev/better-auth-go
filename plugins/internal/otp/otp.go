// Package otp keeps one-time codes as verification values. The stored value is
// the code, in the form that Codes.Storage chooses, and the number of wrong guesses:
// "123456:0".
//
// A guess first takes the value out of the store, and of concurrent callers only
// one gets it. So a code is accepted once, and no more guesses are compared with
// it than [Codes.MaxAttempts] allows, however many arrive at the same time.
package otp

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Reasons for refusing a code.
var (
	// ErrNotFound means that there is no code to compare with.
	ErrNotFound = errors.New("otp: no code was issued")
	// ErrExpired means that the code is too old.
	ErrExpired = errors.New("otp: code has expired")
	// ErrTaken means that another request is using or has just used the code.
	ErrTaken = errors.New("otp: code was used by another request")
	// ErrWrong means that the guess was wrong. It counts as an attempt.
	ErrWrong = errors.New("otp: wrong code")
	// ErrTooManyAttempts means that the attempts were used up. The code is gone.
	ErrTooManyAttempts = errors.New("otp: too many attempts")
)

// Digits returns a random code of n digits.
func Digits(n int) string { return secret.RandomStringFrom(n, secret.Digits) }

// Codes issues and checks codes. All methods join the transaction of ctx. A
// wrong guess does not count if that is rolled back, so check a code outside of
// one first and only spend it inside.
type Codes struct {
	Auth *betterauth.Auth
	// Storage is how codes are stored. It must not be nil.
	Storage secret.Storage
	// ExpiresIn is how long a code is valid.
	ExpiresIn time.Duration
	// MaxAttempts is the number of wrong guesses after which a code is void.
	MaxAttempts int
}

// Store keeps code under the identifier. Older ones stay, but only the newest
// counts. It returns betterauth.ErrCancelWrite if a hook refuses the value.
func (c *Codes) Store(ctx context.Context, identifier, code string) error {
	sealed, err := c.Storage.Seal(ctx, c.Auth.Keys(), code)
	if err != nil {
		return err
	}
	return c.Auth.Verifications.Create(ctx, &betterauth.Verification{
		Identifier: identifier, Value: format(sealed, 0), ExpiresAt: time.Now().Add(c.ExpiresIn),
	})
}

// Issue replaces the code of the identifier and returns the one to send. That is
// another one than code if a concurrent call has issued it first, so that every
// message that is sent holds a valid code. It returns betterauth.ErrCancelWrite
// if a hook refuses the value.
func (c *Codes) Issue(ctx context.Context, identifier, code string) (string, error) {
	sealed, err := c.Storage.Seal(ctx, c.Auth.Keys(), code)
	if err != nil {
		return "", err
	}
	store := c.Auth.Verifications
	if err := store.Delete(ctx, identifier); err != nil {
		return "", err
	}
	value := format(sealed, 0)
	stored, err := store.CreateOrGet(ctx, &betterauth.Verification{
		Identifier: identifier, Value: value, ExpiresAt: time.Now().Add(c.ExpiresIn),
	})
	if err != nil {
		return "", err
	}
	if stored.Value == value {
		return code, nil
	}
	// Somebody else was faster. Two messages with different codes would leave
	// one of them void, so send the same, or make this one count.
	if other, err := c.Reuse(ctx, identifier); other != "" || err != nil {
		return other, err
	}
	now := time.Now()
	_, err = store.Update(ctx, identifier, db.Patch{"value": value, "expiresAt": now.Add(c.ExpiresIn), "createdAt": now})
	if errors.Is(err, db.ErrNotFound) {
		err = betterauth.ErrCancelWrite // used up or replaced in the meantime
	}
	if err != nil {
		return "", err
	}
	return code, nil
}

// Reuse extends the life of the current code and returns it, or "" if there is
// none that can be sent again: it expired, has no attempts left or is hashed.
func (c *Codes) Reuse(ctx context.Context, identifier string) (string, error) {
	store := c.Auth.Verifications
	v, err := store.Get(ctx, identifier)
	if errors.Is(err, db.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	sealed, attempts := parse(v.Value)
	if v.ExpiresAt.Before(time.Now()) || attempts >= c.MaxAttempts {
		return "", nil
	}
	code, err := c.Storage.Open(ctx, c.Auth.Keys(), sealed)
	if errors.Is(err, secret.ErrOneWay) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	_, err = store.Update(ctx, identifier, db.Patch{"expiresAt": time.Now().Add(c.ExpiresIn)})
	if errors.Is(err, db.ErrNotFound) || errors.Is(err, betterauth.ErrCancelWrite) {
		return "", nil // used in the meantime, or a hook keeps it from being extended
	}
	if err != nil {
		return "", err
	}
	return code, nil
}

// Peek returns the current code without using it. The error is [ErrNotFound], or
// [secret.ErrOneWay] if it is hashed.
func (c *Codes) Peek(ctx context.Context, identifier string) (string, error) {
	v, err := c.Auth.Verifications.Get(ctx, identifier)
	if errors.Is(err, db.ErrNotFound) || err == nil && v.ExpiresAt.Before(time.Now()) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	sealed, _ := parse(v.Value)
	return c.Storage.Open(ctx, c.Auth.Keys(), sealed)
}

// Spend uses a code up. The error is one of this package if the code is refused.
func (c *Codes) Spend(ctx context.Context, identifier, code string) error {
	_, err := c.take(ctx, identifier, code)
	return err
}

// Check is [Codes.Spend] for a code that a later call will spend. A right code
// stays as it is and a wrong one counts as an attempt.
func (c *Codes) Check(ctx context.Context, identifier, code string) error {
	v, err := c.take(ctx, identifier, code)
	if err != nil {
		return err
	}
	restored, err := c.Auth.Verifications.Restore(ctx, v)
	if err != nil {
		return err
	}
	if restored.Value != v.Value {
		return ErrTaken // replaced by a newer code
	}
	return nil
}

// take removes the value of an identifier and compares its code. After a wrong
// guess it puts the value back with one more attempt, unless a newer code was
// issued in the meantime.
func (c *Codes) take(ctx context.Context, identifier, code string) (*betterauth.Verification, error) {
	store := c.Auth.Verifications
	// Only to name the reason. A value that is gone after this point is not
	// deleted here, since a newer code would go with it.
	switch v, err := store.Get(ctx, identifier); {
	case errors.Is(err, db.ErrNotFound):
		return nil, ErrNotFound
	case err != nil:
		return nil, err
	case v.ExpiresAt.Before(time.Now()):
		return nil, ErrExpired
	}
	v, err := store.Take(ctx, identifier)
	if errors.Is(err, db.ErrNotFound) {
		return nil, ErrTaken
	}
	if err != nil {
		return nil, err
	}
	sealed, attempts := parse(v.Value)
	if attempts >= c.MaxAttempts {
		return nil, ErrTooManyAttempts
	}
	ok, err := c.Storage.Matches(ctx, c.Auth.Keys(), sealed, code)
	if err != nil {
		return nil, err
	}
	if ok {
		return v, nil
	}
	again := *v
	again.Value = format(sealed, attempts+1)
	if _, err := store.Restore(ctx, &again); err != nil && !errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, err
	}
	return nil, ErrWrong
}

func format(sealed string, attempts int) string { return sealed + ":" + strconv.Itoa(attempts) }

// parse splits a stored value at the last colon, since a custom format may
// contain others.
func parse(value string) (sealed string, attempts int) {
	i := strings.LastIndexByte(value, ':')
	if i < 0 {
		return value, 0
	}
	n, err := strconv.Atoi(value[i+1:])
	if err != nil || n < 0 {
		n = 0
	}
	return value[:i], n
}
