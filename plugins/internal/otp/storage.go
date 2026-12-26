package otp

import (
	"context"
	"errors"

	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Storage is the form in which codes are stored. Plugins declare a type with the
// same fields for their configuration and convert it.
type Storage struct {
	// Hashed stores the SHA-256 hash.
	Hashed bool
	// Encrypted encrypts with the server secret.
	Encrypted bool
	// Hash is a custom one-way function.
	Hash func(ctx context.Context, code string) (string, error)
	// Encrypt and Decrypt are a custom cipher.
	Encrypt, Decrypt func(ctx context.Context, value string) (string, error)
}

// Validate reports settings that contradict each other.
func (s Storage) Validate() error {
	if (s.Encrypt == nil) != (s.Decrypt == nil) {
		return errors.New("storage: Encrypt and Decrypt belong together")
	}
	n := 0
	for _, set := range []bool{s.Hashed, s.Encrypted, s.Hash != nil, s.Encrypt != nil} {
		if set {
			n++
		}
	}
	if n > 1 {
		return errors.New("storage: Hashed, Encrypted, Hash and Encrypt exclude each other")
	}
	return nil
}

// OneWay reports whether a stored code cannot be read again.
func (s Storage) OneWay() bool { return s.Hashed || s.Hash != nil }

// Seal returns the stored form of a code.
func (s Storage) Seal(ctx context.Context, keys *secret.Keyring, code string) (string, error) {
	switch {
	case s.Encrypted:
		return keys.Encrypt(code), nil
	case s.Hashed:
		return secret.HashBase64URL(code), nil
	case s.Hash != nil:
		return s.Hash(ctx, code)
	case s.Encrypt != nil:
		return s.Encrypt(ctx, code)
	}
	return code, nil
}

// Open returns the code of its stored form. ok is false if it is hashed.
func (s Storage) Open(ctx context.Context, keys *secret.Keyring, sealed string) (code string, ok bool, err error) {
	switch {
	case s.OneWay():
		return "", false, nil
	case s.Encrypted:
		code, err = keys.Decrypt(sealed)
	case s.Decrypt != nil:
		code, err = s.Decrypt(ctx, sealed)
	default:
		code = sealed
	}
	return code, err == nil, err
}

// matches compares a guess with a stored code in constant time.
func (s Storage) matches(ctx context.Context, keys *secret.Keyring, sealed, guess string) (bool, error) {
	if s.OneWay() {
		hash, err := s.Seal(ctx, keys, guess)
		return err == nil && secret.Equal(hash, sealed), err
	}
	code, _, err := s.Open(ctx, keys, sealed)
	return err == nil && secret.Equal(code, guess), err
}
