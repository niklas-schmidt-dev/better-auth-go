package secret

import (
	"context"
	"errors"
	"fmt"
)

// Storage is the form in which a server keeps a value that whoever can read the
// database must not learn, such as a mailed code. The values are [Plain],
// [Hashed], [Encrypted], [HashedBy] and [EncryptedBy]. A nil Storage in a
// configuration stands for the default described there.
//
// Implement it for anything else, such as a salted hash.
type Storage interface {
	// Seal returns the form to store. keys are the secrets of the server.
	Seal(ctx context.Context, keys *Keyring, value string) (string, error)
	// Open returns the value that was sealed, or [ErrOneWay] if only a hash is
	// stored.
	Open(ctx context.Context, keys *Keyring, sealed string) (string, error)
	// Matches reports in constant time whether sealed is a form of value.
	Matches(ctx context.Context, keys *Keyring, sealed, value string) (bool, error)
}

// ErrOneWay is returned by [Storage.Open] for values that cannot be read again.
var ErrOneWay = errors.New("secret: only a hash of the value is stored")

// Form is a built-in [Storage].
type Form uint8

const (
	// Plain stores values as they are.
	Plain Form = iota + 1
	// Hashed stores the SHA-256 hash in base64url. It is for random values that
	// are too long to guess.
	Hashed
	// Encrypted encrypts with the secret of the server, see [Keyring.Encrypt].
	Encrypted
)

// String returns the name of the form.
func (f Form) String() string {
	switch f {
	case Plain:
		return "secret.Plain"
	case Hashed:
		return "secret.Hashed"
	case Encrypted:
		return "secret.Encrypted"
	}
	return fmt.Sprintf("secret.Form(%d)", uint8(f))
}

// Seal implements [Storage].
func (f Form) Seal(_ context.Context, keys *Keyring, value string) (string, error) {
	switch f {
	case Plain:
		return value, nil
	case Hashed:
		return HashBase64URL(value), nil
	case Encrypted:
		return keys.Encrypt(value), nil
	}
	return "", f.unknown()
}

// Open implements [Storage].
func (f Form) Open(_ context.Context, keys *Keyring, sealed string) (string, error) {
	switch f {
	case Plain:
		return sealed, nil
	case Hashed:
		return "", ErrOneWay
	case Encrypted:
		return keys.Decrypt(sealed)
	}
	return "", f.unknown()
}

// Matches implements [Storage].
func (f Form) Matches(ctx context.Context, keys *Keyring, sealed, value string) (bool, error) {
	return matches(ctx, f, keys, sealed, value)
}

func (f Form) unknown() error { return fmt.Errorf("secret: %v is not a form of storage", f) }

func matches(ctx context.Context, s Storage, keys *Keyring, sealed, value string) (bool, error) {
	want := value
	got, err := s.Open(ctx, keys, sealed)
	if errors.Is(err, ErrOneWay) {
		got = sealed
		want, err = s.Seal(ctx, keys, value)
	}
	return err == nil && Equal(got, want), err
}

// HashedBy stores what hash returns, which has to be the same every time for a
// value. It panics if hash is nil.
func HashedBy(hash func(ctx context.Context, value string) (string, error)) Storage {
	if hash == nil {
		panic("secret: HashedBy without a function")
	}
	return hashedBy{hash}
}

type hashedBy struct {
	hash func(ctx context.Context, value string) (string, error)
}

func (s hashedBy) Seal(ctx context.Context, _ *Keyring, value string) (string, error) {
	return s.hash(ctx, value)
}

func (hashedBy) Open(context.Context, *Keyring, string) (string, error) { return "", ErrOneWay }

func (s hashedBy) Matches(ctx context.Context, keys *Keyring, sealed, value string) (bool, error) {
	return matches(ctx, s, keys, sealed, value)
}

// EncryptedBy stores what seal returns, for example with a key management
// service. open is its inverse. It panics if one of them is nil.
func EncryptedBy(seal, open func(ctx context.Context, value string) (string, error)) Storage {
	if seal == nil || open == nil {
		panic("secret: EncryptedBy needs two functions")
	}
	return encryptedBy{seal, open}
}

type encryptedBy struct {
	seal, open func(ctx context.Context, value string) (string, error)
}

func (s encryptedBy) Seal(ctx context.Context, _ *Keyring, value string) (string, error) {
	return s.seal(ctx, value)
}

func (s encryptedBy) Open(ctx context.Context, _ *Keyring, sealed string) (string, error) {
	return s.open(ctx, sealed)
}

func (s encryptedBy) Matches(ctx context.Context, keys *Keyring, sealed, value string) (bool, error) {
	return matches(ctx, s, keys, sealed, value)
}

// Searchable reports whether equal values have equal stored forms, so that a
// value can be found by its form in a database. That holds for [Plain],
// [Hashed] and [HashedBy].
func Searchable(s Storage) bool {
	_, hashed := s.(hashedBy)
	return hashed || s == Storage(Plain) || s == Storage(Hashed)
}

// Reversible reports whether [Storage.Open] is known to return the value, which
// holds for [Plain], [Encrypted] and [EncryptedBy].
func Reversible(s Storage) bool {
	_, encrypted := s.(encryptedBy)
	return encrypted || s == Storage(Plain) || s == Storage(Encrypted)
}
