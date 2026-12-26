package secret

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math"
	"runtime"
	"runtime/debug"
	"strings"

	"golang.org/x/crypto/scrypt"
	"golang.org/x/sync/semaphore"
	"golang.org/x/text/unicode/norm"
)

// ErrInvalidHash reports a stored password hash in an unknown format.
var ErrInvalidHash = errors.New("secret: invalid password hash")

// Scrypt parameters of the stored format. They are not part of the hash, so
// changing them would invalidate every password.
const (
	scryptN      = 16384
	scryptR      = 16
	scryptP      = 1
	scryptKeyLen = 64
	scryptMemory = 128 * scryptN * scryptR // 32 MiB
)

// HasherOptions configure a [Hasher].
type HasherOptions struct {
	// Concurrency bounds how many hashes are computed at once. Every one of
	// them needs a CPU and 32 MiB of memory. The default is GOMAXPROCS, reduced
	// so that hashing takes at most a quarter of GOMEMLIMIT if one is set.
	Concurrency int
}

// Hasher hashes and verifies passwords with scrypt. The hash has the form
// "salt:key" in hex. Requests beyond the concurrency limit wait until a slot
// is free or their context ends, so a login storm cannot exhaust memory.
// It is safe for concurrent use.
type Hasher struct {
	slots *semaphore.Weighted
}

// NewHasher returns a Hasher.
func NewHasher(opts HasherOptions) *Hasher {
	if opts.Concurrency <= 0 {
		opts.Concurrency = defaultConcurrency(runtime.GOMAXPROCS(0), debug.SetMemoryLimit(-1))
	}
	return &Hasher{slots: semaphore.NewWeighted(int64(opts.Concurrency))}
}

func defaultConcurrency(procs int, memoryLimit int64) int {
	if memoryLimit < math.MaxInt64 {
		procs = min(procs, int(min(memoryLimit/4/scryptMemory, math.MaxInt32)))
	}
	return max(procs, 1)
}

// Hash returns the hash of password with a random salt.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	random := make([]byte, 16)
	rand.Read(random)
	salt := hex.EncodeToString(random)
	key, err := h.derive(ctx, password, salt)
	if err != nil {
		return "", err
	}
	return salt + ":" + key, nil
}

// Verify reports whether password belongs to hash. A malformed hash is
// [ErrInvalidHash], an ended context its error.
func (h *Hasher) Verify(ctx context.Context, hash, password string) (bool, error) {
	salt, rest, _ := strings.Cut(hash, ":")
	key, _, _ := strings.Cut(rest, ":")
	if salt == "" || key == "" {
		return false, ErrInvalidHash
	}
	derived, err := h.derive(ctx, password, salt)
	if err != nil {
		return false, err
	}
	return Equal(derived, key), nil
}

// VerifyDummy takes as long as Verify and has no result. Call it when there
// is no account or no password, so that response times do not reveal which
// accounts exist.
func (h *Hasher) VerifyDummy(ctx context.Context, password string) error {
	_, err := h.derive(ctx, password, "00000000000000000000000000000000")
	return err
}

// derive takes the salt in its hex form: the format feeds the text, not the
// bytes it stands for, into scrypt.
func (h *Hasher) derive(ctx context.Context, password, salt string) (string, error) {
	if err := h.slots.Acquire(ctx, 1); err != nil {
		return "", err
	}
	defer h.slots.Release(1)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	key, err := scrypt.Key([]byte(norm.NFKC.String(password)), []byte(salt), scryptN, scryptR, scryptP, scryptKeyLen)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(key), nil
}
