package jwt

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/flight"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Key is a row of the table jwks.
type Key struct {
	ID string `db:"id" json:"id"`
	// PublicKey is a JWK as JSON.
	PublicKey string `db:"publicKey" json:"publicKey"`
	// PrivateKey is a JWK as JSON or, unless Keys.Storage is secret.Plain, its
	// encrypted form as a JSON string.
	PrivateKey string     `db:"privateKey" json:"-"`
	CreatedAt  time.Time  `db:"createdAt" json:"createdAt"`
	ExpiresAt  *time.Time `db:"expiresAt" json:"expiresAt"`
	// Algorithm is empty for keys that were stored before the column existed.
	Algorithm jose.Algorithm `db:"alg,null" json:"alg,omitzero"`
	Curve     string         `db:"crv,null" json:"crv,omitzero"`
}

// TableKey implements db.Model.
func (Key) TableKey() string { return "jwks" }

// String describes the key without its material.
func (k Key) String() string { return "jwt.Key(" + string(k.Algorithm) + " " + k.ID + ")" }

// GoString keeps key material out of %#v.
func (k Key) GoString() string { return k.String() }

func (k *Key) live(now time.Time) bool { return k.ExpiresAt == nil || k.ExpiresAt.After(now) }

// KeyStore holds the signing keys somewhere else than in the table jwks. The
// plugin asks it for every operation, so it may return other keys for other
// requests; see betterauth.RequestFrom.
type KeyStore interface {
	Keys(ctx context.Context) ([]Key, error)
}

// KeyCreator is implemented by a [KeyStore] that can also store new keys. It
// sets the id. Without it the store has to contain a key that can sign.
type KeyCreator interface {
	CreateKey(ctx context.Context, k *Key) error
}

// KeySelector picks a signing key. The zero value picks the newest key with the
// default algorithm.
type KeySelector struct {
	// ID is that of a key in the store.
	ID string
	// Algorithm asks for the newest key with this algorithm. Together with ID it
	// is checked against that key.
	Algorithm jose.Algorithm
}

// ErrKeyNotFound is returned if there is no key for a [KeySelector].
var ErrKeyNotFound = errors.New("jwt: signing key not found")

// cacheFor is how long the keys of the database are kept in memory. A key that
// somebody deletes there is used until then.
const cacheFor = 5 * time.Second

// keyring finds, creates and imports keys.
type keyring struct {
	auth   *betterauth.Auth
	config *Keys
	flight singleflight.Group

	mu       sync.RWMutex // every signature reads what it guards
	rows     []Key        // of the database, not to be changed
	loadedAt time.Time
	imported map[importID]*importedKey
}

// importID is what the public part of a key depends on.
type importID struct {
	id        string
	algorithm jose.Algorithm
	publicKey string
}

// importedKey keeps the result of parsing a row, which is slow for RSA.
type importedKey struct {
	public *jose.Key
	// private is nil until the key signs for the first time.
	private atomic.Pointer[openedKey]
}

// openedKey is a decrypted private key.
type openedKey struct {
	sealed string // the column it was made from
	key    *jose.Key
}

const maxImported = 256

// all returns the stored keys, oldest first. The result must not be changed.
func (k *keyring) all(ctx context.Context, fresh bool) ([]Key, error) {
	if k.config.Store != nil {
		return k.config.Store.Keys(ctx)
	}
	if !fresh {
		k.mu.RLock()
		rows, age := k.rows, time.Since(k.loadedAt)
		k.mu.RUnlock()
		if len(rows) > 0 && age < cacheFor {
			return rows, nil
		}
	}
	if db.InTransaction(ctx) {
		// The transaction may hold the only connection. What it sees may never
		// be committed.
		return k.load(ctx)
	}
	return flight.Do(ctx, &k.flight, "load", func(ctx context.Context) ([]Key, error) {
		started := time.Now()
		rows, err := k.load(ctx)
		if err == nil {
			k.mu.Lock()
			k.rows, k.loadedAt = rows, started
			k.mu.Unlock()
		}
		return rows, err
	})
}

func (k *keyring) load(ctx context.Context) ([]Key, error) {
	return k.auth.DB().Find[Key](ctx, db.OrderBy("createdAt"), db.NoLimit())
}

func (k *keyring) forget() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.rows, k.loadedAt = nil, time.Time{}
}

// byID returns the key with the id, or nil.
func (k *keyring) byID(ctx context.Context, id string) (*Key, error) {
	for _, fresh := range []bool{false, true} {
		rows, err := k.all(ctx, fresh)
		if err != nil {
			return nil, err
		}
		if i := slices.IndexFunc(rows, func(key Key) bool { return key.ID == id }); i >= 0 {
			return &rows[i], nil
		}
		if k.config.Store != nil {
			break
		}
	}
	return nil, nil
}

// algorithm returns what a stored key signs with. RSA keys without the column
// fit two algorithms: they follow the configuration if it names one of them.
func (k *keyring) algorithm(row *Key, public *jose.JWK) jose.Algorithm {
	switch {
	case row.Algorithm != "":
		return row.Algorithm
	case public.Type == "RSA":
		if k.config.Algorithm == jose.PS256 {
			return jose.PS256
		}
		return jose.RS256
	}
	switch public.Curve {
	case "Ed25519":
		return jose.EdDSA
	case "P-256":
		return jose.ES256
	case "P-521":
		return jose.ES512
	}
	return k.config.Algorithm
}

func publicJWK(row *Key) (jose.JWK, error) {
	var j jose.JWK
	if err := jsonx.Unmarshal([]byte(row.PublicKey), &j); err != nil {
		return j, fmt.Errorf("jwt: the public key %s is not a JWK: %w", row.ID, err)
	}
	return j, nil
}

func (k *keyring) algorithmOf(row *Key) (jose.Algorithm, error) {
	if row.Algorithm != "" {
		return row.Algorithm, nil
	}
	j, err := publicJWK(row)
	if err != nil {
		return "", err
	}
	return k.algorithm(row, &j), nil
}

// newest returns the newest key that has not expired and has the algorithm, or
// any with "".
func (k *keyring) newest(rows []Key, alg jose.Algorithm) (*Key, error) {
	now := time.Now()
	var found *Key
	for i := range rows {
		row := &rows[i]
		if !row.live(now) || found != nil && !row.CreatedAt.After(found.CreatedAt) {
			continue
		}
		if alg != "" {
			has, err := k.algorithmOf(row)
			if err != nil {
				return nil, err
			}
			if has != alg {
				continue
			}
		}
		found = row
	}
	return found, nil
}

// signing returns the selected key, ready to sign. It creates one that is
// missing if the configuration allows it.
func (k *keyring) signing(ctx context.Context, sel KeySelector) (*jose.Key, error) {
	if sel.ID != "" {
		return k.pinned(ctx, sel)
	}
	pair := k.config.KeyPair
	if sel.Algorithm != "" && sel.Algorithm != pair.Algorithm {
		i := slices.IndexFunc(k.config.Additional, func(p KeyPair) bool { return p.Algorithm == sel.Algorithm })
		if i < 0 {
			return k.unconfigured(ctx, sel.Algorithm)
		}
		pair = k.config.Additional[i]
	}
	rows, err := k.all(ctx, false)
	if err != nil {
		return nil, err
	}
	row, err := k.choose(rows, sel)
	if err != nil {
		return nil, err
	}
	if row == nil {
		if row, err = k.create(ctx, pair, sel); err != nil {
			return nil, err
		}
	}
	return k.private(ctx, row)
}

func (k *keyring) pinned(ctx context.Context, sel KeySelector) (*jose.Key, error) {
	row, err := k.byID(ctx, sel.ID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, fmt.Errorf("%w: no key has the id %q; it must be stored before it can be used", ErrKeyNotFound, sel.ID)
	}
	if sel.Algorithm != "" {
		alg, err := k.algorithmOf(row)
		if err != nil {
			return nil, err
		}
		if alg != sel.Algorithm {
			return nil, fmt.Errorf("jwt: key %q has the algorithm %q, but %q was asked for", sel.ID, alg, sel.Algorithm)
		}
	}
	if !row.live(time.Now()) {
		return nil, fmt.Errorf("jwt: key %q has expired and is not replaced, since it was asked for by id", sel.ID)
	}
	return k.private(ctx, row)
}

// unconfigured looks for a key whose algorithm the configuration does not name.
func (k *keyring) unconfigured(ctx context.Context, alg jose.Algorithm) (*jose.Key, error) {
	rows, err := k.all(ctx, false)
	if err != nil {
		return nil, err
	}
	row, err := k.newest(rows, alg)
	if err != nil {
		return nil, err
	}
	if row != nil {
		return k.private(ctx, row)
	}
	additional := make([]string, len(k.config.Additional))
	for i, p := range k.config.Additional {
		additional[i] = string(p.Algorithm)
	}
	if len(additional) == 0 {
		additional = []string{"none"}
	}
	return nil, fmt.Errorf("%w: none has the algorithm %q. Keys are created for Keys.Algorithm (%q) and Keys.Additional (%s). Add %q there or store a key",
		ErrKeyNotFound, alg, k.config.Algorithm, strings.Join(additional, ", "), alg)
}

// choose returns the key for sel among rows, or nil if a new one is needed.
func (k *keyring) choose(rows []Key, sel KeySelector) (*Key, error) {
	if sel.Algorithm != "" {
		return k.newest(rows, sel.Algorithm)
	}
	row, err := k.newest(rows, k.config.Algorithm)
	if row != nil || err != nil {
		return row, err
	}
	// Keys from before a change of the default algorithm stay in use until they
	// expire.
	row, err = k.newest(rows, "")
	if row == nil || err != nil || k.config.Store != nil {
		return row, err
	}
	// But one that was created because a caller asked for its algorithm must not
	// change that of all other tokens.
	alg, err := k.algorithmOf(row)
	if err != nil || slices.ContainsFunc(k.config.Additional, func(p KeyPair) bool { return p.Algorithm == alg }) {
		return nil, err
	}
	return row, nil
}

// create stores a new key, unless another caller or server has done it.
func (k *keyring) create(ctx context.Context, pair KeyPair, sel KeySelector) (*Key, error) {
	if db.InTransaction(ctx) {
		// Nobody else may use the key before it is committed.
		rows, err := k.all(ctx, true)
		if err != nil {
			return nil, err
		}
		if row, err := k.choose(rows, sel); row != nil || err != nil {
			return row, err
		}
		return k.insert(ctx, pair)
	}
	if k.config.Store != nil { // which may depend on the request
		return k.insert(ctx, pair)
	}
	return flight.Do(ctx, &k.flight, "create "+string(pair.Algorithm), func(ctx context.Context) (*Key, error) {
		rows, err := k.load(ctx)
		if err != nil {
			return nil, err
		}
		if row, err := k.choose(rows, sel); row != nil || err != nil {
			return row, err
		}
		return k.insert(ctx, pair)
	})
}

func (k *keyring) insert(ctx context.Context, pair KeyPair) (*Key, error) {
	creator, canCreate := k.config.Store.(KeyCreator)
	if k.config.Store != nil && !canCreate {
		return nil, fmt.Errorf("%w: Keys.Store has no key that can sign and does not implement KeyCreator", ErrKeyNotFound)
	}
	row, err := k.generate(ctx, pair)
	if err != nil {
		return nil, err
	}
	if canCreate {
		if err := creator.CreateKey(ctx, row); err != nil {
			return nil, err
		}
		if row.ID == "" {
			return nil, errors.New("jwt: Keys.Store has not set the id of a new key")
		}
		return row, nil
	}
	if err := k.auth.DB().Insert(ctx, row); err != nil {
		return nil, err
	}
	return row, db.AfterCommit(ctx, func(context.Context) error { k.forget(); return nil })
}

// generate returns a new key in the form it is stored in.
func (k *keyring) generate(ctx context.Context, pair KeyPair) (*Key, error) {
	var key *jose.Key
	var err error
	if pair.RSABits != 0 && (pair.Algorithm == jose.RS256 || pair.Algorithm == jose.PS256) {
		key, err = jose.GenerateRSAKey(pair.Algorithm, pair.RSABits)
	} else {
		key, err = jose.GenerateKey(pair.Algorithm)
	}
	if err != nil {
		return nil, err
	}
	private, err := key.PrivateJWK()
	if err != nil {
		return nil, err
	}
	public, err := key.PublicJWK()
	if err != nil {
		return nil, err
	}
	// The columns hold the algorithm.
	private.Algorithm, public.Algorithm = "", ""
	sealed, err := jsonx.Marshal(private)
	if err != nil {
		return nil, err
	}
	if !k.plain() {
		encrypted, err := k.config.Storage.Seal(ctx, k.auth.Keys(), string(sealed))
		if err != nil {
			return nil, err
		}
		if sealed, err = jsonx.Marshal(encrypted); err != nil {
			return nil, err
		}
	}
	text, err := jsonx.Marshal(public)
	if err != nil {
		return nil, err
	}
	now := js.Now()
	row := &Key{PublicKey: string(text), PrivateKey: string(sealed), CreatedAt: now, Algorithm: pair.Algorithm, Curve: public.Curve}
	if k.config.RotationInterval > 0 {
		expires := now.Add(k.config.RotationInterval)
		row.ExpiresAt = &expires
	}
	return row, nil
}

func (k *keyring) plain() bool { return k.config.Storage == secret.Storage(secret.Plain) }

// public returns the verification key of a row.
func (k *keyring) public(row *Key) (*jose.Key, error) {
	entry, err := k.entry(row)
	if err != nil {
		return nil, err
	}
	return entry.public, nil
}

func (k *keyring) entry(row *Key) (*importedKey, error) {
	id := importID{row.ID, row.Algorithm, row.PublicKey}
	k.mu.RLock()
	entry := k.imported[id]
	k.mu.RUnlock()
	if entry != nil {
		return entry, nil
	}
	j, err := publicJWK(row)
	if err != nil {
		return nil, err
	}
	key, err := j.Key(k.algorithm(row, &j))
	if err != nil {
		return nil, fmt.Errorf("jwt: import the public key %s: %w", row.ID, err)
	}
	entry = &importedKey{public: key.WithID(row.ID)}
	k.mu.Lock()
	defer k.mu.Unlock()
	if first := k.imported[id]; first != nil { // it may have its private key already
		return first, nil
	}
	if k.imported == nil || len(k.imported) >= maxImported {
		k.imported = map[importID]*importedKey{}
	}
	k.imported[id] = entry
	return entry, nil
}

// private returns the signing key of a row.
func (k *keyring) private(ctx context.Context, row *Key) (*jose.Key, error) {
	entry, err := k.entry(row)
	if err != nil {
		return nil, err
	}
	if opened := entry.private.Load(); opened != nil && opened.sealed == row.PrivateKey {
		return opened.key, nil
	}

	text := row.PrivateKey
	if !k.plain() {
		var ciphertext string
		if err := jsonx.Unmarshal([]byte(text), &ciphertext); err != nil {
			return nil, fmt.Errorf("jwt: the private key %s is not encrypted; set Keys.Storage to secret.Plain or remove it", row.ID)
		}
		if text, err = k.config.Storage.Open(ctx, k.auth.Keys(), ciphertext); err != nil {
			return nil, fmt.Errorf("jwt: decrypt the private key %s: it was encrypted with another secret; restore that or remove the key: %w", row.ID, err)
		}
	}
	var j jose.JWK
	if err := jsonx.Unmarshal([]byte(text), &j); err != nil {
		return nil, fmt.Errorf("jwt: the private key %s is not a JWK", row.ID)
	}
	key, err := j.Key(entry.public.Algorithm())
	if err != nil {
		return nil, fmt.Errorf("jwt: import the private key %s: %w", row.ID, err)
	}
	if !key.CanSign() {
		return nil, fmt.Errorf("jwt: the private key %s has no private part", row.ID)
	}
	key = key.WithID(row.ID)
	entry.private.Store(&openedKey{row.PrivateKey, key})
	return key, nil
}

// published returns the keys whose tokens may still be valid.
func (k *keyring) published(rows []Key) []Key {
	limit := time.Now().Add(-k.config.GracePeriod)
	return slices.DeleteFunc(slices.Clone(rows), func(row Key) bool { return !row.live(limit) })
}

// keySet returns the document other services verify tokens with. It creates the
// first key if there is none.
func (k *keyring) keySet(ctx context.Context) (*jose.KeySet, error) {
	// Another server may have created a key that somebody is looking for now.
	rows, err := k.all(ctx, true)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		row, err := k.create(ctx, k.config.KeyPair, KeySelector{})
		if err != nil {
			return nil, err
		}
		if k.config.Store == nil {
			rows = []Key{*row}
		} else if rows, err = k.all(ctx, true); err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return nil, fmt.Errorf("%w: Keys.Store does not return the key it has stored", ErrKeyNotFound)
		}
	}
	rows = k.published(rows)
	set := &jose.KeySet{Keys: make([]jose.JWK, 0, len(rows))}
	for i := range rows {
		j, err := publicJWK(&rows[i])
		if err != nil {
			return nil, err
		}
		if j.Private() {
			return nil, fmt.Errorf("jwt: the column publicKey of key %s contains a private key", rows[i].ID)
		}
		if j.Algorithm == "" {
			j.Algorithm = k.algorithm(&rows[i], &j)
		}
		j.ID = rows[i].ID
		set.Keys = append(set.Keys, j)
	}
	return set, nil
}
