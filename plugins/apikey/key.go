package apikey

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// Key is an API key without its secret.
type Key struct {
	ID string `db:"id" json:"id"`
	// ConfigID names the configuration the key belongs to.
	ConfigID string  `db:"configId,index,readonly,default=default" json:"configId"`
	Name     *string `db:"name,readonly" json:"name"`
	// Start holds the first characters of the key, to recognize it by.
	Start *string `db:"start,readonly" json:"start"`
	// ReferenceID is the user or organization that owns the key.
	ReferenceID string  `db:"referenceId,index,readonly" json:"referenceId"`
	Prefix      *string `db:"prefix,readonly" json:"prefix"`
	// Hash is what is stored of the secret, or the secret itself with
	// Config.DisableHashing.
	Hash string `db:"key,index,readonly" json:"-"`

	// Remaining counts how many more times the key can be used. Every
	// RefillInterval, in milliseconds, it is set to RefillAmount. Nil is no
	// limit.
	Remaining      *int64     `db:"remaining,readonly" json:"remaining"`
	RefillInterval *int64     `db:"refillInterval,readonly" json:"refillInterval"`
	RefillAmount   *int64     `db:"refillAmount,readonly" json:"refillAmount"`
	LastRefillAt   *time.Time `db:"lastRefillAt,readonly" json:"lastRefillAt"`

	Enabled bool `db:"enabled,null,default=true,readonly" json:"enabled"`

	// The key can be used RateLimitMax times within RateLimitTimeWindow
	// milliseconds. RequestCount is the number of times in the current window.
	RateLimitEnabled    bool       `db:"rateLimitEnabled,null,default=true,readonly" json:"rateLimitEnabled"`
	RateLimitTimeWindow *int64     `db:"rateLimitTimeWindow,readonly,default=86400000" json:"rateLimitTimeWindow"`
	RateLimitMax        *int64     `db:"rateLimitMax,readonly,default=10" json:"rateLimitMax"`
	RequestCount        int64      `db:"requestCount,null,default=0,readonly" json:"requestCount"`
	LastRequest         *time.Time `db:"lastRequest,readonly" json:"lastRequest"`

	ExpiresAt *time.Time `db:"expiresAt,readonly" json:"expiresAt"`
	CreatedAt time.Time  `db:"createdAt,readonly" json:"createdAt"`
	UpdatedAt time.Time  `db:"updatedAt,readonly" json:"updatedAt"`

	Permissions Permissions `db:"permissions,null,jsontext,readonly" json:"permissions"`
	// Metadata is a JSON object or list the application keeps with the key. See
	// [Key.DecodeMetadata].
	Metadata any `db:"metadata,null,jsontext" json:"metadata"`

	Extra db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Key) TableKey() string { return "apikey" }

// Allows reports whether the key has all of the permissions. For a key without
// any it is false.
func (k *Key) Allows(rules ...access.Rule) bool {
	return access.NewRole(access.Statements(k.Permissions)).Allows(rules...)
}

// DecodeMetadata returns the metadata as a T.
func (k *Key) DecodeMetadata[T any]() (T, error) {
	var v T
	b, err := jsonx.Marshal(k.Metadata)
	if err == nil {
		err = jsonx.Unmarshal(b, &v)
	}
	return v, err
}

// Permissions are what a key may do. Nil is none, and null in JSON.
type Permissions access.Statements

// MarshalJSONTo implements json.MarshalerTo.
func (p Permissions) MarshalJSONTo(enc *jsontext.Encoder) error {
	if p == nil {
		return enc.WriteToken(jsontext.Null)
	}
	return json.MarshalEncode(enc, access.Statements(p), json.Deterministic(true))
}

// table describes the table with what tags cannot express.
func table(maxRequests int, window time.Duration) *db.Table {
	t := db.TableOf[Key]()
	constant := func(name string, v any) { t.Column(name).Default = func() any { return v } }
	constant("rateLimitMax", int64(maxRequests))
	constant("rateLimitTimeWindow", window.Milliseconds())

	// Rows of other tools may lack these. Only false turns something off.
	enabled := func(v any) (any, error) {
		if v == nil {
			return true, nil
		}
		return v, nil
	}
	t.Column("enabled").Decode, t.Column("rateLimitEnabled").Decode = enabled, enabled

	encode := func(v any) (any, error) {
		text, err := jsonx.Marshal(v)
		return string(text), err
	}
	metadata := t.Column("metadata")
	metadata.Encode, metadata.Decode = encode, func(v any) (any, error) { return decodeMetadata(v), nil }
	permissions := t.Column("permissions")
	permissions.Encode = func(v any) (any, error) {
		if granted, ok := v.(Permissions); v == nil || ok && granted == nil {
			return nil, nil
		}
		return encode(v)
	}
	permissions.Decode = func(v any) (any, error) {
		text, _ := v.(string)
		return parsePermissions(text), nil
	}
	return t
}

// parsePermissions ignores text that does not hold permissions, which allows
// nothing.
func parsePermissions(text string) Permissions {
	var p Permissions
	if text == "" || jsonx.Unmarshal([]byte(text), &p) != nil {
		return nil
	}
	return p
}

// legacyMetadata is metadata that an old version has encoded twice. The plugin
// stores it again in the right form when it reads the key.
type legacyMetadata struct{ value any }

func decodeMetadata(v any) any {
	text, _ := v.(string)
	if text == "" {
		return nil
	}
	return unwrapMetadata(decodeOr(text, text))
}

// unwrapMetadata opens metadata that is still text after decoding it.
func unwrapMetadata(v any) any {
	if text, ok := v.(string); ok {
		return legacyMetadata{decodeOr(text, nil)}
	}
	return v
}

func decodeOr(text string, fallback any) any {
	v, err := jsonx.Decode([]byte(text))
	if err != nil {
		return fallback
	}
	return v
}

// storedKey is the JSON of a key in secondary storage. A server in another
// language may share it.
type storedKey struct {
	Key
	Hash        string  `json:"key"`
	Permissions *string `json:"permissions"` // as text, like in the database
}

func marshalKey(k *Key) (string, error) {
	s := storedKey{Key: *k, Hash: k.Hash}
	if k.Permissions != nil {
		b, err := jsonx.Marshal(k.Permissions)
		if err != nil {
			return "", err
		}
		text := string(b)
		s.Permissions = &text
	}
	b, err := jsonx.Marshal(s)
	return string(b), err
}

// unmarshalKey returns nil for an entry that is not a key.
func unmarshalKey(text string) *Key {
	s := storedKey{Key: Key{Enabled: true, RateLimitEnabled: true}}
	if jsonx.Unmarshal([]byte(text), &s) != nil || s.ID == "" {
		return nil
	}
	k := s.Key
	k.Hash = s.Hash
	if s.Permissions != nil {
		k.Permissions = parsePermissions(*s.Permissions)
	}
	k.Metadata = unwrapMetadata(k.Metadata)
	return &k
}

// hash returns the stored form of a key.
func hash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
