// Package apikey lets users and organizations create API keys for programs.
//
//	keys := apikey.New(apikey.Config{Prefix: "acme_", EnableMetadata: true})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{keys},
//		...
//	})
//
// Users manage their keys through the client. A key is shown once, when it is
// created; the server only stores a hash. To protect an API, put [Plugin.Require]
// in front of it:
//
//	const ReportRead access.Permission = "report:read"
//
//	mux.Handle("GET /reports", keys.Require(ReportRead)(reports))
//
//	func reports(w http.ResponseWriter, r *http.Request) {
//		key, _ := apikey.KeyFrom(r.Context())
//		log.Println(key.ReferenceID) // the user
//	}
//
// Everywhere else [Plugin.Verify] checks a key and counts its use:
//
//	key, err := keys.Verify(ctx, apikey.VerifyInput{Key: token})
//	if errors.Is(err, apikey.ErrRateLimited) { ... }
//
// A server can have several kinds of keys, see Config.Additional.
package apikey

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/keylock"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures one kind of key.
type Config struct {
	// ID names the configuration. It is stored with every key. Without one it
	// is "default", which applies if a client does not name any.
	ID string
	// Owner says who owns the keys, users by default.
	Owner Owner

	// Prefix is put in front of keys whose creator does not choose another one.
	Prefix string
	// KeyLength is the number of random characters after the prefix, 64 by
	// default.
	KeyLength int
	// Generate replaces the random letters. The key has to contain the prefix.
	Generate func(ctx context.Context, length int, prefix string) (string, error)
	// DisableHashing stores keys as they are. Whoever reads the database can
	// then use them.
	DisableHashing bool
	// StartLength is how many characters are stored in the clear, so that users
	// recognize a key, 6 by default. DisableStart stores none.
	StartLength  int
	DisableStart bool

	RequireName     bool
	MinNameLength   int // default 1
	MaxNameLength   int // default 32
	MinPrefixLength int // default 1
	MaxPrefixLength int // default 32
	EnableMetadata  bool

	// ExpiresIn is the lifetime of keys whose creator does not choose one. By
	// default they do not expire.
	ExpiresIn time.Duration
	// DisableCustomExpiry does not let creators choose.
	DisableCustomExpiry bool
	MinExpiresIn        time.Duration // default 1 day
	MaxExpiresIn        time.Duration // default 365 days

	// RateLimit applies to keys that are created without a limit of their own.
	RateLimit RateLimit

	// Permissions are those of keys that are created without any.
	// PermissionsFunc computes them for a user or organization.
	Permissions     access.Statements
	PermissionsFunc func(ctx context.Context, referenceID string) (access.Statements, error)

	// EnableSessions lets the key of a user take the place of a session: all
	// endpoints and [betterauth.Auth.Session] accept it. Whoever has the key can
	// then do what its user can.
	EnableSessions bool
	// Headers may contain the key, "x-api-key" by default.
	Headers []string
	// FromRequest finds the key in a request instead, or returns "". See
	// [BearerToken].
	FromRequest func(r *http.Request) string
	// Validate rejects keys before they are looked up, for example by a
	// checksum.
	Validate func(ctx context.Context, key string) (bool, error)

	// Storage says where the keys are.
	Storage Storage
	// Store is used instead of the secondary storage of the server.
	Store db.KV
	// DeferUpdates counts uses after the response if the keys are only in
	// secondary storage, and removes expired keys then. It has no effect
	// without betterauth.Advanced.RunInBackground.
	DeferUpdates bool

	// Additional configurations, each with an ID. They cannot have Additional
	// or Table themselves.
	Additional []Config
	// Table renames the table and its columns or adds some.
	Table db.TableOptions
}

// Owner is the kind of owner of a key.
type Owner uint8

const (
	// OwnerUser is the user who creates the key.
	OwnerUser Owner = iota
	// OwnerOrganization is an organization of the organization plugin. Members
	// need the permissions [KeyCreate], [KeyRead], [KeyUpdate] and [KeyDelete],
	// which only those with the creator role have by default.
	OwnerOrganization
)

// Storage says where keys are stored.
type Storage uint8

const (
	// Database is the default.
	Database Storage = iota
	// SecondaryStorage only uses secondary storage. Several servers that verify
	// the same key at the same time can exceed its limits.
	SecondaryStorage
	// DatabaseAndSecondaryStorage reads from secondary storage and falls back to
	// the database, which counts uses.
	DatabaseAndSecondaryStorage
)

// RateLimit is how often a key can be used.
type RateLimit struct {
	Disabled bool
	Window   time.Duration // default 1 day
	Max      int           // default 10
}

// API holds the endpoints of the plugin. Called from Go without headers, they act
// for the UserID in their input.
type API struct {
	CreateKey *betterauth.Endpoint[CreateInput, *CreatedKey]
	GetKey    *betterauth.Endpoint[GetInput, *Key]
	ListKeys  *betterauth.Endpoint[ListInput, *ListResult]
	UpdateKey *betterauth.Endpoint[UpdateInput, *Key]
	DeleteKey *betterauth.Endpoint[DeleteInput, betterauth.SuccessResult]
	// VerifyKey is [Plugin.Verify] as an operation with hooks. It is not
	// reachable over HTTP.
	VerifyKey *betterauth.Endpoint[VerifyInput, *VerifyResult]
	// DeleteExpiredKeys is not reachable over HTTP. The plugin also does this
	// by itself from time to time.
	DeleteExpiredKeys *betterauth.Endpoint[betterauth.None, *DeleteExpiredResult]
}

// Plugin is the API key plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
	extra  []*db.Column // of the table, without a field in Key

	all      []*configuration
	fallback *configuration // for clients that name none, may be nil

	keys, lists keylock.Lock // guard what secondary storage holds
	cleanedAt   atomic.Int64
}

// configuration is a Config with defaults.
type configuration struct {
	Config
	// only is set for a single configuration without an ID, which accepts keys
	// of any.
	only bool
	kv   db.KV
}

const defaultID = "default"

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin {
	p := &Plugin{config: c}
	p.addEndpoints()
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "api-key" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if err := p.configure(); err != nil {
		return err
	}
	limit := RateLimit{}.withDefaults()
	if len(p.all) == 1 {
		limit = p.all[0].RateLimit
	}
	reg.Tables(table(limit.Max, limit.Window))
	reg.TableOptions(Key{}.TableKey(), p.config.Table)
	reg.Errors(errorCodes...)
	reg.Before(func(r *betterauth.Request) bool { key, _ := p.sessionKey(r); return key != "" }, p.signIn)
	reg.Endpoints(&p.API)
	reg.OnInit(func(context.Context) error {
		var err error
		if p.extra, err = p.Auth().DB().ExtraColumns[Key](); err != nil {
			return err
		}
		for _, c := range p.all {
			if c.Storage == Database {
				continue
			}
			if c.kv = p.Auth().KV(); c.Store != nil {
				c.kv = db.RedactKV(c.Store)
			}
			if c.kv == nil {
				return fmt.Errorf("configuration %q keeps keys in secondary storage, but there is none; set Store or betterauth.Config.SecondaryStorage", c.ID)
			}
		}
		return nil
	})
	return nil
}

// configure fills in defaults and finds mistakes.
func (p *Plugin) configure() error {
	list := append([]Config{p.config}, p.config.Additional...)
	seen := map[string]bool{}
	for i, in := range list {
		c := &configuration{Config: in, only: len(list) == 1 && in.ID == ""}
		c.ID = strings.TrimSpace(in.ID)
		if c.ID == "" {
			if i > 0 {
				return errors.New("every additional configuration needs an ID")
			}
			c.ID = defaultID
		}
		if seen[c.ID] {
			return fmt.Errorf("configuration ID %q is used twice", c.ID)
		}
		seen[c.ID] = true
		if i > 0 && (in.Additional != nil || in.Table.Name != "" || in.Table.Columns != nil || in.Table.Extra != nil) {
			return fmt.Errorf("configuration %q: Additional and Table belong to the first configuration", c.ID)
		}
		c.applyDefaults()
		if c.MinNameLength > c.MaxNameLength || c.MinPrefixLength > c.MaxPrefixLength || c.MinExpiresIn > c.MaxExpiresIn {
			return fmt.Errorf("configuration %q: a minimum is greater than its maximum", c.ID)
		}
		if c.ExpiresIn < 0 || c.RateLimit.Window < 0 || c.RateLimit.Max < 0 || c.KeyLength < 0 {
			return fmt.Errorf("configuration %q: a value is negative", c.ID)
		}
		p.all = append(p.all, c)
		if c.ID == defaultID {
			p.fallback = c
		}
	}
	return nil
}

func (l RateLimit) withDefaults() RateLimit {
	def(&l.Window, 24*time.Hour)
	def(&l.Max, 10)
	return l
}

func def[T comparable](v *T, fallback T) {
	if *v == *new(T) {
		*v = fallback
	}
}

func (c *configuration) applyDefaults() {
	def(&c.KeyLength, 64)
	def(&c.StartLength, 6)
	def(&c.MinNameLength, 1)
	def(&c.MaxNameLength, 32)
	def(&c.MinPrefixLength, 1)
	def(&c.MaxPrefixLength, 32)
	def(&c.MinExpiresIn, 24*time.Hour)
	def(&c.MaxExpiresIn, 365*24*time.Hour)
	c.RateLimit = c.RateLimit.withDefaults()
	if len(c.Headers) == 0 {
		c.Headers = []string{"x-api-key"}
	}
	if c.Generate == nil {
		c.Generate = func(_ context.Context, length int, prefix string) (string, error) {
			return prefix + secret.RandomStringFrom(length, secret.Lower+secret.Upper), nil
		}
	}
}

// resolve returns the configuration with an ID, or the default one if there is
// none with that ID.
func (p *Plugin) resolve(ctx context.Context, id string) (*configuration, error) {
	if c := p.lookup(id); c != nil {
		return c, nil
	}
	if p.fallback == nil {
		p.Auth().Logger().ErrorContext(ctx, "no default API key configuration; name one in the request, or leave out the ID of one")
		return nil, ErrNoDefaultConfiguration.WithStatus(http.StatusBadRequest)
	}
	return p.fallback, nil
}

func (p *Plugin) lookup(id string) *configuration {
	if id == "" {
		id = defaultID
	}
	for _, c := range p.all {
		if c.ID == id {
			return c
		}
	}
	return nil
}

// same reports whether two IDs mean the same configuration.
func same(a, b string) bool {
	def(&a, defaultID)
	def(&b, defaultID)
	return a == b
}

// find returns the key in a request, or "".
func (c *configuration) find(r *http.Request) string {
	if c.FromRequest != nil {
		return c.FromRequest(r)
	}
	for _, name := range c.Headers {
		if key := r.Header.Get(name); key != "" {
			return key
		}
	}
	return ""
}

// BearerToken returns the token of an Authorization header, for
// Config.FromRequest. Do not combine it with the bearer plugin, which expects
// session tokens there.
func BearerToken(r *http.Request) string {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// cleanInterval is how often keys that have expired are removed at most.
const cleanInterval = 10 * time.Second

// clean removes expired keys if that has not happened for a while.
func (p *Plugin) clean(ctx context.Context) {
	now, last := time.Now().UnixMilli(), p.cleanedAt.Load()
	if last != 0 && now-last < cleanInterval.Milliseconds() || !p.cleanedAt.CompareAndSwap(last, now) {
		return
	}
	p.Auth().Background(ctx, "delete expired API keys", func(ctx context.Context) error {
		_, err := p.DeleteExpired(ctx)
		return err
	})
}

// DeleteExpired removes expired keys from the database and returns how many
// there were. Those in secondary storage expire there.
func (p *Plugin) DeleteExpired(ctx context.Context) (int, error) {
	p.cleanedAt.Store(time.Now().UnixMilli())
	return p.Auth().DB().Delete[Key](ctx, db.Lt("expiresAt", time.Now()), db.Ne("expiresAt", nil))
}

// DeleteExpiredResult is the output of DeleteExpiredKeys.
type DeleteExpiredResult struct {
	Success bool    `json:"success"`
	Error   *string `json:"error"`
}

func (p *Plugin) deleteExpired(ctx context.Context, _ *betterauth.Request, _ *betterauth.None) (*DeleteExpiredResult, error) {
	if _, err := p.DeleteExpired(ctx); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to delete expired API keys", "error", err)
		return &DeleteExpiredResult{Error: new("Failed to delete expired API keys")}, nil
	}
	return &DeleteExpiredResult{Success: true}, nil
}
