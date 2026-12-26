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
// A key acts for its owner. It ends with the account, also when the owner of the
// address takes that over, and does not work while the admin plugin bans the user. A
// server can have several kinds of keys, see [Config].
package apikey

import (
	"cmp"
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

// Config configures the plugin. Most servers have one kind of key, whose settings
// are those of the embedded [Kind]:
//
//	apikey.Config{Prefix: "acme_", EnableSessions: true}
type Config struct {
	Kind
	// Additional kinds of keys, each with an ID.
	Additional []Kind
	// Table renames the table and its columns or adds some.
	Table db.TableOptions
}

// Kind configures one kind of key.
type Kind struct {
	// ID names the configuration. It is stored with every key. Without one it
	// is "default", which applies if a client does not name any.
	ID string
	// Owner says who owns the keys, users by default.
	Owner Owner

	// Prefix is put in front of keys whose creator does not choose another one.
	Prefix string
	// KeyLength is the number of random characters after the prefix, 64 by
	// default. A session needs a key of at least that length.
	KeyLength int
	// GenerateKey replaces the random letters. The key has to begin with the prefix.
	GenerateKey func(ctx context.Context, prefix string) (string, error)
	// Storage is how keys are stored: secret.Hashed, which is the default,
	// secret.HashedBy or secret.Plain. Whoever reads the database can use plain
	// keys.
	Storage secret.Storage
	// StartLength is how many characters are stored in the clear, so that users
	// recognize a key, 6 by default and negative for none.
	StartLength int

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

	// RateLimit is how often a key can be used if it is created without a limit of
	// its own, 10 times a day by default. A negative Max turns off the limits of all
	// keys. Func is not supported.
	RateLimit betterauth.RateLimitRule

	// Permissions are those of keys that are created without any.
	// PermissionsFunc computes them for a user or organization.
	Permissions     access.Statements
	PermissionsFunc func(ctx context.Context, referenceID string) (access.Statements, error)

	// EnableSessions lets the key of a user take the place of a session: endpoints
	// and [betterauth.Auth.Session] accept it. Whoever has the key can then do what
	// its user can, except for what needs somebody who is signed in at the moment,
	// such as a change of the password, the phone number or the second factor, and
	// inviting members to an organization. See [betterauth.NeedStoredSession].
	EnableSessions bool
	// Headers may contain the key, "x-api-key" by default.
	Headers []string
	// FromRequest finds the key in a request instead, or returns "". See
	// [BearerToken]. It gets the request, since that may be one to the application.
	FromRequest func(r *http.Request) string
	// Validate rejects keys before they are looked up, for example by a
	// checksum.
	Validate func(ctx context.Context, key string) (bool, error)

	// Location says where the keys are.
	Location Location
	// SecondaryStorage is used instead of that of the server.
	SecondaryStorage db.KV
	// DeferUpdates counts uses after the response if the keys are only in
	// secondary storage, and removes expired keys then. It has no effect
	// without betterauth.Advanced.RunInBackground.
	DeferUpdates bool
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

// Location says where keys are.
type Location uint8

const (
	// InDatabase is the default.
	InDatabase Location = iota
	// InSecondaryStorage only uses secondary storage. Several servers that verify
	// the same key at the same time can exceed its limits.
	InSecondaryStorage
	// InBoth reads from secondary storage and falls back to the database, which
	// counts uses.
	InBoth
)

// API holds the endpoints of the plugin. Called from Go without headers, they act
// for the UserID in their input.
type API struct {
	Create *betterauth.Endpoint[CreateInput, CreatedKey]
	Get    *betterauth.Endpoint[GetInput, Key]
	List   *betterauth.Endpoint[ListInput, ListResult]
	Update *betterauth.Endpoint[UpdateInput, Key]
	Delete *betterauth.Endpoint[DeleteInput, betterauth.SuccessResult]
	// Verify is [Plugin.Verify] as an operation with hooks. It is not
	// reachable over HTTP.
	Verify *betterauth.Endpoint[VerifyInput, VerifyResult]
	// DeleteExpired is not reachable over HTTP. The plugin also does this
	// by itself from time to time.
	DeleteExpired *betterauth.Endpoint[betterauth.None, DeleteExpiredResult]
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

// configuration is a Kind with defaults.
type configuration struct {
	Kind
	// only is set for a single configuration without an ID, which accepts keys
	// of any.
	only bool
	// unlimited is set if RateLimit turns off all limits.
	unlimited bool
	kv        db.KV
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
	limit := defaultLimit
	if len(p.all) == 1 {
		limit = p.all[0].RateLimit
	}
	reg.Tables(table(limit.Max, limit.Window))
	reg.TableOptions(Key{}.TableKey(), p.config.Table)
	reg.Errors(errorCodes...)
	reg.Before(func(r *betterauth.Request) bool { key, _ := p.sessionKey(r); return key != "" }, p.signIn)
	reg.Endpoints(&p.API)
	reg.DatabaseHooks(betterauth.DatabaseHooks{User: betterauth.Hooks[betterauth.User]{AfterDelete: func(ctx context.Context, u *betterauth.User) error {
		return p.removeAll(ctx, u.ID)
	}}})
	reg.OnClaim(func(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
		user, err := u.Load(ctx)
		if err != nil {
			return err
		}
		return p.removeAll(ctx, user.ID)
	})
	reg.OnInit(func(context.Context) error {
		var err error
		if p.extra, err = p.Auth().DB().ExtraColumns[Key](); err != nil {
			return err
		}
		for _, c := range p.all {
			if c.Location == InDatabase {
				continue
			}
			if c.kv = p.Auth().KV(); c.SecondaryStorage != nil {
				c.kv = db.RedactKV(c.SecondaryStorage)
			}
			if c.kv == nil {
				return fmt.Errorf("configuration %q keeps keys in secondary storage, but there is none; set SecondaryStorage here or in betterauth.Config", c.ID)
			}
		}
		return nil
	})
	return nil
}

// configure fills in defaults and finds mistakes.
func (p *Plugin) configure() error {
	list := append([]Kind{p.config.Kind}, p.config.Additional...)
	seen := map[string]bool{}
	for i, in := range list {
		c := &configuration{Kind: in, only: len(list) == 1 && in.ID == ""}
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
		c.applyDefaults()
		if c.MinNameLength > c.MaxNameLength || c.MinPrefixLength > c.MaxPrefixLength || c.MinExpiresIn > c.MaxExpiresIn {
			return fmt.Errorf("configuration %q: a minimum is greater than its maximum", c.ID)
		}
		if c.ExpiresIn < 0 || c.RateLimit.Window < 0 || c.KeyLength < 0 {
			return fmt.Errorf("configuration %q: ExpiresIn, KeyLength and RateLimit.Window must not be negative", c.ID)
		}
		if c.RateLimit.Func != nil {
			return fmt.Errorf("configuration %q: RateLimit.Func is not supported; keys have limits of their own", c.ID)
		}
		if !secret.Searchable(c.Storage) {
			return fmt.Errorf("configuration %q: Storage must be secret.Hashed, secret.HashedBy or secret.Plain, since keys are looked up", c.ID)
		}
		p.all = append(p.all, c)
		if c.ID == defaultID {
			p.fallback = c
		}
	}
	return nil
}

// defaultLimit is what keys get that name no other limit.
var defaultLimit = betterauth.RateLimitRule{Window: 24 * time.Hour, Max: 10}

func (c *configuration) applyDefaults() {
	c.KeyLength = cmp.Or(c.KeyLength, 64)
	c.StartLength = cmp.Or(c.StartLength, 6)
	c.MinNameLength = cmp.Or(c.MinNameLength, 1)
	c.MaxNameLength = cmp.Or(c.MaxNameLength, 32)
	c.MinPrefixLength = cmp.Or(c.MinPrefixLength, 1)
	c.MaxPrefixLength = cmp.Or(c.MaxPrefixLength, 32)
	c.MinExpiresIn = cmp.Or(c.MinExpiresIn, 24*time.Hour)
	c.MaxExpiresIn = cmp.Or(c.MaxExpiresIn, 365*24*time.Hour)
	if c.unlimited = c.RateLimit.Max < 0; c.unlimited {
		c.RateLimit.Max = 0 // the row of a key still names a number
	}
	c.RateLimit.Max = cmp.Or(c.RateLimit.Max, defaultLimit.Max)
	c.RateLimit.Window = cmp.Or(c.RateLimit.Window, defaultLimit.Window)
	if c.Storage == nil {
		c.Storage = secret.Hashed
	}
	if len(c.Headers) == 0 {
		c.Headers = []string{"x-api-key"}
	}
	if c.GenerateKey == nil {
		length := c.KeyLength
		c.GenerateKey = func(_ context.Context, prefix string) (string, error) {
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
	for _, c := range p.all {
		if c.ID == cmp.Or(id, defaultID) {
			return c
		}
	}
	return nil
}

// same reports whether two IDs mean the same configuration.
func same(a, b string) bool {
	return cmp.Or(a, defaultID) == cmp.Or(b, defaultID)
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

// DeleteExpiredResult is the output of [API.DeleteExpired].
type DeleteExpiredResult struct {
	Success bool    `json:"success"`
	Error   *string `json:"error"`
}

func (p *Plugin) deleteExpired(ctx context.Context, _ *betterauth.Request, _ *betterauth.None) (DeleteExpiredResult, error) {
	if _, err := p.DeleteExpired(ctx); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "failed to delete expired API keys", "error", err)
		return DeleteExpiredResult{Error: new("Failed to delete expired API keys")}, nil
	}
	return DeleteExpiredResult{Success: true}, nil
}
