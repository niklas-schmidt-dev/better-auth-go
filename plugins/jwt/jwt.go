// Package jwt issues JSON Web Tokens for sessions, so that other services can
// authenticate users without calling the auth server, and publishes the keys to
// verify them.
//
//	tokens := jwt.New(jwt.Config{Issuer: "https://example.com"})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{tokens},
//		...
//	})
//
// A client gets a token from GET /token, or from the header set-auth-jwt of
// /get-session. A service checks it with the keys at /jwks, in Go with
// jose.NewRemoteKeySet. The server itself signs and verifies with [Plugin.Sign]
// and [Plugin.Verify].
//
// Keys are created on first use and stored in the table jwks, the private part
// encrypted with the server secret.
package jwt

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures the plugin. The zero value signs with an EdDSA key that
// does not expire.
type Config struct {
	Keys Keys

	// Issuer and Audience are the iss and aud claims of tokens that do not bring
	// their own, and what Verify expects. Both default to the origin of the
	// server.
	Issuer   string
	Audience []string
	// ExpiresIn is the lifetime of a token, 15 minutes by default. Claims may
	// return an exp for a token that needs another one.
	ExpiresIn time.Duration
	// Claims returns the claims of a session token. By default they are the
	// columns of the user.
	Claims func(ctx context.Context, s *betterauth.SessionUser) (map[string]any, error)
	// Subject returns the sub claim, by default the id of the user.
	Subject func(ctx context.Context, s *betterauth.SessionUser) (string, error)
	// Signer signs instead of the stored keys, for example with a KMS. It needs
	// Keys.RemoteURL, where its public keys are.
	Signer Signer

	// DisableSessionHeader leaves out the header set-auth-jwt of /get-session.
	// Turn it on together with an OAuth provider, whose tokens should be the
	// only ones.
	DisableSessionHeader bool
	// SignSessionCache signs the cookie cache with these keys instead of the
	// secret, so that other services can read it with betterauth.SessionReader
	// and the published keys. It needs the strategy betterauth.CacheJWT.
	SignSessionCache bool
}

// Keys configures the signing keys.
type Keys struct {
	KeyPair
	// Additional algorithms can be asked for with KeySelector.Algorithm. Their
	// keys are created on first use.
	Additional []KeyPair

	// Path of the key set, "/jwks" by default.
	Path string
	// RemoteURL is where the keys are published if this server does not do it.
	// It turns the endpoint off and needs an explicit Algorithm.
	RemoteURL string

	// RotationInterval is the lifetime of a key. By default keys do not expire.
	RotationInterval time.Duration
	// GracePeriod is how long an expired key stays published, so that tokens it
	// has signed remain valid. The default is 30 days; a negative value is none.
	GracePeriod time.Duration
	// Storage is the form of private keys in the database, secret.Encrypted by
	// default. A hash cannot be used.
	Storage secret.Storage

	// Store replaces the table jwks.
	Store KeyStore
	// Table renames the table jwks and its columns or adds some.
	Table db.TableOptions
}

// KeyPair describes a key to generate.
type KeyPair struct {
	// Algorithm is jose.EdDSA (the default), ES256, ES512, PS256 or RS256.
	Algorithm jose.Algorithm
	// RSABits is the size of an RSA key, 3072 by default and at least 2048.
	RSABits int
}

var algorithms = []jose.Algorithm{jose.EdDSA, jose.ES256, jose.ES512, jose.PS256, jose.RS256}

const (
	defaultPath        = "/jwks"
	defaultGracePeriod = 30 * 24 * time.Hour
	sessionHeader      = "set-auth-jwt"
)

// API holds the endpoints of the plugin.
type API struct {
	// KeySet returns the published keys.
	KeySet *betterauth.Endpoint[betterauth.None, jose.KeySet]
	// Token returns a token for the session of the request.
	Token *betterauth.Endpoint[betterauth.None, TokenResult]
	// Sign and Verify are not reachable over HTTP. [Plugin.Sign] and [Plugin.Verify]
	// do the same with less ceremony.
	Sign   *betterauth.Endpoint[SignInput, TokenResult]
	Verify *betterauth.Endpoint[VerifyInput, VerifyResult]
}

// Plugin is the jwt plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
	keys   *keyring
	remote *jose.RemoteKeySet
	// fixedOrigin is that of the server, or "" if it depends on the request.
	fixedOrigin string
}

// New returns the plugin. Mistakes in the configuration are reported by
// betterauth.New.
func New(c Config) *Plugin {
	c.applyDefaults()
	p := &Plugin{config: c}
	p.addEndpoints()
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "jwt" }

// Config returns a copy of the configuration with defaults filled in, except that
// Issuer and Audience stay empty if they follow the server's URL.
func (p *Plugin) Config() Config { return p.config }

// Algorithms returns the algorithms tokens may be signed with, the default one
// first.
func (p *Plugin) Algorithms() []jose.Algorithm {
	out := []jose.Algorithm{p.config.Keys.Algorithm}
	for _, pair := range p.config.Keys.Additional {
		if !slices.Contains(out, pair.Algorithm) {
			out = append(out, pair.Algorithm)
		}
	}
	return out
}

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if err := p.config.check(); err != nil {
		return err
	}
	p.keys = &keyring{auth: p.Auth(), config: &p.config.Keys}
	if u, err := netx.ParseURL(p.Auth().BaseURL()); err == nil {
		p.fixedOrigin = u.Origin()
	}
	if url := p.config.Keys.RemoteURL; url != "" {
		p.remote = jose.NewRemoteKeySet(url, jose.RemoteOptions{Client: p.Auth().HTTPClient()})
	}
	if p.config.SignSessionCache {
		if err := p.useForSessionCache(reg); err != nil {
			return err
		}
	}

	reg.Tables(db.TableOf[Key]())
	reg.TableOptions(Key{}.TableKey(), p.config.Keys.Table)
	reg.Endpoints(&p.API)
	if !p.config.DisableSessionHeader {
		reg.After(betterauth.Paths("/get-session"), p.addSessionHeader)
	}
	return nil
}

func (c *Config) applyDefaults() {
	k := &c.Keys
	if k.Algorithm == "" && k.RemoteURL == "" {
		k.Algorithm = jose.EdDSA
	}
	k.Path = cmp.Or(k.Path, defaultPath)
	if k.Storage == nil {
		k.Storage = secret.Encrypted
	}
	k.GracePeriod = max(cmp.Or(k.GracePeriod, defaultGracePeriod), 0)
	c.ExpiresIn = cmp.Or(c.ExpiresIn, 15*time.Minute)
}

func (c *Config) check() error {
	k := &c.Keys
	if c.Signer != nil && k.RemoteURL == "" {
		return errors.New("Signer needs Keys.RemoteURL, where its public keys are published")
	}
	if k.RemoteURL != "" && k.Algorithm == "" {
		return errors.New("Keys.RemoteURL needs an explicit Keys.Algorithm")
	}
	for _, pair := range append([]KeyPair{k.KeyPair}, k.Additional...) {
		if !slices.Contains(algorithms, pair.Algorithm) {
			return fmt.Errorf("Keys: algorithm %q is not one of %v", pair.Algorithm, algorithms)
		}
		if pair.RSABits != 0 && pair.RSABits < 2048 {
			return fmt.Errorf("Keys: RSABits must be at least 2048, not %d", pair.RSABits)
		}
	}
	if !strings.HasPrefix(k.Path, "/") || strings.Contains(k.Path, "..") {
		return fmt.Errorf("Keys.Path %q must start with a slash and not contain two dots", k.Path)
	}
	if secret.Searchable(k.Storage) && !secret.Reversible(k.Storage) {
		return errors.New("Keys.Storage must not hash, since the keys have to be read again")
	}
	if k.RotationInterval < 0 {
		return errors.New("Keys.RotationInterval must not be negative")
	}
	return nil
}

// Issuer returns the iss claim of tokens signed for the request in ctx: the
// configured one or the origin of the server. It is empty for work outside a
// request if the server has no fixed URL.
func (p *Plugin) Issuer(ctx context.Context) string {
	if p.config.Issuer != "" {
		return p.config.Issuer
	}
	return p.origin(ctx)
}

func (p *Plugin) audience(ctx context.Context) []string {
	if len(p.config.Audience) > 0 {
		return p.config.Audience
	}
	if origin := p.origin(ctx); origin != "" {
		return []string{origin}
	}
	return nil
}

func (p *Plugin) origin(ctx context.Context) string {
	if p.fixedOrigin != "" {
		return p.fixedOrigin
	}
	if r, ok := betterauth.RequestFrom(ctx); ok {
		return r.Origin()
	}
	return ""
}
