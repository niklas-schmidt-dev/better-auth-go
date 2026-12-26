package oauthprovider

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// clientCache holds Config.TrustedClients.
type clientCache struct {
	mu      sync.RWMutex
	clients map[string]*Client
}

func (c *clientCache) get(id string) *Client {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clients[id]
}

func (c *clientCache) put(client *Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clients == nil {
		c.clients = map[string]*Client{}
	}
	c.clients[client.ClientID] = client.clone()
}

var clientIDPattern = regexp.MustCompile(`^[\x20-\x7E]+$`) // RFC 6749 appendix A.1

// Client returns a client by its client id, or nil if there is none. A
// [ClientDiscovery] may find one that is not registered yet; it needs the
// request that ctx belongs to.
func (p *Plugin) Client(ctx context.Context, clientID string) (*Client, error) {
	if !clientIDPattern.MatchString(clientID) {
		return nil, nil
	}
	trusted := slices.Contains(p.config.TrustedClients, clientID)
	if trusted {
		if c := p.trusted.get(clientID); c != nil {
			return c.clone(), nil
		}
	}
	c, err := p.Auth().DB().First[Client](ctx, db.Eq("clientId", clientID))
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return nil, err
	}
	if c != nil && c.ClientID != clientID { // some databases ignore case
		return nil, nil
	}
	r, _ := betterauth.RequestFrom(ctx)
	if c != nil {
		if text(c.DiscoveryID) != "" {
			d := p.discovery(*c.DiscoveryID)
			if d == nil || !d.Matches(clientID) {
				return nil, nil
			}
			return d.Resolve(ctx, r, clientID, c)
		}
		if trusted {
			p.trusted.put(c)
		}
		return c, nil
	}
	for _, d := range p.discoveries() {
		if !d.Matches(clientID) {
			continue
		}
		if c, err := d.Resolve(ctx, r, clientID, nil); c != nil || err != nil {
			return c, err
		}
	}
	return nil, nil
}

// refuseTrusted protects cached clients from changes that other requests would
// not see.
func (p *Plugin) refuseTrusted(clientID string) error {
	if slices.Contains(p.config.TrustedClients, clientID) {
		return badRequest(codeInvalidClient, "trusted clients must be updated manually")
	}
	return nil
}

// storeSecret returns the form in which a client secret is stored.
func (p *Plugin) storeSecret(ctx context.Context, plain string) (string, error) {
	s := &p.config.Secrets
	switch {
	case s.Hash != nil:
		return s.Hash(ctx, plain)
	case s.Encrypt != nil:
		return s.Encrypt(ctx, plain)
	case p.config.OpaqueTokens:
		return p.Auth().Keys().Encrypt(plain), nil
	}
	return secret.HashBase64URL(plain), nil
}

// openSecret decrypts a secret, which works only with Config.OpaqueTokens.
func (p *Plugin) openSecret(ctx context.Context, stored string) (string, error) {
	if s := &p.config.Secrets; s.Decrypt != nil {
		return s.Decrypt(ctx, stored)
	}
	return p.Auth().Keys().Decrypt(stored)
}

// checkSecret compares a presented secret with the stored one.
func (p *Plugin) checkSecret(ctx context.Context, stored, presented string) (bool, error) {
	presented, ok := strings.CutPrefix(presented, p.config.Prefix.ClientSecret)
	if !ok || presented == "" {
		return false, nil
	}
	s := &p.config.Secrets
	if s.Verify != nil {
		return s.Verify(ctx, presented, stored)
	}
	if !p.config.OpaqueTokens {
		hash, err := p.storeSecret(ctx, presented)
		return err == nil && hash != "" && secret.Equal(hash, stored), err
	}
	plain, err := p.openSecret(ctx, stored)
	if err != nil {
		if s.Decrypt != nil {
			return false, err
		}
		return false, nil // made with a secret the server no longer has
	}
	return secret.Equal(plain, presented), nil
}

// StoredToken returns the form in which a token or code is stored, to find or
// delete one by its value.
func (p *Plugin) StoredToken(ctx context.Context, token string, kind TokenKind) (string, error) {
	if p.config.HashToken != nil {
		return p.config.HashToken(ctx, token, kind)
	}
	return secret.HashBase64URL(token), nil
}

const letters = secret.Lower + secret.Upper

func generated(ctx context.Context, custom func(context.Context) (string, error)) (string, error) {
	if custom != nil {
		if s, err := custom(ctx); s != "" || err != nil {
			return s, err
		}
	}
	return secret.RandomStringFrom(32, letters), nil
}
