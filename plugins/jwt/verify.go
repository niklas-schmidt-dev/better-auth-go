package jwt

import (
	"context"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

// Verify checks a token that was signed with one of the stored keys and decodes
// its claims into T. If want names no issuers or audiences, those of the
// configuration are expected. An error that does not match one of package jose
// means that the keys could not be read.
//
// Expired keys are accepted, also after the grace period: a token has its own
// expiry. Delete a key that must not be trusted any more.
func (p *Plugin) Verify[T any](ctx context.Context, token string, want jose.Expect) (*jose.Token[T], error) {
	if want.Issuers == nil {
		if issuer := p.Issuer(ctx); issuer != "" {
			want.Issuers = []string{issuer}
		}
	}
	if want.Audiences == nil {
		want.Audiences = p.audience(ctx)
	}
	if len(want.Issuers) == 0 || len(want.Audiences) == 0 {
		p.Auth().Logger().WarnContext(ctx, "verifying a JWT without checking its issuer or audience, since no base URL is known for this call; set BaseURL, or Issuer and Audience of the jwt plugin")
	}
	return jose.Verify[T](ctx, token, p.StoredKeys(), want)
}

// StoredKeys returns all keys in the store as a source for jose.Verify, also
// those that are not published any more.
func (p *Plugin) StoredKeys() jose.KeySource {
	return jose.KeySourceFunc(func(ctx context.Context, h jose.Header) (*jose.Key, error) {
		if h.KeyID == "" {
			return nil, jose.ErrNoKey
		}
		row, err := p.keys.byID(ctx, h.KeyID)
		if err != nil {
			return nil, err
		}
		if row == nil {
			return nil, jose.ErrNoKey
		}
		return p.keys.public(row)
	})
}

// PublishedKeys returns the keys other services verify tokens with, as a source
// for jose.Verify: the fetched set of Keys.RemoteURL, or what the endpoint
// returns, without a request to it.
func (p *Plugin) PublishedKeys() jose.KeySource {
	if p.remote != nil {
		return p.remote
	}
	return jose.KeySourceFunc(func(ctx context.Context, h jose.Header) (*jose.Key, error) {
		if h.KeyID != "" {
			row, err := p.keys.byID(ctx, h.KeyID)
			if err != nil {
				return nil, err
			}
			if row == nil || len(p.keys.published([]Key{*row})) == 0 {
				return nil, jose.ErrNoKey
			}
			return p.keys.public(row)
		}
		set, err := p.keys.keySet(ctx)
		if err != nil {
			return nil, err
		}
		return set.VerificationKey(ctx, h)
	})
}

// KeySet returns the published keys, as GET /jwks does.
func (p *Plugin) KeySet(ctx context.Context) (*jose.KeySet, error) {
	if p.remote != nil {
		return p.remote.KeySet(ctx)
	}
	return p.keys.keySet(ctx)
}
