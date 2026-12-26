package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// replays keeps used DPoP proofs in the verification table, where every
// instance of the server sees them.
func (p *Plugin) replays() oauth.ReplayStore {
	return oauth.NewReservationReplayStore(func(ctx context.Context, identifier, value string, expiresAt time.Time) (bool, error) {
		return p.Auth().Verifications.Reserve(ctx, betterauth.Reservation{Identifier: identifier, Value: value, ExpiresAt: expiresAt})
	})
}

func (p *Plugin) dpopPolicy(replays oauth.ReplayStore) oauth.DPoPPolicy {
	return oauth.DPoPPolicy{MaxAge: p.config.DPoP.MaxAge, Algorithms: p.config.DPoP.Algorithms, Replays: replays}
}

func dpopProof(r *betterauth.Request) string {
	return strings.Join(r.Header.Values("DPoP"), ", ") // several proofs fail to parse
}

// publicURL is the URL under which the client has called the endpoint: the one
// of the server, since a proxy may change the host, with the path of the
// request, which may have a trailing slash or parameters.
func publicURL(r *betterauth.Request, path string) string {
	base := baseURL(r)
	if r.HTTP == nil || base == "" {
		return base + path
	}
	u, err := netx.ParseURL(base)
	if err != nil {
		return base + path
	}
	if rest, ok := strings.CutPrefix(r.HTTP.URL.EscapedPath(), strings.TrimSuffix(u.Path, "/")); ok && strings.HasPrefix(rest, "/") {
		path = rest
	}
	return base + path
}

// binding is the result of the DPoP proof of a token request.
type binding struct {
	confirmation *Confirmation
	// claim records the proof as used. It waits until the code is taken: of two
	// requests with the same code the slower one shall learn that the code is
	// spent, not that the proof was replayed.
	claim func(ctx context.Context) error
}

type bindingRequest struct {
	client *Client
	// required is set if a resource demands a bound token.
	required bool
	// expected are thumbprints of keys the code or refresh token is bound to.
	code, refresh string
}

// bind checks the proof of a token request, if there is one or if one is needed.
func (p *Plugin) bind(ctx context.Context, r *betterauth.Request, b bindingRequest) (*binding, error) {
	expected := b.refresh
	if expected == "" {
		expected = b.code
	}
	metadata, _ := b.client.Metadata["dpop_bound_access_tokens"].(bool)
	required := b.required || is(b.client.DPoPBound) || metadata || expected != ""
	none := &binding{claim: func(context.Context) error { return nil }}
	proof := dpopProof(r)
	if proof == "" {
		if required {
			return nil, badRequest(codeInvalidProof, "DPoP proof header is required")
		}
		return none, nil
	}
	var pending func(ctx context.Context) (bool, error)
	later := oauth.ReplayStoreFunc(func(_ context.Context, key string, expiresAt time.Time) (bool, error) {
		pending = func(ctx context.Context) (bool, error) { return p.replays().Reserve(ctx, key, expiresAt) }
		return true, nil
	})
	path := r.Path
	if path == "" {
		path = pathToken
	}
	verified, err := p.dpopPolicy(later).VerifyProof(ctx, oauth.DPoPCheck{
		Proof: proof, Method: http.MethodPost, URL: publicURL(r, path), Thumbprint: expected,
	})
	if rejected, ok := errors.AsType[*oauth.TokenError](err); ok {
		return nil, badRequest(codeInvalidProof, rejected.Description)
	}
	if err != nil {
		return nil, err
	}
	return &binding{
		confirmation: &Confirmation{Thumbprint: verified.Thumbprint},
		claim: func(ctx context.Context) error {
			unused, err := pending(ctx)
			if err == nil && !unused {
				err = badRequest(codeInvalidProof, "DPoP proof jti has already been used")
			}
			return err
		},
	}, nil
}
