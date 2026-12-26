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
	return oauth.DPoPPolicy{MaxAge: p.config.DPoP.MaxAge, Algorithms: p.config.DPoP.Algorithms, Replays: replays, Nonces: p.nonces()}
}

// nonces returns nil if proofs need none.
func (p *Plugin) nonces() *oauth.DPoPNonces {
	if !p.config.DPoP.Nonce.Required {
		return nil
	}
	return oauth.NewDPoPNonces(p.Auth().Keys(), p.config.DPoP.Nonce.ExpiresIn)
}

type arrivalKey struct{}

// arrival is the time that proofs and nonces of a request are checked against. It
// is the same for all of them: a nonce that is good before a code is used up must
// not expire until the proof is verified.
func arrival(r *betterauth.Request) time.Time {
	at, ok := r.Value(arrivalKey{}).(time.Time)
	if !ok {
		at = time.Now()
		r.SetValue(arrivalKey{}, at)
	}
	return at
}

// IssueNonce puts a nonce for the next DPoP proof into the response. It does
// nothing without Config.DPoP.Nonce.
func (p *Plugin) IssueNonce(r *betterauth.Request) {
	if n := p.nonces(); n != nil {
		n.SetHeader(r.ResponseHeader())
	}
}

// ChallengeNonce refuses a request whose DPoP proof has no current nonce, with a
// new one. Call it before the request uses up something that works once, so that
// the client can repeat it. It does not verify the proof, and lets requests without
// one pass.
func (p *Plugin) ChallengeNonce(r *betterauth.Request) error {
	proof, n := dpopProof(r), p.nonces()
	if n == nil || proof == "" {
		return nil
	}
	return p.proofRefused(n.Check(proof, arrival(r)))
}

// proofRefused turns a refusal of package oauth into an answer for the client.
func (p *Plugin) proofRefused(err error) error {
	rejected, ok := errors.AsType[*oauth.TokenError](err)
	if !ok {
		return err
	}
	if n := p.nonces(); n != nil && rejected.Code == oauth.CodeUseDPoPNonce {
		h := http.Header{}
		n.SetHeader(h)
		e := badRequest(rejected.Code, rejected.Description)
		for name := range h {
			e = e.WithHeader(name, h.Get(name))
		}
		return e
	}
	return badRequest(codeInvalidProof, rejected.Description)
}

// ProofOptions configure [Plugin.VerifyProof].
type ProofOptions struct {
	// Required refuses a request without a proof.
	Required bool
	// Thumbprint is the key that an earlier request has proven to have. The proof
	// then is required and has to be made with that key.
	Thumbprint string
}

// VerifyProof checks the DPoP proof of a request to an endpoint of an extension.
// It returns nil if there is none. The proof cannot be used again: do not call
// this if [Plugin.IssueTokens] or [Plugin.ResolveConfirmation] follow, unless they
// get the key as Confirmation.
func (p *Plugin) VerifyProof(ctx context.Context, r *betterauth.Request, o ProofOptions) (*oauth.DPoPProof, error) {
	proof := dpopProof(r)
	switch {
	case proof == "" && (o.Required || o.Thumbprint != ""):
		return nil, badRequest(codeInvalidProof, "DPoP proof header is required")
	case proof == "":
		return nil, nil
	case r.HTTP == nil:
		return nil, badRequest(codeInvalidProof, "DPoP proof requires an HTTP request context")
	}
	verified, err := p.dpopPolicy(p.replays()).VerifyProof(ctx, oauth.DPoPCheck{
		Proof: proof, Method: r.HTTP.Method, URL: publicURL(r, r.Path), Thumbprint: o.Thumbprint, Time: arrival(r),
	})
	if err != nil {
		return nil, p.proofRefused(err)
	}
	p.IssueNonce(r)
	return verified, nil
}

// ConfirmationRequest is the input of [Plugin.ResolveConfirmation].
type ConfirmationRequest struct {
	Client    *Client
	Scopes    []string
	Resources []string
	// Confirmation is what the client has proven when it authenticated, see
	// AuthenticatedClient. It takes the place of a proof.
	Confirmation *Confirmation
	// Thumbprint is the key the tokens have to stay bound to.
	Thumbprint string
}

// ResolveConfirmation returns what the tokens for a request will be bound to, or
// nil. A grant calls it before it uses up a code and passes the result on to
// [Plugin.IssueTokens], so that the client can try again with another proof.
func (p *Plugin) ResolveConfirmation(ctx context.Context, r *betterauth.Request, in ConfirmationRequest) (*Confirmation, error) {
	if in.Confirmation != nil {
		if in.Thumbprint != "" && in.Confirmation.Thumbprint != in.Thumbprint {
			return nil, badRequest(codeInvalidProof, "DPoP proof key does not match the bound token")
		}
		return in.Confirmation, nil
	}
	policy, err := p.policy(ctx, r, in.Client.ClientID, in.Resources, in.Scopes)
	if err != nil {
		return nil, err
	}
	b, err := p.bind(ctx, r, bindingRequest{client: in.Client, required: policy.dpopRequired, code: in.Thumbprint})
	if err != nil {
		return nil, err
	}
	return b.confirmation, b.claim(ctx)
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
		Proof: proof, Method: http.MethodPost, URL: publicURL(r, path), Thumbprint: expected, Time: arrival(r),
	})
	if err != nil {
		return nil, p.proofRefused(err)
	}
	p.IssueNonce(r)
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
