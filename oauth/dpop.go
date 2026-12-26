package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

const (
	dpopProofType     = "dpop+jwt"
	defaultProofAge   = 5 * time.Minute
	proofClockSkew    = 5 * time.Second
	maxProofIDLength  = 512
	replayKeyPrefix   = "dpop-proof:"
	replaySweepPeriod = time.Minute
)

// DPoPAlgorithms are the proof algorithms accepted by default.
func DPoPAlgorithms() []jose.Algorithm {
	return []jose.Algorithm{jose.EdDSA, jose.ES256, jose.ES512, jose.PS256, jose.RS256}
}

// DPoPProofRequest describes the HTTP request a proof is made for.
type DPoPProofRequest struct {
	Method string
	// URL may have a query and a fragment, which are not part of the proof.
	URL string
	// AccessToken binds the proof to the token sent along, if any.
	AccessToken string
	// Nonce is the value of the server's DPoP-Nonce header, if any.
	Nonce string
}

// NewDPoPProof creates the DPoP header value for a request (RFC 9449), which
// works once. The key must be a private key with one of the [DPoPAlgorithms]; the
// server learns its public part. [DPoPTransport] does this for every request.
func NewDPoPProof(key *jose.Key, r DPoPProofRequest) (string, error) {
	if err := checkProofKey(key); err != nil {
		return "", err
	}
	target, _, _ := strings.Cut(r.URL, "#")
	htu, err := normalizeHTU(target)
	if err != nil {
		return "", err
	}
	jwk, err := key.PublicJWK()
	if err != nil {
		return "", err
	}
	jwk.ID, jwk.Algorithm = "", ""
	id := make([]byte, 16)
	_, _ = rand.Read(id) // never fails
	return jose.Sign(key.WithID(""), jose.Header{Type: dpopProofType, JWK: &jwk}, struct {
		ID         string           `json:"jti"`
		Method     string           `json:"htm"`
		URL        string           `json:"htu"`
		IssuedAt   jose.NumericDate `json:"iat"`
		AccessHash string           `json:"ath,omitzero"`
		Nonce      string           `json:"nonce,omitzero"`
	}{base64.RawURLEncoding.EncodeToString(id), r.Method, htu, jose.At(time.Now()), accessTokenHash(r.AccessToken), r.Nonce})
}

// normalizeHTU returns the form in which the htu claim of proofs is compared:
// the URL without its query. A fragment is an error.
func normalizeHTU(rawURL string) (string, error) {
	if strings.Contains(rawURL, "#") { // also an empty one
		return "", errors.New("DPoP proof htu must not contain a fragment")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("DPoP proof htu is not an absolute URL")
	}
	u = u.ResolveReference(u) // resolves dot segments
	normalizeHost(u)
	return u.Scheme + "://" + u.Host + u.EscapedPath(), nil
}

func accessTokenHash(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ConfirmationThumbprint returns the key thumbprint in a cnf claim. It is empty
// for tokens that are not bound to a DPoP key.
func ConfirmationThumbprint(cnf any) string {
	confirmation, _ := cnf.(map[string]any)
	jkt, _ := confirmation["jkt"].(string)
	return jkt
}

// DPoPProof is a verified proof.
type DPoPProof struct {
	JWK jose.JWK
	// Thumbprint identifies the key, as in the cnf.jkt claim of bound tokens.
	Thumbprint string
	ID         string
	Method     string
	URL        string
	IssuedAt   time.Time
	// Nonce is the nonce claim. It is checked only with [DPoPPolicy.Nonces].
	Nonce string
}

// DPoPPolicy configures the verification of DPoP proofs.
type DPoPPolicy struct {
	// MaxAge is how old a proof may be. Zero means five minutes.
	MaxAge time.Duration
	// Algorithms are the accepted ones, by default [DPoPAlgorithms].
	Algorithms []jose.Algorithm
	// Replays rejects a proof that was used before. Without it proofs can be
	// replayed while they are fresh.
	Replays ReplayStore
	// Nonces demands a nonce of this server in every proof. A proof without a
	// current one is a [*TokenError] with the code use_dpop_nonce, and the answer
	// has to carry a new one, see [DPoPNonces.SetHeader].
	Nonces *DPoPNonces
}

// DPoPCheck is a received proof with the request it has to fit.
type DPoPCheck struct {
	Proof  string
	Method string
	URL    string
	// AccessToken is the token the proof must be bound to. It is empty at the
	// token endpoint.
	AccessToken string
	// Thumbprint is the key the proof must be signed with, if known.
	Thumbprint string
	// Time is when the request came, now by default. Pass the one that was given to
	// [DPoPNonces.Check], so that a nonce does not expire in between.
	Time time.Time
}

// VerifyProof checks a proof. A rejected proof is a [*TokenError] with the code
// invalid_dpop_proof or, with Nonces, use_dpop_nonce; other errors come from the
// replay store.
func (p DPoPPolicy) VerifyProof(ctx context.Context, c DPoPCheck) (*DPoPProof, error) {
	if strings.Count(c.Proof, ".") != 2 {
		return nil, proofError("DPoP proof must be a compact JWT")
	}
	header, err := jose.ParseHeader(c.Proof)
	if err != nil {
		return nil, proofError(err.Error())
	}
	if header.Type != dpopProofType {
		return nil, proofError(`DPoP proof typ must be "dpop+jwt"`)
	}
	if header.Algorithm == "" || header.Algorithm == "none" || strings.HasPrefix(string(header.Algorithm), "HS") {
		return nil, proofError("DPoP proof must use an asymmetric JWS algorithm")
	}
	algorithms := p.Algorithms
	if len(algorithms) == 0 {
		algorithms = DPoPAlgorithms()
	}
	if !slices.Contains(algorithms, header.Algorithm) {
		return nil, proofError("DPoP proof uses an unsupported JWS algorithm")
	}
	switch {
	case header.JWK == nil:
		return nil, proofError("DPoP proof header must include a public jwk")
	case header.JWK.Type == "oct":
		return nil, proofError("DPoP proof jwk must be asymmetric")
	case header.JWK.Private():
		return nil, proofError("DPoP proof jwk must not contain private key material")
	}
	key, err := header.JWK.Key(header.Algorithm)
	if err != nil {
		return nil, proofError(err.Error())
	}
	token, err := jose.Verify[map[string]any](ctx, c.Proof, key, jose.Expect{Type: dpopProofType})
	if err != nil {
		return nil, proofError(err.Error())
	}

	text := func(claim string) string { s, _ := token.Claims[claim].(string); return s }
	proof := &DPoPProof{JWK: *header.JWK, ID: text("jti"), Method: text("htm"), Nonce: text("nonce")}
	iat, hasIAT := token.Claims["iat"].(float64)
	if proof.Method == "" || text("htu") == "" || proof.ID == "" || !hasIAT {
		return nil, proofError("DPoP proof must include htm, htu, jti, and iat claims")
	}
	if len(proof.ID) > maxProofIDLength {
		return nil, proofError("DPoP proof jti is too large")
	}
	if !strings.EqualFold(proof.Method, c.Method) {
		return nil, proofError("DPoP proof htm does not match the request method")
	}
	if proof.URL, err = normalizeHTU(c.URL); err != nil {
		return nil, proofError(err.Error())
	}
	if htu, err := normalizeHTU(text("htu")); err != nil {
		return nil, proofError(err.Error())
	} else if htu != proof.URL {
		return nil, proofError("DPoP proof htu does not match the request URL")
	}
	maxAge := p.MaxAge
	if maxAge <= 0 {
		maxAge = defaultProofAge
	}
	now := c.Time
	if now.IsZero() {
		now = time.Now()
	}
	// Whole seconds, as the claim has no finer resolution.
	age := float64(now.Unix()) - iat
	if age < -proofClockSkew.Seconds() || age > maxAge.Seconds() {
		return nil, proofError("DPoP proof iat is outside the accepted window")
	}
	proof.IssuedAt = time.Unix(int64(iat), 0)
	if c.AccessToken != "" {
		switch text("ath") {
		case "":
			return nil, proofError("DPoP proof must include an ath claim")
		case accessTokenHash(c.AccessToken):
		default:
			return nil, proofError("DPoP proof ath does not match the access token")
		}
	}
	if proof.Thumbprint, err = header.JWK.Thumbprint(); err != nil {
		return nil, proofError(err.Error())
	}
	if c.Thumbprint != "" && c.Thumbprint != proof.Thumbprint {
		return nil, proofError("DPoP proof key does not match the bound token")
	}
	if p.Nonces != nil {
		// After everything else, so that a new nonce is all the client needs, and
		// before the proof counts as used.
		if err := p.Nonces.checkClaim(token.Claims, now); err != nil {
			return nil, err
		}
	}
	if p.Replays == nil {
		return proof, nil
	}
	// The proof is accepted until the end of the second iat+maxAge, so the
	// reservation has to outlive that second.
	unused, err := p.Replays.Reserve(ctx, proof.replayKey(), proof.IssuedAt.Add(maxAge+time.Second))
	if err != nil {
		return nil, err
	}
	if !unused {
		return nil, proofError("DPoP proof jti has already been used")
	}
	return proof, nil
}

// replayKey is built from the compared values and not from the claims, because
// several spellings of the same method and URL are accepted.
func (p *DPoPProof) replayKey() string {
	sum := sha256.Sum256([]byte(p.Thumbprint + "\n" + strings.ToUpper(p.Method) + "\n" + p.URL + "\n" + p.ID))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// EnforceBinding checks how a request presents an access token whose claims are
// already verified: a token bound to a key needs the DPoP scheme and a proof
// made with that key, any other token must not use the DPoP scheme. c needs
// Proof, Method and URL.
func (p DPoPPolicy) EnforceBinding(ctx context.Context, claims map[string]any, auth Authorization, c DPoPCheck) error {
	thumbprint := ConfirmationThumbprint(claims["cnf"])
	switch {
	case thumbprint == "" && auth.Scheme == SchemeDPoP:
		return invalidToken("DPoP authorization requires a DPoP-bound access token", nil)
	case thumbprint == "":
		return nil
	case auth.Scheme != SchemeDPoP:
		return invalidToken("DPoP-bound access token requires the DPoP authorization scheme", nil)
	case c.Proof == "":
		return proofError("DPoP proof header is required")
	}
	c.AccessToken, c.Thumbprint = auth.Token, thumbprint
	_, err := p.VerifyProof(ctx, c)
	return err
}

func proofError(description string) *TokenError {
	return &TokenError{Status: http.StatusUnauthorized, Code: CodeInvalidDPoPProof, Description: description}
}

// ReplayStore remembers used DPoP proofs until they expire.
type ReplayStore interface {
	// Reserve records key until expiresAt and reports whether it was unused.
	// It must be atomic: one of several concurrent calls succeeds.
	Reserve(ctx context.Context, key string, expiresAt time.Time) (bool, error)
}

// ReplayStoreFunc adapts a function to [ReplayStore].
type ReplayStoreFunc func(ctx context.Context, key string, expiresAt time.Time) (bool, error)

// Reserve calls f.
func (f ReplayStoreFunc) Reserve(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	return f(ctx, key, expiresAt)
}

// NewReservationReplayStore keeps proofs in a storage with unique identifiers,
// such as the verification table. Its identifiers equal those of TypeScript
// servers that share the storage.
func NewReservationReplayStore(reserve func(ctx context.Context, identifier, value string, expiresAt time.Time) (bool, error)) ReplayStore {
	return ReplayStoreFunc(func(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
		return reserve(ctx, replayKeyPrefix+key, key, expiresAt)
	})
}

// NewCounterReplayStore keeps proofs in a storage with atomic counters, such as
// Redis. increment returns the new value of the counter, whose lifetime is ttl
// from its creation.
func NewCounterReplayStore(increment func(ctx context.Context, key string, ttl time.Duration) (int64, error)) ReplayStore {
	return ReplayStoreFunc(func(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
		// Such storages count whole seconds. Rounding down would free the key
		// while the proof is still accepted.
		left := expiresAt.Sub(time.Now().Truncate(time.Second))
		ttl := left.Truncate(time.Second)
		if ttl < left {
			ttl += time.Second
		}
		n, err := increment(ctx, replayKeyPrefix+key, max(ttl, time.Second))
		return n == 1, err
	})
}

// MemoryReplayStore keeps proofs in this process. A captured proof can be used
// once per process, so services with several instances need a shared store. The
// zero value is ready to use.
type MemoryReplayStore struct {
	mu        sync.Mutex
	used      map[string]time.Time
	nextSweep time.Time
}

// Reserve implements [ReplayStore].
func (s *MemoryReplayStore) Reserve(_ context.Context, key string, expiresAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.used == nil {
		s.used = make(map[string]time.Time)
	}
	if !now.Before(s.nextSweep) {
		for k, expiry := range s.used {
			if !expiry.After(now) {
				delete(s.used, k)
			}
		}
		s.nextSweep = now.Add(replaySweepPeriod)
	}
	if expiry, ok := s.used[key]; ok && expiry.After(now) {
		return false, nil
	}
	s.used[key] = expiresAt
	return true, nil
}
