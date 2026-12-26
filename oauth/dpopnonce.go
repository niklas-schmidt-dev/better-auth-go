package oauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	// DefaultDPoPNonceLifetime is the lifetime of nonces without one of their own.
	DefaultDPoPNonceLifetime = 5 * time.Minute

	nonceHeader = "DPoP-Nonce"
	// Servers that share a secret may disagree about the time.
	nonceClockSkew = time.Minute
	maxNonceLength = 128
)

// DPoPNonces are values that clients have to put into their DPoP proofs, so that
// nobody can make proofs in advance (RFC 9449 §8 and §9). A nonce is a signed time
// and stored nowhere: every server with the same secret accepts it, those of
// Better Auth included. Clients keep one nonce per origin, so let all servers of
// an origin share the secret.
type DPoPNonces struct {
	key      []byte
	lifetime time.Duration
}

// NewDPoPNonces returns the nonces of a server. They are signed with the current
// secret of keys, so a rotation invalidates them, which costs clients one more
// request. A lifetime of zero is DefaultDPoPNonceLifetime.
func NewDPoPNonces(keys *secret.Keyring, lifetime time.Duration) *DPoPNonces {
	if lifetime <= 0 {
		lifetime = DefaultDPoPNonceLifetime
	}
	return &DPoPNonces{key: keys.DeriveKeys("better-auth:dpop-nonce", "v1", 32)[0], lifetime: lifetime}
}

// Issue returns a nonce for any client.
func (n *DPoPNonces) Issue() string {
	stamp := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
	return base64.RawURLEncoding.EncodeToString(stamp) + "." + base64.RawURLEncoding.EncodeToString(n.sign(stamp))
}

func (n *DPoPNonces) sign(stamp []byte) []byte {
	mac := hmac.New(sha256.New, n.key)
	mac.Write(stamp)
	return mac.Sum(nil)
}

func (n *DPoPNonces) valid(nonce string, now time.Time) bool {
	if len(nonce) > maxNonceLength {
		return false
	}
	encodedStamp, encodedMAC, _ := strings.Cut(nonce, ".")
	stamp, err := base64.RawURLEncoding.DecodeString(encodedStamp)
	if err != nil || len(stamp) != 8 {
		return false
	}
	mac, err := base64.RawURLEncoding.DecodeString(encodedMAC)
	if err != nil || !hmac.Equal(mac, n.sign(stamp)) {
		return false
	}
	age := time.Duration(now.Unix()-int64(binary.BigEndian.Uint64(stamp))) * time.Second
	return age >= -nonceClockSkew && age <= n.lifetime
}

// Check looks only at the nonce of a proof, before the request uses up something
// that works once, such as an authorization code. The error is a [*TokenError]
// with the code use_dpop_nonce. A proof that passes is not verified, and one that
// is no proof at all passes too: [DPoPPolicy.VerifyProof] with the same nonces and
// the same time has to follow. The time is that of the request, or zero for now.
func (n *DPoPNonces) Check(proof string, at time.Time) error {
	token, err := jose.DecodeUnverified[map[string]any](proof)
	if err != nil {
		return nil
	}
	if at.IsZero() {
		at = time.Now()
	}
	if err := n.checkClaim(token.Claims, at); err != nil && err.Code == CodeUseDPoPNonce {
		return err
	}
	return nil
}

func (n *DPoPNonces) checkClaim(claims map[string]any, now time.Time) *TokenError {
	refuse := func(description string) *TokenError {
		return &TokenError{Status: http.StatusUnauthorized, Code: CodeUseDPoPNonce, Description: description}
	}
	claim, given := claims["nonce"]
	if !given {
		return refuse("DPoP proof must include a server-provided nonce")
	}
	nonce, _ := claim.(string)
	switch {
	case nonce == "":
		return proofError("DPoP proof nonce must be a non-empty string")
	case !n.valid(nonce, now):
		return refuse("DPoP proof nonce is invalid or expired")
	}
	return nil
}

// SetHeader puts a new nonce into an answer, which must not be cached then. It
// belongs to refusals with the code use_dpop_nonce, and to successful answers to
// requests with a proof, so that the next one needs no second attempt. Scripts of
// other origins may read it.
func (n *DPoPNonces) SetHeader(h http.Header) {
	h.Set(nonceHeader, n.Issue())
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	exposeHeaders(h, nonceHeader)
}

// exposeHeaders adds names to the Access-Control-Expose-Headers of an answer
// unless they are there already.
func exposeHeaders(h http.Header, names ...string) {
	const expose = "Access-Control-Expose-Headers"
	var list []string
	for _, line := range h.Values(expose) {
		for name := range strings.SplitSeq(line, ",") {
			if name = strings.TrimSpace(name); name != "" {
				list = append(list, name)
			}
		}
	}
	for _, name := range names {
		if !slices.ContainsFunc(list, func(have string) bool { return strings.EqualFold(have, name) }) {
			list = append(list, name)
		}
	}
	h.Set(expose, strings.Join(list, ", "))
}
