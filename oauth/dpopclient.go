package oauth

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

const (
	proofHeader = "DPoP"
	// maxNonceOrigins bounds a MemoryNonceCache.
	maxNonceOrigins = 100
	// maxChallenge is more than the JSON of an OAuth error has.
	maxChallenge = 64 << 10
)

// DPoPTransport adds a DPoP proof to every request (RFC 9449), for authorization
// servers and APIs that bind tokens to a key:
//
//	client := &http.Client{Transport: &oauth.DPoPTransport{Key: key}}
//	req.Header.Set("Authorization", "DPoP "+accessToken)
//	res, err := client.Do(req)
//
// If the server wants a nonce of its own in the proof, the request is sent once
// more with it. That needs a body that can be read again, see
// http.Request.GetBody. The nonces of all answers are remembered per origin. Do
// not change the fields after the first request.
type DPoPTransport struct {
	// Key is a private key with one of the [DPoPAlgorithms], such as one of
	// jose.GenerateKey(jose.ES256). A token that was issued for a proof only works
	// with the same key, so keep the key for as long as its tokens live.
	Key *jose.Key
	// Base sends the requests, by default http.DefaultTransport.
	Base http.RoundTripper
	// Nonces remembers the nonces. Transports with the same key can share it. The
	// default is a [MemoryNonceCache] of its own.
	Nonces NonceCache

	own MemoryNonceCache
}

// NonceCache holds the nonce that each server sent last for the proofs of one
// key. Servers issue nonces on their own, so there is one for each origin, like
// "https://api.example.com".
type NonceCache interface {
	// Get returns "" for an origin without a nonce.
	Get(ctx context.Context, origin string) string
	Set(ctx context.Context, origin, nonce string)
}

// RoundTrip implements http.RoundTripper.
func (t *DPoPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, target := req.Context(), *req.URL
	normalizeHost(&target)
	origin := target.Scheme + "://" + target.Host
	nonces := t.Nonces
	if nonces == nil {
		nonces = &t.own
	}
	old := nonces.Get(ctx, origin)
	res, err := t.send(req, req.Body, old)
	if err != nil {
		return nil, err
	}
	nonce := res.Header.Get(nonceHeader)
	if nonce == "" {
		return res, nil
	}
	nonces.Set(ctx, origin, nonce)
	// With the nonce that was just refused it would fail again.
	if nonce == old || !IsDPoPNonceChallenge(res) {
		return res, nil
	}
	body := req.Body
	if body != nil && body != http.NoBody {
		if req.GetBody == nil {
			return res, nil
		}
		if body, err = req.GetBody(); err != nil {
			return res, nil
		}
	}
	_ = res.Body.Close()
	if res, err = t.send(req, body, nonce); err != nil {
		return nil, err
	}
	if nonce := res.Header.Get(nonceHeader); nonce != "" {
		nonces.Set(ctx, origin, nonce)
	}
	return res, nil
}

func (t *DPoPTransport) send(req *http.Request, body io.ReadCloser, nonce string) (*http.Response, error) {
	r := DPoPProofRequest{Method: req.Method, URL: req.URL.String(), Nonce: nonce}
	if r.Method == "" {
		r.Method = http.MethodGet
	}
	if auth := ParseAuthorization(req.Header.Get("Authorization")); auth.Scheme == SchemeDPoP {
		r.AccessToken = auth.Token
	}
	proof, err := NewDPoPProof(t.Key, r)
	if err != nil {
		if body != nil {
			_ = body.Close()
		}
		return nil, err
	}
	out := req.WithContext(req.Context()) // a copy
	out.Body, out.Header = body, req.Header.Clone()
	if out.Header == nil {
		out.Header = http.Header{}
	}
	out.Header.Set(proofHeader, proof)
	if t.Base == nil {
		return http.DefaultTransport.RoundTrip(out)
	}
	return t.Base.RoundTrip(out)
}

// CloseIdleConnections closes those of Base.
func (t *DPoPTransport) CloseIdleConnections() {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if c, ok := base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// IsDPoPNonceChallenge reports whether a response asks for another attempt with
// the nonce in its DPoP-Nonce header, as an authorization server or as an API.
// The body can still be read afterwards. [DPoPTransport] does what the response
// asks for; this is for those who send proofs on their own.
func IsDPoPNonceChallenge(res *http.Response) bool {
	switch res.StatusCode {
	case http.StatusUnauthorized:
		return slices.ContainsFunc(res.Header.Values("WWW-Authenticate"), asksForNonce)
	case http.StatusBadRequest:
		head, _ := io.ReadAll(io.LimitReader(res.Body, maxChallenge))
		res.Body = &peeked{io.MultiReader(bytes.NewReader(head), res.Body), res.Body}
		var body struct {
			Error any `json:"error"`
		}
		return json.Unmarshal(head, &body, lenientJSON) == nil && body.Error == CodeUseDPoPNonce
	}
	return false
}

type peeked struct {
	io.Reader
	io.Closer
}

// asksForNonce looks for the error use_dpop_nonce among the parameters of a DPoP
// challenge. A header may have challenges of several schemes.
func asksForNonce(header string) bool {
	scheme := ""
	for {
		header = strings.TrimLeft(header, " \t,")
		if header == "" {
			return false
		}
		name, rest := cutToken(header)
		if name == "" {
			header = header[1:] // such as the padding of other credentials
			continue
		}
		value, after, ok := cutValue(rest)
		if !ok {
			scheme, header = name, rest
			continue
		}
		if strings.EqualFold(scheme, SchemeDPoP) && strings.EqualFold(name, "error") && value == CodeUseDPoPNonce {
			return true
		}
		header = after
	}
}

// cutToken splits off a token of RFC 9110.
func cutToken(s string) (token, rest string) {
	end := strings.IndexFunc(s, func(r rune) bool {
		return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || strings.ContainsRune("!#$%&'*+.^_`|~-", r))
	})
	if end < 0 {
		return s, ""
	}
	return s[:end], s[end:]
}

// cutValue splits off the value of a parameter, from the equals sign on.
func cutValue(s string) (value, rest string, ok bool) {
	if s, ok = strings.CutPrefix(strings.TrimLeft(s, " \t"), "="); !ok {
		return "", "", false
	}
	s = strings.TrimLeft(s, " \t")
	quoted, ok := strings.CutPrefix(s, `"`)
	if !ok {
		value, rest = cutToken(s)
		return value, rest, value != ""
	}
	var b strings.Builder
	for i := 0; i < len(quoted); i++ {
		switch quoted[i] {
		case '"':
			return b.String(), quoted[i+1:], true
		case '\\':
			if i++; i == len(quoted) {
				return "", "", false
			}
		}
		b.WriteByte(quoted[i])
	}
	return "", "", false
}

// checkProofKey reports whether proofs can be made with a key.
func checkProofKey(key *jose.Key) error {
	switch {
	case key == nil || !key.CanSign():
		return errors.New("oauth: DPoP proofs need a private key")
	case !slices.Contains(DPoPAlgorithms(), key.Algorithm()):
		return fmt.Errorf("oauth: DPoP proofs cannot be signed with %s", key.Algorithm())
	}
	return nil
}

// MemoryNonceCache is a [NonceCache] with the nonces of the 100 origins that sent
// one last. The zero value is ready to use.
type MemoryNonceCache struct {
	mu     sync.Mutex
	nonces map[string]cachedNonce
	clock  uint64
}

type cachedNonce struct {
	value string
	at    uint64
}

// Get implements [NonceCache].
func (c *MemoryNonceCache) Get(_ context.Context, origin string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nonces[origin].value
}

// Set implements [NonceCache].
func (c *MemoryNonceCache) Set(_ context.Context, origin, nonce string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nonces == nil {
		c.nonces = make(map[string]cachedNonce)
	}
	c.clock++
	c.nonces[origin] = cachedNonce{nonce, c.clock}
	if len(c.nonces) <= maxNonceOrigins {
		return
	}
	oldest := origin
	for o, n := range c.nonces {
		if n.at < c.nonces[oldest].at {
			oldest = o
		}
	}
	delete(c.nonces, oldest)
}
