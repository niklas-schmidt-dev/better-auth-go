package oauth_test

import (
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

// Keys are expensive to create and never change.
var (
	rsaKey      = generated(jose.RS256, "rsa-1")
	otherRSAKey = generated(jose.RS256, "rsa-2")
	ecKey       = generated(jose.ES256, "ec-1")
	otherECKey  = generated(jose.ES256, "ec-2")
	edKey       = generated(jose.EdDSA, "ed-1")
)

func generated(alg jose.Algorithm, id string) func() *jose.Key {
	return sync.OnceValue(func() *jose.Key {
		var key *jose.Key
		var err error
		if alg == jose.RS256 {
			key, err = jose.GenerateRSAKey(alg, 2048)
		} else {
			key, err = jose.GenerateKey(alg)
		}
		if err != nil {
			panic(err)
		}
		return key.WithID(id)
	})
}

func publicSet(t *testing.T, keys ...*jose.Key) *jose.KeySet {
	t.Helper()
	set := &jose.KeySet{Keys: []jose.JWK{}}
	for _, key := range keys {
		jwk, err := key.PublicJWK()
		if err != nil {
			t.Fatal(err)
		}
		set.Keys = append(set.Keys, jwk)
	}
	return set
}

// sign returns a token with changes applied to valid claims. A nil value
// removes the claim.
func sign(t *testing.T, key *jose.Key, changes map[string]any) string {
	t.Helper()
	return signHeader(t, key, jose.Header{}, changes)
}

func signHeader(t *testing.T, key *jose.Key, header jose.Header, changes map[string]any) string {
	t.Helper()
	now := time.Now().Unix()
	claims := map[string]any{
		"iss": testIssuer, "sub": "user-1", "aud": testAudience, "iat": now, "exp": now + 3600,
	}
	for name, value := range changes {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}
	token, err := jose.Sign(key, header, claims)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

const (
	testIssuer   = "https://issuer.example"
	testAudience = "https://api.example/v1"
)

// server is an http.RoundTripper that plays the authorization server without a
// network, so that it works inside a synctest bubble.
type server struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []url.Values
	// answer returns the status and body of a response. A string body is sent
	// as it is, everything else as JSON. An error breaks the connection.
	answer func(r *http.Request) (status int, body any, err error)
}

func respond(status int, body any) *server {
	return &server{answer: func(*http.Request) (int, any, error) { return status, body, nil }}
}

func (s *server) RoundTrip(r *http.Request) (*http.Response, error) {
	var form url.Values
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		form, _ = url.ParseQuery(string(body))
	}
	s.mu.Lock()
	s.requests = append(s.requests, r)
	s.bodies = append(s.bodies, form)
	answer := s.answer
	s.mu.Unlock()

	status, body, err := answer(r)
	if err != nil {
		return nil, err
	}
	text, ok := body.(string)
	if !ok {
		encoded, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		text = string(encoded)
	}
	header := http.Header{"Content-Type": {"application/json"}}
	if status >= 300 && status < 400 {
		header.Set("Location", "http://169.254.169.254/latest/meta-data")
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(text)), Request: r}, nil
}

func (s *server) client() *http.Client { return &http.Client{Transport: s} }

func (s *server) set(answer func(r *http.Request) (int, any, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answer = answer
}

func (s *server) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

// last returns the most recent request and its form body.
func (s *server) last(t *testing.T) (*http.Request, url.Values) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.requests) == 0 {
		t.Fatal("no request was sent")
	}
	return s.requests[len(s.requests)-1], s.bodies[len(s.bodies)-1]
}

var errRefused = errors.New("connection refused")

func wantError(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Errorf("error = %v, want one containing %q", err, text)
	}
}
