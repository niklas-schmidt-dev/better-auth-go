package oauth_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

const (
	resourceURL = "https://api.example/v1/resource"
	accessToken = "access-token-value"
)

func thumbprint(t *testing.T, key *jose.Key) string {
	t.Helper()
	jwk, err := key.PublicJWK()
	if err != nil {
		t.Fatal(err)
	}
	print, err := jwk.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	return print
}

func newProof(t *testing.T, key *jose.Key, token string) string {
	t.Helper()
	proof, err := oauth.NewDPoPProof(key, oauth.DPoPProofRequest{Method: "GET", URL: resourceURL, AccessToken: token})
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

// customProof signs a proof with changed claims or another embedded key.
func customProof(t *testing.T, key *jose.Key, embedded *jose.JWK, changes map[string]any) string {
	t.Helper()
	if embedded == nil {
		jwk, err := key.PublicJWK()
		if err != nil {
			t.Fatal(err)
		}
		embedded = &jwk
	}
	claims := map[string]any{"jti": "id-1", "htm": "GET", "htu": resourceURL, "iat": time.Now().Unix()}
	for name, value := range changes {
		claims[name] = value
		if value == nil {
			delete(claims, name)
		}
	}
	proof, err := jose.Sign(key, jose.Header{Type: "dpop+jwt", JWK: embedded}, claims)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func wantCode(t *testing.T, err error, code, description string) {
	t.Helper()
	e, ok := errors.AsType[*oauth.TokenError](err)
	if !ok || e.Code != code || !strings.Contains(e.Description, description) {
		t.Errorf("error = %#v, want code %q and description %q", err, code, description)
	}
}

func TestDPoPProof(t *testing.T) {
	t.Parallel()
	check := oauth.DPoPCheck{Method: "GET", URL: resourceURL}

	t.Run("round trip", func(t *testing.T) {
		t.Parallel()
		for _, key := range []*jose.Key{ecKey(), edKey(), rsaKey()} {
			c := check
			c.Proof, c.AccessToken, c.Thumbprint = newProof(t, key, accessToken), accessToken, thumbprint(t, key)
			proof, err := oauth.DPoPPolicy{}.VerifyProof(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			if proof.Thumbprint != c.Thumbprint || proof.Method != "GET" || proof.URL != resourceURL || proof.ID == "" {
				t.Errorf("proof = %+v", proof)
			}
		}
	})
	t.Run("token endpoint", func(t *testing.T) {
		t.Parallel()
		proof, err := oauth.NewDPoPProof(ecKey(), oauth.DPoPProofRequest{Method: "POST", URL: "https://IDP.example:443/a/../token?x=1", Nonce: "n"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := oauth.DPoPPolicy{}.VerifyProof(t.Context(), oauth.DPoPCheck{Proof: proof, Method: "post", URL: testTokenEndpoint})
		if err != nil {
			t.Fatal(err)
		}
		if got.URL != testTokenEndpoint || got.Nonce != "n" || got.Thumbprint != thumbprint(t, ecKey()) {
			t.Errorf("proof = %+v", got)
		}
		if _, err := oauth.NewDPoPProof(ecKey(), oauth.DPoPProofRequest{Method: "GET", URL: resourceURL + "#x"}); err == nil {
			t.Error("a URL with a fragment was accepted")
		}
	})

	private, err := ecKey().PrivateJWK()
	if err != nil {
		t.Fatal(err)
	}
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	hmac, err := jose.NewHMACKey(jose.HS256, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		proof  string
		change func(*oauth.DPoPCheck)
		policy oauth.DPoPPolicy
		want   string
	}{
		"not a JWT":       {proof: "proof", want: "must be a compact JWT"},
		"broken header":   {proof: "%.e30.e30", want: ""},
		"several proofs":  {proof: newProof(t, ecKey(), "") + ", " + newProof(t, ecKey(), ""), want: "must be a compact JWT"},
		"other typ":       {proof: sign(t, ecKey(), nil), want: `typ must be "dpop+jwt"`},
		"unsigned":        {proof: encode(`{"typ":"dpop+jwt","alg":"none"}`) + ".e30.", want: "must use an asymmetric JWS algorithm"},
		"symmetric":       {proof: customProof(t, hmac, &private, nil), want: "must use an asymmetric JWS algorithm"},
		"other algorithm": {proof: newProof(t, ecKey(), ""), policy: oauth.DPoPPolicy{Algorithms: []jose.Algorithm{jose.EdDSA}}, want: "unsupported JWS algorithm"},
		"no key":          {proof: encode(`{"typ":"dpop+jwt","alg":"ES256"}`) + ".e30.e30", want: "must include a public jwk"},
		"symmetric key":   {proof: customProof(t, ecKey(), &jose.JWK{Type: "oct", K: "c2VjcmV0"}, nil), want: "jwk must be asymmetric"},
		"private key":     {proof: customProof(t, ecKey(), &private, nil), want: "must not contain private key material"},
		"private seed": {
			proof:  encode(`{"typ":"dpop+jwt","alg":"ML-DSA-65","jwk":{"kty":"AKP","alg":"ML-DSA-65","pub":"public","priv":"private"}}`) + ".e30.e30",
			policy: oauth.DPoPPolicy{Algorithms: []jose.Algorithm{"ML-DSA-65"}},
			want:   "must not contain private key material",
		},
		"key off the curve": {proof: customProof(t, ecKey(), &jose.JWK{Type: "EC", Curve: "P-256", X: "AAAA", Y: "AAAA"}, nil), want: ""},
		"signed with another key": {proof: func() string {
			other, err := otherECKey().PublicJWK()
			if err != nil {
				t.Fatal(err)
			}
			return customProof(t, ecKey(), &other, nil)
		}(), want: "signature verification failed"},
		"no jti":          {proof: customProof(t, ecKey(), nil, map[string]any{"jti": nil}), want: "must include htm, htu, jti, and iat"},
		"no iat":          {proof: customProof(t, ecKey(), nil, map[string]any{"iat": nil}), want: "must include htm, htu, jti, and iat"},
		"long jti":        {proof: customProof(t, ecKey(), nil, map[string]any{"jti": strings.Repeat("x", 513)}), want: "jti is too large"},
		"other method":    {proof: customProof(t, ecKey(), nil, map[string]any{"htm": "POST"}), want: "htm does not match the request method"},
		"other URL":       {proof: customProof(t, ecKey(), nil, map[string]any{"htu": "https://api.example/other"}), want: "htu does not match the request URL"},
		"empty fragment":  {proof: customProof(t, ecKey(), nil, map[string]any{"htu": resourceURL + "#"}), want: "must not contain a fragment"},
		"fragment in htu": {proof: customProof(t, ecKey(), nil, map[string]any{"htu": resourceURL + "#x"}), want: "must not contain a fragment"},
		"too old":         {proof: customProof(t, ecKey(), nil, map[string]any{"iat": time.Now().Add(-10 * time.Minute).Unix()}), want: "outside the accepted window"},
		"future":          {proof: customProof(t, ecKey(), nil, map[string]any{"iat": time.Now().Add(time.Minute).Unix()}), want: "outside the accepted window"},
		"no ath":          {proof: newProof(t, ecKey(), ""), change: func(c *oauth.DPoPCheck) { c.AccessToken = accessToken }, want: "must include an ath claim"},
		"other ath":       {proof: newProof(t, ecKey(), "other"), change: func(c *oauth.DPoPCheck) { c.AccessToken = accessToken }, want: "ath does not match the access token"},
		"other key":       {proof: newProof(t, ecKey(), ""), change: func(c *oauth.DPoPCheck) { c.Thumbprint = thumbprint(t, edKey()) }, want: "key does not match the bound token"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := check
			c.Proof = tt.proof
			if tt.change != nil {
				tt.change(&c)
			}
			_, err := tt.policy.VerifyProof(t.Context(), c)
			wantCode(t, err, oauth.CodeInvalidDPoPProof, tt.want)
		})
	}
}

func TestDPoPReplay(t *testing.T) {
	t.Parallel()
	t.Run("same proof twice", func(t *testing.T) {
		policy := oauth.DPoPPolicy{Replays: new(oauth.MemoryReplayStore)}
		c := oauth.DPoPCheck{Proof: customProof(t, ecKey(), nil, nil), Method: "GET", URL: resourceURL}
		if _, err := policy.VerifyProof(t.Context(), c); err != nil {
			t.Fatal(err)
		}
		_, err := policy.VerifyProof(t.Context(), c)
		wantCode(t, err, oauth.CodeInvalidDPoPProof, "jti has already been used")
		// Another spelling of the same request does not make the id fresh.
		c.Proof = customProof(t, ecKey(), nil, map[string]any{"htm": "get", "htu": resourceURL + "?x=1"})
		_, err = policy.VerifyProof(t.Context(), c)
		wantCode(t, err, oauth.CodeInvalidDPoPProof, "jti has already been used")
	})
	t.Run("concurrent use", func(t *testing.T) {
		policy := oauth.DPoPPolicy{Replays: new(oauth.MemoryReplayStore)}
		c := oauth.DPoPCheck{Proof: customProof(t, ecKey(), nil, nil), Method: "GET", URL: resourceURL}
		accepted := make(chan bool)
		for range 16 {
			go func() {
				_, err := policy.VerifyProof(t.Context(), c)
				accepted <- err == nil
			}()
		}
		n := 0
		for range 16 {
			if <-accepted {
				n++
			}
		}
		if n != 1 {
			t.Errorf("the proof was accepted %d times", n)
		}
	})
	t.Run("store failure", func(t *testing.T) {
		policy := oauth.DPoPPolicy{Replays: oauth.ReplayStoreFunc(func(context.Context, string, time.Time) (bool, error) {
			return false, errRefused
		})}
		c := oauth.DPoPCheck{Proof: customProof(t, ecKey(), nil, nil), Method: "GET", URL: resourceURL}
		_, err := policy.VerifyProof(t.Context(), c)
		if _, rejected := errors.AsType[*oauth.TokenError](err); rejected || !errors.Is(err, errRefused) {
			t.Errorf("error = %v", err)
		}
	})

	// A proof is accepted through the last second of its window, so every store
	// has to remember it that long.
	expiring := func(stored map[string]time.Time, key string, expiresAt time.Time) bool {
		if expiry, ok := stored[key]; ok && expiry.After(time.Now()) {
			return false
		}
		stored[key] = expiresAt
		return true
	}
	stores := map[string]func() oauth.ReplayStore{
		"memory": func() oauth.ReplayStore { return new(oauth.MemoryReplayStore) },
		"counter": func() oauth.ReplayStore {
			stored := map[string]time.Time{}
			return oauth.NewCounterReplayStore(func(_ context.Context, key string, ttl time.Duration) (int64, error) {
				if expiring(stored, key, time.Now().Add(ttl)) {
					return 1, nil
				}
				return 2, nil
			})
		},
		"reservation": func() oauth.ReplayStore {
			stored := map[string]time.Time{}
			return oauth.NewReservationReplayStore(func(_ context.Context, id, _ string, expiresAt time.Time) (bool, error) {
				return expiring(stored, id, expiresAt), nil
			})
		},
	}
	for name, store := range stores {
		t.Run("end of the window in "+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				policy := oauth.DPoPPolicy{MaxAge: time.Minute, Replays: store()}
				c := oauth.DPoPCheck{Proof: customProof(t, ecKey(), nil, nil), Method: "GET", URL: resourceURL}
				time.Sleep(500 * time.Millisecond)
				if _, err := policy.VerifyProof(t.Context(), c); err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Minute + 400*time.Millisecond)
				_, err := policy.VerifyProof(t.Context(), c)
				wantCode(t, err, oauth.CodeInvalidDPoPProof, "jti has already been used")
				time.Sleep(time.Second)
				_, err = policy.VerifyProof(t.Context(), c)
				wantCode(t, err, oauth.CodeInvalidDPoPProof, "outside the accepted window")
			})
		})
	}
}

func TestMemoryReplayStore(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store := new(oauth.MemoryReplayStore)
		reserve := func(key string, lifetime time.Duration, want bool) {
			t.Helper()
			got, err := store.Reserve(t.Context(), key, time.Now().Add(lifetime))
			if err != nil || got != want {
				t.Errorf("Reserve(%s) = %t, %v, want %t", key, got, err, want)
			}
		}
		reserve("short", 5*time.Second, true)
		reserve("long", 10*time.Minute, true)
		time.Sleep(4 * time.Second)
		reserve("short", 5*time.Second, false)
		time.Sleep(time.Second)
		reserve("short", time.Second, true) // expired, although not swept yet
		time.Sleep(2 * time.Minute)
		reserve("other", time.Minute, true) // sweeps
		reserve("long", time.Minute, false)
		reserve("short", time.Minute, true)
	})
}

func TestReplayStoreAdapters(t *testing.T) {
	t.Parallel()
	const lifetime = 90500 * time.Millisecond
	expect := func(t *testing.T, store oauth.ReplayStore) {
		t.Helper()
		for _, want := range []bool{true, false} {
			if got, err := store.Reserve(t.Context(), "replay-key", time.Now().Add(lifetime)); err != nil || got != want {
				t.Errorf("Reserve = %t, %v, want %t", got, err, want)
			}
		}
	}
	t.Run("counter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			count := int64(0)
			expect(t, oauth.NewCounterReplayStore(func(_ context.Context, key string, ttl time.Duration) (int64, error) {
				if key != "dpop-proof:replay-key" || ttl != 91*time.Second {
					t.Errorf("increment(%s, %v)", key, ttl)
				}
				count++
				return count, nil
			}))
		})
	})
	t.Run("reservation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			used := false
			expect(t, oauth.NewReservationReplayStore(func(_ context.Context, id, value string, at time.Time) (bool, error) {
				if id != "dpop-proof:replay-key" || value != "replay-key" || !at.Equal(time.Now().Add(lifetime)) {
					t.Errorf("reserve(%s, %s, %v)", id, value, at)
				}
				defer func() { used = true }()
				return !used, nil
			}))
		})
	})
}

func TestEnforceBinding(t *testing.T) {
	t.Parallel()
	bound := map[string]any{"sub": "user", "cnf": map[string]any{"jkt": thumbprint(t, ecKey())}}
	free := map[string]any{"sub": "user"}
	for name, tt := range map[string]struct {
		claims map[string]any
		scheme string
		proof  string
		code   string
	}{
		"bearer token":                {claims: free, scheme: oauth.SchemeBearer},
		"unbound token with DPoP":     {claims: free, scheme: oauth.SchemeDPoP, code: oauth.CodeInvalidToken},
		"bound token as bearer":       {claims: bound, scheme: oauth.SchemeBearer, code: oauth.CodeInvalidToken},
		"bound token without a proof": {claims: bound, scheme: oauth.SchemeDPoP, code: oauth.CodeInvalidDPoPProof},
		"bound token":                 {claims: bound, scheme: oauth.SchemeDPoP, proof: newProof(t, ecKey(), accessToken)},
		"proof of another key":        {claims: bound, scheme: oauth.SchemeDPoP, proof: newProof(t, edKey(), accessToken), code: oauth.CodeInvalidDPoPProof},
	} {
		t.Run(name, func(t *testing.T) {
			policy := oauth.DPoPPolicy{Replays: new(oauth.MemoryReplayStore)}
			err := policy.EnforceBinding(t.Context(), tt.claims, oauth.Authorization{Scheme: tt.scheme, Token: accessToken},
				oauth.DPoPCheck{Proof: tt.proof, Method: "GET", URL: resourceURL})
			if tt.code != "" {
				wantCode(t, err, tt.code, "")
			} else if err != nil {
				t.Error(err)
			}
		})
	}
}

func TestConfirmationThumbprint(t *testing.T) {
	t.Parallel()
	if got := oauth.ConfirmationThumbprint(map[string]any{"jkt": "thumbprint"}); got != "thumbprint" {
		t.Errorf("got %q", got)
	}
	for _, cnf := range []any{
		map[string]any{"x5t#S256": "cert-hash"}, map[string]any{"jkt": ""}, map[string]any{"jkt": 123.0},
		nil, "malformed", 42.0, []any{"jkt"},
	} {
		if got := oauth.ConfirmationThumbprint(cnf); got != "" {
			t.Errorf("ConfirmationThumbprint(%v) = %q", cnf, got)
		}
	}
}
