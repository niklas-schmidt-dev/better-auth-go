package jose

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestKeySet(t *testing.T) {
	t.Parallel()
	for _, c := range readVectors(t).KeySets {
		t.Run(c.Name+"/"+c.Alg+"_"+c.Kid, func(t *testing.T) {
			t.Parallel()
			_, err := Verify[Claims](t.Context(), c.Token, &c.Set, Expect{})
			c.check(t, err)
		})
	}
}

func TestKeySetJSON(t *testing.T) {
	t.Parallel()
	var set KeySet
	err := json.Unmarshal([]byte(`{"keys":[{"kty":"RSA","kid":"a","x5c":["AA"],"n":"AQ","e":"AQAB"},{"kty":"EC","kid":5},{"kid":"b","kty":"OKP"}],"other":1}`), &set)
	if err != nil || len(set.Keys) != 2 {
		t.Fatalf("Unmarshal = %+v, %v", set, err)
	}
	if out := string(must(json.Marshal(set))); out != `{"keys":[{"kty":"RSA","kid":"a","n":"AQ","e":"AQAB","x5c":["AA"]},{"kty":"OKP","kid":"b"}]}` {
		t.Errorf("Marshal = %s", out)
	}
	if got, ok := set.Find("b"); !ok || got.Type != "OKP" {
		t.Errorf("Find = %v, %t", got, ok)
	}
	if _, ok := (&KeySet{Keys: []JWK{{Type: "OKP"}}}).Find(""); ok {
		t.Error("an empty kid finds a key without kid")
	}
	for _, bad := range []string{`{}`, `[]`, `{"keys":{}}`, `{"keys":[1]}`, `{"keys":null}`} {
		if err := json.Unmarshal([]byte(bad), new(KeySet)); !errors.Is(err, ErrKeySet) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestJWKImport(t *testing.T) {
	t.Parallel()
	v := readVectors(t)
	byAlg := map[Algorithm]keyVector{}
	for _, k := range v.Keys {
		byAlg[k.Alg] = k
	}
	ec, ed, rsa := byAlg[ES256], byAlg[EdDSA], byAlg[RS256]
	edit := func(j JWK, f func(*JWK)) JWK { f(&j); return j }

	for name, tt := range map[string]struct {
		jwk  JWK
		alg  Algorithm
		want Algorithm
	}{
		"curve implies ES256":   {ec.Public, "", ES256},
		"curve implies EdDSA":   {ed.Private, "", EdDSA},
		"own alg":               {edit(rsa.Public, func(j *JWK) { j.Algorithm = PS256 }), "", PS256},
		"padded members":        {edit(rsa.Public, func(j *JWK) { j.N += "=="; j.E += "=" }), RS256, RS256},
		"leading zero modulus":  {edit(rsa.Public, func(j *JWK) { j.N = encodeSegment(append([]byte{0}, must(decodeMember(j.N))...)) }), RS256, RS256},
		"symmetric":             {JWK{Type: "oct", K: "c2VjcmV0"}, HS256, HS256},
		"own alg given as well": {edit(ec.Public, func(j *JWK) { j.Algorithm = ES256 }), ES256, ES256},
	} {
		if key, err := tt.jwk.Key(tt.alg); err != nil || key.Algorithm() != tt.want {
			t.Errorf("%s: Key = %v, %v", name, key, err)
		}
	}
	for name, tt := range map[string]struct {
		jwk JWK
		alg Algorithm
	}{
		"RSA without alg":       {rsa.Public, ""},
		"alg mismatch":          {edit(rsa.Public, func(j *JWK) { j.Algorithm = RS256 }), PS256},
		"wrong type":            {rsa.Public, ES256},
		"wrong curve":           {ec.Public, ES384},
		"X25519":                {edit(ed.Public, func(j *JWK) { j.Curve = "X25519" }), EdDSA},
		"point off the curve":   {edit(ec.Public, func(j *JWK) { j.Y = j.X }), ES256},
		"short coordinate":      {edit(ec.Public, func(j *JWK) { j.X = "AA" }), ES256},
		"missing coordinate":    {edit(ec.Public, func(j *JWK) { j.Y = "" }), ES256},
		"EC pair of two keys":   {edit(ec.Private, func(j *JWK) { j.D = encodeSegment(append(make([]byte, 31), 5)) }), ES256},
		"Ed pair of two keys":   {edit(ed.Private, func(j *JWK) { j.D = encodeSegment(make([]byte, 32)) }), EdDSA},
		"short Ed key":          {edit(ed.Public, func(j *JWK) { j.X = "AAAA" }), EdDSA},
		"RSA pair of two keys":  {edit(rsa.Private, func(j *JWK) { j.P = j.Q }), RS256},
		"RSA without primes":    {edit(rsa.Private, func(j *JWK) { j.P = "" }), RS256},
		"RSA exponent 1":        {edit(rsa.Public, func(j *JWK) { j.E = "AQ" }), RS256},
		"huge RSA modulus":      {edit(rsa.Public, func(j *JWK) { j.N = strings.Repeat("_", 4000) }), RS256},
		"small RSA modulus":     {edit(rsa.Public, func(j *JWK) { j.N = strings.Repeat("_", 100) }), RS256},
		"not base64url":         {edit(ed.Public, func(j *JWK) { j.X = "+/+/" }), EdDSA},
		"empty symmetric key":   {JWK{Type: "oct"}, HS256},
		"symmetric for a curve": {JWK{Type: "oct", K: "c2VjcmV0"}, EdDSA},
	} {
		if key, err := tt.jwk.Key(tt.alg); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: Key = %v, %v", name, key, err)
		}
	}
	if _, err := ec.Public.Key("ES256K"); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("unsupported algorithm: %v", err)
	}
	if _, err := (JWK{Type: "EC", Curve: "P-256"}).Thumbprint(); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("Thumbprint of an incomplete key: %v", err)
	}
	if _, err := (JWK{Type: "AKP"}).Thumbprint(); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("Thumbprint of an unknown type: %v", err)
	}
}

func TestJWKPrivate(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]bool{
		`{"kty":"RSA","n":"AQ","e":"AQAB"}`: false,
		`{"kty":"RSA","x5c":["AA"]}`:        false,
		`{"kty":"RSA","d":"AQ"}`:            true,
		`{"kty":"RSA","qi":"AQ"}`:           true,
		`{"kty":"RSA","oth":[]}`:            true,
		`{"kty":"AKP","priv":"AA"}`:         true,
		`{"kty":"oct"}`:                     true,
	} {
		var jwk JWK
		if err := json.Unmarshal([]byte(in), &jwk); err != nil {
			t.Fatal(err)
		}
		if got := jwk.Private(); got != want {
			t.Errorf("Private of %s = %t", in, got)
		}
	}
	key := must(GenerateKey(EdDSA))
	leaked := &KeySet{Keys: []JWK{must(key.PrivateJWK())}}
	if _, err := Verify[Claims](t.Context(), must(Sign(key, Header{}, Claims{})), leaked, Expect{}); !errors.Is(err, ErrKeySet) {
		t.Errorf("a set with private keys = %v", err)
	}
}

// issuer publishes keys and counts how often they are fetched.
type issuer struct {
	keys    map[string]*Key
	set     atomic.Pointer[KeySet]
	fetches atomic.Int32
	fail    atomic.Bool
	delay   time.Duration
}

func newIssuer(ids ...string) *issuer {
	i := &issuer{keys: map[string]*Key{}}
	for _, id := range ids {
		i.keys[id] = must(GenerateKey(EdDSA)).WithID(id)
	}
	if len(ids) > 0 {
		i.publish(ids[0])
	}
	return i
}

func (i *issuer) publish(ids ...string) {
	set := &KeySet{}
	for _, id := range ids {
		set.Keys = append(set.Keys, must(i.keys[id].PublicJWK()))
	}
	i.set.Store(set)
}

func (i *issuer) token(id string) string {
	return must(Sign(i.keys[id], Header{}, Claims{Subject: id}))
}

// anonymous signs without a kid.
func (i *issuer) anonymous(id string) string {
	return must(Sign(i.keys[id].WithID(""), Header{}, Claims{Subject: id}))
}

func (i *issuer) fetch(ctx context.Context) (*KeySet, error) {
	i.fetches.Add(1)
	if i.delay > 0 {
		select {
		case <-time.After(i.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if i.fail.Load() {
		return nil, errors.New("connection refused")
	}
	return i.set.Load(), nil
}

// expect verifies the token and compares the outcome and the total number of
// fetches.
func (i *issuer) expect(t *testing.T, keys *RemoteKeySet, token string, want error, fetches int32) {
	t.Helper()
	if _, err := Verify[Claims](t.Context(), token, keys, Expect{}); !errors.Is(err, want) {
		t.Errorf("Verify = %v, want %v", err, want)
	}
	if got := i.fetches.Load(); got != fetches {
		t.Errorf("%d fetches, want %d", got, fetches)
	}
}

func TestRemoteKeySetCache(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		i := newIssuer("a", "b")
		keys := NewKeySetFunc(i.fetch, RemoteOptions{})
		i.expect(t, keys, i.token("a"), nil, 1)
		i.expect(t, keys, i.token("a"), nil, 1)
		time.Sleep(10*time.Minute - time.Second)
		i.expect(t, keys, i.token("a"), nil, 1)
		time.Sleep(time.Second)
		i.expect(t, keys, i.token("a"), nil, 2)
		if set, err := keys.KeySet(t.Context()); err != nil || len(set.Keys) != 1 {
			t.Errorf("KeySet = %v, %v", set, err)
		}
	})
}

func TestRemoteKeySetRotation(t *testing.T) {
	t.Parallel()
	t.Run("unknown kid", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			i := newIssuer("a", "b", "c")
			keys := NewKeySetFunc(i.fetch, RemoteOptions{})
			i.expect(t, keys, i.token("b"), ErrNoKey, 1) // the set is brand-new, no second fetch
			i.publish("a", "b")
			i.expect(t, keys, i.token("b"), nil, 2)
			i.publish("a", "b", "c")
			i.expect(t, keys, i.token("c"), ErrNoKey, 2) // cooldown
			time.Sleep(30 * time.Second)
			i.expect(t, keys, i.token("c"), nil, 3)
		})
	})
	t.Run("no kid", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			i := newIssuer("a", "b")
			keys := NewKeySetFunc(i.fetch, RemoteOptions{})
			i.expect(t, keys, i.anonymous("a"), nil, 1)
			i.publish("b")
			i.expect(t, keys, i.anonymous("b"), nil, 2)
			i.expect(t, keys, i.anonymous("a"), ErrSignature, 2) // cooldown
			time.Sleep(30 * time.Second)
			i.expect(t, keys, i.anonymous("a"), ErrSignature, 3)
		})
	})
	t.Run("bad signature with a known kid", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			i := newIssuer("a", "b")
			keys := NewKeySetFunc(i.fetch, RemoteOptions{})
			forged := must(Sign(i.keys["b"].WithID("a"), Header{}, Claims{}))
			i.expect(t, keys, forged, ErrSignature, 1)
			i.expect(t, keys, forged, ErrSignature, 1)
		})
	})
}

func TestRemoteKeySetContention(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		i := newIssuer("a", "b")
		i.delay = time.Second
		keys := NewKeySetFunc(i.fetch, RemoteOptions{})
		verifyAll := func(id string, fetches int32) {
			t.Helper()
			var wg sync.WaitGroup
			for range 50 {
				wg.Go(func() {
					if _, err := Verify[Claims](t.Context(), i.token(id), keys, Expect{}); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			if got := i.fetches.Load(); got != fetches {
				t.Errorf("%d fetches, want %d", got, fetches)
			}
		}
		verifyAll("a", 1)
		i.publish("a", "b")
		verifyAll("b", 2)
	})
}

func TestRemoteKeySetContext(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		i := newIssuer("a")
		i.delay = 2 * time.Second
		keys := NewKeySetFunc(i.fetch, RemoteOptions{})
		impatient, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			time.Sleep(time.Millisecond)
			_, err := Verify[Claims](t.Context(), i.token("a"), keys, Expect{})
			result <- err
		}()
		_, err := Verify[Claims](impatient, i.token("a"), keys, Expect{})
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrKeySet) {
			t.Errorf("Verify = %v, want a deadline", err)
		}
		// The caller that started the fetch is gone, the other one still gets it.
		if err := <-result; err != nil {
			t.Errorf("the second caller got %v", err)
		}

		i.delay = time.Minute
		time.Sleep(10 * time.Minute)
		start := time.Now()
		if _, err := Verify[Claims](t.Context(), i.token("a"), keys, Expect{}); !errors.Is(err, ErrKeySet) || time.Since(start) != 5*time.Second {
			t.Errorf("Verify = %v after %v, want a timeout after 5s", err, time.Since(start))
		}
	})
}

func TestRemoteKeySetOutage(t *testing.T) {
	t.Parallel()
	t.Run("fails closed", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			i := newIssuer("a")
			keys := NewKeySetFunc(i.fetch, RemoteOptions{})
			i.fail.Store(true)
			i.expect(t, keys, i.token("a"), ErrKeySet, 1)
			i.fail.Store(false)
			i.expect(t, keys, i.token("a"), nil, 2)
			i.fail.Store(true)
			i.expect(t, keys, i.token("a"), nil, 2)
			time.Sleep(10 * time.Minute)
			i.expect(t, keys, i.token("a"), ErrKeySet, 3)
		})
	})
	t.Run("stale if error", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			i := newIssuer("a", "b")
			keys := NewKeySetFunc(i.fetch, RemoteOptions{MaxAge: 5 * time.Minute, StaleIfError: 5 * time.Minute})
			i.expect(t, keys, i.token("a"), nil, 1)
			i.fail.Store(true)
			time.Sleep(5 * time.Minute)
			i.expect(t, keys, i.token("a"), nil, 2)
			i.expect(t, keys, i.token("a"), nil, 2) // cooldown after the failure
			// The issuer may have published b, so this is no verdict on the token.
			i.expect(t, keys, i.token("b"), ErrKeySet, 2)
			time.Sleep(30 * time.Second)
			i.expect(t, keys, i.token("b"), ErrKeySet, 3)
			time.Sleep(4*time.Minute + 30*time.Second)
			i.expect(t, keys, i.token("a"), ErrKeySet, 4)
			i.fail.Store(false)
			i.expect(t, keys, i.token("a"), nil, 5)
		})
	})
	t.Run("nil set", func(t *testing.T) {
		t.Parallel()
		keys := NewKeySetFunc(func(context.Context) (*KeySet, error) { return nil, nil }, RemoteOptions{})
		if _, err := keys.KeySet(t.Context()); !errors.Is(err, ErrKeySet) {
			t.Errorf("KeySet = %v", err)
		}
	})
}

func TestRemoteKeySetHTTP(t *testing.T) {
	t.Parallel()
	i := newIssuer("a")
	document := string(must(json.Marshal(i.set.Load())))
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "" || r.Header.Get("X-Key") != "v" {
			http.Error(w, "missing header", http.StatusBadRequest)
			return
		}
		io.WriteString(w, document)
	})
	mux.HandleFunc("/mark", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "\ufeff"+document) })
	mux.Handle("/redirect", http.RedirectHandler("/jwks", http.StatusFound))
	mux.HandleFunc("/large", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"keys":[],"x":"`+strings.Repeat("a", 2000)+`"}`)
	})
	mux.HandleFunc("/html", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<html>") })
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	options := RemoteOptions{Client: server.Client(), Header: http.Header{"x-key": {"v"}}, MaxBytes: 1000}
	for _, path := range []string{"/jwks", "/mark"} {
		if _, err := Verify[Claims](t.Context(), i.token("a"), NewRemoteKeySet(server.URL+path, options), Expect{}); err != nil {
			t.Errorf("%s: Verify = %v", path, err)
		}
	}
	for path, text := range map[string]string{
		"/redirect": "Expected 200 OK",
		"/missing":  "Expected 200 OK",
		"/large":    "too large",
		"/html":     "Failed to parse",
	} {
		if _, err := NewRemoteKeySet(server.URL+path, options).KeySet(t.Context()); !errors.Is(err, ErrKeySet) || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: %v, want %q", path, err, text)
		}
	}
	if _, err := NewRemoteKeySet("://", options).KeySet(t.Context()); !errors.Is(err, ErrKeySet) {
		t.Errorf("invalid URL: %v", err)
	}
}

func TestKeySourceFunc(t *testing.T) {
	t.Parallel()
	key := must(GenerateKey(EdDSA)).WithID("k")
	source := KeySourceFunc(func(_ context.Context, h Header) (*Key, error) {
		if h.KeyID != "k" {
			return nil, ErrNoKey
		}
		return key, nil
	})
	if _, err := Verify[Claims](t.Context(), must(Sign(key, Header{}, Claims{})), source, Expect{}); err != nil {
		t.Error(err)
	}
	if _, err := Verify[Claims](t.Context(), must(Sign(key, Header{KeyID: "x"}, Claims{})), source, Expect{}); !errors.Is(err, ErrNoKey) {
		t.Errorf("unknown kid = %v", err)
	}
}
