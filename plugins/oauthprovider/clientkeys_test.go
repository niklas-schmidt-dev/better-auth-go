package oauthprovider_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// signer signs client assertions.
type signer struct{ key *jose.Key }

func newSigner(tb testing.TB, id string) signer {
	tb.Helper()
	k, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		tb.Fatal(err)
	}
	return signer{k.WithID(id)}
}

func (s signer) public(tb testing.TB) jose.JWK {
	tb.Helper()
	jwk, err := s.key.PublicJWK()
	if err != nil {
		tb.Fatal(err)
	}
	return jwk
}

// set is a decoded JWK set with the public keys.
func set(tb testing.TB, signers ...signer) map[string]any {
	tb.Helper()
	keys := []jose.JWK{}
	for _, s := range signers {
		keys = append(keys, s.public(tb))
	}
	b, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		tb.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		tb.Fatal(err)
	}
	return out
}

// published is the set for the registration of a client.
func published(tb testing.TB, signers ...signer) *oauthprovider.ClientKeys {
	tb.Helper()
	k := &oauthprovider.ClientKeys{}
	for _, key := range set(tb, signers...)["keys"].([]any) {
		k.Keys = append(k.Keys, key.(map[string]any))
	}
	return k
}

// assertion signs the usual claims with changes; nil leaves a claim out.
func (s signer) assertion(tb testing.TB, clientID, audience string, change map[string]any) string {
	tb.Helper()
	return s.signed(tb, jose.Header{}, clientID, audience, change)
}

func (s signer) signed(tb testing.TB, header jose.Header, clientID, audience string, change map[string]any) string {
	tb.Helper()
	now := time.Now().Unix()
	claims := map[string]any{"iss": clientID, "sub": clientID, "aud": audience, "iat": now, "exp": now + 120, "jti": secret.RandomString(16)}
	maps.Copy(claims, change)
	maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
	token, err := jose.Sign(s.key, header, claims)
	if err != nil {
		tb.Fatal(err)
	}
	return token
}

func asserted(assertion string, change ...form) form {
	f := form{"client_assertion": assertion, "client_assertion_type": oauth.ClientAssertionType}
	for _, c := range change {
		maps.Copy(f, c)
	}
	return f
}

// host is the server at which discovered clients publish their keys.
type host struct {
	mu      sync.Mutex
	answer  func(r *http.Request) (*http.Response, error)
	next    []func(r *http.Request) (*http.Response, error) // before answer
	fetched map[string]int
	total   int
}

func (h *host) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	if h.fetched == nil {
		h.fetched = map[string]int{}
	}
	h.fetched[r.URL.String()]++
	h.total++
	f := h.answer
	if len(h.next) > 0 {
		f, h.next = h.next[0], h.next[1:]
	}
	h.mu.Unlock()
	res, err := f(r)
	if res != nil {
		res.Request = r
	}
	return res, err
}

func (h *host) set(f func(r *http.Request) (*http.Response, error)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.answer = f
}

func (h *host) once(f func(r *http.Request) (*http.Response, error)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.next = append(h.next, f)
}

func (h *host) wantFetches(tb testing.TB, want int) {
	tb.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.total != want {
		tb.Errorf("%d fetches, want %d", h.total, want)
	}
}

func status(code int) func(*http.Request) (*http.Response, error) {
	return func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: http.Header{"Location": {"https://elsewhere.example.com/"}}, Body: http.NoBody}, nil
	}
}

func failure(err error) func(*http.Request) (*http.Response, error) {
	return func(*http.Request) (*http.Response, error) { return nil, err }
}

func document(v any) func(*http.Request) (*http.Response, error) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
	}
}

// discovered is a server that knows clients from a discovery.
type discovered struct {
	*env
	host host
	d    *oauthprovider.ClientDiscovery
}

const discoveredID = "https://client.example.com/client.json"

func discover(tb testing.TB, change func(d *oauthprovider.ClientDiscovery), configure ...func(c *config)) *discovered {
	tb.Helper()
	x := &discovered{}
	x.d = &oauthprovider.ClientDiscovery{
		ID:      "test-discovery",
		Matches: func(id string) bool { return strings.HasPrefix(id, "https://") },
		Resolve: func(_ context.Context, _ string, existing *oauthprovider.Client) (*oauthprovider.Client, error) {
			return existing, nil
		},
		Transport: &x.host,
	}
	if change != nil {
		change(x.d)
	}
	x.env = start(tb, func(c *config) {
		withScopes("read")(c)
		c.Extensions = []*oauthprovider.Extension{{Discoveries: []*oauthprovider.ClientDiscovery{x.d}}}
		for _, f := range configure {
			f(c)
		}
	}, options{server: func(c *betterauth.Config) { c.TrustedOrigins = []string{"https://trusted.example.com"} }})
	return x
}

// stored adds a client as the discovery would.
func (e *env) stored(tb testing.TB, id, keysURI string, change func(c *oauthprovider.Client)) {
	tb.Helper()
	now := time.Now()
	c := &oauthprovider.Client{
		ClientID: id, DiscoveryID: ptr("test-discovery"), Name: ptr("Discovered"), RedirectURIs: []string{callback},
		AuthMethod: ptr("private_key_jwt"), GrantTypes: []string{oauth.GrantClientCredentials}, MachineScopes: []string{"read"},
		KeysURI: &keysURI, CreatedAt: &now, UpdatedAt: &now,
	}
	if change != nil {
		change(c)
	}
	if err := e.DB().Insert(tb.Context(), c); err != nil {
		tb.Fatal(err)
	}
}

// request asks for a token with an assertion.
func (e *env) request(tb testing.TB, s signer, clientID string) reply {
	tb.Helper()
	a := s.assertion(tb, clientID, e.BaseURL, nil)
	return e.token(tb, nil, asserted(a, form{"grant_type": "client_credentials"}))
}

func keysURL(clientID string) string { return strings.Replace(clientID, "client.json", "jwks.json", 1) }

func TestCheckClientKeys(t *testing.T) {
	t.Parallel()
	type key = map[string]any
	keys := func(k ...any) map[string]any { return map[string]any{"keys": k} }
	rsa, p256 := key{"kty": "RSA", "n": "n", "e": "AQAB"}, key{"kty": "EC", "crv": "P-256", "x": "x", "y": "y"}
	with := func(k key, name string, v any) key {
		k = maps.Clone(k)
		k[name] = v
		return k
	}
	okp := func(curve string) key { return key{"kty": "OKP", "crv": curve, "x": "x"} }
	for name, k := range map[string]key{
		"RSA": rsa, "P-256": p256, "P-384": with(p256, "crv", "P-384"), "P-521": with(p256, "crv", "P-521"), "Ed25519": okp("Ed25519"),
		"RS256": with(rsa, "alg", "RS256"), "PS512": with(rsa, "alg", "PS512"), "ES256": with(p256, "alg", "ES256"),
		"ES384": with(with(p256, "crv", "P-384"), "alg", "ES384"), "ES512": with(with(p256, "crv", "P-521"), "alg", "ES512"), "EdDSA": with(okp("Ed25519"), "alg", "EdDSA"),
	} {
		if err := oauthprovider.CheckClientKeys(keys(k)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, v := range map[string]any{
		"nothing": nil, "bare list": []any{rsa}, "empty set": keys(), "no object": keys("key"),
		"incomplete": keys(key{"kty": "RSA", "n": "n"}), "unknown type": keys(key{"kty": "AKP", "alg": "ML-DSA-65", "pub": "x"}),
		"RSA with HS256": keys(with(rsa, "alg", "HS256")), "RSA with ES256": keys(with(rsa, "alg", "ES256")), "EC with RS256": keys(with(p256, "alg", "RS256")),
		"Ed25519 with ES256": keys(with(okp("Ed25519"), "alg", "ES256")), "other curve": keys(with(p256, "alg", "ES384")), "secp256k1": keys(with(p256, "crv", "secp256k1")),
		"X25519": keys(okp("X25519")), "X448": keys(okp("X448")), "Ed448": keys(with(okp("Ed448"), "alg", "EdDSA")), "unknown curve": keys(okp("unknown")),
		"alg is no string": keys(with(rsa, "alg", 1)), "one of two": keys(rsa, okp("X448")),
	} {
		if err := oauthprovider.CheckClientKeys(v); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	for name, k := range map[string]key{
		"symmetric": {"kty": "oct", "k": "secret"}, "private RSA": with(rsa, "d", "x"), "private EC": with(p256, "d", "x"),
		"private OKP": with(okp("Ed25519"), "d", "x"), "private AKP": {"kty": "AKP", "alg": "ML-DSA-65", "pub": "x", "priv": "x"},
	} {
		if err := oauthprovider.CheckClientKeys(keys(k)); err == nil || err.Error() != "jwks must contain only public asymmetric keys" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestKeysURI covers from where the server fetches the keys of clients.
func TestKeysURI(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "k")
	var allow func() (bool, error)
	var asked [][2]string
	x := discover(t, func(d *oauthprovider.ClientDiscovery) {
		d.AllowKeysURI = func(_ context.Context, k oauthprovider.ClientKeysURI) (bool, error) {
			asked = append(asked, [2]string{k.ClientID, k.URI})
			return allow()
		}
	})
	x.host.set(document(set(t, key)))
	yes := func() (bool, error) { return true, nil }
	for _, tc := range []struct {
		name, id, uri string
		allow         func() (bool, error)
		managed       bool
		problem       string
		asked         bool
	}{
		{"allowed", "https://client.example.com/a/client.json", "https://keys.example.com/a.json", yes, false, "", true},
		{"not allowed", "https://client.example.com/b/client.json", "https://keys.example.com/b.json", func() (bool, error) { return false, nil }, false, "client jwks_uri is not trusted", true},
		{"check fails", "https://client.example.com/c/client.json", "https://keys.example.com/c.json", func() (bool, error) { return true, errStore }, false, "client jwks_uri is not trusted", true},
		{"same origin", "https://client.example.com/d/client.json", "https://client.example.com/d.json", yes, false, "", false},
		{"trusted origin", "https://client.example.com/e/client.json", "https://trusted.example.com/e.json", yes, false, "", false},
		{"private address", "https://client.example.com/f/client.json", "https://169.254.169.254/f.json", yes, false, "jwks_uri must not point to a private or reserved address", false},
		{"http", "https://client.example.com/g/client.json", "http://keys.example.com/g.json", yes, false, "jwks_uri must use HTTPS", false},
		{"credentials", "https://client.example.com/h/client.json", "https://user:pw@keys.example.com/h.json", yes, false, "jwks_uri must not contain credentials", false},
		{"fragment", "https://client.example.com/i/client.json", "https://keys.example.com/i.json#", yes, false, "jwks_uri must not include a fragment component", false},
		{"managed client", "managed-client", "https://keys.example.com/j.json", yes, true, "client jwks_uri is not trusted", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked, allow = nil, tc.allow
			x.stored(t, tc.id, tc.uri, func(c *oauthprovider.Client) {
				if tc.managed {
					c.DiscoveryID = nil
				}
			})
			before := x.host.total
			r := x.request(t, key, tc.id)
			if tc.problem == "" {
				decodeTokens(t, r)
			} else {
				wantError(t, r, 400, "invalid_client", tc.problem)
				x.host.wantFetches(t, before)
			}
			if (len(asked) > 0) != tc.asked || tc.asked && asked[0] != [2]string{tc.id, tc.uri} {
				t.Errorf("the discovery was asked about %v", asked)
			}
		})
	}
	t.Run("no transport", func(t *testing.T) {
		x := discover(t, func(d *oauthprovider.ClientDiscovery) { d.Transport = nil })
		x.stored(t, discoveredID, keysURL(discoveredID), nil)
		wantError(t, x.request(t, key, discoveredID), 400, "invalid_client", "client discovery does not provide a metadata resource transport")
	})
}

// TestManagedKeysURI is a client that was registered with a jwks_uri of a
// trusted origin.
func TestManagedKeysURI(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "k")
	x := discover(t, nil)
	x.Network.Handle("trusted.example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("request has %v", r.Header)
		}
		w.Header().Set("Content-Type", "application/jwk-set+json; charset=utf-8")
		_, _ = w.Write([]byte("\ufeff")) // some servers send a byte order mark
		_ = json.MarshalWrite(w, set(t, key))
	}))
	c := x.client(t, func(in *clientInput) {
		in.AuthMethod, in.KeysURI = ptr("private_key_jwt"), ptr("https://trusted.example.com/jwks.json")
	})
	if c.Secret != "" {
		t.Errorf("client has the secret %q", c.Secret)
	}
	code := x.code(t, c, nil)
	a := key.assertion(t, c.ClientID, x.BaseURL, nil)
	decodeTokens(t, x.token(t, nil, exchange(code, asserted(a))))
	x.host.wantFetches(t, 0)

	_, err := x.p.API.AdminCreateClient.Call(t.Context(), oauthprovider.AdminCreateClientInput{
		ClientMetadata:     oauthprovider.ClientMetadata{RedirectURIs: []string{callback}},
		ClientAuthMetadata: oauthprovider.ClientAuthMetadata{AuthMethod: ptr("private_key_jwt"), KeysURI: ptr("https://keys.example.com/jwks.json")},
	}, as(x.user))
	wantCallError(t, err, 400, "invalid_client_metadata")
}

// TestKeyFetchSharing has several assertions that need the keys at the same time.
func TestKeyFetchSharing(t *testing.T) {
	t.Parallel()
	type fixture struct {
		*discovered
		t        *testing.T
		old, new signer
		publish  func() // the new key
		gather   atomic.Bool
	}
	run := func(name string, f func(t *testing.T, x *fixture)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				x := &fixture{t: t, old: newSigner(t, "old"), new: newSigner(t, "new")}
				x.discovered = discover(t, func(d *oauthprovider.ClientDiscovery) {
					resolve := d.Resolve
					d.Resolve = func(ctx context.Context, id string, existing *oauthprovider.Client) (*oauthprovider.Client, error) {
						if x.gather.Load() {
							time.Sleep(time.Millisecond)
						}
						return resolve(ctx, id, existing)
					}
				})
				var mu sync.Mutex
				published := []signer{x.old}
				x.publish = func() { mu.Lock(); published = append(published, x.new); mu.Unlock() }
				x.host.set(func(r *http.Request) (*http.Response, error) {
					mu.Lock()
					defer mu.Unlock()
					return document(set(t, published...))(r)
				})
				x.stored(t, discoveredID, keysURL(discoveredID), nil)
				f(t, x)
			})
		})
	}
	// slow answers as f does, after a while. The answer is that of the beginning.
	slow := func(d time.Duration, f func(r *http.Request) (*http.Response, error)) func(r *http.Request) (*http.Response, error) {
		return func(r *http.Request) (*http.Response, error) {
			res, err := f(r)
			time.Sleep(d)
			return res, err
		}
	}
	// together returns how many of n requests got a token. All of them arrive
	// before the first one needs the keys.
	together := func(x *fixture, n int, s signer) (ok int) {
		x.gather.Store(true)
		defer x.gather.Store(false)
		for _, r := range parallel(n, func(int) reply { return x.request(x.t, s, discoveredID) }) {
			if r.Status == 200 {
				ok++
			} else {
				wantError(x.t, r, r.Status, "invalid_client", "")
			}
		}
		return ok
	}

	run("new key", func(t *testing.T, x *fixture) {
		decodeTokens(t, x.request(t, x.old, discoveredID))
		x.publish()
		decodeTokens(t, x.request(t, x.new, discoveredID))
		x.host.wantFetches(t, 2)
		decodeTokens(t, x.request(t, x.new, discoveredID))
		x.host.wantFetches(t, 2)
	})
	run("bad signature of a known key", func(t *testing.T, x *fixture) {
		decodeTokens(t, x.request(t, x.old, discoveredID))
		wantError(t, x.request(t, signer{x.new.key.WithID("old")}, discoveredID), 401, "invalid_client", "client assertion signature verification failed")
		x.host.wantFetches(t, 1)
	})
	run("one fetch at the beginning", func(t *testing.T, x *fixture) {
		x.host.set(slow(50*time.Millisecond, x.host.answer))
		if n := together(x, 5, x.old); n != 5 {
			t.Errorf("%d succeed", n)
		}
		x.host.wantFetches(t, 1)
	})
	run("one fetch for a new key", func(t *testing.T, x *fixture) {
		decodeTokens(t, x.request(t, x.old, discoveredID))
		x.publish()
		x.host.set(slow(50*time.Millisecond, x.host.answer))
		if n := together(x, 5, x.new); n != 5 {
			t.Errorf("%d succeed", n)
		}
		x.host.wantFetches(t, 2)
	})
	run("fetch for a new key fails", func(t *testing.T, x *fixture) {
		decodeTokens(t, x.request(t, x.old, discoveredID))
		x.publish()
		x.host.set(slow(50*time.Millisecond, status(500)))
		if n := together(x, 3, x.new); n != 0 {
			t.Errorf("%d succeed", n)
		}
		x.host.wantFetches(t, 2)
	})
	ghost := func(t *testing.T, x *fixture, id string) {
		t.Helper()
		wantError(t, x.request(t, signer{x.old.key.WithID(id)}, discoveredID), 401, "invalid_client", "")
	}
	run("one fetch for unknown keys per minute", func(t *testing.T, x *fixture) {
		decodeTokens(t, x.request(t, x.old, discoveredID))
		ghost(t, x, "ghost")
		x.host.wantFetches(t, 2)
		ghost(t, x, "ghost")
		ghost(t, x, "another")
		x.publish()
		wantError(t, x.request(t, x.new, discoveredID), 401, "invalid_client", "")
		x.host.wantFetches(t, 2)
		time.Sleep(time.Minute)
		decodeTokens(t, x.request(t, x.new, discoveredID))
		x.host.wantFetches(t, 3)
	})
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){"failed": status(500), "malformed": document(map[string]any{"keys": "malformed"})} {
		run("a "+name+" fetch counts as well", func(t *testing.T, x *fixture) {
			decodeTokens(t, x.request(t, x.old, discoveredID))
			x.host.once(answer)
			wantError(t, x.request(t, x.new, discoveredID), 401, "invalid_client", "")
			x.publish()
			wantError(t, x.request(t, x.new, discoveredID), 401, "invalid_client", "")
			x.host.wantFetches(t, 2)
		})
	}
	run("a bad signature does not count", func(t *testing.T, x *fixture) {
		decodeTokens(t, x.request(t, x.old, discoveredID))
		wantError(t, x.request(t, signer{x.new.key.WithID("old")}, discoveredID), 401, "invalid_client", "")
		x.publish()
		decodeTokens(t, x.request(t, x.new, discoveredID))
		x.host.wantFetches(t, 2)
	})
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){"fails": status(500), "is malformed": document(map[string]any{"keys": "malformed"})} {
		run("shared fetch "+name, func(t *testing.T, x *fixture) {
			x.publish()
			x.host.set(slow(50*time.Millisecond, x.host.answer))
			x.host.once(slow(50*time.Millisecond, answer))
			// Only the one that has started the first fetch fails.
			if n := together(x, 3, x.new); n != 2 {
				t.Errorf("%d succeed", n)
			}
			x.host.wantFetches(t, 2)
		})
	}
	run("fetch from before the assertion", func(t *testing.T, x *fixture) {
		decodeTokens(t, x.request(t, x.old, discoveredID))
		x.host.set(slow(100*time.Millisecond, x.host.answer))
		var wg sync.WaitGroup
		wg.Go(func() {
			wantError(t, x.request(t, signer{x.old.key.WithID("ghost")}, discoveredID), 401, "invalid_client", "")
		})
		synctest.Wait() // no time has passed since the fetch began
		x.host.wantFetches(t, 2)
		x.publish()
		// That fetch cannot have the new key, and it is too early for another one.
		wantError(t, x.request(t, x.new, discoveredID), 401, "invalid_client", "")
		wg.Wait()
		x.host.wantFetches(t, 2)
	})
	run("older fetch ends last", func(t *testing.T, x *fixture) {
		decodeTokens(t, x.request(t, x.old, discoveredID))
		release := make(chan struct{})
		current := x.host.answer
		x.host.once(func(r *http.Request) (*http.Response, error) {
			res, err := current(r)
			<-release
			return res, err
		})
		ghost(t, x, "ghost") // gives up after a while
		x.publish()
		time.Sleep(time.Minute)
		decodeTokens(t, x.request(t, x.new, discoveredID))
		close(release)
		synctest.Wait()
		decodeTokens(t, x.request(t, x.new, discoveredID))
		x.host.wantFetches(t, 3)
	})
	run("fetch that never ends", func(t *testing.T, x *fixture) {
		decodeTokens(t, x.request(t, x.old, discoveredID))
		x.publish()
		release := make(chan struct{})
		x.host.once(func(*http.Request) (*http.Response, error) { <-release; return nil, errors.New("late") })
		begin := time.Now()
		wantError(t, x.request(t, x.new, discoveredID), 401, "invalid_client", "")
		if d := time.Since(begin); d > 6*time.Second {
			t.Errorf("answered after %s", d)
		}
		wantError(t, x.request(t, x.new, discoveredID), 401, "invalid_client", "")
		time.Sleep(54 * time.Second)
		decodeTokens(t, x.request(t, x.new, discoveredID))
		x.host.wantFetches(t, 3)
		close(release)
	})
	run("unread body is closed", func(t *testing.T, x *fixture) {
		body := &closing{}
		x.host.set(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 500, Header: http.Header{}, Body: body}, nil
		})
		wantError(t, x.request(t, x.old, discoveredID), 400, "invalid_client", "failed to fetch client JWKS")
		synctest.Wait()
		if !body.closed {
			t.Error("the response is still open")
		}
	})
	run("client gives up", func(t *testing.T, x *fixture) {
		x.host.set(slow(50*time.Millisecond, x.host.answer))
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		a := x.old.assertion(t, discoveredID, x.BaseURL, nil)
		in := oauthprovider.TokenInput{GrantType: oauth.GrantClientCredentials, ClientCredentials: oauthprovider.ClientCredentials{ClientAssertion: &a, ClientAssertionType: ptr(oauth.ClientAssertionType)}}
		if _, err := x.p.API.Token.Call(ctx, in); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error %v", err)
		}
		// Its fetch goes on for others.
		decodeTokens(t, x.request(t, x.old, discoveredID))
		x.host.wantFetches(t, 1)
	})
}

type closing struct{ closed bool }

func (c *closing) Read([]byte) (int, error) { select {} }
func (c *closing) Close() error             { c.closed = true; return nil }

// TestStaleKeys covers how long keys are used while they cannot be fetched.
func TestStaleKeys(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "stale")
	type fixture struct {
		*discovered
		t    *testing.T
		keys func(*http.Request) (*http.Response, error)
	}
	run := func(name string, stale time.Duration, f func(t *testing.T, x *fixture)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				x := &fixture{t: t, discovered: discover(t, func(d *oauthprovider.ClientDiscovery) { d.KeysStaleIfError = stale }), keys: document(set(t, key))}
				x.host.set(x.keys)
				x.stored(t, discoveredID, keysURL(discoveredID), nil)
				decodeTokens(t, x.request(t, key, discoveredID))
				f(t, x)
				time.Sleep(time.Minute) // until the slowest answer
			})
		})
	}
	works := func(x *fixture) { x.t.Helper(); decodeTokens(x.t, x.request(x.t, key, discoveredID)) }
	fails := func(x *fixture) {
		x.t.Helper()
		wantError(x.t, x.request(x.t, key, discoveredID), 400, "invalid_client", "failed to fetch client JWKS")
	}
	unavailable := status(503)

	wrapped := error(syscall.ECONNRESET)
	for range 10 {
		wrapped = fmt.Errorf("fetch failed: %w", wrapped)
	}
	reached := func(r *http.Request) (*http.Response, error) {
		httptrace.ContextClientTrace(r.Context()).ConnectStart("tcp", "192.0.2.1:443")
		<-r.Context().Done()
		return nil, r.Context().Err()
	}
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){
		"500": status(500), "502": status(502), "503": unavailable, "504": status(504),
		"reset connection": failure(syscall.ECONNRESET), "wrapped error": failure(wrapped), "refused connection": failure(syscall.ECONNREFUSED),
		"timeout": reached, "cut body": func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(&failing{io.ErrUnexpectedEOF})}, nil
		},
	} {
		run("used after/"+name, time.Hour, func(t *testing.T, x *fixture) {
			time.Sleep(11 * time.Minute)
			x.host.set(answer)
			works(x)
		})
	}
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){
		"404": status(404), "501": status(501), "505": status(505), "redirect": status(302),
		"refusal of the transport": failure(errors.New("address is not public")), "unknown host": failure(&net.DNSError{IsNotFound: true}),
		"timeout before the connection": func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() },
		"timeout is ignored":            func(*http.Request) (*http.Response, error) { time.Sleep(time.Minute); return nil, errors.New("late") },
		"other media type": func(r *http.Request) (*http.Response, error) {
			res, err := document(set(t, key))(r)
			res.Header.Set("Content-Type", "text/html")
			return res, err
		},
	} {
		run("not used after/"+name, time.Hour, func(t *testing.T, x *fixture) {
			time.Sleep(11 * time.Minute)
			x.host.set(answer)
			fails(x)
		})
	}
	for _, stale := range []time.Duration{0, time.Hour} {
		run(fmt.Sprintf("any failure for ten minutes/%s", stale), stale, func(_ *testing.T, x *fixture) {
			time.Sleep(6 * time.Minute)
			x.host.set(status(404))
			works(x)
		})
	}
	run("too old", time.Hour, func(_ *testing.T, x *fixture) {
		time.Sleep(time.Hour + time.Millisecond)
		x.host.set(unavailable)
		fails(x)
	})
	for name, stale := range map[string]time.Duration{"no": 0, "a negative": -time.Second} {
		run(name+" bound", stale, func(_ *testing.T, x *fixture) {
			time.Sleep(11 * time.Minute)
			x.host.set(unavailable)
			fails(x)
		})
	}
	run("at most a day", 48*time.Hour, func(_ *testing.T, x *fixture) {
		x.host.set(unavailable)
		time.Sleep(24 * time.Hour)
		works(x)
		time.Sleep(time.Minute)
		fails(x)
	})
	run("one fetch per minute", time.Hour, func(t *testing.T, x *fixture) {
		x.host.set(unavailable)
		time.Sleep(11 * time.Minute)
		works(x)
		time.Sleep(59*time.Second + 999*time.Millisecond)
		works(x)
		x.host.wantFetches(t, 2)
		time.Sleep(time.Millisecond)
		works(x)
		x.host.wantFetches(t, 3)
	})
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){
		"404": status(404), "too large": document(map[string]any{"keys": []any{}, "padding": strings.Repeat("x", 64<<10)}), "no key set": document(map[string]any{"keys": "none"}),
	} {
		run("withdrawn/"+name, time.Hour, func(_ *testing.T, x *fixture) {
			time.Sleep(11 * time.Minute)
			x.host.set(unavailable)
			works(x)
			time.Sleep(time.Minute)
			x.host.set(answer)
			fails(x)
			time.Sleep(time.Minute)
			x.host.set(unavailable)
			fails(x)
			// Until they are published again.
			x.host.set(x.keys)
			works(x)
			time.Sleep(11 * time.Minute)
			x.host.set(unavailable)
			works(x)
		})
	}
	for name, answer := range map[string]func(*http.Request) (*http.Response, error){
		"unknown error": failure(errors.New("fetch failed")), "unknown host": failure(&net.DNSError{IsNotFound: true}),
		"broken body": func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(&failing{errors.New("terminated")})}, nil
		},
	} {
		run("not withdrawn/"+name, time.Hour, func(t *testing.T, x *fixture) {
			time.Sleep(11 * time.Minute)
			x.host.set(unavailable)
			works(x)
			time.Sleep(time.Minute)
			x.host.set(answer)
			fails(x)
			x.host.set(failure(oauthprovider.ErrFetchRefused))
			fails(x)
			x.host.set(unavailable)
			works(x)
			x.host.wantFetches(t, 5)
		})
	}
	run("local limit after an outage", time.Hour, func(t *testing.T, x *fixture) {
		time.Sleep(11 * time.Minute)
		x.host.set(unavailable)
		works(x)
		x.host.set(failure(oauthprovider.ErrFetchRefused))
		time.Sleep(5 * time.Minute)
		works(x)
		time.Sleep(time.Second)
		fails(x)
		x.host.wantFetches(t, 4)
	})
	run("local limit alone", time.Hour, func(_ *testing.T, x *fixture) {
		time.Sleep(11 * time.Minute)
		x.host.set(failure(oauthprovider.ErrFetchRefused))
		fails(x)
	})
	run("another request was faster", time.Hour, func(t *testing.T, x *fixture) {
		rotated := newSigner(t, "rotated")
		time.Sleep(61 * time.Minute)
		release := make(chan struct{})
		x.host.once(func(r *http.Request) (*http.Response, error) { <-release; return unavailable(r) })
		first := make(chan reply)
		go func() { first <- x.request(t, rotated, discoveredID) }()
		synctest.Wait()
		time.Sleep(5 * time.Second)
		x.host.set(document(set(t, rotated)))
		decodeTokens(t, x.request(t, rotated, discoveredID))
		close(release)
		decodeTokens(t, <-first)
		x.host.wantFetches(t, 3)
	})
	// A fetch that began earlier ends last. What counts is the later one.
	overtaken := func(t *testing.T, x *fixture, older, newer func(*http.Request) (*http.Response, error)) {
		time.Sleep(6 * time.Minute)
		release := make(chan struct{})
		x.host.once(func(r *http.Request) (*http.Response, error) { <-release; return older(r) })
		first := make(chan reply)
		go func() { first <- x.request(t, key, discoveredID) }()
		synctest.Wait()
		time.Sleep(5 * time.Second)
		x.host.set(newer)
		x.request(t, key, discoveredID)
		x.host.wantFetches(t, 3)
		close(release)
		<-first
		time.Sleep(16 * time.Minute)
		x.host.set(unavailable)
	}
	run("withdrawn while an older fetch succeeds", time.Hour, func(t *testing.T, x *fixture) {
		overtaken(t, x, x.keys, status(404))
		fails(x)
	})
	run("published again while an older fetch fails", time.Hour, func(t *testing.T, x *fixture) {
		overtaken(t, x, status(404), x.keys)
		works(x)
	})
}

type failing struct{ err error }

func (f *failing) Read([]byte) (int, error) { return 0, f.err }

// TestUnusableKeySets has responses that must be neither used nor kept.
func TestUnusableKeySets(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "k")
	private, err := key.key.PrivateJWK()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"keys": []any{private}})
	var privateSet map[string]any
	_ = json.Unmarshal(b, &privateSet)
	good := set(t, key)
	change := func(name string, v any) map[string]any {
		k := maps.Clone(good["keys"].([]any)[0].(map[string]any))
		k[name] = v
		return map[string]any{"keys": []any{k}}
	}
	for name, answer := range map[string]any{
		"bare list": good["keys"], "symmetric": map[string]any{"keys": []any{map[string]any{"kty": "oct", "k": "c2VjcmV0", "kid": "k"}}}, "private": privateSet,
		"malformed": change("x", nil), "unsupported algorithm": change("alg", "HS256"), "other algorithm": change("alg", "RS256"), "other curve": change("alg", "ES384"),
		"Ed448": map[string]any{"keys": []any{map[string]any{"kty": "OKP", "crv": "Ed448", "x": "x", "kid": "k", "alg": "EdDSA"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := discover(t, nil)
			x.stored(t, discoveredID, keysURL(discoveredID), nil)
			x.host.set(document(answer))
			wantError(t, x.request(t, key, discoveredID), 400, "invalid_client", "failed to fetch client JWKS")
			x.host.wantFetches(t, 1)
			x.host.set(document(good))
			decodeTokens(t, x.request(t, key, discoveredID))
			x.host.wantFetches(t, 2)
		})
	}
}

// TestKeyCacheBound fills the cache of 500 key sets.
func TestKeyCacheBound(t *testing.T) {
	t.Parallel()
	key, rotated := newSigner(t, "k"), newSigner(t, "rotated")
	id := func(i int) string { return fmt.Sprintf("https://client-%d.example.com/client.json", i) }
	begin := func(t *testing.T, n int) *discovered {
		x := discover(t, nil)
		x.host.set(document(set(t, key)))
		for i := range n {
			x.stored(t, id(i), keysURL(id(i)), nil)
		}
		return x
	}
	all := func(t *testing.T, x *discovered, from, to int) {
		for i := from; i < to; i++ {
			decodeTokens(t, x.request(t, key, id(i)))
		}
	}
	fetches := func(x *discovered, i int) int {
		x.host.mu.Lock()
		defer x.host.mu.Unlock()
		return x.host.fetched[keysURL(id(i))]
	}

	t.Run("evicts the least recently used", func(t *testing.T) {
		t.Parallel()
		x := begin(t, 501)
		all(t, x, 0, 500)
		all(t, x, 0, 1)
		all(t, x, 500, 501)
		all(t, x, 0, 2)
		if a, b := fetches(x, 0), fetches(x, 1); a != 1 || b != 2 {
			t.Errorf("fetched %d and %d times", a, b)
		}
	})
	t.Run("a new set counts as used", func(t *testing.T) {
		t.Parallel()
		x := begin(t, 1000)
		all(t, x, 0, 500)
		release, started := make(chan struct{}), make(chan struct{})
		x.host.once(func(r *http.Request) (*http.Response, error) {
			close(started)
			<-release
			return document(set(t, key, rotated))(r)
		})
		done := make(chan reply)
		go func() { done <- x.request(t, rotated, id(0)) }()
		<-started
		all(t, x, 500, 510)
		close(release)
		decodeTokens(t, <-done)
		all(t, x, 510, 1000)
		decodeTokens(t, x.request(t, rotated, id(0)))
		if n := fetches(x, 0); n != 2 {
			t.Errorf("fetched %d times", n)
		}
	})
	t.Run("failures evict nothing", func(t *testing.T) {
		t.Parallel()
		x := begin(t, 520)
		all(t, x, 0, 500)
		x.host.set(func(r *http.Request) (*http.Response, error) {
			time.Sleep(10 * time.Millisecond)
			return status(503)(r)
		})
		for _, r := range parallel(20, func(i int) reply { return x.request(t, key, id(500+i)) }) {
			wantError(t, r, 400, "invalid_client", "failed to fetch client JWKS")
		}
		decodeTokens(t, x.request(t, key, id(0)))
		if n := fetches(x, 0); n != 1 {
			t.Errorf("fetched %d times", n)
		}
	})
}

// TestKeysPerServer checks that two servers in one process do not share keys.
func TestKeysPerServer(t *testing.T) {
	t.Parallel()
	for range 2 {
		key := newSigner(t, "k")
		x := discover(t, nil)
		x.host.set(document(set(t, key)))
		x.stored(t, discoveredID, keysURL(discoveredID), nil)
		decodeTokens(t, x.request(t, key, discoveredID))
		x.host.wantFetches(t, 1)
	}
}
