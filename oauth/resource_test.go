package oauth_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const testKeysURL = "https://issuer.example/jwks"

func newVerifier(t *testing.T, change func(*oauth.AccessTokenConfig)) *oauth.AccessTokenVerifier {
	t.Helper()
	cfg := oauth.AccessTokenConfig{
		Expect: jose.Expect{Issuers: []string{testIssuer}, Audiences: []string{testAudience}},
		Logger: slog.New(slog.DiscardHandler),
	}
	if change != nil {
		change(&cfg)
	}
	if cfg.Keys == nil && cfg.Introspection == nil && cfg.Introspect == nil {
		cfg.Keys = publicSet(t, rsaKey())
	}
	v, err := oauth.NewAccessTokenVerifier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wantUnauthorized(t *testing.T, err error, description string) {
	t.Helper()
	e, ok := errors.AsType[*oauth.TokenError](err)
	if !ok || e.Status != http.StatusUnauthorized || e.Code != oauth.CodeInvalidToken || e.Description != description {
		t.Errorf("error = %#v, want invalid_token %q", err, description)
	}
}

// wantOutage checks that an error does not blame the token.
func wantOutage(t *testing.T, err error) {
	t.Helper()
	if _, rejected := errors.AsType[*oauth.TokenError](err); rejected || err == nil {
		t.Errorf("error = %v, want an outage", err)
	}
}

func TestNewAccessTokenVerifier(t *testing.T) {
	t.Parallel()
	valid := oauth.AccessTokenConfig{
		Keys:   publicSet(t, rsaKey()),
		Expect: jose.Expect{Issuers: []string{testIssuer}, Audiences: []string{testAudience}},
	}
	for name, tt := range map[string]struct {
		change func(*oauth.AccessTokenConfig)
		want   string
	}{
		"no keys": {func(c *oauth.AccessTokenConfig) { c.Keys = nil }, "needs Keys, Introspection or Introspect"},
		"two ways": {func(c *oauth.AccessTokenConfig) {
			c.Introspect = func(context.Context, string) (map[string]any, error) { return nil, nil }
		}, "uses neither Keys nor Introspection"},
		"no issuer":          {func(c *oauth.AccessTokenConfig) { c.Expect.Issuers = nil }, "needs an issuer"},
		"no audience":        {func(c *oauth.AccessTokenConfig) { c.Expect.Audiences = []string{""} }, "needs an audience"},
		"scope with a space": {func(c *oauth.AccessTokenConfig) { c.Scopes = []string{"files:read invalid"} }, "invalid required scope"},
		"scope with a header": {func(c *oauth.AccessTokenConfig) { c.Scopes = []string{"files:read\r\nX-Test: injected"} },
			"invalid required scope"},
		"challenge scope": {func(c *oauth.AccessTokenConfig) { c.ChallengeScopes = []string{`a"b`} }, "invalid required scope"},
	} {
		cfg := valid
		tt.change(&cfg)
		_, err := oauth.NewAccessTokenVerifier(cfg)
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
		wantError(t, err, tt.want)
	}
}

func TestInsufficientScope(t *testing.T) {
	t.Parallel()
	e, ok := errors.AsType[*oauth.TokenError](oauth.InsufficientScope("", "files:write", "files:delete", "files:write"))
	if !ok || e.Status != http.StatusForbidden || e.Code != oauth.CodeInsufficientScope ||
		!slices.Equal(e.Scopes, []string{"files:write", "files:delete"}) {
		t.Errorf("error = %#v", e)
	}
	e, _ = errors.AsType[*oauth.TokenError](oauth.InsufficientScope("", "files:write"))
	if want := "access token is missing required scope: files:write"; e.Description != want {
		t.Errorf("description = %q, want %q", e.Description, want)
	}
	const allowed = " !#[]~"
	if e, ok := errors.AsType[*oauth.TokenError](oauth.InsufficientScope(allowed, "a")); !ok || e.Description != allowed {
		t.Errorf("error = %#v", e)
	}
	for _, description := range []string{`bad "quote"`, `bad\slash`, "bad\r\ncontrol", "café"} {
		if _, ok := errors.AsType[*oauth.TokenError](oauth.InsufficientScope(description, "a")); ok {
			t.Errorf("description %q was accepted", description)
		}
	}
	for _, scopes := range [][]string{nil, {""}, {`a"`}, {"a b"}} {
		if _, ok := errors.AsType[*oauth.TokenError](oauth.InsufficientScope("", scopes...)); ok {
			t.Errorf("scopes %q were accepted", scopes)
		}
	}
}

func TestAccessTokenScopes(t *testing.T) {
	t.Parallel()
	prefix := func(required string, granted []string) bool {
		return len(granted) == 2 && slices.ContainsFunc(granted, func(s string) bool { return strings.HasPrefix(s, required+":") })
	}
	for name, tt := range map[string]struct {
		claim     any // the scope claim; nil omits it
		required  []string
		satisfied func(string, []string) bool
		missing   []string
		invalid   bool
	}{
		"granted":                    {claim: "a b", required: []string{"b", "a"}},
		"every missing scope":        {claim: "files:read", required: []string{"files:read", "files:write", "files:delete"}, missing: []string{"files:write", "files:delete"}},
		"absent claim":               {required: []string{"files:read"}, missing: []string{"files:read"}},
		"absent claim, none needed":  {},
		"exact membership":           {claim: "files:read", required: []string{"files"}, missing: []string{"files"}},
		"custom rule sees distinct":  {claim: "files:read files:read files:write", required: []string{"files"}, satisfied: prefix},
		"array claim":                {claim: []string{}, invalid: true},
		"object claim":               {claim: map[string]any{"read": true}, invalid: true},
		"number claim":               {claim: 42, invalid: true},
		"empty claim":                {claim: "", invalid: true},
		"claim with double space":    {claim: "a  b", invalid: true},
		"claim with a quoted string": {claim: `a "b"`, invalid: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newVerifier(t, func(c *oauth.AccessTokenConfig) { c.Scopes, c.ScopeSatisfied = tt.required, tt.satisfied })
			token, err := v.VerifyBearer(t.Context(), sign(t, rsaKey(), map[string]any{"scope": tt.claim}))
			switch {
			case tt.invalid:
				wantUnauthorized(t, err, "access token scope claim is invalid")
			case tt.missing != nil:
				e, ok := errors.AsType[*oauth.TokenError](err)
				if !ok || e.Status != http.StatusForbidden || e.Code != oauth.CodeInsufficientScope || !slices.Equal(e.Scopes, tt.missing) {
					t.Errorf("error = %#v, want missing scopes %q", err, tt.missing)
				}
			case err != nil:
				t.Error(err)
			case token.Subject != "user-1":
				t.Errorf("token = %+v", token)
			}
		})
	}
	t.Run("null claim", func(t *testing.T) {
		now := time.Now().Unix()
		token, err := jose.Sign(rsaKey(), jose.Header{}, map[string]any{
			"iss": testIssuer, "aud": testAudience, "sub": "u", "exp": now + 60, "scope": nil,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = newVerifier(t, nil).VerifyBearer(t.Context(), token)
		wantUnauthorized(t, err, "access token scope claim is invalid")
	})
}

func TestAccessToken(t *testing.T) {
	t.Parallel()
	expired := func() map[string]any { return map[string]any{"exp": time.Now().Add(-time.Minute).Unix()} }
	for name, tt := range map[string]struct {
		key    *jose.Key
		claims map[string]any
		want   string
	}{
		"valid":              {},
		"no kid":             {key: rsaKey().WithID("")},
		"other audience":     {claims: static("aud", "https://api.example/other")(), want: "invalid access token"},
		"other issuer":       {claims: static("iss", "https://evil.example")(), want: "invalid access token"},
		"forged signature":   {key: otherRSAKey().WithID("rsa-1"), want: "invalid access token"},
		"no matching key":    {key: otherRSAKey(), want: "invalid access token"},
		"expired":            {claims: expired(), want: "token expired"},
		"DPoP-bound":         {claims: static("cnf", map[string]any{"jkt": "x"})(), want: "DPoP-bound access token requires verification of the whole request"},
		"other confirmation": {claims: static("cnf", map[string]any{"x5t#S256": "x"})()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key := tt.key
			if key == nil {
				key = rsaKey()
			}
			token, err := newVerifier(t, nil).VerifyBearer(t.Context(), sign(t, key, tt.claims))
			if tt.want != "" {
				wantUnauthorized(t, err, tt.want)
			} else if err != nil || token.Subject != "user-1" {
				t.Errorf("token = %+v, error = %v", token, err)
			}
		})
	}
	t.Run("client id and expiry", func(t *testing.T) {
		exp := time.Now().Add(time.Minute).Truncate(time.Second)
		token, err := newVerifier(t, nil).VerifyBearer(t.Context(),
			sign(t, rsaKey(), map[string]any{"azp": "client-1", "scope": "a b", "exp": exp.Unix()}))
		if err != nil {
			t.Fatal(err)
		}
		if token.ClientID != "client-1" || token.Claims["client_id"] != "client-1" ||
			!token.ExpiresAt.Equal(exp) || !slices.Equal(token.Scopes, []string{"a", "b"}) {
			t.Errorf("token = %+v", token)
		}
	})
	t.Run("opaque token without introspection", func(t *testing.T) {
		_, err := newVerifier(t, nil).VerifyBearer(t.Context(), "opaque")
		wantUnauthorized(t, err, "no token payload")
	})
	t.Run("same kid at another issuer", func(t *testing.T) {
		// Each verifier trusts only its own key set, whatever others have
		// cached under the same kid.
		verifier := func(issuer string, key *jose.Key) *oauth.AccessTokenVerifier {
			s := respond(http.StatusOK, publicSet(t, key.WithID("shared")))
			return newVerifier(t, func(c *oauth.AccessTokenConfig) {
				c.Keys = jose.NewRemoteKeySet(issuer+"/jwks", jose.RemoteOptions{Client: s.client()})
				c.Expect.Issuers = []string{issuer}
			})
		}
		a, b := verifier("https://a.example", rsaKey()), verifier("https://b.example", otherRSAKey())
		if _, err := b.VerifyBearer(t.Context(), sign(t, otherRSAKey().WithID("shared"), static("iss", "https://b.example")())); err != nil {
			t.Fatal(err)
		}
		_, err := a.VerifyBearer(t.Context(), sign(t, otherRSAKey().WithID("shared"), static("iss", "https://a.example")()))
		wantUnauthorized(t, err, "invalid access token")
	})
}

func TestVerifyRequest(t *testing.T) {
	t.Parallel()
	jkt := map[string]any{"cnf": map[string]any{"jkt": thumbprint(t, ecKey())}}
	bound, free := sign(t, rsaKey(), jkt), sign(t, rsaKey(), nil)
	for name, tt := range map[string]struct {
		authorization, proof string
		code, description    string
		ok                   bool
	}{
		"bearer":              {authorization: "Bearer " + free, ok: true},
		"lower case scheme":   {authorization: "bearer   " + free, ok: true},
		"no credentials":      {description: "missing authorization header"},
		"no scheme":           {authorization: free, description: "authorization scheme must be Bearer or DPoP"},
		"other scheme":        {authorization: "Basic abc", description: "authorization scheme must be Bearer or DPoP"},
		"bound token":         {authorization: "DPoP " + bound, proof: newProof(t, ecKey(), bound), ok: true},
		"bound without proof": {authorization: "DPoP " + bound, code: oauth.CodeInvalidDPoPProof, description: "DPoP proof header is required"},
		"bound as bearer":     {authorization: "Bearer " + bound, code: oauth.CodeInvalidToken, description: "DPoP-bound access token requires the DPoP authorization scheme"},
		"free with DPoP":      {authorization: "DPoP " + free, code: oauth.CodeInvalidToken, description: "DPoP authorization requires a DPoP-bound access token"},
		"proof of other token": {authorization: "DPoP " + bound, proof: newProof(t, ecKey(), free), code: oauth.CodeInvalidDPoPProof,
			description: "DPoP proof ath does not match the access token"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v := newVerifier(t, nil)
			r := oauth.ResourceRequest{Authorization: tt.authorization, Proof: tt.proof, Method: "GET", URL: resourceURL}
			_, err := v.VerifyRequest(t.Context(), r)
			if tt.ok {
				if err != nil {
					t.Fatal(err)
				}
				if tt.proof != "" {
					_, err := v.VerifyRequest(t.Context(), r)
					wantCode(t, err, oauth.CodeInvalidDPoPProof, "jti has already been used")
				}
				return
			}
			e, ok := errors.AsType[*oauth.TokenError](err)
			if !ok || e.Status != http.StatusUnauthorized || e.Code != tt.code || e.Description != tt.description {
				t.Errorf("error = %#v, want %q %q", err, tt.code, tt.description)
			}
		})
	}
}

func TestIntrospection(t *testing.T) {
	t.Parallel()
	const introspectURL = "https://issuer.example/oauth2/introspect"
	active := func(changes map[string]any) map[string]any {
		body := map[string]any{"active": true, "iss": testIssuer, "sub": "user-1"}
		for name, value := range changes {
			body[name] = value
		}
		return body
	}
	type options struct {
		body         any
		status       int
		allowMissing bool
		keys         jose.KeySource
	}
	setup := func(t *testing.T, o options) (*oauth.AccessTokenVerifier, *server) {
		if o.status == 0 {
			o.status = http.StatusOK
		}
		s := respond(o.status, o.body)
		return newVerifier(t, func(c *oauth.AccessTokenConfig) {
			c.Keys = o.keys
			c.Expect.Type = "at+jwt"
			c.Introspection = &oauth.Introspection{
				URL: introspectURL, ClientID: "rs-client", ClientSecret: "rs-secret",
				AllowMissingAudience: o.allowMissing, HTTPClient: s.client(),
			}
		}), s
	}
	for name, tt := range map[string]struct {
		body         map[string]any
		allowMissing bool
		want         string
	}{
		"inactive":                     {body: map[string]any{"active": false}, want: "token inactive"},
		"matching audience":            {body: active(map[string]any{"aud": testAudience, "scope": "read"})},
		"no audience":                  {body: active(nil), want: "invalid access token"},
		"other audience":               {body: active(map[string]any{"aud": "https://api.example/other"}), want: "invalid access token"},
		"expired":                      {body: active(map[string]any{"aud": testAudience, "exp": time.Now().Add(-time.Minute).Unix()}), want: "token expired"},
		"other issuer":                 {body: active(map[string]any{"aud": testAudience, "iss": "https://evil.example"}), want: "invalid access token"},
		"missing audience allowed":     {body: active(nil), allowMissing: true},
		"other audience never allowed": {body: active(map[string]any{"aud": "https://api.example/other"}), allowMissing: true, want: "invalid access token"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			v, s := setup(t, options{body: tt.body, allowMissing: tt.allowMissing})
			token, err := v.VerifyBearer(t.Context(), "opaque-token")
			if tt.want != "" {
				wantUnauthorized(t, err, tt.want)
			} else if err != nil || token.Subject != "user-1" {
				t.Errorf("token = %+v, error = %v", token, err)
			}
			r, form := s.last(t)
			want := url.Values{
				"client_id": {"rs-client"}, "client_secret": {"rs-secret"},
				"token": {"opaque-token"}, "token_type_hint": {"access_token"},
			}
			if r.URL.String() != introspectURL || !reflect.DeepEqual(form, want) {
				t.Errorf("request = %s %v", r.URL, form)
			}
		})
	}
	t.Run("outage", func(t *testing.T) {
		v, _ := setup(t, options{body: "oops", status: http.StatusBadGateway})
		_, err := v.VerifyBearer(t.Context(), "opaque-token")
		wantOutage(t, err)
	})

	answer := active(map[string]any{"aud": testAudience, "client_id": "client-1", "scope": "read"})
	jwt := func(t *testing.T, typ string) string {
		return signHeader(t, rsaKey(), jose.Header{Type: typ}, map[string]any{"azp": "client-1", "scope": "read"})
	}
	bearer := func(token string) oauth.ResourceRequest {
		return oauth.ResourceRequest{Authorization: "Bearer " + token, Method: "GET", URL: testAudience}
	}
	for name, tt := range map[string]struct {
		keys     jose.KeySource
		token    string
		requests int
		want     string
	}{
		"opaque token with a type rule":   {keys: publicSet(t, rsaKey()), token: "opaque", requests: 1},
		"JWT is checked twice":            {keys: publicSet(t, rsaKey()), token: jwt(t, "at+jwt"), requests: 1},
		"JWT is only introspected":        {token: jwt(t, "at+jwt"), requests: 1},
		"JWT of another type is rejected": {keys: publicSet(t, rsaKey()), token: jwt(t, "JWT"), want: "invalid access token"},
	} {
		t.Run(name, func(t *testing.T) {
			v, s := setup(t, options{body: answer, keys: tt.keys})
			token, err := v.VerifyRequest(t.Context(), bearer(tt.token))
			if tt.want != "" {
				wantUnauthorized(t, err, tt.want)
			} else if err != nil || token.Subject != "user-1" || token.ClientID != "client-1" {
				t.Errorf("token = %+v, error = %v", token, err)
			}
			if s.count() != tt.requests {
				t.Errorf("%d introspection requests, want %d", s.count(), tt.requests)
			}
		})
	}
	t.Run("in this process", func(t *testing.T) {
		v := newVerifier(t, func(c *oauth.AccessTokenConfig) {
			c.Expect.Type = "at+jwt" // of a JWT, which the answer is not
			c.Introspect = func(_ context.Context, token string) (map[string]any, error) {
				switch token {
				case "good":
					return answer, nil
				case "for another API":
					return active(map[string]any{"aud": "https://api.example/other"}), nil
				case "broken":
					return nil, errRefused
				}
				return map[string]any{"active": false}, nil
			}
		})
		token, err := v.VerifyRequest(t.Context(), bearer("good"))
		if err != nil || token.Subject != "user-1" || token.ClientID != "client-1" {
			t.Errorf("token = %+v, error = %v", token, err)
		}
		_, err = v.VerifyRequest(t.Context(), bearer("for another API"))
		wantUnauthorized(t, err, "invalid access token")
		_, err = v.VerifyRequest(t.Context(), bearer("unknown"))
		wantUnauthorized(t, err, "token inactive")
		_, err = v.VerifyRequest(t.Context(), bearer("broken"))
		wantOutage(t, err)
	})
	t.Run("DPoP-bound token", func(t *testing.T) {
		v, _ := setup(t, options{body: active(map[string]any{
			"aud": testAudience, "cnf": map[string]any{"jkt": thumbprint(t, ecKey())}})})
		_, err := v.VerifyBearer(t.Context(), accessToken)
		wantUnauthorized(t, err, "DPoP-bound access token requires verification of the whole request")
		r := oauth.ResourceRequest{
			Authorization: "DPoP " + accessToken, Proof: newProof(t, ecKey(), accessToken), Method: "GET", URL: resourceURL,
		}
		if _, err := v.VerifyRequest(t.Context(), r); err != nil {
			t.Error(err)
		}
	})
	t.Run("not asked while keys are unavailable", func(t *testing.T) {
		v, s := setup(t, options{body: answer, keys: jose.NewKeySetFunc(func(context.Context) (*jose.KeySet, error) {
			return nil, errRefused
		}, jose.RemoteOptions{})})
		_, err := v.VerifyRequest(t.Context(), bearer(jwt(t, "at+jwt")))
		wantOutage(t, err)
		if s.count() != 0 {
			t.Error("the token was introspected")
		}
	})
}

// keySource is an authorization server whose keys can rotate and which can fail.
type keySource struct {
	mu    sync.Mutex
	keys  *jose.KeySet
	err   error
	delay time.Duration
	calls int
}

func (s *keySource) load(ctx context.Context) (*jose.KeySet, error) {
	s.mu.Lock()
	s.calls++
	keys, err, delay := s.keys, s.err, s.delay
	s.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return keys, err
}

func (s *keySource) set(keys *jose.KeySet, err error, delay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys, s.err, s.delay = keys, err, delay
}

func (s *keySource) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// TestKeyRotation checks the behavior of access token verification while the
// authorization server rotates keys or is down.
func TestKeyRotation(t *testing.T) {
	t.Parallel()
	const ttl, cooldown = 5 * time.Minute, 30 * time.Second
	resource := jose.RemoteOptions{MaxAge: ttl, StaleIfError: ttl}

	type env struct {
		*testing.T
		source *keySource
		v      *oauth.AccessTokenVerifier
	}
	verify := func(e env, key *jose.Key) error {
		_, err := e.v.VerifyBearer(e.Context(), sign(e.T, key, nil))
		return err
	}
	// Every case runs with a function and with an HTTP source, in a bubble
	// whose clock moves only while the test sleeps.
	run := func(name string, fn func(e env)) {
		for _, kind := range []string{"url", "function"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					source := &keySource{keys: publicSet(t, ecKey())}
					keys := jose.NewKeySetFunc(source.load, resource)
					if kind == "url" {
						s := &server{answer: func(r *http.Request) (int, any, error) {
							keys, err := source.load(r.Context())
							return http.StatusOK, keys, err
						}}
						options := resource
						options.Client = s.client()
						keys = jose.NewRemoteKeySet(testKeysURL, options)
					}
					e := env{t, source, newVerifier(t, func(c *oauth.AccessTokenConfig) { c.Keys = keys })}
					if err := verify(e, ecKey()); err != nil {
						t.Fatal(err)
					}
					fn(e)
				})
			})
		}
	}
	wantFetches := func(e env, n int) {
		e.Helper()
		if got := e.source.count(); got != n {
			e.Errorf("keys were fetched %d times, want %d", got, n)
		}
	}
	noKID := func(key *jose.Key) *jose.Key { return key.WithID("") }
	invalid := func(e env, err error) { e.Helper(); wantUnauthorized(e.T, err, "invalid access token") }

	run("cached", func(e env) {
		time.Sleep(ttl - time.Second)
		if err := verify(e, ecKey()); err != nil {
			e.Error(err)
		}
		wantFetches(e, 1)
	})
	run("same kid after the cache expires", func(e env) {
		e.source.set(publicSet(e.T, otherECKey().WithID("ec-1")), nil, 0)
		time.Sleep(ttl + time.Second)
		invalid(e, verify(e, ecKey()))
	})
	run("made-up kids", func(e env) {
		for _, kid := range []string{"a", "b", "c", "d"} {
			invalid(e, verify(e, otherECKey().WithID(kid)))
		}
		wantFetches(e, 2)
	})
	run("new kid", func(e env) {
		e.source.set(publicSet(e.T, otherECKey()), nil, 0)
		if err := verify(e, otherECKey()); err != nil {
			e.Error(err)
		}
		wantFetches(e, 2)
	})
	run("new kid after the cooldown", func(e env) {
		invalid(e, verify(e, otherECKey().WithID("made-up")))
		e.source.set(publicSet(e.T, otherECKey()), nil, 0)
		invalid(e, verify(e, otherECKey()))
		time.Sleep(cooldown)
		if err := verify(e, otherECKey()); err != nil {
			e.Error(err)
		}
		wantFetches(e, 3)
	})
	run("concurrent tokens of a new key", func(e env) {
		e.source.set(publicSet(e.T, otherECKey()), nil, time.Second)
		var wg sync.WaitGroup
		for range 5 {
			wg.Go(func() {
				if err := verify(e, otherECKey()); err != nil {
					e.Error(err)
				}
			})
			wg.Go(func() {
				if err := verify(e, noKID(otherECKey())); err != nil {
					e.Error(err)
				}
			})
		}
		wg.Wait()
		wantFetches(e, 2)
	})
	run("no kid", func(e env) {
		e.source.set(publicSet(e.T, otherECKey()), nil, 0)
		if err := verify(e, noKID(otherECKey())); err != nil {
			e.Error(err)
		}
		wantFetches(e, 2)
	})
	run("invalid tokens without kid", func(e env) {
		invalid(e, verify(e, noKID(otherECKey())))
		invalid(e, verify(e, noKID(otherECKey())))
		wantFetches(e, 2)
	})
	run("outage", func(e env) {
		e.source.set(nil, errRefused, 0)
		time.Sleep(ttl + time.Millisecond)
		for range 2 { // the second one is within the cooldown
			if err := verify(e, ecKey()); err != nil {
				e.Error(err)
			}
		}
		wantFetches(e, 2)
	})
	run("outage by timeout", func(e env) {
		e.source.set(nil, nil, time.Hour)
		time.Sleep(ttl + time.Millisecond)
		start := time.Now()
		if err := verify(e, ecKey()); err != nil {
			e.Error(err)
		}
		if waited := time.Since(start); waited != 5*time.Second {
			e.Errorf("waited %v", waited)
		}
	})
	run("long outage", func(e env) {
		e.source.set(nil, errRefused, 0)
		time.Sleep(2*ttl - time.Second)
		if err := verify(e, ecKey()); err != nil {
			e.Error(err)
		}
		time.Sleep(2 * time.Second)
		wantOutage(e.T, verify(e, ecKey()))
	})
	run("unknown kid during an outage", func(e env) {
		e.source.set(nil, errRefused, 0)
		time.Sleep(ttl + time.Millisecond)
		wantOutage(e.T, verify(e, otherECKey()))
		time.Sleep(5 * time.Second)
		wantOutage(e.T, verify(e, otherECKey().WithID("another")))
		wantFetches(e, 2)
	})
	run("invalid token without kid during an outage", func(e env) {
		e.source.set(nil, errRefused, 0)
		time.Sleep(ttl + time.Millisecond)
		invalid(e, verify(e, noKID(otherECKey())))
	})
	run("failed fetch for a token without kid", func(e env) {
		// The fresh set may be outdated, so nothing is known about the token.
		e.source.set(nil, errRefused, 0)
		wantOutage(e.T, verify(e, noKID(otherECKey())))
	})
	run("no kid and no fitting key", func(e env) {
		// The first token starts a fetch while the set is fresh and learns that
		// the keys are unavailable. The second one arrives after the set has
		// expired, joins that fetch and is judged by the expired set.
		time.Sleep(ttl - time.Second)
		e.source.set(nil, errRefused, 3*time.Second)
		var wg sync.WaitGroup
		wg.Go(func() { wantOutage(e.T, verify(e, noKID(rsaKey()))) })
		time.Sleep(2 * time.Second)
		wg.Go(func() { invalid(e, verify(e, noKID(rsaKey()))) })
		wg.Wait()
		wantFetches(e, 2)
	})
	run("set becomes too old during a slow fetch", func(e env) {
		e.source.set(nil, nil, time.Hour)
		time.Sleep(2*ttl - 2*time.Second)
		wantOutage(e.T, verify(e, ecKey()))
	})
	run("joins a fetch for an unknown kid", func(e env) {
		time.Sleep(ttl - time.Second)
		e.source.set(publicSet(e.T, ecKey(), otherECKey()), nil, 3*time.Second)
		var wg sync.WaitGroup
		for range 2 { // one before and one after the set expires
			wg.Go(func() {
				if err := verify(e, otherECKey()); err != nil {
					e.Error(err)
				}
			})
			time.Sleep(2 * time.Second)
		}
		wg.Wait()
		wantFetches(e, 2)
	})
	t.Run("recovers from a malformed document", func(t *testing.T) {
		for name, malformed := range map[string]string{"object": `{"keys":{}}`, "no JWKs": `{"keys":[null,42]}`} {
			s := respond(http.StatusOK, malformed)
			v := newVerifier(t, func(c *oauth.AccessTokenConfig) {
				c.Keys = jose.NewRemoteKeySet(testKeysURL, jose.RemoteOptions{Client: s.client()})
			})
			_, err := v.VerifyBearer(t.Context(), sign(t, rsaKey(), nil))
			wantOutage(t, err)
			if !errors.Is(err, jose.ErrKeySet) {
				t.Errorf("%s: error = %v", name, err)
			}
			s.set(respond(http.StatusOK, publicSet(t, rsaKey())).answer)
			if _, err := v.VerifyBearer(t.Context(), sign(t, rsaKey(), nil)); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
	t.Run("fetch that never settles", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source := &keySource{delay: time.Hour}
			v := newVerifier(t, func(c *oauth.AccessTokenConfig) { c.Keys = jose.NewKeySetFunc(source.load, resource) })
			_, err := v.VerifyBearer(t.Context(), sign(t, ecKey(), nil))
			wantOutage(t, err)
			source.set(publicSet(t, ecKey()), nil, 0)
			if _, err := v.VerifyBearer(t.Context(), sign(t, ecKey(), nil)); err != nil {
				t.Error(err)
			}
			if source.count() != 2 {
				t.Errorf("keys were fetched %d times", source.count())
			}
		})
	})
	t.Run("without StaleIfError", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			source := &keySource{keys: publicSet(t, ecKey())}
			keys := jose.NewKeySetFunc(source.load, jose.RemoteOptions{MaxAge: ttl})
			if set, err := keys.KeySet(t.Context()); err != nil || !reflect.DeepEqual(set, source.keys) {
				t.Fatalf("set = %v, error = %v", set, err)
			}
			source.set(nil, errRefused, 0)
			time.Sleep(ttl + time.Millisecond)
			for range 2 {
				if _, err := keys.KeySet(t.Context()); !errors.Is(err, jose.ErrKeySet) || !errors.Is(err, errRefused) {
					t.Errorf("error = %v", err)
				}
			}
			if _, err := jose.Verify[map[string]any](t.Context(), sign(t, ecKey(), nil), keys, jose.Expect{}); !errors.Is(err, jose.ErrKeySet) {
				t.Errorf("error = %v", err)
			}
		})
	})
	t.Run("uncached key source", func(t *testing.T) {
		calls := 0
		var failure error
		set := publicSet(t, ecKey())
		v := newVerifier(t, func(c *oauth.AccessTokenConfig) {
			c.Keys = jose.KeySourceFunc(func(ctx context.Context, h jose.Header) (*jose.Key, error) {
				calls++
				if failure != nil {
					return nil, failure
				}
				return set.VerificationKey(ctx, h)
			})
		})
		for range 2 {
			if _, err := v.VerifyBearer(t.Context(), sign(t, ecKey(), nil)); err != nil {
				t.Fatal(err)
			}
		}
		if calls != 2 {
			t.Errorf("the source was asked %d times", calls)
		}
		failure = errRefused
		_, err := v.VerifyBearer(t.Context(), sign(t, ecKey(), nil))
		wantOutage(t, err)
		if !errors.Is(err, errRefused) {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("two sources", func(t *testing.T) {
		a, b := &keySource{keys: publicSet(t, ecKey())}, &keySource{keys: publicSet(t, otherECKey())}
		va := newVerifier(t, func(c *oauth.AccessTokenConfig) { c.Keys = jose.NewKeySetFunc(a.load, resource) })
		vb := newVerifier(t, func(c *oauth.AccessTokenConfig) { c.Keys = jose.NewKeySetFunc(b.load, resource) })
		for range 2 {
			if _, err := va.VerifyBearer(t.Context(), sign(t, ecKey(), nil)); err != nil {
				t.Error(err)
			}
			if _, err := vb.VerifyBearer(t.Context(), sign(t, otherECKey(), nil)); err != nil {
				t.Error(err)
			}
		}
		if a.count() != 1 || b.count() != 1 {
			t.Errorf("sources were asked %d and %d times", a.count(), b.count())
		}
	})
}

func TestMiddleware(t *testing.T) {
	t.Parallel()
	protect := func(t *testing.T, change func(*oauth.AccessTokenConfig), next http.Handler) *httptest.Server {
		v := newVerifier(t, func(c *oauth.AccessTokenConfig) {
			c.ResourceMetadata = []string{"https://api.example/.well-known/oauth-protected-resource"}
			if change != nil {
				change(c)
			}
		})
		if next == nil {
			next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/admin" {
					v.WriteError(w, r, oauth.InsufficientScope("", "admin"))
					return
				}
				token, ok := oauth.AccessTokenFrom(r.Context())
				if !ok {
					t.Error("no token in the context")
				}
				_, _ = io.WriteString(w, "hello "+token.Subject)
			})
		}
		srv := httptest.NewServer(v.RequireToken(next))
		t.Cleanup(srv.Close)
		return srv
	}
	send := func(t *testing.T, srv *httptest.Server, path, authorization string, proofs ...string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		req.Header["Dpop"] = proofs
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res, string(body)
	}
	const metadata = `resource_metadata="https://api.example/.well-known/oauth-protected-resource"`
	const algs = `algs="EdDSA ES256 ES512 PS256 RS256"`
	const missing = "Bearer " + metadata + `, scope="read write", DPoP ` + metadata + `, scope="read write", ` + algs

	srv := protect(t, func(c *oauth.AccessTokenConfig) { c.ChallengeScopes = []string{"read", "write"} }, nil)
	bound := sign(t, rsaKey(), static("cnf", map[string]any{"jkt": thumbprint(t, ecKey())})())
	proof := func(url, nonce string) string {
		proof, err := oauth.NewDPoPProof(ecKey(), oauth.DPoPProofRequest{Method: "GET", URL: url, AccessToken: bound, Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	for name, tt := range map[string]struct {
		path, authorization string
		proofs              []string
		status              int
		challenge, body     string
	}{
		"valid token": {authorization: "Bearer " + sign(t, rsaKey(), nil), status: 200, body: "hello user-1"},
		"no token": {
			status: 401, challenge: missing,
			body: `{"message":"missing authorization header"}`,
		},
		"no scheme": {
			authorization: sign(t, rsaKey(), nil), status: 401, challenge: missing,
			body: `{"message":"authorization scheme must be Bearer or DPoP"}`,
		},
		"other scheme": {authorization: "Basic dXNlcjpwYXNz", status: 401, challenge: missing},
		"invalid token": {
			authorization: "Bearer " + sign(t, otherRSAKey(), nil), status: 401,
			challenge: `Bearer error="invalid_token", error_description="invalid access token", ` + metadata + `, scope="read write"`,
			body:      `{"message":"invalid access token","error":"invalid_token","error_description":"invalid access token"}`,
		},
		"missing scope": {
			path: "/admin", authorization: "Bearer " + sign(t, rsaKey(), nil), status: 403,
			challenge: `Bearer error="insufficient_scope", scope="admin", ` + metadata +
				`, error_description="access token is missing required scope: admin"`,
			body: `{"message":"access token is missing required scope: admin","error":"insufficient_scope",` +
				`"error_description":"access token is missing required scope: admin"}`,
		},
		"DPoP scheme with a bearer token": {
			authorization: "DPoP " + sign(t, rsaKey(), nil), status: 401,
			challenge: `DPoP error="invalid_token", error_description="DPoP authorization requires a DPoP-bound access token", ` + metadata + ", " + algs,
			body: `{"message":"DPoP authorization requires a DPoP-bound access token","error":"invalid_token",` +
				`"error_description":"DPoP authorization requires a DPoP-bound access token"}`,
		},
		"bound token as bearer": {
			authorization: "Bearer " + sign(t, rsaKey(), static("cnf", map[string]any{"jkt": "x"})()), status: 401,
			challenge: `DPoP error="invalid_token", error_description="DPoP-bound access token requires the DPoP authorization scheme", ` + metadata + ", " + algs,
		},
		"expired token with DPoP": {
			authorization: "DPoP " + sign(t, rsaKey(), static("exp", 1)()), status: 401,
			challenge: `DPoP error="invalid_token", error_description="token expired", ` + metadata + ", " + algs,
		},
		"missing scope with DPoP": {
			path: "/admin", authorization: "DPoP " + bound, proofs: []string{}, status: 403,
			challenge: `DPoP error="insufficient_scope", scope="admin", error_description="access token is missing required scope: admin", ` + metadata + ", " + algs,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if tt.proofs != nil {
				tt.proofs = []string{proof(srv.URL+tt.path, "")}
			}
			res, body := send(t, srv, tt.path, tt.authorization, tt.proofs...)
			if res.StatusCode != tt.status || res.Header.Get("WWW-Authenticate") != tt.challenge {
				t.Errorf("status %d, challenge\n got %s\nwant %s", res.StatusCode, res.Header.Get("WWW-Authenticate"), tt.challenge)
			}
			if tt.body != "" && body != tt.body {
				t.Errorf("body\n got %s\nwant %s", body, tt.body)
			}
			if tt.status != 200 && res.Header.Get("Access-Control-Expose-Headers") != "WWW-Authenticate" {
				t.Errorf("header = %v", res.Header)
			}
		})
	}

	t.Run("own error format", func(t *testing.T) {
		srv := protect(t, func(c *oauth.AccessTokenConfig) {
			c.ErrorBody = func(status int, message string) any { return []any{status, message} }
		}, nil)
		if res, body := send(t, srv, "", ""); res.StatusCode != 401 || body != `[401,"missing authorization header"]` {
			t.Errorf("status %d, body %s", res.StatusCode, body)
		}
	})
	t.Run("DPoP", func(t *testing.T) {
		proof := func(origin string) string { return proof(origin+"/items?page=2", "") }
		if res, body := send(t, srv, "/items?page=2", "DPoP "+bound, proof(srv.URL)); res.StatusCode != 200 {
			t.Errorf("status %d: %s", res.StatusCode, body)
		}
		if res, _ := send(t, srv, "/items", "DPoP "+bound, proof(srv.URL), proof(srv.URL)); res.StatusCode != 401 {
			t.Errorf("two proofs: status %d", res.StatusCode)
		}
		proxied := protect(t, func(c *oauth.AccessTokenConfig) { c.PublicURL = "https://api.example/v1/" }, nil)
		if res, body := send(t, proxied, "/items", "DPoP "+bound, proof("https://api.example/v1")); res.StatusCode != 200 {
			t.Errorf("behind a proxy: status %d: %s", res.StatusCode, body)
		}
		if res, _ := send(t, proxied, "/items", "DPoP "+bound, proof(proxied.URL)); res.StatusCode != 401 {
			t.Errorf("proof for the internal URL: status %d", res.StatusCode)
		}
	})
	t.Run("nonces", func(t *testing.T) {
		keys, err := secret.New("a secret for nonces")
		if err != nil {
			t.Fatal(err)
		}
		srv := protect(t, func(c *oauth.AccessTokenConfig) {
			c.DPoP = oauth.DPoPPolicy{Nonces: oauth.NewDPoPNonces(keys, 0), Algorithms: []jose.Algorithm{jose.ES256}}
		}, nil)
		res, body := send(t, srv, "/", "DPoP "+bound, proof(srv.URL+"/", ""))
		want := `DPoP error="use_dpop_nonce", error_description="DPoP proof must include a server-provided nonce", ` + metadata + `, algs="ES256"`
		if res.StatusCode != 401 || res.Header.Get("WWW-Authenticate") != want || !strings.Contains(body, `"error":"use_dpop_nonce"`) {
			t.Errorf("status %d, challenge %s, body %s", res.StatusCode, res.Header.Get("WWW-Authenticate"), body)
		}
		hasNonce := func(res *http.Response, exposed string) string {
			t.Helper()
			nonce := res.Header.Get("DPoP-Nonce")
			if nonce == "" || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Access-Control-Expose-Headers") != exposed {
				t.Errorf("header = %v", res.Header)
			}
			return nonce
		}
		nonce := hasNonce(res, "DPoP-Nonce, WWW-Authenticate")
		res, _ = send(t, srv, "/", "DPoP "+bound, proof(srv.URL+"/", nonce))
		if res.StatusCode != 200 {
			t.Errorf("with the nonce: status %d", res.StatusCode)
		}
		next := hasNonce(res, "DPoP-Nonce")
		if res, _ = send(t, srv, "/", "DPoP "+bound, proof(srv.URL+"/", next)); res.StatusCode != 200 {
			t.Errorf("with the next nonce: status %d", res.StatusCode)
		}
		if res, _ = send(t, srv, "/", "Bearer "+sign(t, rsaKey(), nil)); res.StatusCode != 200 || res.Header.Get("DPoP-Nonce") != "" {
			t.Errorf("bearer token: status %d, header %v", res.StatusCode, res.Header)
		}
		if res, _ = send(t, srv, "/", "DPoP "+bound); res.StatusCode != 401 || res.Header.Get("DPoP-Nonce") != "" || res.Header.Get("Cache-Control") != "" {
			t.Errorf("without a proof: status %d, header %v", res.StatusCode, res.Header)
		}
		// Whatever the handler does, nobody may cache an answer with a nonce.
		for name, answer := range map[string]func(w http.ResponseWriter){
			"nothing": func(http.ResponseWriter) {},
			"text":    func(w http.ResponseWriter) { _, _ = io.WriteString(w, "text") },
			"status":  func(w http.ResponseWriter) { w.WriteHeader(http.StatusEarlyHints); w.WriteHeader(http.StatusAccepted) },
			"stream":  func(w http.ResponseWriter) { w.(http.Flusher).Flush() },
			"control": func(w http.ResponseWriter) {
				c := http.NewResponseController(w)
				if err := errors.Join(c.SetWriteDeadline(time.Now().Add(time.Minute)), c.Flush()); err != nil {
					t.Error(err)
				}
			},
		} {
			srv := protect(t, func(c *oauth.AccessTokenConfig) { c.DPoP.Nonces = oauth.NewDPoPNonces(keys, 0) }, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Cache-Control", "public, max-age=600")
				w.Header().Set("Access-Control-Expose-Headers", "X-Own")
				answer(w)
			}))
			res, _ := send(t, srv, "/", "DPoP "+bound, proof(srv.URL+"/", oauth.NewDPoPNonces(keys, 0).Issue()))
			if hasNonce(res, "X-Own, DPoP-Nonce"); res.StatusCode >= 300 {
				t.Errorf("%s: status %d", name, res.StatusCode)
			}
			if res, _ = send(t, srv, "/", "Bearer "+sign(t, rsaKey(), nil)); res.Header.Get("Cache-Control") != "public, max-age=600" {
				t.Errorf("%s: header %v without a proof", name, res.Header)
			}
		}
	})
	t.Run("outage", func(t *testing.T) {
		var log bytes.Buffer
		srv := protect(t, func(c *oauth.AccessTokenConfig) {
			c.Logger = slog.New(slog.NewTextHandler(&log, nil))
			c.Keys = jose.NewKeySetFunc(func(context.Context) (*jose.KeySet, error) { return nil, errRefused }, jose.RemoteOptions{})
		}, nil)
		res, body := send(t, srv, "/", "Bearer "+sign(t, rsaKey(), nil))
		if res.StatusCode != 500 || res.Header.Get("WWW-Authenticate") != "" || body != `{"message":"Internal Server Error"}` {
			t.Errorf("status %d, header %v, body %s", res.StatusCode, res.Header, body)
		}
		if !strings.Contains(log.String(), "access token could not be verified") {
			t.Errorf("log = %s", &log)
		}
	})
	t.Run("no metadata", func(t *testing.T) {
		srv := protect(t, func(c *oauth.AccessTokenConfig) { c.ResourceMetadata = nil }, nil)
		if res, _ := send(t, srv, "/", ""); res.Header.Get("WWW-Authenticate") != "Bearer, DPoP "+algs {
			t.Errorf("challenge = %q", res.Header.Get("WWW-Authenticate"))
		}
	})
}
