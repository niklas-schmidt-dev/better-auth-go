package oauth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

func TestSignedAssertion(t *testing.T) {
	t.Parallel()
	request := oauth.AssertionRequest{ClientID: "client", TokenURL: testTokenEndpoint, GrantType: oauth.GrantRefreshToken}
	assert := func(t *testing.T, key *jose.Key, lifetime time.Duration) *jose.Token[jose.Claims] {
		t.Helper()
		auth, err := oauth.SignedAssertion(key, oauth.AssertionOptions{Lifetime: lifetime})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := auth(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		token, err := jose.Verify[jose.Claims](t.Context(), signed, publicSet(t, key), jose.Expect{
			Algorithms: []jose.Algorithm{key.Algorithm()},
			Issuers:    []string{"client"},
			Subject:    "client",
			Audiences:  []string{testTokenEndpoint},
			Type:       "JWT",
			Required:   []string{"exp", "iat", "jti"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	for _, key := range []*jose.Key{rsaKey(), ecKey(), edKey()} {
		t.Run(string(key.Algorithm()), func(t *testing.T) {
			token := assert(t, key, 0)
			if got := token.Claims.ExpiresAt.Sub(token.Claims.IssuedAt.Time); got != 2*time.Minute {
				t.Errorf("lifetime = %v", got)
			}
			if token.Header.KeyID != key.ID() || token.Header.Algorithm != key.Algorithm() {
				t.Errorf("header = %+v", token.Header)
			}
		})
	}
	t.Run("unique ids", func(t *testing.T) {
		a, b := assert(t, ecKey(), time.Hour), assert(t, ecKey(), time.Hour)
		if a.Claims.ID == "" || a.Claims.ID == b.Claims.ID {
			t.Errorf("ids %q and %q", a.Claims.ID, b.Claims.ID)
		}
		if got := a.Claims.ExpiresAt.Sub(a.Claims.IssuedAt.Time); got != time.Hour {
			t.Errorf("lifetime = %v", got)
		}
	})
	t.Run("key from JWK", func(t *testing.T) {
		jwk, err := ecKey().PrivateJWK()
		if err != nil {
			t.Fatal(err)
		}
		key, err := jwk.Key("")
		if err != nil {
			t.Fatal(err)
		}
		if token := assert(t, key, 0); token.Header.KeyID != "ec-1" || token.Header.Algorithm != jose.ES256 {
			t.Errorf("header = %+v", token.Header)
		}
		if token := assert(t, key.WithID("explicit"), 0); token.Header.KeyID != "explicit" {
			t.Errorf("header = %+v", token.Header)
		}
		// Mistakes show up when the key is loaded, not at the first request.
		if _, err := jwk.Key(jose.PS256); err == nil {
			t.Error("the JWK was used with another algorithm")
		}
		jwk.Algorithm = jose.HS256
		for _, alg := range []jose.Algorithm{"", jose.ES256} {
			if _, err := jwk.Key(alg); err == nil {
				t.Errorf("a JWK with alg HS256 was accepted as %q", alg)
			}
		}
	})
	t.Run("unusable keys", func(t *testing.T) {
		hmac, err := jose.NewHMACKey(jose.HS256, []byte("secret"))
		if err != nil {
			t.Fatal(err)
		}
		public, err := jose.NewKey(jose.ES256, ecKey().Public())
		if err != nil {
			t.Fatal(err)
		}
		for name, tt := range map[string]struct {
			key  *jose.Key
			text string
		}{
			"missing":   {nil, "requires a private key"},
			"symmetric": {hmac, "unsupported private_key_jwt signing algorithm: HS256"},
			"public":    {public, "not a public one"},
		} {
			_, err := oauth.SignedAssertion(tt.key, oauth.AssertionOptions{})
			if err == nil {
				t.Errorf("%s key was accepted", name)
			}
			wantError(t, err, tt.text)
		}
	})
	t.Run("audience", func(t *testing.T) {
		const jwt, forIssuer = "JWT", "client-authentication+jwt"
		for name, tt := range map[string]struct {
			audience      oauth.AssertionAudience
			issuer        string
			want, typ     string
			refusedBefore bool
			refused       bool
		}{
			"issuer":                            {audience: oauth.AudienceIssuer, issuer: testIssuer, want: testIssuer, typ: forIssuer},
			"issuer by default":                 {issuer: testIssuer, want: testIssuer, typ: forIssuer},
			"token endpoint without an issuer":  {want: testTokenEndpoint, typ: jwt},
			"token endpoint":                    {audience: oauth.AudienceTokenEndpoint, issuer: testIssuer, want: testTokenEndpoint, typ: jwt},
			"token endpoint that is the issuer": {audience: oauth.AudienceTokenEndpoint, issuer: testTokenEndpoint, want: testTokenEndpoint, typ: forIssuer},
			"issuer that is not known":          {audience: oauth.AudienceIssuer, refused: true},
			"something else":                    {audience: testTokenEndpoint, issuer: testIssuer, refusedBefore: true},
		} {
			auth, err := oauth.SignedAssertion(ecKey(), oauth.AssertionOptions{Audience: tt.audience})
			if (err != nil) != tt.refusedBefore {
				t.Errorf("%s: %v", name, err)
			}
			if err != nil {
				wantError(t, err, "unsupported private_key_jwt audience")
				continue
			}
			signed, err := auth(t.Context(), oauth.AssertionRequest{ClientID: "client", TokenURL: testTokenEndpoint, Issuer: tt.issuer})
			if tt.refused {
				wantError(t, err, "issuer of the authorization server is not known")
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			token, err := jose.DecodeUnverified[map[string]any](signed)
			if err != nil {
				t.Fatal(err)
			}
			// A list with one entry is not the same for every server.
			if token.Claims["aud"] != tt.want || token.Header.Type != tt.typ {
				t.Errorf("%s: aud %v, typ %s", name, token.Claims["aud"], token.Header.Type)
			}
		}
	})
	t.Run("the issuer goes with every request", func(t *testing.T) {
		auth, err := oauth.SignedAssertion(ecKey(), oauth.AssertionOptions{Audience: oauth.AudienceIssuer})
		if err != nil {
			t.Fatal(err)
		}
		s := respond(http.StatusOK, map[string]any{"access_token": "access"})
		c := oauth.Client{ID: "client", Endpoints: oauth.Endpoints{TokenURL: testTokenEndpoint}, Auth: auth, HTTPClient: s.client()}
		if _, err := c.Refresh(t.Context(), "refresh", nil); err == nil || s.count() != 0 {
			t.Errorf("without an issuer: %d requests, error %v", s.count(), err)
		}
		c.Issuer = testIssuer
		for grant, send := range grants(t, &c) {
			if _, err := send(); err != nil {
				t.Fatal(err)
			}
			_, form := s.last(t)
			if token, err := jose.DecodeUnverified[jose.Claims](form.Get("client_assertion")); err != nil || !slices.Equal(token.Claims.Audience, []string{testIssuer}) {
				t.Errorf("%s: assertion %+v, error %v", grant, token, err)
			}
		}
	})
	t.Run("sent for every grant", func(t *testing.T) {
		auth, err := oauth.SignedAssertion(rsaKey(), oauth.AssertionOptions{})
		if err != nil {
			t.Fatal(err)
		}
		s := respond(http.StatusOK, map[string]any{"access_token": "access"})
		c := oauth.Client{ID: "client", Endpoints: oauth.Endpoints{TokenURL: testTokenEndpoint}, Auth: auth, HTTPClient: s.client()}
		for grant, send := range grants(t, &c) {
			if _, err := send(); err != nil {
				t.Fatal(err)
			}
			r, form := s.last(t)
			token, err := jose.Verify[jose.Claims](t.Context(), form.Get("client_assertion"), publicSet(t, rsaKey()), jose.Expect{
				Issuers: []string{"client"}, Subject: "client", Audiences: []string{testTokenEndpoint},
			})
			if err != nil || token.Header.KeyID != "rsa-1" {
				t.Errorf("%s: assertion %v, %v", grant, token, err)
			}
			if form.Get("grant_type") != grant || form.Get("client_id") != "client" || form.Has("client_secret") ||
				form.Get("client_assertion_type") != oauth.ClientAssertionType || r.Header.Get("Authorization") != "" {
				t.Errorf("%s: body = %v, header = %v", grant, form, r.Header)
			}
		}
	})
}

// grants are the token requests of a client.
func grants(t *testing.T, c *oauth.Client) map[string]func() (*oauth.Tokens, error) {
	return map[string]func() (*oauth.Tokens, error){
		oauth.GrantAuthorizationCode: func() (*oauth.Tokens, error) {
			return c.Exchange(t.Context(), oauth.CodeExchange{Code: "code"}, nil)
		},
		oauth.GrantRefreshToken:      func() (*oauth.Tokens, error) { return c.Refresh(t.Context(), "refresh", nil) },
		oauth.GrantClientCredentials: func() (*oauth.Tokens, error) { return c.ClientCredentials(t.Context(), []string{"openid"}, nil) },
	}
}

func TestIDTokenRules(t *testing.T) {
	t.Parallel()
	sum := sha256.Sum256([]byte("nonce"))
	hashed := hex.EncodeToString(sum[:])
	audience := []string{testAudience}
	valid := func() oauth.IDTokenRules {
		return oauth.IDTokenRules{Keys: publicSet(t, rsaKey()), Issuers: []string{testIssuer}, Audiences: audience}
	}
	// The bubble's clock stands still, so the offsets are exact.
	at := func(offset time.Duration) int64 { return time.Now().Add(offset).Unix() }
	for name, tt := range map[string]struct {
		key    *jose.Key
		header jose.Header
		claims func() map[string]any
		rules  func(*oauth.IDTokenRules)
		nonce  string
		ok     bool
	}{
		"valid":                    {ok: true},
		"nonce":                    {claims: static("nonce", "nonce"), nonce: "nonce", ok: true},
		"other nonce":              {claims: static("nonce", "other"), nonce: "nonce"},
		"missing nonce":            {nonce: "nonce"},
		"non-string nonce":         {claims: static("nonce", 1), nonce: "1"},
		"unexpected nonce":         {claims: static("nonce", "nonce"), ok: true},
		"hashed nonce":             {claims: static("nonce", hashed), rules: hashNonce, nonce: "nonce", ok: true},
		"raw nonce or hash":        {claims: static("nonce", "nonce"), rules: hashNonce, nonce: "nonce", ok: true},
		"hashed nonce not enabled": {claims: static("nonce", hashed), nonce: "nonce"},
		"no kid":                   {key: rsaKey().WithID(""), ok: true},
		"forged signature":         {key: otherRSAKey().WithID("rsa-1")},
		"other algorithm": {key: ecKey(), rules: func(r *oauth.IDTokenRules) {
			r.Keys, r.Algorithms = publicSet(t, ecKey()), []jose.Algorithm{jose.RS256}
		}},
		"no exp":                  {claims: static("exp", nil)},
		"no iat":                  {claims: static("iat", nil)},
		"no sub":                  {claims: static("sub", nil)},
		"other issuer":            {claims: static("iss", "https://evil.example")},
		"other audience":          {claims: static("aud", "other-client")},
		"one of two audiences":    {rules: func(r *oauth.IDTokenRules) { r.Audiences = []string{"web", testAudience} }, ok: true},
		"no audience":             {rules: func(r *oauth.IDTokenRules) { r.Audiences = nil }},
		"empty audience list":     {rules: func(r *oauth.IDTokenRules) { r.Audiences = []string{} }},
		"empty audience":          {claims: static("aud", ""), rules: func(r *oauth.IDTokenRules) { r.Audiences = []string{""} }},
		"nbf within tolerance":    {claims: func() map[string]any { return map[string]any{"nbf": at(25 * time.Second)} }, ok: true},
		"nbf beyond tolerance":    {claims: func() map[string]any { return map[string]any{"nbf": at(35 * time.Second)} }},
		"iat within tolerance":    {claims: func() map[string]any { return map[string]any{"iat": at(25 * time.Second)} }, rules: maxAge, ok: true},
		"iat beyond tolerance":    {claims: func() map[string]any { return map[string]any{"iat": at(35 * time.Second)} }, rules: maxAge},
		"exp within tolerance":    {claims: func() map[string]any { return map[string]any{"exp": at(-25 * time.Second)} }, ok: true},
		"exp beyond tolerance":    {claims: func() map[string]any { return map[string]any{"exp": at(-35 * time.Second)} }},
		"issued too long ago":     {claims: func() map[string]any { return map[string]any{"iat": at(-2 * time.Hour)} }, rules: maxAge},
		"rejected by the check":   {rules: func(r *oauth.IDTokenRules) { r.Check = func(map[string]any) error { return errRefused } }},
		"any issuer with a check": {claims: static("iss", "https://tenant.example"), rules: func(r *oauth.IDTokenRules) { r.Issuers = nil }, ok: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				rules := valid()
				if tt.rules != nil {
					tt.rules(&rules)
				}
				key := tt.key
				if key == nil {
					key = rsaKey()
				}
				var claims map[string]any
				if tt.claims != nil {
					claims = tt.claims()
				}
				got, err := rules.Verify(t.Context(), signHeader(t, key, tt.header, claims), tt.nonce)
				if (err == nil) != tt.ok {
					t.Fatalf("error = %v, want success: %t", err, tt.ok)
				}
				if tt.ok && got["sub"] != "user-1" {
					t.Errorf("claims = %v", got)
				}
			})
		})
	}
	t.Run("unsigned token", func(t *testing.T) {
		segment := base64.RawURLEncoding.EncodeToString
		token := segment([]byte(`{"alg":"none","kid":"rsa-1"}`)) + "." +
			segment([]byte(`{"sub":"victim","iss":"`+testIssuer+`","aud":"`+testAudience+`"}`)) + "."
		rules := valid()
		if _, err := rules.Verify(t.Context(), token, ""); err == nil {
			t.Error("the token was accepted")
		}
	})
}

func static(name string, value any) func() map[string]any {
	return func() map[string]any { return map[string]any{name: value} }
}

func hashNonce(r *oauth.IDTokenRules) { r.HashedNonce = true }
func maxAge(r *oauth.IDTokenRules)    { r.MaxAge = time.Hour }

// fakeProvider has no capabilities, verifyingProvider verifies ID tokens.
type fakeProvider struct{ policy oauth.Policy }

func (fakeProvider) ID() string   { return "fake" }
func (fakeProvider) Name() string { return "Fake" }
func (fakeProvider) AuthorizationURL(context.Context, oauth.AuthorizationRequest) (*url.URL, error) {
	return nil, errors.ErrUnsupported
}
func (fakeProvider) Exchange(context.Context, oauth.CodeExchange) (*oauth.Tokens, error) {
	return nil, errors.ErrUnsupported
}
func (fakeProvider) Profile(context.Context, *oauth.Tokens, oauth.ProfileHint) (*oauth.Profile, error) {
	return nil, errors.ErrUnsupported
}
func (p fakeProvider) Policy() oauth.Policy { return p.policy }

type verifyingProvider struct {
	fakeProvider
	err error
}

func (p verifyingProvider) VerifyIDToken(context.Context, string, string) error { return p.err }

func TestVerifyIDToken(t *testing.T) {
	t.Parallel()
	disabled := fakeProvider{oauth.Policy{DisableIDTokenSignIn: true}}
	for name, tt := range map[string]struct {
		provider oauth.Provider
		want     error
	}{
		"supported":     {verifyingProvider{}, nil},
		"invalid token": {verifyingProvider{err: errRefused}, errRefused},
		"not supported": {fakeProvider{}, oauth.ErrIDTokenNotSupported},
		"unsupported":   {verifyingProvider{err: errors.ErrUnsupported}, oauth.ErrIDTokenNotSupported},
		"disabled":      {verifyingProvider{fakeProvider: disabled}, oauth.ErrIDTokenNotSupported},
	} {
		if err := oauth.VerifyIDToken(t.Context(), tt.provider, "token", "nonce"); !errors.Is(err, tt.want) {
			t.Errorf("%s: error = %v, want %v", name, err, tt.want)
		}
	}
}

// TestRemoteKeys verifies tokens of a server that is only known by the URL of
// its keys, as SSO and generic OAuth do.
func TestRemoteKeys(t *testing.T) {
	t.Parallel()
	const keysURL = "https://issuer.example/jwks"
	verify := func(t *testing.T, s *server, token string, want jose.Expect) error {
		keys := jose.NewRemoteKeySet(keysURL, jose.RemoteOptions{Client: s.client()})
		_, err := jose.Verify[map[string]any](t.Context(), token, keys, want)
		return err
	}
	for name, tt := range map[string]struct {
		keys   []*jose.Key
		signer *jose.Key
		claims map[string]any
		expect jose.Expect
		want   error
	}{
		"RS256":               {},
		"ES256":               {keys: []*jose.Key{ecKey()}, signer: ecKey()},
		"EdDSA":               {keys: []*jose.Key{edKey()}, signer: edKey()},
		"one of several":      {keys: []*jose.Key{otherRSAKey(), rsaKey(), ecKey()}},
		"unknown kid":         {keys: []*jose.Key{otherRSAKey()}, want: jose.ErrNoKey},
		"empty set":           {keys: []*jose.Key{}, want: jose.ErrNoKey},
		"audience":            {expect: jose.Expect{Audiences: []string{testAudience}}},
		"other audience":      {expect: jose.Expect{Audiences: []string{"wrong"}}, want: jose.ErrInvalidClaim},
		"issuer":              {expect: jose.Expect{Issuers: []string{testIssuer}}},
		"other issuer":        {expect: jose.Expect{Issuers: []string{"https://wrong.example"}}, want: jose.ErrInvalidClaim},
		"audience and issuer": {expect: jose.Expect{Audiences: []string{testAudience}, Issuers: []string{testIssuer}}},
		"algorithm not allowed": {
			keys: []*jose.Key{ecKey()}, signer: ecKey(),
			expect: jose.Expect{Algorithms: []jose.Algorithm{jose.RS256}}, want: jose.ErrAlgorithm,
		},
		"missing required claim": {
			claims: map[string]any{"exp": nil}, expect: jose.Expect{Required: []string{"exp"}}, want: jose.ErrInvalidClaim,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if tt.keys == nil {
				tt.keys = []*jose.Key{rsaKey()}
			}
			if tt.signer == nil {
				tt.signer = rsaKey()
			}
			s := respond(http.StatusOK, publicSet(t, tt.keys...))
			if err := verify(t, s, sign(t, tt.signer, tt.claims), tt.expect); !errors.Is(err, tt.want) {
				t.Errorf("error = %v, want %v", err, tt.want)
			}
		})
	}
	t.Run("clock skew only on request", func(t *testing.T) {
		s := respond(http.StatusOK, publicSet(t, rsaKey()))
		token := sign(t, rsaKey(), map[string]any{"nbf": time.Now().Add(20 * time.Second).Unix()})
		if err := verify(t, s, token, jose.Expect{Leeway: 30 * time.Second}); err != nil {
			t.Error(err)
		}
		e, ok := errors.AsType[*jose.ClaimError](verify(t, s, token, jose.Expect{}))
		if !ok || e.Claim != "nbf" {
			t.Errorf("error = %v", e)
		}
	})
	for name, s := range map[string]*server{
		"server error": respond(http.StatusInternalServerError, "Internal Server Error"),
		"redirect":     respond(http.StatusFound, ""),
	} {
		t.Run(name, func(t *testing.T) {
			if err := verify(t, s, sign(t, rsaKey(), nil), jose.Expect{}); !errors.Is(err, jose.ErrKeySet) {
				t.Errorf("error = %v", err)
			}
			if s.count() != 1 {
				t.Errorf("%d requests were sent", s.count())
			}
		})
	}
	t.Run("encrypted token", func(t *testing.T) {
		s := respond(http.StatusOK, publicSet(t, rsaKey()))
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"dir","enc":"A256GCM"}`))
		token := header + "." + strings.Join([]string{"", "aXY", "Y2lwaGVydGV4dA", "dGFn"}, ".")
		if err := verify(t, s, token, jose.Expect{}); !errors.Is(err, jose.ErrMalformed) || s.count() != 0 {
			t.Errorf("error = %v after %d requests", err, s.count())
		}
	})
	t.Run("shared cache", func(t *testing.T) {
		s := respond(http.StatusOK, publicSet(t, rsaKey()))
		keys := jose.NewRemoteKeySet(keysURL, jose.RemoteOptions{Client: s.client()})
		token := sign(t, rsaKey(), nil)
		if _, err := jose.Verify[map[string]any](t.Context(), token, keys, jose.Expect{}); err != nil {
			t.Fatal(err)
		}
		v, err := oauth.NewAccessTokenVerifier(oauth.AccessTokenConfig{
			Keys:   keys,
			Expect: jose.Expect{Issuers: []string{testIssuer}, Audiences: []string{testAudience}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.VerifyBearer(t.Context(), token); err != nil {
			t.Error(err)
		}
		if s.count() != 1 {
			t.Errorf("keys were fetched %d times", s.count())
		}
	})
}
