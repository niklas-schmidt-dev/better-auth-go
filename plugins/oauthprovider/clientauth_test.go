package oauthprovider_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	wrongSignature = "client assertion signature verification failed"
	wrongAudience  = "client assertion aud must be the issuer https://issuer.example.com"
)

// withKeys registers a client for private_key_jwt.
func withKeys(tb testing.TB, s signer) func(in *clientInput) {
	return func(in *clientInput) { in.AuthMethod, in.Keys = ptr("private_key_jwt"), published(tb, s) }
}

func TestClientAssertion(t *testing.T) {
	t.Parallel()
	key, foreign := newSigner(t, "k"), newSigner(t, "k")
	const issuer = "https://issuer.example.com"
	var log logs
	e := start(t, nil, options{jwt: jwt.Config{Issuer: issuer}, server: log.use})
	c := e.client(t, withKeys(t, key))
	if c.Secret != "" {
		t.Errorf("the client has a secret")
	}
	endpoint := e.BaseURL + "/oauth2/token"
	hmac, err := jose.NewHMACKey(jose.HS256, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	hs, err := jose.Sign(hmac, jose.Header{}, map[string]any{"iss": c.ClientID, "sub": c.ClientID, "aud": endpoint, "exp": time.Now().Unix() + 60, "jti": "x"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for name, tc := range map[string]struct {
		assertion   string
		status      int
		description string
	}{
		"issuer as audience":       {assertion: key.assertion(t, c.ClientID, issuer, nil)},
		"issuer in a list":         {assertion: key.assertion(t, c.ClientID, "", map[string]any{"aud": []string{issuer}})},
		"typed as JWT":             {assertion: key.signed(t, jose.Header{Type: "JWT"}, c.ClientID, issuer, nil)},
		"endpoint as audience":     {key.assertion(t, c.ClientID, endpoint, nil), 401, wrongAudience},
		"several audiences":        {key.assertion(t, c.ClientID, "", map[string]any{"aud": []string{issuer, endpoint}}), 401, wrongAudience},
		"no iat":                   {assertion: key.assertion(t, c.ClientID, issuer, map[string]any{"iat": nil})},
		"foreign key":              {foreign.assertion(t, c.ClientID, issuer, nil), 401, wrongSignature},
		"not yet valid":            {key.assertion(t, c.ClientID, issuer, map[string]any{"nbf": now + 250}), 401, wrongSignature},
		"expired":                  {key.assertion(t, c.ClientID, issuer, map[string]any{"iat": now - 60, "exp": now - 30}), 401, wrongSignature},
		"lives too long":           {key.assertion(t, c.ClientID, issuer, map[string]any{"exp": now + 600}), 400, "client assertion exp is too far in the future (max 300s)"},
		"no exp":                   {key.assertion(t, c.ClientID, issuer, map[string]any{"exp": nil}), 400, "client assertion must include exp claim"},
		"no jti":                   {key.assertion(t, c.ClientID, issuer, map[string]any{"jti": nil}), 400, "client assertion must include jti claim"},
		"old":                      {key.assertion(t, c.ClientID, issuer, map[string]any{"iat": now - 600}), 400, "client assertion iat is too far in the past (max 300s)"},
		"other audience":           {key.assertion(t, c.ClientID, "https://other.example.com", nil), 401, wrongAudience},
		"audience almost the same": {key.assertion(t, c.ClientID, issuer+"/", nil), 401, wrongAudience},
		"no audience":              {key.assertion(t, c.ClientID, issuer, map[string]any{"aud": nil}), 401, wrongAudience},
		"other issuer":             {key.assertion(t, c.ClientID, issuer, map[string]any{"iss": "other"}), 401, wrongSignature},
		"no subject":               {key.assertion(t, c.ClientID, issuer, map[string]any{"sub": nil}), 401, wrongSignature},
		"no client":                {key.assertion(t, c.ClientID, issuer, map[string]any{"sub": nil, "iss": nil}), 400, "client assertion must contain sub or iss claim identifying the client"},
		"unknown client":           {key.assertion(t, "nobody", issuer, nil), 400, "client not found"},
		"HS256":                    {hs, 400, "unsupported assertion signing algorithm: HS256"},
		"no JWT":                   {"garbage", 400, "malformed client assertion: invalid JWT header"},
	} {
		// Not in parallel: on a busy machine the assertion would expire before its turn.
		t.Run(name, func(t *testing.T) {
			r := e.token(t, nil, exchange(e.code(t, c, nil), asserted(tc.assertion)))
			if tc.status == 0 {
				if got := decodeTokens(t, r); got.TokenType != "Bearer" {
					t.Errorf("got %+v", got)
				}
				return
			}
			wantError(t, r, tc.status, "invalid_client", tc.description)
			if got := r.Header.Get("WWW-Authenticate"); (got == challenge) != (tc.status == 401) || tc.status != 401 && got != "" {
				t.Errorf("challenge is %q", got)
			}
			if got := r.Header.Get("Access-Control-Expose-Headers"); (got == "WWW-Authenticate") != (tc.status == 401) {
				t.Errorf("exposed headers are %q", got)
			}
			if strings.Contains(log.String(), tc.assertion) && tc.assertion != "garbage" {
				t.Error("the assertion is in the log")
			}
		})
	}
	t.Run("client_id has to agree", func(t *testing.T) {
		t.Parallel()
		a := key.assertion(t, c.ClientID, issuer, nil)
		wantError(t, e.token(t, nil, exchange("x", asserted(a, form{"client_id": "other"}))), 400, "invalid_client", "client_id does not match assertion sub/iss")
	})
	t.Run("type", func(t *testing.T) {
		t.Parallel()
		a := key.assertion(t, c.ClientID, issuer, nil)
		wantError(t, e.token(t, nil, exchange("x", asserted(a, form{"client_assertion_type": "urn:other"}))), 400, "invalid_client", "unsupported client_assertion_type")
		wantError(t, e.token(t, nil, exchange("x", asserted(a, form{"client_assertion_type": "-"}))), 400, "invalid_client", "client_assertion and client_assertion_type must both be provided")
	})
	t.Run("client registered for a secret", func(t *testing.T) {
		t.Parallel()
		other := e.client(t)
		a := key.assertion(t, other.ClientID, issuer, nil)
		wantError(t, e.token(t, nil, exchange("x", asserted(a))), 400, "invalid_client", "client is not registered for private_key_jwt authentication")
	})
	t.Run("secret instead of assertion", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.token(t, nil, exchange("x", form{"client_id": c.ClientID, "client_secret": "guess"})), 400, "invalid_client", "client registered for private_key_jwt cannot use client_secret_post")
		wantError(t, e.token(t, nil, exchange("x", form{"client_id": c.ClientID})), 400, "invalid_client", "client registered for private_key_jwt cannot use none")
	})
	t.Run("introspection and revocation", func(t *testing.T) {
		t.Parallel()
		tokens := decodeTokens(t, e.token(t, nil, exchange(e.code(t, c, params{"scope": "openid offline_access"}), asserted(key.assertion(t, c.ClientID, issuer, nil)))))
		for _, audience := range []any{[]string{issuer}, issuer} {
			a := key.assertion(t, c.ClientID, "", map[string]any{"aud": audience})
			in := e.post(t, "/oauth2/introspect", nil, asserted(a, form{"token": tokens.AccessToken})).Want(t, 200).Decode[map[string]any](t)
			if in["active"] != true || in["client_id"] != c.ClientID {
				t.Errorf("introspection is %v", in)
			}
		}
		for _, path := range []string{"/oauth2/introspect", "/oauth2/revoke"} {
			wantError(t, e.post(t, path, nil, asserted(key.assertion(t, c.ClientID, e.BaseURL+path, nil), form{"token": "x"})), 401, "invalid_client", wrongAudience)
		}
		e.post(t, "/oauth2/revoke", nil, asserted(key.assertion(t, c.ClientID, issuer, nil), form{"token": tokens.RefreshToken})).Want(t, 200)
		wantError(t, e.token(t, nil, refresh(tokens.RefreshToken, asserted(key.assertion(t, c.ClientID, issuer, nil)))), 400, "invalid_grant", "")
	})
}

func TestAssertionReplay(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "k")
	for name, ids := range map[string]db.IDs{"random ids": {}, "UUIDs": db.UUIDs, "serial ids": db.SerialIDs} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, withScopes("read"), options{server: func(c *betterauth.Config) { c.Advanced.IDs = ids }})
			c := e.client(t, machine("read"), withKeys(t, key))
			request := asserted(key.assertion(t, c.ClientID, e.BaseURL, nil), form{"grant_type": "client_credentials"})
			decodeTokens(t, e.token(t, nil, request))
			if ids.Serial() {
				// The database assigns the ids, so the assertion cannot be reserved.
				// It still expires within minutes.
				decodeTokens(t, e.token(t, nil, asserted(key.assertion(t, c.ClientID, e.BaseURL, nil), form{"grant_type": "client_credentials"})))
				return
			}
			r := wantError(t, e.token(t, nil, request), 400, "invalid_client", "client assertion jti has already been used")
			if r.Header.Get("WWW-Authenticate") != "" {
				t.Error("unexpected challenge")
			}
			request = asserted(key.assertion(t, c.ClientID, e.BaseURL, nil), form{"grant_type": "client_credentials"})
			won := 0
			for _, r := range parallel(8, func(int) reply { return e.token(t, nil, request) }) {
				if r.Status == 200 {
					won++
				} else {
					wantError(t, r, 400, "invalid_client", "client assertion jti has already been used")
				}
			}
			if won != 1 {
				t.Errorf("%d requests got tokens", won)
			}
		})
	}
	t.Run("clients may use the same jti", func(t *testing.T) {
		t.Parallel()
		e := start(t, withScopes("read"))
		for range 2 {
			c := e.client(t, machine("read"), withKeys(t, key))
			decodeTokens(t, e.token(t, nil, asserted(key.assertion(t, c.ClientID, e.BaseURL, map[string]any{"jti": "1"}), form{"grant_type": "client_credentials"})))
		}
	})
}

// TestAssertionForEndpoint is the older rule, for clients that have not changed yet.
func TestAssertionForEndpoint(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "k")
	var offered []string
	e := start(t, func(c *config) {
		withScopes("read")(c)
		c.Assertions.AcceptEndpoint, c.PushedRequests.Enabled = true, true
		c.Extensions = []*oauthprovider.Extension{{ClientAuth: map[string]oauthprovider.ClientAuthenticator{"example_jwt": {
			AssertionTypes: []string{"urn:example:jwt"},
			Authenticate: func(_ context.Context, a oauthprovider.Assertion) (*oauthprovider.AssertedClient, error) {
				offered = a.Audiences
				return nil, oauthprovider.Error(400, "invalid_client", "no")
			},
		}}}}
	})
	c := e.client(t, machine("read"), withKeys(t, key))
	code := e.client(t, withKeys(t, key))
	token := e.BaseURL + "/oauth2/token"
	push := e.BaseURL + "/oauth2/par"
	for _, tc := range []struct {
		path     string
		audience any
		ok       bool
	}{
		{"/oauth2/token", token, true},
		{"/oauth2/token", e.BaseURL, true},
		{"/oauth2/token", []string{"https://other.example.com", token}, true},
		{"/oauth2/token", push, false},
		{"/oauth2/token", []string{}, false},
		{"/oauth2/par", push, true},
		{"/oauth2/par", token, true},
		{"/oauth2/par", e.BaseURL, true},
		{"/oauth2/par", e.BaseURL + "/oauth2/revoke", false},
	} {
		for _, typ := range []string{"", "JWT"} {
			a := key.signed(t, jose.Header{Type: typ}, c.ClientID, token, nil)
			decodeTokens(t, e.token(t, nil, asserted(a, form{"grant_type": "client_credentials"})))
		}
		client, f := c, form{"grant_type": "client_credentials"}
		if tc.path == "/oauth2/par" {
			client = code
			f = form{"response_type": "code", "redirect_uri": callback, "code_challenge": oauth.CodeChallenge(verifier), "code_challenge_method": "S256"}
		}
		r := e.post(t, tc.path, nil, asserted(key.assertion(t, client.ClientID, "", map[string]any{"aud": tc.audience}), f))
		if tc.ok && r.Status >= 300 {
			t.Errorf("%s with %v: %d %s", tc.path, tc.audience, r.Status, r.Body)
		} else if !tc.ok {
			wantError(t, r, 401, "invalid_client", "client assertion aud is not an accepted audience")
		}
	}
	// Extensions get the same list.
	for path, want := range map[string][]string{"/oauth2/token": {token, e.BaseURL}, "/oauth2/par": {push, e.BaseURL, token}} {
		e.post(t, path, nil, form{"grant_type": "client_credentials", "client_assertion": "x", "client_assertion_type": "urn:example:jwt"}).Want(t, 400)
		if !slices.Equal(offered, want) {
			t.Errorf("%s offers %q, want %q", path, offered, want)
		}
	}
}

func TestAssertionClock(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "k")
	for name, tc := range map[string]struct {
		tolerance time.Duration
		claims    map[string]int64 // relative to now
		problem   string
	}{
		"nbf, no tolerance":     {0, map[string]int64{"nbf": 5}, wrongSignature},
		"nbf within tolerance":  {30 * time.Second, map[string]int64{"nbf": 20}, ""},
		"nbf outside tolerance": {30 * time.Second, map[string]int64{"nbf": 40}, wrongSignature},
		"exp within tolerance":  {30 * time.Second, map[string]int64{"iat": -60, "exp": -20}, ""},
		"exp outside tolerance": {30 * time.Second, map[string]int64{"iat": -60, "exp": -40}, wrongSignature},
		"iat within lifetime":   {30 * time.Second, map[string]int64{"iat": -310, "exp": 60}, ""},
		"iat too old":           {30 * time.Second, map[string]int64{"iat": -400, "exp": 60}, "client assertion iat is too far in the past (max 300s)"},
		"exp near the maximum":  {30 * time.Second, map[string]int64{"exp": 320}, ""},
		"at most a minute":      {time.Hour, map[string]int64{"nbf": 50}, ""},
		"more than a minute":    {time.Hour, map[string]int64{"nbf": 120}, wrongSignature},
		"expired for longer":    {time.Hour, map[string]int64{"iat": -200, "exp": -90}, wrongSignature},
		"negative tolerance":    {-time.Hour, map[string]int64{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				e := start(t, func(c *config) { withScopes("read")(c); c.Assertions.Leeway = tc.tolerance })
				c := e.client(t, machine("read"), withKeys(t, key))
				claims := map[string]any{}
				for name, d := range tc.claims {
					claims[name] = time.Now().Unix() + d
				}
				r := e.token(t, nil, asserted(key.assertion(t, c.ClientID, e.BaseURL, claims), form{"grant_type": "client_credentials"}))
				if tc.problem == "" {
					decodeTokens(t, r)
				} else {
					wantError(t, r, r.Status, "invalid_client", tc.problem)
				}
			})
		})
	}
	// The record of an assertion has to outlive the time it is accepted for.
	t.Run("replay at the end", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := start(t, func(c *config) { withScopes("read")(c); c.Assertions.Leeway = 30 * time.Second })
			c := e.client(t, machine("read"), withKeys(t, key))
			f := asserted(key.assertion(t, c.ClientID, e.BaseURL, map[string]any{"exp": time.Now().Unix() + 60}), form{"grant_type": "client_credentials"})
			decodeTokens(t, e.token(t, nil, f))
			time.Sleep(89 * time.Second)
			wantError(t, e.token(t, nil, f), 400, "invalid_client", "client assertion jti has already been used")
			time.Sleep(time.Second)
			wantError(t, e.token(t, nil, f), 401, "invalid_client", wrongSignature)
		})
	})
	t.Run("consume", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := start(t, func(c *config) { c.Assertions.Leeway = 30 * time.Second }, options{noUser: true})
			now := float64(time.Now().Unix())
			err := e.p.ConsumeAssertion(t.Context(), "ns", map[string]any{"aud": "a", "exp": now - 31, "jti": "1"}, "a")
			if err == nil || oauthprovider.ErrorCode(err) != "invalid_client" || !strings.Contains(err.Error(), "client assertion has expired") {
				t.Errorf("error %v", err)
			}
			err = e.p.ConsumeAssertion(t.Context(), "ns", map[string]any{"aud": "b", "exp": now + 60, "jti": "1"}, "a")
			if err == nil || !strings.Contains(err.Error(), "client assertion aud must be the issuer a") {
				t.Errorf("error %v", err)
			}
			// Nobody else may be named, who could use the assertion here.
			err = e.p.ConsumeAssertion(t.Context(), "ns", map[string]any{"aud": []any{"x", "a"}, "exp": now + 60, "jti": "1"}, "a")
			if err == nil || !strings.Contains(err.Error(), "client assertion aud must be the issuer a") {
				t.Errorf("error %v", err)
			}
			for i, want := range []string{"", "client assertion jti has already been used"} {
				err := e.p.ConsumeAssertion(t.Context(), "ns", map[string]any{"aud": []any{"a"}, "exp": now + 60, "jti": "1"}, "a", "b")
				if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
					t.Errorf("call %d: %v", i, err)
				}
			}
		})
	})
}

func TestAssertionPruning(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, nil, options{noUser: true})
		for range 20 {
			claims := map[string]any{"aud": "a", "exp": float64(time.Now().Unix() + 60), "jti": time.Now().String()}
			if err := e.p.ConsumeAssertion(t.Context(), "ns", claims, "a"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Minute)
		}
		synctest.Wait()
		if n := count[oauthprovider.UsedAssertion](t, e); n > 13 {
			t.Errorf("%d rows of expired assertions", n)
		}
	})
}

func TestClientSecretMethods(t *testing.T) {
	t.Parallel()
	e := start(t, withScopes("read"))
	header := e.client(t, machine("read"))
	inForm := e.client(t, machine("read"), func(in *clientInput) { in.AuthMethod = ptr("client_secret_post") })
	pub := e.client(t, public)
	grant := form{"grant_type": "client_credentials"}
	with := func(f form) form {
		f["grant_type"] = "client_credentials"
		return f
	}
	basicAuth := func(s string) betterauthtest.RequestOption {
		return betterauthtest.WithHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(s)))
	}
	authorization := func(s string) betterauthtest.RequestOption {
		return betterauthtest.WithHeader("Authorization", s)
	}
	for name, tc := range map[string]struct {
		form        form
		header      betterauthtest.RequestOption
		status      int
		code        string
		description string
		challenge   string
	}{
		"form":                     {with(form{"client_id": inForm.ClientID, "client_secret": inForm.Secret}), nil, 200, "", "", ""},
		"form for a header client": {with(form{"client_id": header.ClientID, "client_secret": header.Secret}), nil, 400, "invalid_client", "client registered for client_secret_basic cannot use client_secret_post", ""},
		"header for a form client": {grant, basic(inForm), 401, "invalid_client", "client registered for client_secret_post cannot use client_secret_basic", challenge},
		"wrong secret, form":       {with(form{"client_id": inForm.ClientID, "client_secret": "wrong"}), nil, 400, "invalid_client", "invalid client_secret", ""},
		"wrong secret, header":     {grant, basicAuth(header.ClientID + ":wrong"), 401, "invalid_client", "invalid client_secret", challenge},
		"no secret, header":        {grant, basicAuth(header.ClientID + ":"), 401, "invalid_client", "", challenge},
		"no secret, form":          {with(form{"client_id": inForm.ClientID}), nil, 400, "invalid_client", "client registered for client_secret_post cannot use none", ""},
		"unknown client, header":   {grant, basicAuth("nobody:secret"), 401, "invalid_client", "client not found", challenge},
		"unknown client, form":     {with(form{"client_id": "nobody", "client_secret": "x"}), nil, 400, "invalid_client", "client not found", ""},
		"secret of a public one":   {form{"grant_type": "authorization_code", "code": "x", "client_id": pub.ClientID, "client_secret": "x"}, nil, 400, "invalid_client", "client registered for none cannot use client_secret_post", ""},
		"both":                     {with(form{"client_id": header.ClientID, "client_secret": header.Secret}), basic(header), 400, "invalid_request", "A request must use only one client authentication method", ""},
		"secret and assertion":     {with(form{"client_id": "x", "client_secret": "x", "client_assertion": "x"}), nil, 400, "invalid_request", "A request must use only one client authentication method", ""},
		"lower case, more spaces":  {grant, authorization("bAsIc   " + strings.TrimPrefix(oauth.EncodeBasicCredentials(header.ClientID, header.Secret), "Basic ")), 200, "", "", ""},
		"malformed base64":         {grant, authorization("Basic %%%"), 401, "invalid_client", "invalid authorization header format", challenge},
		"only the scheme":          {grant, authorization("Basic"), 401, "invalid_client", "", challenge},
		"only the scheme, casing":  {grant, authorization("bAsIc"), 401, "invalid_client", "", challenge},
		"other scheme":             {grant, authorization("Digest username=client"), 401, "invalid_client", "unsupported authorization scheme", "Digest"},
		"no scheme":                {grant, authorization("@@@"), 400, "invalid_request", "Invalid authorization header format", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var opts []betterauthtest.RequestOption
			if tc.header != nil {
				opts = append(opts, tc.header)
			}
			r := e.token(t, nil, tc.form, opts...)
			if tc.status == 200 {
				decodeTokens(t, r)
				return
			}
			wantError(t, r, tc.status, tc.code, tc.description)
			if got := r.Header.Get("WWW-Authenticate"); got != tc.challenge {
				t.Errorf("challenge is %q, want %q", got, tc.challenge)
			}
			if got := r.Header.Get("Access-Control-Expose-Headers"); (got == "WWW-Authenticate") != (tc.challenge != "") {
				t.Errorf("exposed headers are %q", got)
			}
		})
	}
	t.Run("two ids", func(t *testing.T) {
		t.Parallel()
		body := url.Values{"grant_type": {"client_credentials"}, "client_id": {header.ClientID, "other"}, "scope": {"read"}}
		wantError(t, e.app.Post(t, "/oauth2/token", body, backend), 400, "invalid_request", "client_id must not be repeated")
	})
	t.Run("registration without credentials", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.Registration.Enabled = true }, options{noUser: true})
		r := e.app.Post(t, "/oauth2/register", map[string]any{"redirect_uris": []string{callback}}, backend).Want(t, 401)
		if r.Header.Get("WWW-Authenticate") != "Bearer" || r.Header.Get("Access-Control-Expose-Headers") != "WWW-Authenticate" {
			t.Errorf("headers are %v", r.Header)
		}
	})
}

// TestStrangeClientIDs has ids that some databases cannot even compare.
func TestStrangeClientIDs(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, nil, options{noUser: true, server: database.use})
	for _, tc := range []struct {
		path   string
		header bool
	}{{"/oauth2/token", false}, {"/oauth2/token", true}, {"/oauth2/revoke", false}, {"/oauth2/introspect", false}} {
		send := func(id string) (r reply, lookups int) {
			database.on(func(_ context.Context, statement string) error {
				if statement == "select oauthClient" {
					lookups++
				}
				return nil
			})
			f := form{"grant_type": "client_credentials", "token": "token"}
			if tc.header {
				r = e.post(t, tc.path, nil, f, betterauthtest.WithHeader("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(id+":secret"))))
			} else {
				f["client_id"], f["client_secret"] = id, "secret"
				r = e.post(t, tc.path, nil, f)
			}
			return r, lookups
		}
		want, lookups := send("ab")
		wantError(t, want, want.Status, "invalid_client", "client not found")
		if lookups == 0 {
			t.Error("the client was not looked up")
		}
		for _, id := range []string{"a\x00b", "a\tb", "a\u00e9b"} {
			got, lookups := send(id)
			if got.Status != want.Status || string(got.Body) != string(want.Body) || lookups != 0 {
				t.Errorf("%s with %q: %d %s after %d lookups", tc.path, id, got.Status, got.Body, lookups)
			}
		}
	}
}

// salted is a hash with a salt, which stands in front of it.
type salted struct{ n atomic.Int32 }

func (s *salted) Seal(ctx context.Context, keys *secret.Keyring, value string) (string, error) {
	salt := strconv.Itoa(int(s.n.Add(1)))
	hash, err := secret.Hashed.Seal(ctx, keys, salt+value)
	return salt + "." + hash, err
}

func (*salted) Open(context.Context, *secret.Keyring, string) (string, error) {
	return "", secret.ErrOneWay
}

func (*salted) Matches(ctx context.Context, keys *secret.Keyring, sealed, value string) (bool, error) {
	salt, hash, _ := strings.Cut(sealed, ".")
	return secret.Hashed.Matches(ctx, keys, hash, salt+value)
}

func TestSecretStorage(t *testing.T) {
	t.Parallel()
	reverse := func(_ context.Context, s string) (string, error) {
		b := []byte(s)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return "r:" + string(b), nil
	}
	for name, tc := range map[string]struct {
		opaque  bool
		storage secret.Storage
		stored  func(secret, stored string) bool
	}{
		"hashed":   {stored: func(secret, stored string) bool { return len(stored) == 43 && stored != secret }},
		"own hash": {storage: secret.HashedBy(reverse), stored: func(_, stored string) bool { return strings.HasPrefix(stored, "r:") }},
		"salted hash": {storage: &salted{}, stored: func(secret, stored string) bool {
			return strings.HasPrefix(stored, "1.") && !strings.Contains(stored, secret)
		}},
		"encrypted": {opaque: true, stored: func(secret, stored string) bool { return !strings.Contains(stored, secret) }},
		"own encryption": {opaque: true, storage: secret.EncryptedBy(reverse, func(ctx context.Context, s string) (string, error) {
			s, err := reverse(ctx, strings.TrimPrefix(s, "r:"))
			return strings.TrimPrefix(s, "r:"), err
		}), stored: func(_, stored string) bool { return strings.HasPrefix(stored, "r:") }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, func(c *config) { c.OpaqueTokens, c.ClientSecretStorage = tc.opaque, tc.storage })
			c := e.client(t)
			row := only[oauthprovider.Client](t, e)
			if !tc.stored(c.Secret, *row.Secret) {
				t.Errorf("%q is stored as %q", c.Secret, *row.Secret)
			}
			tokens := e.grant(t, c, params{"scope": "openid offline_access"})
			decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken)))
			wrong := *c
			wrong.Secret = "wrong"
			wantError(t, e.token(t, &wrong, refresh(tokens.RefreshToken)), 401, "invalid_client", "invalid client_secret")
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.OpaqueTokens = true; withScopes("read")(c) })
		c := e.client(t, machine("read"))
		patch[oauthprovider.Client](t, e, db.Patch{"clientSecret": "not-encrypted"})
		wantError(t, e.token(t, c, form{"grant_type": "client_credentials"}), 401, "invalid_client", "invalid client_secret")
	})
	t.Run("decryption fails", func(t *testing.T) {
		t.Parallel()
		var log logs
		e := start(t, func(c *config) {
			withScopes("read")(c)
			c.OpaqueTokens = true
			c.ClientSecretStorage = secret.EncryptedBy(reverse, func(context.Context, string) (string, error) { return "", errors.New("kms is down") })
		}, options{server: log.use})
		c := e.client(t, machine("read"))
		r := e.token(t, c, form{"grant_type": "client_credentials"}).Want(t, http.StatusInternalServerError)
		if strings.Contains(string(r.Body), "kms") {
			t.Errorf("the cause is in the answer: %s", r.Body)
		}
		log.want(t, "kms is down")
	})
}
