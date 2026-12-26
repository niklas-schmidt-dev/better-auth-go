package oauth_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

const (
	refusesNonce = `{"error":"use_dpop_nonce","error_description":"Authorization server requires nonce in DPoP proof"}`
	wantsNonce   = `DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof"`
)

// peer plays servers that want DPoP proofs. It gives the answers in order and
// repeats the last one.
type peer struct {
	answers  []reply
	requests []sent
}

type reply struct {
	status    int
	nonce     string
	challenge string
	body      string
}

type sent struct {
	*http.Request
	body   string
	claims map[string]any
}

func (p *peer) RoundTrip(r *http.Request) (*http.Response, error) {
	s := sent{Request: r}
	if r.Body != nil {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		s.body = string(b)
		_ = r.Body.Close()
	}
	if proof, err := jose.DecodeUnverified[map[string]any](r.Header.Get("DPoP")); err == nil {
		s.claims = proof.Claims
	}
	a := p.answers[min(len(p.requests), len(p.answers)-1)]
	p.requests = append(p.requests, s)
	h := http.Header{}
	for name, value := range map[string]string{"DPoP-Nonce": a.nonce, "WWW-Authenticate": a.challenge} {
		if value != "" {
			h.Set(name, value)
		}
	}
	return &http.Response{StatusCode: a.status, Header: h, Body: io.NopCloser(strings.NewReader(a.body)), Request: r}, nil
}

func (p *peer) client(nonces oauth.NonceCache) *http.Client {
	return &http.Client{Transport: &oauth.DPoPTransport{Key: ecKey(), Base: p, Nonces: nonces}}
}

// nonces are those in the proofs of all requests, nil for none.
func (p *peer) nonces() []any {
	var out []any
	for _, r := range p.requests {
		out = append(out, r.claims["nonce"])
	}
	return out
}

func request(t *testing.T, method, target, body string, header ...string) *http.Request {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, target, r)
	if err != nil {
		t.Fatal(err)
	}
	for pair := range slices.Chunk(header, 2) {
		req.Header.Set(pair[0], pair[1])
	}
	return req
}

func do(t *testing.T, c *http.Client, req *http.Request) (int, string) {
	t.Helper()
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, string(body)
}

func TestDPoPTransport(t *testing.T) {
	t.Parallel()
	const body = "grant_type=client_credentials"
	ok := reply{status: 200, body: "{}"}
	refusal := func(nonce string) reply { return reply{status: 400, nonce: nonce, body: refusesNonce} }

	t.Run("proof", func(t *testing.T) {
		t.Parallel()
		p := &peer{answers: []reply{ok}}
		req := request(t, "POST", testTokenEndpoint+"?x=1", body)
		do(t, p.client(nil), req)
		got := p.requests[0]
		proof, err := oauth.DPoPPolicy{}.VerifyProof(t.Context(), oauth.DPoPCheck{Proof: got.Header.Get("DPoP"), Method: "POST", URL: testTokenEndpoint})
		if err != nil || proof.Thumbprint != thumbprint(t, ecKey()) || got.claims["ath"] != nil || got.body != body {
			t.Errorf("proof %+v, claims %v, body %q, error %v", proof, got.claims, got.body, err)
		}
		if req.Header.Get("DPoP") != "" {
			t.Error("the request of the caller was changed")
		}
	})
	t.Run("access token", func(t *testing.T) {
		t.Parallel()
		for _, scheme := range []string{"DPoP", "dpop"} {
			p := &peer{answers: []reply{ok}}
			do(t, p.client(nil), request(t, "DELETE", resourceURL, "", "Authorization", scheme+" token-123"))
			if _, err := (oauth.DPoPPolicy{}).VerifyProof(t.Context(), oauth.DPoPCheck{
				Proof: p.requests[0].Header.Get("DPoP"), Method: "DELETE", URL: resourceURL, AccessToken: "token-123", Thumbprint: thumbprint(t, ecKey()),
			}); err != nil {
				t.Errorf("%s: %v", scheme, err)
			}
		}
		p := &peer{answers: []reply{ok}}
		do(t, p.client(nil), request(t, "GET", resourceURL, "", "Authorization", "Bearer token-123"))
		if ath := p.requests[0].claims["ath"]; ath != nil {
			t.Errorf("a bearer token has the hash %v", ath)
		}
	})
	t.Run("another attempt for the token endpoint", func(t *testing.T) {
		t.Parallel()
		nonces := newNonces(t, nonceSecret, 0)
		nonce := nonces.Issue()
		p := &peer{answers: []reply{refusal(nonce), {status: 200, body: `{"access_token":"at"}`}}}
		if status, answer := do(t, p.client(nil), request(t, "POST", testTokenEndpoint, body)); status != 200 || answer != `{"access_token":"at"}` {
			t.Errorf("status %d, body %s", status, answer)
		}
		if got := p.nonces(); !slices.Equal(got, []any{nil, nonce}) || p.requests[0].claims["jti"] == p.requests[1].claims["jti"] {
			t.Errorf("nonces %v", got)
		}
		for _, r := range p.requests {
			if r.body != body || r.ContentLength != int64(len(body)) {
				t.Errorf("body %q of %d bytes", r.body, r.ContentLength)
			}
		}
		if _, err := (oauth.DPoPPolicy{Nonces: nonces}).VerifyProof(t.Context(), oauth.DPoPCheck{
			Proof: p.requests[1].Header.Get("DPoP"), Method: "POST", URL: testTokenEndpoint,
		}); err != nil {
			t.Error(err)
		}
	})
	t.Run("another attempt for an API", func(t *testing.T) {
		t.Parallel()
		p := &peer{answers: []reply{{status: 401, nonce: "n1", challenge: wantsNonce}, ok}}
		status, _ := do(t, p.client(nil), request(t, "GET", resourceURL, "", "Authorization", "DPoP token-123"))
		if got := p.nonces(); status != 200 || !slices.Equal(got, []any{nil, "n1"}) || p.requests[0].claims["ath"] != p.requests[1].claims["ath"] || p.requests[1].claims["ath"] == nil {
			t.Errorf("status %d, nonces %v", status, got)
		}
	})
	t.Run("a body that cannot be read again", func(t *testing.T) {
		t.Parallel()
		cache := &oauth.MemoryNonceCache{}
		p := &peer{answers: []reply{refusal("fresh")}}
		req := request(t, "POST", testTokenEndpoint, body)
		req.GetBody = nil
		status, answer := do(t, p.client(cache), req)
		if status != 400 || answer != refusesNonce || len(p.requests) != 1 || p.requests[0].body != body {
			t.Errorf("status %d, body %s, %d requests", status, answer, len(p.requests))
		}
		if nonce := cache.Get(t.Context(), "https://idp.example"); nonce != "fresh" {
			t.Errorf("remembered %q", nonce)
		}
	})
	t.Run("only one other attempt", func(t *testing.T) {
		t.Parallel()
		p := &peer{answers: []reply{refusal("n0"), refusal("n1"), ok}}
		c := p.client(nil)
		status, answer := do(t, c, request(t, "POST", testTokenEndpoint, ""))
		if status != 400 || answer != refusesNonce || len(p.requests) != 2 {
			t.Errorf("status %d, body %s, %d requests", status, answer, len(p.requests))
		}
		// The next request has the nonce of the second refusal.
		do(t, c, request(t, "POST", testTokenEndpoint, ""))
		if got := p.nonces(); !slices.Equal(got, []any{nil, "n0", "n1"}) {
			t.Errorf("nonces %v", got)
		}
	})
	t.Run("no other attempt", func(t *testing.T) {
		t.Parallel()
		for name, answer := range map[string]reply{
			"another error of a token endpoint": {status: 400, nonce: "n1", body: `{"error":"invalid_grant"}`},
			"another error of an API":           {status: 401, nonce: "n1", challenge: `DPoP error="invalid_token"`},
			"no nonce":                          {status: 400, body: refusesNonce},
			"a failure":                         {status: 500, nonce: "n1"},
			"the nonce that was refused":        refusal("stale"),
		} {
			cache := &oauth.MemoryNonceCache{}
			cache.Set(t.Context(), "https://idp.example", "stale")
			p := &peer{answers: []reply{answer}}
			status, text := do(t, p.client(cache), request(t, "POST", testTokenEndpoint, ""))
			if status != answer.status || text != answer.body || len(p.requests) != 1 || p.requests[0].claims["nonce"] != "stale" {
				t.Errorf("%s: status %d, body %s, nonces %v", name, status, text, p.nonces())
			}
		}
	})
	t.Run("nonces of several origins", func(t *testing.T) {
		t.Parallel()
		cache := &oauth.MemoryNonceCache{}
		as, api := &peer{answers: []reply{{status: 200, nonce: "as"}}}, &peer{answers: []reply{{status: 200, nonce: "api"}}}
		for range 2 {
			// A transport of its own each time, with the same cache.
			do(t, as.client(cache), request(t, "POST", "https://AS.example:443/token", ""))
			do(t, api.client(cache), request(t, "GET", "https://api.example/items", ""))
		}
		if !slices.Equal(as.nonces(), []any{nil, "as"}) || !slices.Equal(api.nonces(), []any{nil, "api"}) {
			t.Errorf("nonces %v and %v", as.nonces(), api.nonces())
		}
	})
	t.Run("redirect to another origin", func(t *testing.T) {
		t.Parallel()
		var proofs []map[string]any
		record := func(w http.ResponseWriter, r *http.Request, nonce string) {
			proof, _ := jose.DecodeUnverified[map[string]any](r.Header.Get("DPoP"))
			proofs = append(proofs, proof.Claims)
			w.Header().Set("DPoP-Nonce", nonce)
		}
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { record(w, r, "target") }))
		defer target.Close()
		source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			record(w, r, "source")
			http.Redirect(w, r, target.URL+"/moved", http.StatusTemporaryRedirect)
		}))
		defer source.Close()
		cache := &oauth.MemoryNonceCache{}
		c := &http.Client{Transport: &oauth.DPoPTransport{Key: ecKey(), Nonces: cache}}
		defer c.CloseIdleConnections()
		do(t, c, request(t, "GET", source.URL+"/start", ""))
		if len(proofs) != 2 || proofs[0]["htu"] != source.URL+"/start" || proofs[1]["htu"] != target.URL+"/moved" || proofs[1]["nonce"] != nil {
			t.Errorf("proofs %v", proofs)
		}
		if a, b := cache.Get(t.Context(), source.URL), cache.Get(t.Context(), target.URL); a != "source" || b != "target" {
			t.Errorf("nonces %q and %q", a, b)
		}
	})
	t.Run("unusable key", func(t *testing.T) {
		t.Parallel()
		p := &peer{answers: []reply{ok}}
		c := &http.Client{Transport: &oauth.DPoPTransport{Base: p}}
		if _, err := c.Do(request(t, "POST", testTokenEndpoint, body)); err == nil || len(p.requests) != 0 {
			t.Errorf("%d requests, error %v", len(p.requests), err)
		}
	})
}

func TestIsDPoPNonceChallenge(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		status    int
		challenge []string
		body      string
		want      bool
	}{
		"token endpoint":             {400, nil, refusesNonce, true},
		"API":                        {401, []string{wantsNonce}, "", true},
		"after another scheme":       {401, []string{`Bearer realm="api, DPoP", dpop error=use_dpop_nonce`}, "", true},
		"in a header of its own":     {401, []string{`Bearer realm="api"`, `DPoP algs="ES256" , error = "use_dpop\_nonce"`}, "", true},
		"after other credentials":    {401, []string{`Negotiate abc==, DPoP error="use_dpop_nonce"`}, "", true},
		"another error":              {400, nil, `{"error":"invalid_grant"}`, false},
		"another error of an API":    {401, []string{`DPoP error="invalid_dpop_proof"`}, "", false},
		"error of another scheme":    {401, []string{`Bearer error="use_dpop_nonce"`}, "", false},
		"a description":              {401, []string{`DPoP error_description="error=use_dpop_nonce"`}, "", false},
		"a value without its end":    {401, []string{`DPoP error="use_dpop_nonce`}, "", false},
		"a body with another status": {401, nil, refusesNonce, false},
		"no JSON":                    {400, nil, "use_dpop_nonce", false},
		"JSON of another shape":      {400, nil, `{"error":{"code":"use_dpop_nonce"}}`, false},
		"no object":                  {400, nil, `["use_dpop_nonce"]`, false},
		"too large":                  {400, nil, `{"pad":"` + strings.Repeat("x", 1<<20) + `","error":"use_dpop_nonce"}`, false},
	} {
		res := &http.Response{StatusCode: test.status, Header: http.Header{"Www-Authenticate": test.challenge}, Body: io.NopCloser(strings.NewReader(test.body))}
		got := oauth.IsDPoPNonceChallenge(res)
		if rest, err := io.ReadAll(res.Body); got != test.want || err != nil || !bytes.Equal(rest, []byte(test.body)) {
			t.Errorf("%s: %t, %d of %d bytes left, error %v", name, got, len(rest), len(test.body), err)
		}
	}
}

func TestMemoryNonceCache(t *testing.T) {
	t.Parallel()
	c, ctx := &oauth.MemoryNonceCache{}, context.Background()
	origin := func(i int) string { return fmt.Sprintf("https://%d.example", i) }
	for i := range 100 {
		c.Set(ctx, origin(i), "a")
	}
	c.Set(ctx, origin(0), "b")
	c.Set(ctx, origin(100), "a")
	if first, second, last := c.Get(ctx, origin(0)), c.Get(ctx, origin(1)), c.Get(ctx, origin(100)); first != "b" || second != "" || last != "a" {
		t.Errorf("nonces %q, %q and %q", first, second, last)
	}
}

// The example of RFC 9449 §7.1.
func TestAccessTokenHash(t *testing.T) {
	t.Parallel()
	proof, err := oauth.NewDPoPProof(ecKey(), oauth.DPoPProofRequest{
		Method: "GET", URL: "https://resource.example.org/protectedresource", AccessToken: "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU",
	})
	if err != nil {
		t.Fatal(err)
	}
	token, err := jose.DecodeUnverified[map[string]any](proof)
	if err != nil || token.Claims["ath"] != "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo" {
		t.Errorf("claims %v, error %v", token.Claims, err)
	}
}

func TestProofKeys(t *testing.T) {
	t.Parallel()
	r := oauth.DPoPProofRequest{Method: "GET", URL: "https://api.example.com/"}
	for _, alg := range oauth.DPoPAlgorithms() {
		key, err := jose.GenerateKey(alg)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := oauth.NewDPoPProof(key.WithID("secret-name"), r)
		if err != nil {
			t.Fatal(err)
		}
		header, err := jose.ParseHeader(proof)
		if err != nil {
			t.Fatal(err)
		}
		if header.Algorithm != alg || header.KeyID != "" || header.JWK.ID != "" || header.JWK.Private() {
			t.Errorf("%s: header %+v", alg, header)
		}
		if got, err := (oauth.DPoPPolicy{}).VerifyProof(t.Context(), oauth.DPoPCheck{Proof: proof, Method: "GET", URL: r.URL}); err != nil || got.Thumbprint != thumbprint(t, key) {
			t.Errorf("%s: proof %+v, error %v", alg, got, err)
		}
	}
	hmac, err := jose.NewHMACKey(jose.HS256, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	public, err := jose.NewKey(jose.ES256, ecKey().Public())
	if err != nil {
		t.Fatal(err)
	}
	unusable := map[string]*jose.Key{"none": nil, "symmetric": hmac, "public": public}
	for _, alg := range []jose.Algorithm{jose.ES384, jose.PS512} {
		if unusable[string(alg)], err = jose.GenerateKey(alg); err != nil {
			t.Fatal(err)
		}
	}
	for name, key := range unusable {
		if _, err := oauth.NewDPoPProof(key, r); err == nil {
			t.Errorf("a proof was signed with the key %s", name)
		}
	}
}
