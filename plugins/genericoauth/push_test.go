package genericoauth_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/genericoauth"
)

// pushIDP takes pushed authorization requests, and demands them if required.
func pushIDP(required any) *betterauthtest.IdentityProvider {
	idp := newIDP()
	idp.Endpoints.PushedAuthorizationURL = issuer + "/par"
	idp.Discovery = object{"require_pushed_authorization_requests": required}
	return idp
}

// to returns the requests to a path of the provider.
func to(srv *betterauthtest.Instance, path string) []betterauthtest.OutgoingRequest {
	return slices.DeleteFunc(srv.Network.Requests("idp.test"), func(r betterauthtest.OutgoingRequest) bool { return r.URL.Path != path })
}

func TestPushedAuthorization(t *testing.T) {
	t.Parallel()
	idp := pushIDP(true)
	srv := start(t, idp, one(discovered(func(c *genericoauth.ProviderConfig) {
		c.Prompt, c.AuthorizationParams = "consent", netx.Params("audience", "https://api.example.com")
	})))
	browser := srv.Client()
	target := begin(t, browser, "acme", map[string]any{"additionalParams": map[string]string{"ui_locales": "es"}})
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	if names := slices.Sorted(maps.Keys(u.Query())); !strings.HasPrefix(target, issuer+"/authorize?") || !slices.Equal(names, []string{"client_id", "request_uri"}) || u.Query().Get("client_id") != "client" {
		t.Errorf("sent to %s", target)
	}
	pushed := to(srv, "/par")
	if len(pushed) != 1 || pushed[0].Method != http.MethodPost || pushed[0].Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Fatalf("requests %+v", pushed)
	}
	form := pushed[0].Form()
	for name, want := range map[string]string{
		"response_type": "code", "client_id": "client", "client_secret": "secret", "code_challenge_method": "S256", "scope": "openid email",
		"redirect_uri": betterauthtest.BaseURL + "/api/auth/callback/acme", "prompt": "consent", "audience": "https://api.example.com", "ui_locales": "es",
	} {
		if got := form.Get(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	if form.Get("state") == "" || form.Get("code_challenge") == "" {
		t.Errorf("form %v", form)
	}
	if to := browser.Follow(t, target).Location(); to != "/new" || session(t, browser) == nil {
		t.Errorf("the callback goes to %s", to)
	}
}

func TestPushedAuthorizationSetting(t *testing.T) {
	t.Parallel()
	setting := func(s betterauth.Switch) func(*genericoauth.ProviderConfig) {
		return func(c *genericoauth.ProviderConfig) { c.PushedAuthorization = s }
	}
	noEndpoint := func(required any) *betterauthtest.IdentityProvider {
		idp := pushIDP(required)
		idp.Endpoints.PushedAuthorizationURL = ""
		return idp
	}
	for name, test := range map[string]struct {
		idp       *betterauthtest.IdentityProvider
		config    genericoauth.ProviderConfig
		available bool
		push      bool
		log       string
	}{
		"demanded":                         {pushIDP(true), discovered(), true, true, ""},
		"offered":                          {pushIDP(nil), discovered(), true, false, ""},
		"demanded as text":                 {pushIDP("true"), discovered(), true, false, ""},
		"offered and on":                   {pushIDP(nil), discovered(setting(betterauth.On)), true, true, ""},
		"demanded but off":                 {pushIDP(true), discovered(setting(betterauth.Off)), true, false, "level=WARN msg=\"the discovery document demands pushed authorization requests"},
		"demanded without an endpoint":     {noEndpoint(true), discovered(), false, false, "no endpoint for that"},
		"on without an endpoint":           {noEndpoint(nil), discovered(setting(betterauth.On)), false, false, "no endpoint for that"},
		"demanded, endpoint in the config": {noEndpoint(true), discovered(func(c *genericoauth.ProviderConfig) { c.PushedAuthorizationURL = issuer + "/par" }), true, true, ""},
		"no document": {pushIDP(nil), plain(setting(betterauth.On), func(c *genericoauth.ProviderConfig) {
			c.PushedAuthorizationURL = issuer + "/par"
		}), true, true, ""},
		"no document and no word about it": {pushIDP(true), plain(func(c *genericoauth.ProviderConfig) { c.PushedAuthorizationURL = issuer + "/par" }), true, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var logs logBuffer
			srv := start(t, test.idp, one(test.config), func(c *betterauth.Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
			if _, ok := srv.Provider("acme"); ok != test.available {
				t.Fatalf("available: %t", ok)
			}
			if !strings.Contains(logs.String(), test.log) {
				t.Errorf("log %s", logs.String())
			}
			if !test.available {
				srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "acme"}).WantError(t, 404, betterauth.ErrProviderNotFound)
				return
			}
			if test.idp.Endpoints.PushedAuthorizationURL == "" {
				test.idp.Handle("/par", api(object{"request_uri": "urn:example:1"}, nil))
			}
			q := query(t, begin(t, srv.Client(), "acme", nil))
			if n := len(to(srv, "/par")); q.Has("request_uri") != test.push || q.Has("state") == test.push || (n == 1) != test.push || n > 1 {
				t.Errorf("%d requests, query %v", n, q)
			}
		})
	}
}

func TestPushedAuthorizationClient(t *testing.T) {
	t.Parallel()
	key, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(audience oauth.AssertionAudience) oauth.ClientAuth {
		auth, err := oauth.SignedAssertion(key, oauth.AssertionOptions{Audience: audience})
		if err != nil {
			t.Fatal(err)
		}
		return auth
	}
	for name, test := range map[string]struct {
		auth     oauth.ClientAuth
		secret   string
		audience string
	}{
		"for the issuer by default":   {signed(""), "", issuer},
		"for the issuer":              {signed(oauth.AudienceIssuer), "", issuer},
		"for the token endpoint":      {signed(oauth.AudienceTokenEndpoint), "", issuer + "/token"},
		"with the secret in a header": {oauth.AuthBasic, "secret", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := start(t, pushIDP(true), one(discovered(func(c *genericoauth.ProviderConfig) {
				c.Auth, c.ClientSecret, c.TokenHeader = test.auth, test.secret, http.Header{"X-Staging": {"token"}}
			})))
			begin(t, srv.Client(), "acme", nil)
			r := to(srv, "/par")[0]
			form := r.Form()
			if form.Has("client_secret") || r.Header.Get("X-Staging") != "token" {
				t.Errorf("form %v, header %v", form, r.Header)
			}
			if test.audience == "" {
				if got := r.Header.Get("Authorization"); got != oauth.EncodeBasicCredentials("client", "secret") {
					t.Errorf("authorization %q", got)
				}
				return
			}
			if _, err := jose.Verify[jose.Claims](t.Context(), form.Get("client_assertion"), key, jose.Expect{Audiences: []string{test.audience}}); err != nil || form.Get("client_assertion_type") != oauth.ClientAssertionType {
				t.Errorf("form %v, error %v", form, err)
			}
		})
	}
	t.Run("a function gets what is known", func(t *testing.T) {
		t.Parallel()
		var got oauth.AssertionRequest
		auth := oauth.PrivateKeyJWT(func(_ context.Context, r oauth.AssertionRequest) (string, error) { got = r; return "signed", nil })
		srv := start(t, pushIDP(true), one(discovered(func(c *genericoauth.ProviderConfig) { c.Auth, c.ClientSecret = auth, "" })))
		begin(t, srv.Client(), "acme", nil)
		if want := (oauth.AssertionRequest{ClientID: "client", TokenURL: issuer + "/token", GrantType: oauth.GrantAuthorizationCode, Issuer: issuer}); got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	})
}

func TestFailedPush(t *testing.T) {
	t.Parallel()
	answer := func(status int, body object) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_ = json.MarshalWrite(w, body)
		})
	}
	for name, handler := range map[string]http.Handler{
		"refused":        answer(400, object{"error": "invalid_request", "error_description": "redirect_uri is not registered"}),
		"no request_uri": answer(201, object{"expires_in": 60}),
		"redirected":     http.RedirectHandler("https://internal.test/par", http.StatusTemporaryRedirect),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := pushIDP(true)
			idp.Handle("/par", handler)
			var logs logBuffer
			srv := start(t, idp, one(discovered()), func(c *betterauth.Config) { c.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
			res := srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "acme"}).WantError(t, 502, genericoauth.ErrPushFailed)
			if text := string(res.Body); strings.Contains(text, "registered") || strings.Contains(text, "url") {
				t.Errorf("body %s", text)
			}
			if out := logs.String(); !strings.Contains(out, "the pushed authorization request failed") || strings.Contains(out, "secret") {
				t.Errorf("log %s", out)
			}
		})
	}
}

// boundIDP binds tokens to a key and wants a nonce in every proof. tokenType is
// what it calls its tokens.
type boundIDP struct {
	*betterauthtest.IdentityProvider
	tokenType string
	optional  bool
}

const serverNonce = "server-nonce-1"

func newBoundIDP(tokenType string) *boundIDP {
	idp := &boundIDP{IdentityProvider: newIDP(), tokenType: tokenType}
	idp.EditTokens = func(res map[string]any) { delete(res, "id_token"); res["token_type"] = tokenType }
	return idp
}

func (p *boundIDP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("DPoP-Nonce", serverNonce)
	proof, err := jose.DecodeUnverified[map[string]any](r.Header.Get("DPoP"))
	refuse := func(status int, code string) {
		w.WriteHeader(status)
		_ = json.MarshalWrite(w, object{"error": code})
	}
	switch r.URL.Path {
	case "/token":
		if !p.optional && (err != nil || proof.Claims["nonce"] != serverNonce) {
			refuse(400, "use_dpop_nonce")
			return
		}
	case "/userinfo":
		scheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if scheme != p.tokenType || scheme == "DPoP" && err != nil {
			refuse(401, "invalid_token")
			return
		}
	}
	p.IdentityProvider.ServeHTTP(w, r)
}

func TestDPoP(t *testing.T) {
	t.Parallel()
	key, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := key.PublicJWK()
	if err != nil {
		t.Fatal(err)
	}
	thumbprint, err := jwk.Thumbprint()
	if err != nil {
		t.Fatal(err)
	}
	withKey := func(c *genericoauth.ProviderConfig) { c.DPoPKey = key }
	run := func(t *testing.T, idp *boundIDP, edit ...func(*genericoauth.ProviderConfig)) (*betterauthtest.Instance, *betterauthtest.Client, url.Values) {
		t.Helper()
		srv := start(t, idp.IdentityProvider, one(discovered(edit...)), func(c *betterauth.Config) { network(c).Handle("idp.test", idp) })
		browser := srv.Client()
		target := begin(t, browser, "acme", map[string]any{"additionalParams": map[string]string{"dpop_jkt": "another"}})
		if to := browser.Follow(t, target).Location(); to != "/new" {
			t.Fatalf("sent to %s", to)
		}
		return srv, browser, query(t, target)
	}
	// verify checks the proof of a request and returns it.
	verify := func(t *testing.T, r betterauthtest.OutgoingRequest, accessToken string) *oauth.DPoPProof {
		t.Helper()
		proof, err := oauth.DPoPPolicy{}.VerifyProof(t.Context(), oauth.DPoPCheck{
			Proof: r.Header.Get("DPoP"), Method: r.Method, URL: r.URL.String(), AccessToken: accessToken, Thumbprint: thumbprint,
		})
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	accountInfo := func(t *testing.T, srv *betterauthtest.Instance, browser *betterauthtest.Client) []string {
		t.Helper()
		before := len(to(srv, "/userinfo"))
		id := accounts(t, srv, "acme")[0].ID
		body := browser.Get(t, "/account-info?accountId="+id).Want(t, 200).Body
		if !bytes.Contains(body, []byte("ada@example.com")) {
			t.Errorf("account info %s", body)
		}
		var schemes []string
		for _, r := range to(srv, "/userinfo")[before:] {
			scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
			if scheme == "DPoP" {
				verify(t, r, token)
			} else if r.Header.Get("DPoP") != "" {
				t.Error("a bearer token was sent with a proof")
			}
			schemes = append(schemes, scheme)
		}
		return schemes
	}

	t.Run("bound tokens", func(t *testing.T) {
		t.Parallel()
		srv, browser, q := run(t, newBoundIDP("DPoP"), withKey)
		if got := q["dpop_jkt"]; !slices.Equal(got, []string{thumbprint}) {
			t.Errorf("dpop_jkt %v", got)
		}
		exchanges := to(srv, "/token")
		if len(exchanges) != 2 {
			t.Fatalf("%d token requests", len(exchanges))
		}
		if a, b := verify(t, exchanges[0], ""), verify(t, exchanges[1], ""); a.Nonce != "" || b.Nonce != serverNonce || exchanges[1].Form().Get("code") == "" {
			t.Errorf("nonces %q and %q", a.Nonce, b.Nonce)
		}
		asked := to(srv, "/userinfo")
		scheme, token, _ := strings.Cut(asked[0].Header.Get("Authorization"), " ")
		if len(asked) != 1 || scheme != "DPoP" {
			t.Errorf("%d user info requests with %s", len(asked), scheme)
		}
		verify(t, asked[0], token)
		if got := accountInfo(t, srv, browser); !slices.Equal(got, []string{"DPoP"}) {
			t.Errorf("asked with %v", got)
		}

		// The nonce is known by now.
		p, _ := srv.Provider("acme")
		tokens, err := p.(oauth.Refresher).Refresh(t.Context(), refreshToken(t, srv))
		if err != nil || tokens.TokenType != "DPoP" {
			t.Fatalf("tokens %+v, error %v", tokens, err)
		}
		refreshes := to(srv, "/token")[2:]
		if len(refreshes) != 1 || refreshes[0].Form().Get("grant_type") != oauth.GrantRefreshToken || verify(t, refreshes[0], "").Nonce != serverNonce {
			t.Errorf("requests %+v", refreshes)
		}
	})
	t.Run("bearer tokens for a client with a key", func(t *testing.T) {
		t.Parallel()
		srv, browser, _ := run(t, newBoundIDP("Bearer"), withKey)
		if asked := to(srv, "/userinfo"); len(asked) != 1 || !strings.HasPrefix(asked[0].Header.Get("Authorization"), "Bearer ") || asked[0].Header.Get("DPoP") != "" {
			t.Errorf("requests %+v", asked)
		}
		// The type of a stored token is not known.
		if got := accountInfo(t, srv, browser); !slices.Equal(got, []string{"DPoP", "Bearer"}) {
			t.Errorf("asked with %v", got)
		}
	})
	t.Run("no key", func(t *testing.T) {
		t.Parallel()
		idp := newBoundIDP("Bearer")
		idp.optional = true
		srv, browser, q := run(t, idp)
		if got := q["dpop_jkt"]; !slices.Equal(got, []string{"another"}) {
			t.Errorf("dpop_jkt %v", got)
		}
		if got := accountInfo(t, srv, browser); !slices.Equal(got, []string{"Bearer"}) {
			t.Errorf("asked with %v", got)
		}
		for _, r := range srv.Network.Requests("idp.test") {
			if r.Header.Get("DPoP") != "" {
				t.Errorf("%s has a proof", r.URL)
			}
		}
	})
	t.Run("pushed request", func(t *testing.T) {
		t.Parallel()
		idp := newBoundIDP("DPoP")
		idp.Endpoints.PushedAuthorizationURL = issuer + "/par"
		idp.Discovery = object{"require_pushed_authorization_requests": true}
		srv, _, q := run(t, idp, withKey)
		pushed := to(srv, "/par")
		if len(pushed) != 1 || pushed[0].Form().Get("dpop_jkt") != thumbprint || q.Has("dpop_jkt") {
			t.Fatalf("requests %+v", pushed)
		}
		verify(t, pushed[0], "")
		// Its answer had a nonce, too.
		if n := len(to(srv, "/token")); n != 1 {
			t.Errorf("%d token requests", n)
		}
	})
	t.Run("two providers with one key", func(t *testing.T) {
		t.Parallel()
		idp := newBoundIDP("DPoP")
		second := discovered(withKey, func(c *genericoauth.ProviderConfig) { c.ID = "second" })
		srv := start(t, idp.IdentityProvider, []genericoauth.ProviderConfig{discovered(withKey), second}, func(c *betterauth.Config) { network(c).Handle("idp.test", idp) })
		signIn(t, srv.Client(), "acme", nil)
		signIn(t, srv.Client(), "second", nil)
		if n := len(to(srv, "/token")); n != 3 {
			t.Errorf("%d token requests, want one with a new nonce", n)
		}
	})
}

func refreshToken(t *testing.T, srv *betterauthtest.Instance) string {
	t.Helper()
	if token := accounts(t, srv, "acme")[0].RefreshToken; token != nil {
		return *token
	}
	t.Fatal("there is no refresh token")
	return ""
}
