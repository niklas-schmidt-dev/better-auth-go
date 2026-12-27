package oauth_test

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

func TestBasicCredentials(t *testing.T) {
	t.Parallel()
	for name, pair := range map[string][2]string{
		"plain":     {"alice", "secret"},
		"reserved":  {"id:with/special@chars", "secret with spaces & symbols+"},
		"colon":     {"id", "abc:def:ghi"},
		"non-ASCII": {"クライアント", "🔑secret"},
	} {
		t.Run("round trip "+name, func(t *testing.T) {
			id, secret, err := oauth.DecodeBasicCredentials(oauth.EncodeBasicCredentials(pair[0], pair[1]))
			if err != nil || id != pair[0] || secret != pair[1] {
				t.Errorf("got %q %q %v, want %q", id, secret, err, pair)
			}
		})
	}
	t.Run("form encoding", func(t *testing.T) {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice%21*%27:p%40ss+word+%281%29"))
		if got := oauth.EncodeBasicCredentials("alice!*'", "p@ss word (1)"); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	})

	basic := func(payload string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(payload)) }
	alice := strings.TrimPrefix(basic("alice:secret"), "Basic ")
	for name, tt := range map[string]struct{ header, secret, err string }{
		"plus":            {header: basic("alice:hello+world"), secret: "hello world"},
		"percent":         {header: basic("alice:hello%20world"), secret: "hello world"},
		"invalid escape":  {header: basic("alice:%ZZ"), secret: "%ZZ"},
		"lower case":      {header: "basic " + alice, secret: "secret"},
		"mixed case":      {header: "BaSiC " + alice, secret: "secret"},
		"several spaces":  {header: "Basic   " + alice, secret: "secret"},
		"other scheme":    {header: "Bearer abc", err: "not a Basic credential"},
		"no separator":    {header: basic("missing-colon"), err: "separator"},
		"empty client id": {header: basic(":secret"), err: "non-empty"},
		"empty secret":    {header: basic("id:"), err: "non-empty"},
		"not base64":      {header: "Basic !!!", err: "base64"},
	} {
		t.Run(name, func(t *testing.T) {
			id, secret, err := oauth.DecodeBasicCredentials(tt.header)
			if tt.err != "" {
				wantError(t, err, tt.err)
			} else if err != nil || id != "alice" || secret != tt.secret {
				t.Errorf("got %q %q %v, want alice %q", id, secret, err, tt.secret)
			}
		})
	}
}

func TestAuthorizationURL(t *testing.T) {
	t.Parallel()
	request := oauth.AuthorizationRequest{
		State: "state-xyz", RedirectURI: "https://app.example/callback", Scopes: []string{"openid"},
	}
	build := func(t *testing.T, endpoint string, req oauth.AuthorizationRequest, opts *oauth.AuthorizationOptions) *url.URL {
		t.Helper()
		if endpoint == "" {
			endpoint = "https://idp.example/authorize"
		}
		c := oauth.Client{ID: "client-123", Endpoints: oauth.Endpoints{AuthorizationURL: endpoint}}
		u, err := c.AuthorizationURL(req, opts)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	t.Run("extra parameters", func(t *testing.T) {
		req := request
		req.Extra = netx.Params("hd", "example.com", "identity_provider", "Google")
		q := build(t, "", req, nil).Query()
		if q.Get("identity_provider") != "Google" || q.Get("hd") != "example.com" {
			t.Errorf("query = %v", q)
		}
	})
	t.Run("no scopes", func(t *testing.T) {
		req := request
		req.Scopes = nil
		if q := build(t, "", req, nil).Query(); q.Has("scope") {
			t.Errorf("query = %v", q)
		}
	})
	t.Run("reserved parameters", func(t *testing.T) {
		req := request
		req.Nonce = "server-nonce"
		req.Extra = netx.Params("identity_provider", "OktaSSO")
		for _, name := range oauth.ReservedAuthorizationParams() {
			req.Extra.Set(name, "attacker")
		}
		want := url.Values{
			"response_type": {"code"}, "client_id": {"client-123"}, "state": {"state-xyz"}, "scope": {"openid"},
			"redirect_uri": {"https://app.example/callback"}, "nonce": {"server-nonce"}, "identity_provider": {"OktaSSO"},
		}
		if q := build(t, "", req, nil).Query(); !reflect.DeepEqual(q, want) {
			t.Errorf("query = %v, want %v", q, want)
		}
	})
	t.Run("reserved names", func(t *testing.T) {
		want := []string{"state", "client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "nonce", "scope"}
		if got := oauth.ReservedAuthorizationParams(); !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
	})
	t.Run("defaults and fixed parameters", func(t *testing.T) {
		req := request
		req.Extra = netx.Params("a", "caller", "b", "caller")
		q := build(t, "", req, &oauth.AuthorizationOptions{
			Defaults: netx.Params("a", "default", "c", "default"),
			Fixed:    netx.Params("b", "fixed"),
		}).Query()
		if q.Get("a") != "caller" || q.Get("b") != "fixed" || q.Get("c") != "default" {
			t.Errorf("query = %v", q)
		}
	})
	t.Run("many extra parameters", func(t *testing.T) {
		// Anybody can send them to the endpoint for sign-in.
		const n = 200_000
		req := request
		req.Extra = netx.Params("a", "caller")
		for i := range n {
			req.Extra.Add("p"+strconv.Itoa(i), "x")
		}
		begin := time.Now()
		q := build(t, "", req, &oauth.AuthorizationOptions{Defaults: netx.Params("a", "default")}).RawQuery
		if took := time.Since(begin); took > 10*time.Second || strings.Count(q, "&p") != n || !strings.Contains(q, "&a=caller&") || strings.Contains(q, "a=default") {
			t.Errorf("%d parameters after %s", strings.Count(q, "="), took)
		}
	})

	consent := &oauth.AuthorizationOptions{Prompt: "consent"}
	for name, tt := range map[string]struct {
		endpoint string
		opts     *oauth.AuthorizationOptions
		extra    netx.Query
		prefix   string // of the raw query
		next     string // must not follow the prefix
	}{
		"keeps the query text":             {endpoint: "?tenant=acme%20inc&value=~", prefix: "tenant=acme%20inc&value=~&"},
		"keeps empty segments":             {endpoint: "?tenant=acme&&value=~&&prompt=login", opts: consent, prefix: "tenant=acme&&value=~&&", next: "&"},
		"keeps a trailing empty segment":   {endpoint: "?prompt=login&", opts: consent, prefix: "&", next: "&"},
		"replaces a question mark name":    {endpoint: "?tenant=acme&?", extra: netx.Params("?", "new"), prefix: "tenant=acme&", next: "?"},
		"keeps a leading question mark":    {endpoint: "??state=stale", prefix: "?state=stale&"},
		"replaces parameters it also sets": {endpoint: "?prompt=login&tenant=acme%20inc", opts: consent, prefix: "tenant=acme%20inc&"},
	} {
		t.Run(name, func(t *testing.T) {
			req := request
			req.Extra = tt.extra
			u := build(t, "https://idp.example/authorize"+tt.endpoint, req, tt.opts)
			rest, ok := strings.CutPrefix(u.RawQuery, tt.prefix)
			if !ok || tt.next != "" && strings.HasPrefix(rest, tt.next) {
				t.Errorf("query = %q, want prefix %q", u.RawQuery, tt.prefix)
			}
			q := u.Query()
			if len(q["prompt"]) > 1 || len(q["?"]) > 1 || !slices.Equal(q["state"], []string{"state-xyz"}) {
				t.Errorf("query = %v", q)
			}
			if tt.opts != nil && q.Get("prompt") != "consent" {
				t.Errorf("prompt = %q", q.Get("prompt"))
			}
		})
	}

	t.Run("errors", func(t *testing.T) {
		c := oauth.Client{Endpoints: oauth.Endpoints{AuthorizationURL: "https://idp.example/authorize"}}
		if _, err := c.AuthorizationURL(request, nil); !errors.Is(err, oauth.ErrMissingClientID) {
			t.Errorf("without client id: %v", err)
		}
		c = oauth.Client{ID: "id", Endpoints: oauth.Endpoints{AuthorizationURL: "/authorize"}}
		if _, err := c.AuthorizationURL(request, nil); err == nil {
			t.Error("a relative endpoint was accepted")
		}
	})
}

// exchange sends a code exchange and returns the request the server received.
func exchange(t *testing.T, c oauth.Client, opts *oauth.TokenOptions) (*http.Request, url.Values, error) {
	t.Helper()
	s := respond(http.StatusOK, map[string]any{"access_token": "access"})
	c.HTTPClient = s.client()
	if c.Endpoints.TokenURL == "" {
		c.Endpoints.TokenURL = testTokenEndpoint
	}
	_, err := c.Exchange(t.Context(), oauth.CodeExchange{Code: "auth-code", RedirectURI: "https://rp.example/callback"}, opts)
	if err != nil {
		if s.count() > 0 {
			t.Error("a request was sent despite the error")
		}
		return nil, nil, err
	}
	r, form := s.last(t)
	return r, form, nil
}

const testTokenEndpoint = "https://idp.example/token"

func TestClientAuthentication(t *testing.T) {
	t.Parallel()
	const secretID, secret = "alice!*'", "p@ss word (1)"
	grant := url.Values{
		"grant_type": {"authorization_code"}, "code": {"auth-code"}, "redirect_uri": {"https://rp.example/callback"},
	}
	with := func(params ...string) url.Values {
		form := maps.Clone(grant)
		for pair := range slices.Chunk(params, 2) {
			form.Set(pair[0], pair[1])
		}
		return form
	}
	assertion := oauth.PrivateKeyJWT(func(_ context.Context, r oauth.AssertionRequest) (string, error) {
		return r.ClientID + "|" + r.TokenURL + "|" + r.GrantType, nil
	})
	manual := &oauth.TokenOptions{Params: netx.Params(
		"client_assertion", "manual", "client_assertion_type", oauth.ClientAssertionType)}
	custom := func(params ...string) oauth.ClientAuth {
		return oauth.ClientAuthFunc(func(_ context.Context, r *oauth.TokenRequest) error {
			for pair := range slices.Chunk(params, 2) {
				r.Body.Set(pair[0], pair[1])
			}
			return nil
		})
	}

	for name, tt := range map[string]struct {
		client  oauth.Client
		opts    *oauth.TokenOptions
		form    url.Values
		header  string
		failure string
	}{
		"default with secret":    {client: oauth.Client{ID: "id", Secret: "secret"}, form: with("client_id", "id", "client_secret", "secret")},
		"default without secret": {client: oauth.Client{ID: "id"}, form: with("client_id", "id")},
		"none":                   {client: oauth.Client{ID: "id", Auth: oauth.AuthNone}, form: with("client_id", "id")},
		"none without id":        {client: oauth.Client{Auth: oauth.AuthNone}, failure: "none token endpoint authentication requires a client id"},
		"none with secret":       {client: oauth.Client{ID: "id", Secret: "s", Auth: oauth.AuthNone}, failure: "cannot be combined with a client secret"},
		"basic": {
			client: oauth.Client{ID: secretID, Secret: secret, Auth: oauth.AuthBasic},
			form:   grant,
			header: oauth.EncodeBasicCredentials(secretID, secret),
		},
		"basic without id":     {client: oauth.Client{Secret: "s", Auth: oauth.AuthBasic}, failure: "client_secret_basic token endpoint authentication requires a client id"},
		"basic without secret": {client: oauth.Client{ID: "id", Auth: oauth.AuthBasic}, failure: "requires a client secret"},
		"basic with body secret": {
			client:  oauth.Client{ID: "id", Secret: "s", Auth: oauth.AuthBasic},
			opts:    &oauth.TokenOptions{Params: netx.Params("client_secret", "x")},
			failure: "cannot be combined with client_secret body parameters",
		},
		"post without id": {client: oauth.Client{Secret: "s", Auth: oauth.AuthPost}, failure: "client_secret_post token endpoint authentication requires a client id"},
		"post keeps the configured id": {
			client: oauth.Client{ID: "id", Secret: "secret", Auth: oauth.AuthPost},
			opts:   &oauth.TokenOptions{Params: netx.Params("client_id", "injected")},
			form:   with("client_id", "id", "client_secret", "secret"),
		},
		"assertion": {
			client: oauth.Client{ID: "id", Auth: assertion},
			form: with("client_id", "id", "client_assertion_type", oauth.ClientAssertionType,
				"client_assertion", "id|"+testTokenEndpoint+"|authorization_code"),
		},
		"assertion with secret": {client: oauth.Client{ID: "id", Secret: "s", Auth: assertion}, failure: "private_key_jwt token endpoint authentication cannot be combined with a client secret"},
		"manual assertion": {
			client: oauth.Client{ID: "id"},
			opts:   manual,
			form:   with("client_id", "id", "client_assertion", "manual", "client_assertion_type", oauth.ClientAssertionType),
		},
		"manual assertion next to a method": {client: oauth.Client{ID: "id", Auth: assertion}, opts: manual, failure: "cannot be combined with a client authentication method"},
		"custom": {
			client: oauth.Client{Auth: custom("client_key", "key", "client_secret", "secret")},
			form:   with("client_key", "key", "client_secret", "secret"),
		},
		"custom with only client_assertion":      {client: oauth.Client{Auth: custom("client_assertion", "x")}, failure: "must both be provided"},
		"custom with only client_assertion_type": {client: oauth.Client{Auth: custom("client_assertion_type", "x")}, failure: "must both be provided"},
		"unknown method":                         {client: oauth.Client{ID: "id", Secret: "s", Auth: oauth.AuthMethod("client_secret_jwt")}, failure: "unknown token endpoint authentication method"},
	} {
		t.Run(name, func(t *testing.T) {
			r, form, err := exchange(t, tt.client, tt.opts)
			if tt.failure != "" {
				wantError(t, err, tt.failure)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(form, tt.form) {
				t.Errorf("body = %v, want %v", form, tt.form)
			}
			if got := r.Header.Get("Authorization"); got != tt.header {
				t.Errorf("Authorization = %q, want %q", got, tt.header)
			}
		})
	}

	t.Run("assertion without endpoint", func(t *testing.T) {
		c := oauth.Client{ID: "id", Auth: assertion}
		_, err := c.Exchange(t.Context(), oauth.CodeExchange{}, nil)
		wantError(t, err, "requires a token endpoint")
	})
	t.Run("failing assertion", func(t *testing.T) {
		unavailable := errors.New("workload identity unavailable")
		_, _, err := exchange(t, oauth.Client{ID: "id", Auth: oauth.PrivateKeyJWT(
			func(context.Context, oauth.AssertionRequest) (string, error) { return "", unavailable })}, nil)
		if !errors.Is(err, unavailable) {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("client credentials need authentication", func(t *testing.T) {
		c := oauth.Client{ID: "id", Endpoints: oauth.Endpoints{TokenURL: testTokenEndpoint}}
		_, err := c.ClientCredentials(t.Context(), []string{"profile"}, nil)
		wantError(t, err, "cannot be used with client_credentials grant")
	})
	t.Run("static check", func(t *testing.T) {
		for _, tt := range []struct {
			auth   oauth.ClientAuth
			secret bool
			ok     bool
		}{
			{nil, false, true}, {nil, true, true}, {custom(), true, true}, {custom(), false, true},
			{oauth.AuthNone, false, true}, {oauth.AuthNone, true, false},
			{oauth.AuthBasic, true, true}, {oauth.AuthBasic, false, false},
			{oauth.AuthPost, true, true}, {oauth.AuthPost, false, false},
			{assertion, false, true}, {assertion, true, false},
		} {
			if err := oauth.CheckClientAuth(tt.auth, tt.secret); (err == nil) != tt.ok {
				t.Errorf("CheckClientAuth(%v, %t) = %v", tt.auth, tt.secret, err)
			}
		}
	})
}

func TestTokenRequestHeaders(t *testing.T) {
	t.Parallel()
	send := map[string]func(c *oauth.Client, opts *oauth.TokenOptions) error{
		"exchange": func(c *oauth.Client, opts *oauth.TokenOptions) error {
			_, err := c.Exchange(t.Context(), oauth.CodeExchange{Code: "code"}, opts)
			return err
		},
		"refresh": func(c *oauth.Client, opts *oauth.TokenOptions) error {
			_, err := c.Refresh(t.Context(), "refresh", opts)
			return err
		},
		"push": func(c *oauth.Client, opts *oauth.TokenOptions) error {
			_, err := c.Push(t.Context(), authorization(t), opts)
			return err
		},
	}
	endpoints := oauth.Endpoints{TokenURL: testTokenEndpoint, AuthorizationURL: testAuthorizeEndpoint, PushedAuthorizationURL: testPushEndpoint}
	answer := map[string]any{"access_token": "access", "request_uri": "urn:example:1"}
	for name, send := range send {
		t.Run(name+" sends them next to client authentication", func(t *testing.T) {
			s := respond(http.StatusOK, answer)
			c := &oauth.Client{ID: "id", Secret: "secret", Auth: oauth.AuthBasic, Endpoints: endpoints, HTTPClient: s.client()}
			if err := send(c, &oauth.TokenOptions{Header: http.Header{"x-custom-header": {"value"}, "accept": {"text/plain"}}}); err != nil {
				t.Fatal(err)
			}
			r, _ := s.last(t)
			if r.Header.Get("X-Custom-Header") != "value" || !slices.Equal(r.Header.Values("Accept"), []string{"text/plain"}) ||
				!slices.Equal(r.Header.Values("Authorization"), []string{oauth.EncodeBasicCredentials("id", "secret")}) {
				t.Errorf("header = %v", r.Header)
			}
		})
		t.Run(name+" refuses Authorization", func(t *testing.T) {
			for _, header := range []string{"Authorization", "authorization", "AUTHORIZATION"} {
				s := respond(http.StatusOK, answer)
				c := &oauth.Client{ID: "id", Auth: oauth.AuthNone, Endpoints: endpoints, HTTPClient: s.client()}
				err := send(c, &oauth.TokenOptions{Header: http.Header{header: {"Bearer caller"}}})
				if wantError(t, err, "only a ClientAuthFunc can"); s.count() != 0 {
					t.Errorf("%s: a request was sent", header)
				}
			}
		})
		t.Run(name+" lets custom authentication change them", func(t *testing.T) {
			s := respond(http.StatusOK, answer)
			auth := oauth.ClientAuthFunc(func(_ context.Context, r *oauth.TokenRequest) error {
				if got := r.Header.Get("X-Custom-Header"); got != "caller" || r.Pushed != (name == "push") {
					t.Errorf("hook sees X-Custom-Header %q, pushed %t", got, r.Pushed)
				}
				r.Header.Set("Authorization", "first")
				r.Header.Set("authorization", "Custom hook")
				return nil
			})
			c := &oauth.Client{ID: "id", Auth: auth, Endpoints: endpoints, HTTPClient: s.client()}
			if err := send(c, &oauth.TokenOptions{Header: http.Header{"x-custom-header": {"caller"}}}); err != nil {
				t.Fatal(err)
			}
			r, _ := s.last(t)
			if got := r.Header.Values("Authorization"); !slices.Equal(got, []string{"Custom hook"}) {
				t.Errorf("Authorization = %q", got)
			}
		})
	}
}

const (
	testAuthorizeEndpoint = "https://idp.example/authorize"
	testPushEndpoint      = "https://idp.example/par"
)

// authorization is a URL as [oauth.Client.AuthorizationURL] returns it.
func authorization(t *testing.T) *url.URL {
	t.Helper()
	u, err := url.Parse(testAuthorizeEndpoint + "?response_type=code&client_id=id&state=abc")
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestPush(t *testing.T) {
	t.Parallel()
	client := func(s *server, edit ...func(*oauth.Client)) *oauth.Client {
		c := &oauth.Client{ID: "id", HTTPClient: s.client(), Issuer: testIssuer, Endpoints: oauth.Endpoints{
			AuthorizationURL: testAuthorizeEndpoint, TokenURL: testTokenEndpoint, PushedAuthorizationURL: testPushEndpoint,
		}}
		for _, f := range edit {
			f(c)
		}
		return c
	}
	pushed := map[string]any{"request_uri": "urn:example:1", "expires_in": 60}

	t.Run("sends the parameters and keeps the query of the endpoint", func(t *testing.T) {
		t.Parallel()
		s := respond(http.StatusCreated, pushed)
		c := client(s, func(c *oauth.Client) { c.Endpoints.AuthorizationURL += "?tenant=acme%20inc&value=~" })
		u, err := c.Push(t.Context(), authorization(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := testAuthorizeEndpoint + "?tenant=acme%20inc&value=~&client_id=id&request_uri=urn%3Aexample%3A1"; u.String() != want {
			t.Errorf("URL\n got %s\nwant %s", u, want)
		}
		r, form := s.last(t)
		want := url.Values{"response_type": {"code"}, "client_id": {"id"}, "state": {"abc"}}
		if r.Method != http.MethodPost || r.URL.String() != testPushEndpoint || !reflect.DeepEqual(form, want) ||
			r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("%s %s %v, header %v", r.Method, r.URL, form, r.Header)
		}
	})
	t.Run("authenticates like a token request", func(t *testing.T) {
		t.Parallel()
		var got oauth.TokenRequest
		var assertion oauth.AssertionRequest
		custom := oauth.ClientAuthFunc(func(_ context.Context, r *oauth.TokenRequest) error { got = *r; return nil })
		signed := oauth.PrivateKeyJWT(func(_ context.Context, r oauth.AssertionRequest) (string, error) {
			assertion = r
			return "signed", nil
		})
		for _, test := range []struct {
			auth     oauth.ClientAuth
			tokenURL string
			want     string
		}{{custom, testTokenEndpoint, testTokenEndpoint}, {custom, "", testPushEndpoint}, {signed, testTokenEndpoint, testTokenEndpoint}, {signed, "", testPushEndpoint}} {
			s := respond(http.StatusCreated, pushed)
			if _, err := client(s, func(c *oauth.Client) { c.Auth, c.Endpoints.TokenURL = test.auth, test.tokenURL }).Push(t.Context(), authorization(t), nil); err != nil {
				t.Fatal(err)
			}
			if test.auth.Method() == "custom" {
				if !got.Pushed || got.URL != test.want || got.Issuer != testIssuer || got.GrantType != oauth.GrantAuthorizationCode || got.ClientID != "id" {
					t.Errorf("custom authentication got %+v", got)
				}
				continue
			}
			if want := (oauth.AssertionRequest{ClientID: "id", TokenURL: test.want, GrantType: oauth.GrantAuthorizationCode, Issuer: testIssuer}); assertion != want {
				t.Errorf("assertion for %+v, want %+v", assertion, want)
			}
			if _, form := s.last(t); form.Get("client_assertion") != "signed" || form.Get("client_assertion_type") != oauth.ClientAssertionType {
				t.Errorf("body = %v", form)
			}
		}
	})
	t.Run("refuses", func(t *testing.T) {
		t.Parallel()
		with := func(query string) *url.URL { u := authorization(t); u.RawQuery += query; return u }
		noEndpoint := func(c *oauth.Client) { c.Endpoints.PushedAuthorizationURL = "" }
		for name, test := range map[string]struct {
			server   *server
			edit     func(*oauth.Client)
			target   *url.URL
			requests int
			message  string
		}{
			"no endpoint":           {respond(201, pushed), noEndpoint, with(""), 0, "no endpoint for pushed authorization requests"},
			"a second request_uri":  {respond(201, pushed), nil, with("&request_uri=urn:example:other"), 0, "cannot include request_uri"},
			"a redirect":            {respond(307, ""), nil, with(""), 1, "HTTP redirect"},
			"a refusal":             {respond(400, map[string]any{"error": "invalid_request"}), nil, with(""), 1, "status 400: invalid_request"},
			"an incomplete answer":  {respond(201, map[string]any{"expires_in": 60}), nil, with(""), 1, "has no request_uri"},
			"a request_uri of null": {respond(201, map[string]any{"request_uri": nil}), nil, with(""), 1, "has no request_uri"},
		} {
			c := client(test.server)
			if test.edit != nil {
				test.edit(c)
			}
			_, err := c.Push(t.Context(), test.target, nil)
			if err == nil || !strings.Contains(err.Error(), test.message) || test.server.count() != test.requests {
				t.Errorf("%s: %d requests, error %v", name, test.server.count(), err)
			}
		}
	})
}

func TestRefresh(t *testing.T) {
	t.Parallel()
	refresh := func(t *testing.T, body any, opts *oauth.TokenOptions) (*oauth.Tokens, *server, error) {
		s := respond(http.StatusOK, body)
		c := oauth.Client{ID: "id", Secret: "secret", Endpoints: oauth.Endpoints{TokenURL: testTokenEndpoint}, HTTPClient: s.client()}
		tokens, err := c.Refresh(t.Context(), "old-refresh", opts)
		return tokens, s, err
	}
	t.Run("lifetimes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			for name, tt := range map[string]struct {
				body            map[string]any
				access, refresh time.Duration
			}{
				"access token":   {map[string]any{"expires_in": 3600}, time.Hour, 0},
				"both":           {map[string]any{"expires_in": 3600, "refresh_token_expires_in": 86400}, time.Hour, 24 * time.Hour},
				"strings":        {map[string]any{"expires_in": "3600"}, time.Hour, 0},
				"not reported":   {map[string]any{}, 0, 0},
				"not a duration": {map[string]any{"expires_in": "soon"}, 0, 0},
			} {
				tt.body["access_token"], tt.body["refresh_token"] = "new-access", "new-refresh"
				tokens, _, err := refresh(t, tt.body, nil)
				if err != nil {
					t.Fatal(err)
				}
				if tokens.AccessToken != "new-access" || tokens.RefreshToken != "new-refresh" {
					t.Errorf("%s: tokens = %+v", name, tokens)
				}
				at := func(d time.Duration) time.Time {
					if d == 0 {
						return time.Time{}
					}
					return time.Now().Add(d)
				}
				if !tokens.AccessTokenExpiresAt.Equal(at(tt.access)) || !tokens.RefreshTokenExpiresAt.Equal(at(tt.refresh)) {
					t.Errorf("%s: expiry %v and %v", name, tokens.AccessTokenExpiresAt, tokens.RefreshTokenExpiresAt)
				}
			}
		})
	})
	t.Run("scopes", func(t *testing.T) {
		tokens, _, err := refresh(t, map[string]any{"access_token": "a", "scope": "openid  email "}, nil)
		if err != nil || !slices.Equal(tokens.Scopes, []string{"openid", "email"}) {
			t.Errorf("scopes = %q, error = %v", tokens.Scopes, err)
		}
	})
	for name, body := range map[string]map[string]any{
		"error body":             {"error": "bad_refresh_token", "error_description": "The refresh token is incorrect or expired."},
		"empty access token":     {"access_token": ""},
		"non-string token":       {"access_token": 123},
		"response with no token": {},
	} {
		t.Run("rejects a successful status with "+name, func(t *testing.T) {
			_, _, err := refresh(t, body, nil)
			e, ok := errors.AsType[*oauth.ResponseError](err)
			if !ok {
				t.Fatalf("error = %v", err)
			}
			if want, _ := body["error"].(string); e.Code != want || e.StatusCode != http.StatusOK {
				t.Errorf("error = %+v", e)
			}
		})
	}
	t.Run("resources", func(t *testing.T) {
		want := []string{"https://api.example/a", "https://api.example/b"}
		_, s, err := refresh(t, map[string]any{"access_token": "a"}, &oauth.TokenOptions{Resources: want})
		if err != nil {
			t.Fatal(err)
		}
		if _, form := s.last(t); !slices.Equal(form["resource"], want) {
			t.Errorf("resource = %q", form["resource"])
		}
	})
	t.Run("extra parameters cannot replace the grant", func(t *testing.T) {
		_, s, err := refresh(t, map[string]any{"access_token": "a"}, &oauth.TokenOptions{Params: netx.Params(
			"grant_type", "client_credentials", "refresh_token", "attacker", "audience", "https://api.example")})
		if err != nil {
			t.Fatal(err)
		}
		want := url.Values{
			"grant_type": {"refresh_token"}, "refresh_token": {"old-refresh"}, "audience": {"https://api.example"},
			"client_id": {"id"}, "client_secret": {"secret"},
		}
		if _, form := s.last(t); !reflect.DeepEqual(form, want) {
			t.Errorf("body = %v, want %v", form, want)
		}
	})
}

func TestClientCredentials(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		body   map[string]any
		scopes []string
	}{
		"scope string":  {map[string]any{"access_token": "a", "scope": "read write"}, []string{"read", "write"}},
		"scope array":   {map[string]any{"access_token": "a", "scope": []string{"read", "write"}}, []string{"read", "write"}},
		"omitted scope": {map[string]any{"access_token": "a"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			s := respond(http.StatusOK, tt.body)
			c := oauth.Client{ID: "id", Secret: "secret", Endpoints: oauth.Endpoints{TokenURL: testTokenEndpoint}, HTTPClient: s.client()}
			tokens, err := c.ClientCredentials(t.Context(), []string{"read", "write"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tokens.AccessToken != "a" || !reflect.DeepEqual(tokens.Scopes, tt.scopes) {
				t.Errorf("tokens = %+v", tokens)
			}
			want := url.Values{
				"grant_type": {"client_credentials"}, "scope": {"read write"}, "client_id": {"id"}, "client_secret": {"secret"},
			}
			if _, form := s.last(t); !reflect.DeepEqual(form, want) {
				t.Errorf("body = %v, want %v", form, want)
			}
		})
	}
}

func TestScopes(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		in   any
		want []string
	}{
		{"openid  email ", []string{"openid", "email"}},
		{[]any{"openid", "", " profile ", 1.0}, []string{"openid", "profile"}},
		{"", []string{}},
		{nil, []string{}},
		{map[string]any{"scope": "openid"}, []string{}},
	} {
		if got := oauth.ParseTokens(map[string]any{"scope": tt.in}).Scopes; got == nil || !slices.Equal(got, tt.want) {
			t.Errorf("the scopes of %v are %#v, want %#v", tt.in, got, tt.want)
		}
	}
	got := oauth.MergeScopes("openid, email,,profile ", []string{"email", " offline_access ", "", "openid"})
	if want := "openid,email,profile,offline_access"; got != want {
		t.Errorf("MergeScopes = %q, want %q", got, want)
	}
}

func TestParseBool(t *testing.T) {
	t.Parallel()
	for in, want := range map[any]bool{true: true, "true": true, false: false, "false": false} {
		if got, ok := oauth.ParseBool(in); !ok || got != want {
			t.Errorf("ParseBool(%#v) = %t, %t", in, got, ok)
		}
	}
	for _, in := range []any{"False", "TRUE", "0", "1", 0.0, 1.0, "", " ", nil, map[string]any{}, []any{}, []any{"true"}} {
		if got, ok := oauth.ParseBool(in); ok || got {
			t.Errorf("ParseBool(%#v) = %t, %t", in, got, ok)
		}
	}
}

func TestDefaultExpiry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tokens := &oauth.Tokens{}
		tokens.ExpiresInDefault(0)
		if !tokens.AccessTokenExpiresAt.IsZero() {
			t.Error("an expiry was set without a default")
		}
		tokens.ExpiresInDefault(time.Hour)
		want := time.Now().Add(time.Hour)
		tokens.ExpiresInDefault(time.Minute)
		if !tokens.AccessTokenExpiresAt.Equal(want) {
			t.Errorf("expiry = %v, want %v", tokens.AccessTokenExpiresAt, want)
		}
	})
}

func TestPlaceholderEmail(t *testing.T) {
	t.Parallel()
	got, err := netx.PlaceholderEmail("t2_abc-1", "reddit")
	if err != nil || got != "t2_abc-1@reddit.placeholder.invalid" {
		t.Errorf("got %q, %v", got, err)
	}
	for _, identifier := range []string{"", "a b", "a@b", ".a", "a..b", "a."} {
		if got, err := netx.PlaceholderEmail(identifier, "reddit"); err == nil {
			t.Errorf("identifier %q gives %q", identifier, got)
		}
	}
}

// TestRedirectsAreRefused uses real connections: the point is that the target of
// the redirect is never contacted.
func TestRedirectsAreRefused(t *testing.T) {
	t.Parallel()
	for _, status := range []int{301, 302, 303, 307, 308} {
		reached := make(chan string, 1)
		mux := http.NewServeMux()
		mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/internal", status)
		})
		mux.HandleFunc("/internal", func(w http.ResponseWriter, r *http.Request) {
			reached <- r.Method
			_, _ = w.Write([]byte(`{"access_token":"leaked"}`))
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		c := oauth.Client{ID: "id", Secret: "secret", Endpoints: oauth.Endpoints{TokenURL: srv.URL + "/redirect"}}
		for name, send := range map[string]func() error{
			"exchange": func() error { _, err := c.Exchange(t.Context(), oauth.CodeExchange{}, nil); return err },
			"refresh":  func() error { _, err := c.Refresh(t.Context(), "refresh", nil); return err },
			"client credentials": func() error {
				_, err := c.ClientCredentials(t.Context(), nil, nil)
				return err
			},
		} {
			if err := send(); !errors.Is(err, oauth.ErrRedirect) {
				t.Errorf("%s with status %d: error = %v", name, status, err)
			}
		}
		if len(reached) > 0 {
			t.Fatalf("status %d: the redirect was followed", status)
		}

		req, err := oauth.GetBearer(t.Context(), srv.URL+"/redirect", "token")
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		if err := (oauth.Fetcher{FollowRedirects: true}).JSON(req, &body); err != nil || body["access_token"] != "leaked" {
			t.Errorf("FollowRedirects with status %d: %v, %v", status, body, err)
		}
	}
}

func TestFetcher(t *testing.T) {
	t.Parallel()
	const endpoint = "https://idp.example/token?secret=hunter2"
	do := func(t *testing.T, s *server, f oauth.Fetcher) (*oauth.Response, error) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		f.Client = s.client()
		return f.Do(req)
	}
	for _, status := range []int{200, 304, 400, 401} {
		res, err := do(t, respond(status, "{}"), oauth.Fetcher{})
		if err != nil || res.StatusCode != status {
			t.Errorf("status %d: %v, %v", status, res, err)
		}
	}
	t.Run("size limit", func(t *testing.T) {
		_, err := do(t, respond(200, strings.Repeat("x", 11)), oauth.Fetcher{MaxBytes: 10})
		wantError(t, err, "exceeds 10 bytes")
		if _, err := do(t, respond(200, strings.Repeat("x", 10)), oauth.Fetcher{MaxBytes: 10}); err != nil {
			t.Error(err)
		}
		_, err = do(t, respond(200, strings.Repeat("x", 1<<20+1)), oauth.Fetcher{})
		wantError(t, err, "exceeds 1048576 bytes")
	})
	t.Run("errors", func(t *testing.T) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
		var out map[string]any
		f := oauth.Fetcher{Client: respond(401, map[string]any{"error": "invalid_client", "error_description": "Unknown client"}).client()}
		err := f.JSON(req, &out)
		e, ok := errors.AsType[*oauth.ResponseError](err)
		if !ok || e.StatusCode != 401 || e.Code != "invalid_client" || e.Description != "Unknown client" || len(e.Body) == 0 {
			t.Errorf("error = %#v", err)
		}
		f.Client = respond(200, "<html>").client()
		wantError(t, f.JSON(req, &out), "not valid JSON")
		failing := &server{answer: func(*http.Request) (int, any, error) { return 0, nil, errRefused }}
		f.Client = failing.client()
		if err := f.JSON(req, &out); !errors.Is(err, errRefused) {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("byte order mark", func(t *testing.T) {
		const mark = "\ufeff"
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
		var out map[string]any
		if err := (oauth.Fetcher{Client: respond(200, mark+`{"a":"`+mark+`"}`).client()}).JSON(req, &out); err != nil || out["a"] != mark {
			t.Errorf("%v, %v", out, err)
		}
		wantError(t, oauth.Fetcher{Client: respond(200, mark+mark+"{}").client()}.JSON(req, &out), "not valid JSON")
		err := oauth.Fetcher{Client: respond(400, mark+`{"error":"invalid_grant"}`).client()}.JSON(req, &out)
		if e, ok := errors.AsType[*oauth.ResponseError](err); !ok || e.Code != "invalid_grant" {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("errors hide the query", func(t *testing.T) {
		for name, s := range map[string]*server{
			"status":   respond(500, "{}"),
			"redirect": respond(302, ""),
			"network":  {answer: func(*http.Request) (int, any, error) { return 0, nil, errRefused }},
			"body":     respond(200, "<html>"),
		} {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
			var out map[string]any
			err := oauth.Fetcher{Client: s.client()}.JSON(req, &out)
			if err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s: error = %v", name, err)
			}
			wantError(t, err, "idp.example")
		}
	})
	t.Run("default timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			s := &server{answer: func(r *http.Request) (int, any, error) {
				<-r.Context().Done()
				return 0, nil, r.Context().Err()
			}}
			if _, err := do(t, s, oauth.Fetcher{}); err == nil {
				t.Error("no error")
			}
			if waited := time.Since(start); waited != 10*time.Second {
				t.Errorf("gave up after %v", waited)
			}
		})
	})
}

// redirects answers every request with a redirect to the next URL and the last one
// with an empty object. It keeps the headers of the requests.
type redirects struct {
	to   []string
	seen []http.Header
}

func (r *redirects) RoundTrip(req *http.Request) (*http.Response, error) {
	r.seen = append(r.seen, req.Header.Clone())
	res := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: req}
	if n := len(r.seen); n <= len(r.to) {
		res.StatusCode = http.StatusFound
		res.Header.Set("Location", r.to[n-1])
	}
	return res, nil
}

func TestRedirectedCredentials(t *testing.T) {
	t.Parallel()
	const start = "https://api.idp.example/me?key=hunter2"
	send := func(t *testing.T, r *redirects, policy func(*http.Request, []*http.Request) error) error {
		req, err := oauth.GetBearer(t.Context(), start, "token")
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Cookie", "a=b")
		req.Header.Set("Proxy-Authorization", "Basic x")
		req.Header.Set("X-Version", "1")
		_, err = oauth.Fetcher{Client: &http.Client{Transport: r, CheckRedirect: policy}, FollowRedirects: true}.Do(req)
		return err
	}
	for name, c := range map[string]struct {
		to   []string
		kept bool
	}{
		"path":                      {[]string{"/v2/me"}, true},
		"same origin, written out":  {[]string{"https://API.idp.example:443/v2/me"}, true},
		"other port":                {[]string{"https://api.idp.example:8443/me"}, false},
		"other scheme":              {[]string{"http://api.idp.example/me"}, false},
		"other scheme, same port":   {[]string{"http://api.idp.example:443/me"}, false},
		"subdomain":                 {[]string{"https://eu.api.idp.example/me"}, false},
		"other host":                {[]string{"https://evil.example/me"}, false},
		"other origin and back":     {[]string{"https://api.idp.example:8443/me", start}, false},
		"other origin after a path": {[]string{"/v2/me", "https://api.idp.example:8443/me"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := &redirects{to: c.to}
			if err := send(t, r, nil); err != nil || len(r.seen) != len(c.to)+1 {
				t.Fatalf("%d requests, %v", len(r.seen), err)
			}
			last := r.seen[len(c.to)]
			for _, name := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
				if (last.Get(name) != "") != c.kept {
					t.Errorf("%s = %q", name, last.Get(name))
				}
			}
			if !c.kept && strings.Contains(last.Get("Referer"), "hunter2") {
				t.Errorf("Referer = %q", last.Get("Referer"))
			}
			if last.Get("X-Version") != "1" {
				t.Error("another header is missing")
			}
		})
	}
	t.Run("own policy", func(t *testing.T) {
		t.Parallel()
		r := &redirects{to: []string{"https://eu.api.idp.example/me", "/again"}}
		err := send(t, r, func(next *http.Request, via []*http.Request) error {
			if next.Header.Get("Authorization") != "" {
				t.Error("the policy sees the credentials")
			}
			if len(via) == 2 {
				return errRefused
			}
			next.Header.Set("Authorization", "Bearer regional")
			return nil
		})
		if !errors.Is(err, errRefused) || len(r.seen) != 2 || r.seen[1].Get("Authorization") != "Bearer regional" {
			t.Errorf("%d requests, %v, %v", len(r.seen), r.seen, err)
		}
	})
	t.Run("limit", func(t *testing.T) {
		t.Parallel()
		r := &redirects{to: slices.Repeat([]string{"/me"}, 20)}
		err := send(t, r, nil)
		if wantError(t, err, "stopped after 10 redirects"); len(r.seen) != 10 {
			t.Errorf("%d requests", len(r.seen))
		}
	})
}
