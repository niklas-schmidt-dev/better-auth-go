package oauthprovider_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func TestCleanIssuer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string][2]string{
		"https":              {"https://auth.example.com", "https://auth.example.com"},
		"http stays":         {"http://auth.example.com", "http://auth.example.com"},
		"localhost":          {"http://localhost:3000", "http://localhost:3000"},
		"loopback address":   {"http://127.0.0.1:3000", "http://127.0.0.1:3000"},
		"query":              {"https://auth.example.com?foo=bar", "https://auth.example.com"},
		"fragment":           {"https://auth.example.com#section", "https://auth.example.com"},
		"query and fragment": {"https://auth.example.com?foo=bar#section", "https://auth.example.com"},
		"trailing slash":     {"https://auth.example.com/", "https://auth.example.com"},
		"path":               {"https://auth.example.com/api/auth", "https://auth.example.com/api/auth"},
		"everything":         {"http://auth.example.com:8080/path/?query=value#hash", "http://auth.example.com:8080/path"},
		"no URL":             {"not a url", "not a url"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := oauthprovider.CleanIssuer(c[0]); got != c[1] {
				t.Errorf("got %q, want %q", got, c[1])
			}
		})
	}
}

func TestErrorURL(t *testing.T) {
	t.Parallel()
	got := oauthprovider.ErrorURL("/error?source=oauth#retry", "invalid_request", "Missing parameter", nil, "", false)
	if want := "/error?source=oauth&error=invalid_request&error_description=Missing+parameter#retry"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSignedQuery(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{noUser: true})
	sign := func() netx.Query {
		return netx.ParseQuery(e.p.SignQuery("client_id=a&scope=openid&resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example&custom=x", ""))
	}
	signature := func(q netx.Query) string { s, _ := q.Get("sig"); return s }
	// One whose signature contains a plus sign.
	withPlus := func() netx.Query {
		for i := range 1000 {
			q := netx.ParseQuery(e.p.SignQuery("client_id=a&n="+strings.Repeat("x", i), ""))
			if strings.Contains(signature(q), "+") {
				return q
			}
		}
		t.Fatal("no signature with a plus sign")
		return nil
	}
	urlSafe := strings.NewReplacer("+", "-", "/", "_", "=", "")
	for name, c := range map[string]struct {
		query func() string
		valid bool
	}{
		"as signed": {func() string { return sign().String() }, true},
		"reordered": {func() string { q := sign(); slices.Reverse(q); return q.String() }, true},
		"repeated values reordered": {func() string {
			q := sign()
			slices.SortStableFunc(q, func(a, b netx.Param) int { return strings.Compare(b.Value, a.Value) })
			return q.String()
		}, true},
		"changed":        {func() string { q := sign(); q.Set("client_id", "b"); return q.String() }, false},
		"removed":        {func() string { q := sign(); q.Del("scope"); return q.String() }, false},
		"added resource": {func() string { q := sign(); q.Add("resource", "https://c.example"); return q.String() }, false},
		"base64url decoded once": {func() string {
			q := withPlus()
			q.Set("sig", urlSafe.Replace(signature(q)))
			s, _ := url.PathUnescape(q.String())
			return s
		}, true},
		"standard base64": {func() string {
			q := sign()
			if !strings.HasSuffix(signature(q), "=") {
				t.Error("the signature is not in standard base64")
			}
			return q.String()
		}, true},
		"standard base64 with plus decoded once": {func() string { s, _ := url.PathUnescape(withPlus().String()); return s }, true},
		"no signature":                           {func() string { q := sign(); q.Del("sig"); return q.String() }, false},
		"empty signature":                        {func() string { q := sign(); q.Set("sig", ""); return q.String() }, false},
		"two signatures":                         {func() string { q := sign(); q.Add("sig", "other"); return q.String() }, false},
		"two valid signatures": {func() string {
			q := sign()
			q.Add("sig", urlSafe.Replace(signature(q)))
			return q.String()
		}, false},
		"padding only": {func() string { q := sign(); q.Set("sig", "=="); return q.String() }, false},
		"empty":        {func() string { return "" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if q := c.query(); e.p.VerifyQuery(q) != c.valid {
				t.Errorf("valid is %t for %s", !c.valid, q)
			}
		})
	}
	t.Run("names its parameters", func(t *testing.T) {
		t.Parallel()
		names := url.Values(sign().Values())["ba_param"]
		want := []string{"ba_iat", "ba_param", "client_id", "custom", "exp", "resource", "scope"}
		if !slices.Equal(names, want) {
			t.Errorf("ba_param is %v, want %v", names, want)
		}
	})
	t.Run("long padding", func(t *testing.T) {
		t.Parallel()
		q := sign()
		q.Set("sig", strings.Repeat("=", 1<<20)+"a")
		begin := time.Now()
		// Quadratic work would take minutes, and a busy machine may need a second.
		if e.p.VerifyQuery(q.String()) || time.Since(begin) > 10*time.Second {
			t.Error("accepted, or too slow")
		}
	})
	t.Run("expires", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := start(t, nil, options{noUser: true})
			q := e.p.SignQuery("client_id=a", "")
			time.Sleep(10*time.Minute - time.Second)
			if !e.p.VerifyQuery(q) {
				t.Error("expired too early")
			}
			time.Sleep(2 * time.Second)
			if e.p.VerifyQuery(q) {
				t.Error("still valid after its lifetime")
			}
		})
	})
}

func TestQueryHelpers(t *testing.T) {
	t.Parallel()
	q := netx.ParseQuery("prompt=login+consent&client_id=abc&resource=a&resource=b&max_age=0")
	t.Run("input", func(t *testing.T) {
		t.Parallel()
		got := oauthprovider.QueryInput(q)
		want := map[string]any{"prompt": "login consent", "client_id": "abc", "resource": []any{"a", "b"}, "max_age": "0"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
		if got := oauthprovider.QueryInput(nil); len(got) != 0 {
			t.Errorf("empty query gives %v", got)
		}
	})
	t.Run("prompt", func(t *testing.T) {
		t.Parallel()
		once := oauthprovider.WithoutPrompt(q, "login")
		if got := once.String(); got != "prompt=consent&client_id=abc&resource=a&resource=b&max_age=0" {
			t.Errorf("without login: %s", got)
		}
		if got := oauthprovider.WithoutPrompt(once, "consent").String(); got != "client_id=abc&resource=a&resource=b&max_age=0" {
			t.Errorf("without any: %s", got)
		}
		if got := oauthprovider.WithoutPrompt(once, "login").String(); got != once.String() {
			t.Errorf("absent value changes the query: %s", got)
		}
	})
	t.Run("max_age", func(t *testing.T) {
		t.Parallel()
		if got := oauthprovider.WithoutMaxAge(q).String(); got != "prompt=login+consent&client_id=abc&resource=a&resource=b" {
			t.Errorf("got %s", got)
		}
	})
	t.Run("original stays", func(t *testing.T) {
		if got := q.String(); got != "prompt=login+consent&client_id=abc&resource=a&resource=b&max_age=0" {
			t.Errorf("changed to %s", got)
		}
	})
	t.Run("canonical", func(t *testing.T) {
		t.Parallel()
		got := string(oauthprovider.CanonicalQuery(netx.ParseQuery("scope=openid&resource=b&client_id=x&resource=a")))
		if got != "client_id=x&resource=a&resource=b&scope=openid" {
			t.Errorf("got %s", got)
		}
	})
	t.Run("times", func(t *testing.T) {
		t.Parallel()
		if got := oauthprovider.Millis(1774295570569); got.UnixMilli() != 1774295570569 {
			t.Errorf("got %v", got)
		}
		for _, n := range []float64{0, -1, 9e15} {
			if got := oauthprovider.Millis(n); !got.IsZero() {
				t.Errorf("%v gives %v", n, got)
			}
		}
	})
}

func TestAuthorizeSignedOut(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)

	t.Run("login page", func(t *testing.T) {
		t.Parallel()
		u := wantPage(t, e.open(t, e.Client(), c, params{"sig": "forged", "ba_pl": "forged", "utm": "x"}), "/login")
		wantQuery(t, u, params{"response_type": "code", "client_id": c.ClientID, "scope": "openid", "redirect_uri": callback, "utm": "x", "ba_pl": ""})
		if s := u.Query()["sig"]; len(s) != 1 || s[0] == "forged" {
			t.Errorf("sig is %v", s)
		}
		if !e.p.VerifyQuery(u.RawQuery) {
			t.Error("the query is not signed")
		}
	})
	t.Run("unknown client", func(t *testing.T) {
		t.Parallel()
		u := wantPage(t, e.open(t, e.Client(), c, params{"client_id": "unknown"}), e.BaseURL+"/error")
		wantQuery(t, u, params{"error": "invalid_client", "error_description": "client not found"})
	})
	t.Run("prompt none", func(t *testing.T) {
		t.Parallel()
		u := wantPage(t, e.open(t, e.Client(), c, params{"prompt": "none"}), callback)
		wantQuery(t, u, params{"error": "login_required", "error_description": "authentication required", "state": "state-1", "iss": e.BaseURL})
	})
	t.Run("script gets JSON", func(t *testing.T) {
		t.Parallel()
		res := e.Client().Get(t, authorizePath(c, nil)).Want(t, http.StatusOK).Decode[oauthprovider.RedirectResult](t)
		if !res.Redirect || !strings.HasPrefix(res.URL, "/login?") {
			t.Errorf("got %+v", res)
		}
	})
	t.Run("no headers", func(t *testing.T) {
		t.Parallel()
		_, err := e.p.API.Authorize.Call(t.Context(), oauthprovider.AuthorizeInput{Parameters: map[string]any{"client_id": c.ClientID}})
		wantCallError(t, err, http.StatusUnauthorized, "invalid_request")
	})
}

func TestAuthorizeWithoutCodeGrant(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { c.GrantTypes = []string{oauth.GrantClientCredentials} })
	e.user.Open(t, "/oauth2/authorize?client_id=x").Want(t, http.StatusNotFound)
}

func TestAuthorizeResponse(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	t.Run("code", func(t *testing.T) {
		t.Parallel()
		u := wantPage(t, e.open(t, e.user, c, nil), callback)
		wantQuery(t, u, params{"state": "state-1", "iss": e.BaseURL, "error": ""})
		if code := u.Query().Get("code"); len(code) != 32 {
			t.Errorf("code is %q", code)
		}
	})
	t.Run("issuer equals metadata", func(t *testing.T) {
		t.Parallel()
		m, err := e.p.API.ServerMetadata.Call(t.Context(), betterauth.None{})
		if err != nil {
			t.Fatal(err)
		}
		wantQuery(t, e.open(t, e.user, c, nil), params{"iss": m.Issuer})
	})
	t.Run("form", func(t *testing.T) {
		t.Parallel()
		_, query, _ := strings.Cut(authorizePath(c, nil), "?")
		form, _ := url.ParseQuery(query)
		u := wantPage(t, target(t, e.user.Post(t, "/oauth2/authorize", form)), callback)
		if u.Query().Get("code") == "" {
			t.Errorf("no code in %s", u)
		}
	})
	t.Run("query of the redirect URI stays", func(t *testing.T) {
		t.Parallel()
		uri := "https://rp.example.com/callback?tenant=a"
		c := e.client(t, func(in *clientInput) { in.RedirectURIs = []string{uri} })
		wantQuery(t, e.open(t, e.user, c, params{"redirect_uri": uri}), params{"tenant": "a", "state": "state-1"})
	})
	t.Run("codes are stored as hashes", func(t *testing.T) {
		t.Parallel()
		code := e.code(t, c, nil)
		rows, err := e.DB().Find[betterauth.Verification](t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range rows {
			if strings.Contains(v.Identifier+v.Value, code) {
				t.Error("the code is stored in the clear")
			}
		}
	})
}

func TestMaxAge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, nil)
		c, consenting := e.client(t), e.client(t, needsConsent)
		time.Sleep(time.Minute)

		wantPage(t, e.open(t, e.user, c, params{"max_age": "0"}), "/login")
		wantPage(t, e.open(t, e.user, c, params{"max_age": "3600"}), callback)
		wantPage(t, e.open(t, e.user, c, params{"max_age": "60"}), callback)
		wantPage(t, e.open(t, e.user, c, params{"max_age": "59"}), "/login")
		// Time on the consent page must not count.
		if u := wantPage(t, e.open(t, e.user, consenting, params{"max_age": "3600"}), "/consent"); u.Query().Has("max_age") {
			t.Errorf("max_age is still in %s", u)
		}
		u := wantPage(t, e.open(t, e.user, c, params{"max_age": "30", "prompt": "none"}), callback)
		wantQuery(t, u, params{"error": "login_required"})
		for _, invalid := range []string{"-1", "1.5", "abc", "", "   "} {
			u := wantPage(t, e.open(t, e.user, c, params{"max_age": invalid}), callback)
			wantQuery(t, u, params{"error": "invalid_request"})
		}
	})
}

// TestLoginAfterMaxAge goes through the login that max_age has asked for.
func TestLoginAfterMaxAge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, nil)
		c := e.client(t)
		time.Sleep(time.Minute)
		u := wantPage(t, e.open(t, e.user, c, params{"max_age": "0", "prompt": "login"}), "/login")
		time.Sleep(time.Second)
		signIn := map[string]any{"email": betterauthtest.TestUser().Email, "password": betterauthtest.TestUser().Password, "oauth_query": u.RawQuery}
		if u := target(t, e.user.Post(t, "/sign-in/email", signIn)); u.Query().Get("code") == "" {
			t.Errorf("sent to %s instead of a code", u)
		}
	})
}

func TestEssentialACR(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	for name, tc := range map[string]struct {
		acr  string
		code string // "" for success
	}{
		"voluntary":                   {`{"values":["1"]}`, ""},
		"essential value":             {`{"essential":true,"value":"1"}`, "access_denied"},
		"essential values":            {`{"essential":true,"values":["1"]}`, "access_denied"},
		"essential without value":     {`{"essential":true}`, ""},
		"current in values":           {`{"essential":true,"values":["1","0"]}`, ""},
		"value and values match":      {`{"essential":true,"value":"0","values":["0"]}`, ""},
		"value and values contradict": {`{"essential":true,"value":"0","values":["1"]}`, "access_denied"},
		"value is a number":           {`{"essential":true,"value":1}`, "invalid_request"},
		"values is a string":          {`{"essential":true,"values":"1"}`, "invalid_request"},
		"null":                        {`null`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := wantPage(t, e.open(t, e.user, c, params{"claims": `{"id_token":{"acr":` + tc.acr + `}}`}), callback)
			wantQuery(t, u, params{"error": tc.code, "state": "state-1"})
			if (u.Query().Get("code") != "") != (tc.code == "") {
				t.Errorf("sent to %s", u)
			}
		})
	}
	for name, claims := range map[string]string{
		"no JSON": "{not json", "a list": "[]", "a string": `"x"`, "null": "null", "userinfo is no object": `{"userinfo":[]}`,
		"member is no object": `{"userinfo":{"name":true}}`, "id_token is no object": `{"id_token":"x"}`,
	} {
		t.Run("malformed/"+name, func(t *testing.T) {
			t.Parallel()
			u := wantPage(t, e.open(t, e.user, c, params{"claims": claims}), callback)
			wantQuery(t, u, params{"error": "invalid_request", "error_description": "claims must be a valid Claims request object"})
		})
	}
}

func TestRequestURI(t *testing.T) {
	t.Parallel()
	var calls betterauthtest.Recorder[string]
	var clientID string
	stored := map[string]map[string]string{}
	e := start(t, func(c *config) {
		c.Scopes = append(oauthprovider.DefaultScopes(), "admin")
		c.ResolveRequestURI = func(ctx context.Context, u oauthprovider.RequestURI) (netx.Query, error) {
			_ = calls.Record(ctx, u.URI)
			if u.ClientID != clientID || stored[u.URI] == nil {
				return nil, nil
			}
			q := netx.Query{}
			for name, value := range stored[u.URI] {
				q.Add(name, value)
			}
			return q, nil
		}
	})
	c := e.client(t)
	clientID = c.ClientID
	base := map[string]string{
		"response_type": "code", "redirect_uri": callback, "scope": "openid", "state": "par-state",
		"code_challenge": oauth.CodeChallenge(verifier), "code_challenge_method": "S256",
	}
	with := func(change map[string]string) map[string]string {
		m := map[string]string{}
		for _, src := range []map[string]string{base, change} {
			for k, v := range src {
				m[k] = v
			}
		}
		return m
	}
	stored["urn:ok"] = base
	stored["urn:marker"] = with(map[string]string{"ba_pl": "session"})
	stored["urn:prompt"] = with(map[string]string{"prompt": "consent login"})
	stored["urn:bad-age"] = with(map[string]string{"max_age": "x"})
	open := func(t *testing.T, query string) *url.URL {
		return target(t, e.Client().Open(t, "/oauth2/authorize?"+query))
	}

	t.Run("no client", func(t *testing.T) {
		u := wantPage(t, open(t, "request_uri=urn:ok"), e.BaseURL+"/error")
		wantQuery(t, u, params{"error": "invalid_request", "error_description": "client_id is required"})
		if calls.Len() != 0 {
			t.Error("looked up without a client")
		}
	})
	t.Run("login page gets the stored parameters", func(t *testing.T) {
		u := wantPage(t, open(t, "request_uri=urn:ok&client_id="+clientID), "/login")
		wantQuery(t, u, params{"response_type": "code", "client_id": clientID, "scope": "openid", "redirect_uri": callback, "state": "par-state"})
		if u.Query().Has("request_uri") {
			t.Error("request_uri is still there")
		}
	})
	t.Run("reserved marker", func(t *testing.T) {
		if u := open(t, "request_uri=urn:marker&client_id="+clientID); u.Query().Has("ba_pl") {
			t.Errorf("a client can claim that the post-login step is done: %s", u)
		}
	})
	t.Run("other parameters of the URL do not count", func(t *testing.T) {
		u := wantPage(t, open(t, "request_uri=urn:ok&prompt=none&scope=openid+admin&client_id="+clientID), "/login")
		wantQuery(t, u, params{"scope": "openid", "prompt": ""})
	})
	t.Run("stored parameters are validated", func(t *testing.T) {
		u := wantPage(t, open(t, "request_uri=urn:bad-age&client_id="+clientID), callback)
		wantQuery(t, u, params{"error": "invalid_request", "state": "par-state"})
	})
	t.Run("prompt in any order", func(t *testing.T) {
		wantQuery(t, wantPage(t, open(t, "request_uri=urn:prompt&client_id="+clientID), "/login"), params{"prompt": "consent login"})
	})
	t.Run("unknown", func(t *testing.T) {
		u := wantPage(t, open(t, "request_uri=urn:gone&client_id="+clientID), e.BaseURL+"/error")
		wantQuery(t, u, params{"error": "invalid_request_uri", "error_description": "request_uri is invalid or expired"})
	})
}

// TestAuthorizeProtocolErrors covers errors that are found before the request is
// complete, and where they go.
func TestAuthorizeProtocolErrors(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	errorPage := e.BaseURL + "/error"
	for name, tc := range map[string]struct {
		change   params
		page     string
		code     string
		text     string
		fragment bool
	}{
		"response_type token":            {params{"response_type": "token"}, callback, "unsupported_response_type", "", true},
		"token with response_mode query": {params{"response_type": "token", "response_mode": "query"}, callback, "unsupported_response_type", "", false},
		"code with fragment":             {params{"response_type": "id_token", "response_mode": "fragment"}, callback, "unsupported_response_type", "", true},
		"response_type twice":            {params{"response_type": "code|code"}, callback, "invalid_request", "response_type must not appear more than once", false},
		"no response_type":               {params{"response_type": "-"}, callback, "invalid_request", "response_type is required", false},
		"no response_type, foreign URI":  {params{"response_type": "-", "redirect_uri": "https://evil.example.com"}, errorPage, "invalid_request", "", false},
		"token, foreign URI":             {params{"response_type": "token", "redirect_uri": "https://evil.example.com"}, errorPage, "unsupported_response_type", "", false},
		"request object":                 {params{"request": "x.y.z"}, callback, "request_not_supported", "request object not supported", false},
		"empty request object":           {params{"request": ""}, callback, "request_not_supported", "", false},
		"request_uri":                    {params{"request_uri": "urn:x"}, callback, "request_uri_not_supported", "request_uri not supported", false},
		"empty request_uri":              {params{"request_uri": ""}, callback, "request_uri_not_supported", "", false},
		"request and request_uri":        {params{"request": "x", "request_uri": "urn:x"}, callback, "invalid_request", "request and request_uri cannot be used together", false},
		"no client":                      {params{"client_id": "-"}, errorPage, "invalid_request", "client_id is required", false},
		"unknown prompt":                 {params{"prompt": "maybe"}, callback, "invalid_request", "prompt: unsupported prompt value: maybe", false},
		"none with login":                {params{"prompt": "none login"}, callback, "invalid_request", "prompt: prompt=none cannot be combined with other prompt values", false},
		"no account page":                {params{"prompt": "select_account"}, errorPage, "unsupported_prompt_select_account", "unsupported prompt type", false},
		"malformed resource":             {params{"resource": "nope"}, callback, "invalid_target", "resource: resource must be an absolute URI", false},
		"one malformed resource":         {params{"resource": api + "|nope"}, callback, "invalid_target", "resource: resource must be an absolute URI", false},
		"resource with fragment":         {params{"resource": api + "#x"}, callback, "invalid_target", "resource: resource must not contain a fragment", false},
		"plain challenge":                {params{"code_challenge_method": "plain"}, callback, "invalid_request", "", false},
		"dpop_jkt":                       {params{"dpop_jkt": "short"}, callback, "invalid_request", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := wantPage(t, e.open(t, e.user, c, tc.change), tc.page)
			got := u.Query()
			if tc.fragment {
				got, _ = url.ParseQuery(u.Fragment)
			}
			if got.Get("error") != tc.code || tc.text != "" && got.Get("error_description") != tc.text {
				t.Errorf("sent to %s", u)
			}
			if tc.page == callback && (got.Get("state") != "state-1" || got.Get("iss") != e.BaseURL) {
				t.Errorf("state or iss is missing in %s", u)
			}
		})
	}
}

func TestAuthorizeErrorOrder(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		c.Resources, c.AnyClientResource = []oauthprovider.ResourceConfig{{Identifier: api}}, true
	})
	errorPage := e.BaseURL + "/error"
	disabled, noCode := e.client(t), e.client(t, machine())
	patch[oauthprovider.Client](t, e, db.Patch{"disabled": true}, db.Eq("clientId", disabled.ClientID))
	optional := e.client(t, noPKCE)
	c := e.client(t, public)
	want := func(t *testing.T, u *url.URL, page, code, description string) {
		t.Helper()
		wantPage(t, u, page)
		wantQuery(t, u, params{"error": code})
		if description != "" {
			wantQuery(t, u, params{"error_description": description})
		}
	}

	t.Run("client before redirect URI", func(t *testing.T) {
		t.Parallel()
		p := params{"redirect_uri": "http://rp.example.com/callback"}
		want(t, e.open(t, e.user, &oauthprovider.ClientInfo{ClientID: "no-such-client"}, p), errorPage, "invalid_client", "client not found")
		want(t, e.open(t, e.user, disabled, p), errorPage, "client_disabled", "client is disabled")
		want(t, e.open(t, e.user, noCode, p), errorPage, "unauthorized_client", "client is not authorized to use the authorization_code grant")
	})
	t.Run("no redirect URI", func(t *testing.T) {
		t.Parallel()
		want(t, e.open(t, e.user, c, params{"redirect_uri": "-"}), errorPage, "invalid_redirect", "redirect_uri is required")
	})
	t.Run("one after the other", func(t *testing.T) {
		t.Parallel()
		p := params{
			"redirect_uri": "http://rp.example.com/callback", "scope": "openid not-a-scope", "claims": "{not json",
			"resource": "https://unknown.example.com", "code_challenge": "-", "code_challenge_method": "-",
		}
		step := func(change params, page, code, description string) {
			t.Helper()
			for k, v := range change {
				p[k] = v
			}
			want(t, e.open(t, e.user, c, p), page, code, description)
		}
		step(nil, errorPage, "invalid_request", "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)")
		step(params{"redirect_uri": "https://rp.example.com/other"}, errorPage, "invalid_redirect", "invalid redirect uri")
		step(params{"redirect_uri": callback}, callback, "invalid_scope", "The following scopes are invalid: not-a-scope")
		step(params{"scope": "profile"}, callback, "invalid_request", "openid scope must be requested when using the claims parameter")
		step(params{"scope": "openid"}, callback, "invalid_request", "claims must be a valid Claims request object")
		step(params{"claims": `{"id_token":{"acr":{"essential":true,"value":"urn:example:mfa"}}}`}, callback, "access_denied", "essential acr requirement cannot be met")
		step(params{"claims": "-"}, callback, "invalid_target", "requested resource https://unknown.example.com is not configured")
		step(params{"resource": api}, callback, "invalid_request", "pkce is required for public clients")
		step(params{"code_challenge": oauth.CodeChallenge(verifier), "code_challenge_method": "S256"}, callback, "", "")
	})
	t.Run("half of PKCE", func(t *testing.T) {
		t.Parallel()
		for _, missing := range []string{"code_challenge", "code_challenge_method"} {
			want(t, e.open(t, e.user, optional, params{missing: "-"}), callback, "invalid_request", "code_challenge and code_challenge_method must both be provided")
		}
	})
}

func TestConsentCoverage(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: "https://b.example.com"}}
		c.AnyClientResource = true
	})
	userID := e.userID(t)
	consented := func(t *testing.T) *oauthprovider.ClientInfo {
		c := e.client(t, needsConsent)
		err := e.DB().Insert(t.Context(), &oauthprovider.Consent{ClientID: c.ClientID, UserID: &userID, Scopes: []string{"openid"}, CreatedAt: time.Now(), UpdatedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	const nameAndEmail = `{"userinfo":{"name":null,"email":null}}`
	accept := func(t *testing.T, u *url.URL, change map[string]any) *url.URL {
		t.Helper()
		in := map[string]any{"accept": true, "oauth_query": u.RawQuery}
		for k, v := range change {
			in[k] = v
		}
		return target(t, e.user.Post(t, "/oauth2/consent", in))
	}
	stored := func(t *testing.T, c *oauthprovider.ClientInfo) *oauthprovider.Consent {
		return only[oauthprovider.Consent](t, e, db.Eq("clientId", c.ClientID))
	}

	t.Run("covered", func(t *testing.T) {
		t.Parallel()
		wantPage(t, e.open(t, e.user, consented(t), nil), callback)
	})
	t.Run("new resource", func(t *testing.T) {
		t.Parallel()
		wantPage(t, e.open(t, e.user, consented(t), params{"resource": api}), "/consent")
	})
	t.Run("new resource without interaction", func(t *testing.T) {
		t.Parallel()
		u := wantPage(t, e.open(t, e.user, consented(t), params{"resource": api, "prompt": "none"}), callback)
		wantQuery(t, u, params{"error": "consent_required", "error_description": "End-User consent is required", "state": "state-1"})
	})
	t.Run("no consent without interaction", func(t *testing.T) {
		t.Parallel()
		u := wantPage(t, e.open(t, e.user, e.client(t, needsConsent), params{"prompt": "none"}), callback)
		wantQuery(t, u, params{"error": "consent_required", "error_description": "End-User consent is required", "iss": e.BaseURL})
	})
	t.Run("new claim", func(t *testing.T) {
		t.Parallel()
		u := wantPage(t, e.open(t, e.user, consented(t), params{"claims": `{"userinfo":{"email":null}}`}), "/consent")
		wantQuery(t, u, params{"claims": `{"userinfo":{"email":null}}`})
	})
	t.Run("resources are stored", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, needsConsent)
		u := wantPage(t, e.open(t, e.user, c, params{"resource": api + "|https://b.example.com"}), "/consent")
		wantPage(t, accept(t, u, nil), callback)
		if got := stored(t, c).Resources; !slices.Equal(got, []string{api, "https://b.example.com"}) {
			t.Errorf("stored %v", got)
		}
	})
	t.Run("only accepted claims are stored", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, needsConsent)
		u := e.open(t, e.user, c, params{"claims": nameAndEmail})
		wantPage(t, accept(t, u, map[string]any{"claims": map[string]any{"userinfo": map[string]any{"name": nil}}}), callback)
		if got := stored(t, c).UserInfo; !slices.Equal(got, []string{"name"}) {
			t.Errorf("stored %v", got)
		}
	})
	t.Run("all claims refused", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, needsConsent)
		u := e.open(t, e.user, c, params{"claims": nameAndEmail})
		wantPage(t, accept(t, u, map[string]any{"claims": "{}"}), callback)
		if got := stored(t, c).UserInfo; got == nil || len(got) != 0 {
			t.Errorf("stored %v", got)
		}
	})
	t.Run("more than requested", func(t *testing.T) {
		t.Parallel()
		u := e.open(t, e.user, e.client(t, needsConsent), params{"claims": `{"userinfo":{"name":null}}`})
		in := map[string]any{"accept": true, "oauth_query": u.RawQuery, "claims": map[string]any{"userinfo": map[string]any{"email": nil}}}
		wantError(t, e.user.Post(t, "/oauth2/consent", in), http.StatusBadRequest, "invalid_request", "Claim not originally requested")
		in = map[string]any{"accept": true, "oauth_query": u.RawQuery, "scope": "openid profile"}
		wantError(t, e.user.Post(t, "/oauth2/consent", in), http.StatusBadRequest, "invalid_request", "Scope not originally requested")
	})
	t.Run("denied", func(t *testing.T) {
		t.Parallel()
		u := e.open(t, e.user, e.client(t, needsConsent), nil)
		u = wantPage(t, accept(t, u, map[string]any{"accept": false}), callback)
		wantQuery(t, u, params{"error": "access_denied", "error_description": "User denied access", "state": "state-1", "iss": e.BaseURL})
	})
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		u := e.open(t, e.user, e.client(t, needsConsent), nil)
		res, err := e.p.API.Consent.Call(t.Context(), oauthprovider.ConsentInput{Accept: true, Query: &u.RawQuery}, as(e.user))
		if err != nil {
			t.Fatal(err)
		}
		if !res.Redirect || !strings.HasPrefix(res.URL, callback+"?code=") {
			t.Errorf("got %+v", res)
		}
	})
}

func TestSignedQueryOutlivesCode(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, func(c *config) {
			c.Lifetimes.Code, c.Lifetimes.SignedQuery = 5*time.Minute, 20*time.Minute
		})
		u := wantPage(t, e.open(t, e.user, e.client(t, needsConsent), nil), "/consent")
		accept := func() reply {
			return e.user.Post(t, "/oauth2/consent", map[string]any{"accept": true, "oauth_query": u.RawQuery})
		}
		time.Sleep(301 * time.Second)
		wantPage(t, target(t, accept()), callback)
		code := only[betterauth.Verification](t, e)
		if left := time.Until(code.ExpiresAt); !within(left, 5*time.Minute, time.Second) {
			t.Errorf("the code expires in %s", left)
		}
		time.Sleep(900 * time.Second)
		wantError(t, accept(), http.StatusBadRequest, "invalid_signature", "")
	})
}

func TestCheckRedirect(t *testing.T) {
	t.Parallel()
	const registered, preview = "https://app.example.com/api/auth/callback", "https://pr-123.preview.example.com/api/auth/callback"
	e := start(t, func(c *config) {
		c.CheckRedirect = func(_ context.Context, c oauthprovider.RedirectCheck) (bool, error) {
			if strings.Contains(c.URI, "throw-error") {
				return false, errors.New("lookup failed")
			}
			u, err := netx.ParseURL(c.URI)
			return c.Matches || slices.Contains(c.Registered, registered) && err == nil && u.Scheme == "https" &&
				strings.HasSuffix(u.Hostname, ".preview.example.com") && u.Port == "" && u.Path == "/api/auth/callback" && u.Query == "", nil
		}
	})
	c := e.client(t, func(in *clientInput) { in.RedirectURIs = []string{registered} })
	open := func(t *testing.T, change params) *url.URL { return e.open(t, e.user, c, change) }

	t.Run("accepts", func(t *testing.T) {
		t.Parallel()
		wantPage(t, open(t, params{"redirect_uri": preview}), preview)
	})
	t.Run("registered one stays valid", func(t *testing.T) {
		t.Parallel()
		wantQuery(t, wantPage(t, open(t, params{"redirect_uri": registered, "scope": "unknown"}), registered), params{"error": "invalid_scope"})
	})
	t.Run("early errors reach an accepted URI", func(t *testing.T) {
		t.Parallel()
		wantQuery(t, wantPage(t, open(t, params{"redirect_uri": preview, "request": "x"}), preview), params{"error": "request_not_supported", "state": "state-1"})
	})
	for name, uri := range map[string]string{
		"other path": "https://pr-123.preview.example.com/other-callback", "query": preview + "?next=/evil",
		"port":           "https://pr-123.preview.example.com:8443/api/auth/callback",
		"lookalike host": "https://pr-123.preview.example.com.evil.test/api/auth/callback", "failing check": "https://throw-error.example.com/callback",
		"userinfo": "https://user:pw@pr-123.preview.example.com/api/auth/callback",
	} {
		t.Run("refuses/"+name, func(t *testing.T) {
			t.Parallel()
			wantQuery(t, wantPage(t, open(t, params{"redirect_uri": uri}), e.BaseURL+"/error"), params{"error": "invalid_redirect"})
			wantPage(t, open(t, params{"redirect_uri": uri, "request": "x"}), e.BaseURL+"/error")
		})
	}
}

// TestCheckRedirectNeedsSafeURI has a check that accepts everything.
func TestCheckRedirectNeedsSafeURI(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		c.CheckRedirect = func(context.Context, oauthprovider.RedirectCheck) (bool, error) { return true, nil }
	})
	c := e.client(t)
	for name, uri := range map[string]string{
		"fragment": callback + "#x", "userinfo": "https://user:pw@rp.example.com/callback", "script": "javascript:alert(1)", "http": "http://rp.example.com/callback",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := wantPage(t, e.open(t, e.user, c, params{"redirect_uri": uri, "request": "x"}), e.BaseURL+"/error")
			wantQuery(t, u, params{"error": "request_not_supported"})
			wantPage(t, e.open(t, e.user, c, params{"redirect_uri": uri}), e.BaseURL+"/error")
		})
	}
	t.Run("invalid_redirect for userinfo", func(t *testing.T) {
		t.Parallel()
		u := e.open(t, e.user, c, params{"redirect_uri": "https://user:pw@rp.example.com/callback"})
		wantQuery(t, u, params{"error": "invalid_redirect"})
	})
}

func TestRequireOpenID(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { c.RequireOpenID = true })
	c := e.client(t)
	for name, scope := range map[string]string{"no scope": "-", "empty scope": "", "other scopes": "profile email"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			u := wantPage(t, e.open(t, e.user, c, params{"scope": scope}), callback)
			wantQuery(t, u, params{"error": "invalid_scope", "state": "state-1", "code": ""})
		})
	}
	t.Run("openid", func(t *testing.T) {
		t.Parallel()
		if u := wantPage(t, e.open(t, e.user, c, nil), callback); u.Query().Get("code") == "" {
			t.Errorf("sent to %s", u)
		}
	})
	t.Run("foreign redirect URI", func(t *testing.T) {
		t.Parallel()
		u := wantPage(t, e.open(t, e.user, c, params{"scope": "profile", "redirect_uri": "https://evil.example.com/callback"}), e.BaseURL+"/error")
		wantQuery(t, u, params{"error": "invalid_redirect"})
	})
	consent := func(t *testing.T, scope string) *url.URL {
		u := wantPage(t, e.open(t, e.user, e.client(t, needsConsent), params{"scope": "openid profile email"}), "/consent")
		return wantPage(t, target(t, e.user.Post(t, "/oauth2/consent", map[string]any{"accept": true, "scope": scope, "oauth_query": u.RawQuery})), callback)
	}
	t.Run("consent with openid", func(t *testing.T) {
		t.Parallel()
		if u := consent(t, "openid profile"); u.Query().Get("code") == "" {
			t.Errorf("sent to %s", u)
		}
	})
	t.Run("consent without openid", func(t *testing.T) {
		t.Parallel()
		wantQuery(t, consent(t, "profile email"), params{"error": "invalid_scope", "code": ""})
	})
}

func TestPlainOAuth(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	for name, scope := range map[string]string{"other scopes": "profile", "no scope": "-", "empty scope": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if u := wantPage(t, e.open(t, e.user, c, params{"scope": scope, "nonce": "n"}), callback); u.Query().Get("code") == "" {
				t.Errorf("sent to %s", u)
			}
		})
	}
	t.Run("default scopes are those of the client", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, func(in *clientInput) { in.Scope = ptr("openid profile") })
		if got := e.grant(t, c, params{"scope": "-"}).Scope; got != "openid profile" {
			t.Errorf("scope is %q", got)
		}
	})
}

func TestVetoedCode(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{server: func(c *betterauth.Config) {
		c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return betterauth.ErrCancelWrite }
	}})
	u := wantPage(t, e.open(t, e.user, e.client(t), nil), callback)
	wantQuery(t, u, params{"error": "server_error", "error_description": "unable to issue an authorization code", "state": "state-1", "iss": e.BaseURL, "code": ""})
}

func TestLoopbackRedirects(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t, public, func(in *clientInput) {
		in.ApplicationType = ptr(oauthprovider.ApplicationNative)
		in.RedirectURIs = []string{
			"http://localhost/callback?source=cli", "http://localhost:3000/portful-callback", "http://127.0.0.1/callback", "http://[::1]:80/six",
		}
	})
	for name, uri := range map[string]string{
		"localhost": "http://localhost:51234/callback?source=cli", "registered with another port": "http://localhost:51234/portful-callback",
		"address": "http://127.0.0.1:51234/callback", "no port": "http://localhost/portful-callback", "IPv6": "http://[::1]:5000/six",
	} {
		t.Run("accepts "+name, func(t *testing.T) {
			t.Parallel()
			u := e.open(t, e.user, c, params{"redirect_uri": uri})
			want, _ := url.Parse(uri)
			wantPage(t, u, page(want))
			wantQuery(t, u, params{"source": want.Query().Get("source"), "state": "state-1"})
			if u.Query().Get("code") == "" {
				t.Errorf("no code in %s", u)
			}
		})
	}
	for name, tc := range map[string][2]string{
		"path":               {"http://localhost:51234/other?source=cli", "invalid_redirect"},
		"query":              {"http://localhost:51234/callback?source=other", "invalid_redirect"},
		"protocol":           {"https://localhost:51234/callback?source=cli", "invalid_redirect"},
		"subdomain":          {"http://tenant.localhost:51234/callback?source=cli", "invalid_redirect"},
		"fragment":           {"http://localhost:51234/callback?source=cli#fragment", "invalid_request"},
		"empty fragment":     {"http://localhost:51234/callback?source=cli#", "invalid_request"},
		"userinfo":           {"http://user:password@localhost:51234/callback?source=cli", "invalid_redirect"},
		"scheme casing":      {"HTTP://localhost:51234/callback?source=cli", "invalid_redirect"},
		"host casing":        {"http://LOCALHOST:51234/callback?source=cli", "invalid_redirect"},
		"dot segment":        {"http://localhost:51234/path/../callback?source=cli", "invalid_redirect"},
		"empty query marker": {"http://127.0.0.1:51234/callback?", "invalid_redirect"},
		"IPv4 shorthand":     {"http://127.1:51234/callback", "invalid_redirect"},
	} {
		t.Run("refuses changed "+name, func(t *testing.T) {
			t.Parallel()
			u := wantPage(t, e.open(t, e.user, c, params{"redirect_uri": tc[0]}), e.BaseURL+"/error")
			wantQuery(t, u, params{"error": tc[1], "code": ""})
		})
	}
}

func TestResourceURI(t *testing.T) {
	t.Parallel()
	for uri, valid := range map[string]bool{
		"https://api.example.com": true, "http://internal.svc/api": true, "urn:example:api": true,
		"https://api.example.com#x": false, "https://api.example.com#": false, "/api": false, "": false,
		"javascript:alert(1)": false, "data:text/plain,x": false, "vbscript:x": false,
	} {
		if err := oauthprovider.ResourceURI(uri).Validate(); (err == nil) != valid {
			t.Errorf("%q: %v", uri, err)
		}
	}
	b, _ := json.Marshal(oauthprovider.Resources{"https://a.example"})
	if string(b) != `"https://a.example"` {
		t.Errorf("one resource encodes as %s", b)
	}
}
