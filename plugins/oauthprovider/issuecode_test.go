package oauthprovider_test

import (
	"context"
	"encoding/json/v2"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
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

// coder is a plugin with an endpoint that issues codes without a redirect.
type coder struct {
	p *oauthprovider.Plugin
	// signIn creates a session for the user in the same request.
	signIn bool
	// before does something else first, with the parameters of the request.
	before func(ctx context.Context, r *betterauth.Request, q netx.Query) (netx.Query, error)
	amr    []string
	data   map[string]any
}

type coderInput struct {
	Parameters map[string]any `json:",embed"`
}

const issuePath = "/test/issue-code"

func (*coder) ID() string { return "coder" }

func (c *coder) Register(reg *betterauth.Registry) error {
	reg.OnInit(func(context.Context) error { c.p, _ = reg.Auth().Plugin[*oauthprovider.Plugin](); return nil })
	post := func(name, path string) betterauth.Spec {
		return betterauth.Spec{Name: name, Methods: []string{"POST"}, Path: path, Use: []betterauth.Middleware{betterauth.NeedSession}}
	}
	reg.Endpoint(
		betterauth.NewEndpoint(post("issueCode", issuePath), func(ctx context.Context, r *betterauth.Request, in *coderInput) (map[string]any, error) {
			s, q := r.Session(), queryOf(in.Parameters)
			if c.signIn {
				created, err := r.SignIn(ctx, &s.User, betterauth.SignInOptions{Method: "test"})
				if err != nil {
					return nil, err
				}
				s = &betterauth.SessionUser{Session: *created, User: s.User}
			}
			if c.before != nil {
				var err error
				if q, err = c.before(ctx, r, q); err != nil {
					return nil, err
				}
			}
			issued, err := c.p.IssueCode(ctx, r, oauthprovider.CodeInput{Query: q, Session: s, AMR: c.amr, ServerData: c.data})
			if err != nil {
				return nil, err
			}
			return map[string]any{"code": issued.Code, "redirect": issued.RedirectURL, "expires": issued.ExpiresAt, "session": s.Session.ID}, nil
		}),
		betterauth.NewEndpoint(post("checkCode", "/test/check-code"), func(ctx context.Context, r *betterauth.Request, in *coderInput) (map[string]any, error) {
			checked, err := c.p.CheckAuthorization(ctx, r, queryOf(in.Parameters))
			if err != nil {
				return nil, err
			}
			return map[string]any{"query": checked.Query.String(), "client": checked.Client.ClientID}, nil
		}),
	)
	return nil
}

func queryOf(params map[string]any) netx.Query {
	q := netx.Query{}
	for _, name := range slices.Sorted(maps.Keys(params)) {
		if list, ok := params[name].([]any); ok {
			for _, v := range list {
				q.Add(name, v.(string))
			}
		} else {
			q.Add(name, params[name].(string))
		}
	}
	return q
}

// codes is a server with a [coder].
type codeServer struct {
	*env
	plugin *coder
}

func coding(tb testing.TB, plugin *coder, change func(c *config), opts ...options) *codeServer {
	tb.Helper()
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	o.plugins = append(o.plugins, plugin)
	return &codeServer{start(tb, change, o), plugin}
}

// ask holds the parameters of a request as the endpoint gets them, with the secret of
// a client that sends it in the form.
func ask(c *oauthprovider.ClientInfo, change params) object {
	in := object{}
	for name, v := range pushForm(c, change) {
		in[name] = v
		if strings.Contains(v, "|") {
			var list []any
			for part := range strings.SplitSeq(v, "|") {
				list = append(list, part)
			}
			in[name] = list
		}
	}
	if _, ok := in["client_secret"]; !ok && text(c.AuthMethod) == "client_secret_post" {
		in["client_secret"] = c.Secret
	}
	return in
}

func (x *codeServer) issue(tb testing.TB, in object, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	return x.user.Post(tb, issuePath, in, opts...)
}

func (x *codeServer) got(tb testing.TB, r reply) string {
	tb.Helper()
	code, _ := r.Want(tb, 200).Decode[object](tb)["code"].(string)
	if code == "" {
		tb.Fatalf("no code in %s", r.Body)
	}
	return code
}

// row returns what is stored for a code.
func (x *codeServer) row(tb testing.TB, code string) object {
	tb.Helper()
	id, err := x.p.StoredToken(tb.Context(), oauthprovider.Token{Kind: oauthprovider.KindCode, Value: code})
	if err != nil {
		tb.Fatal(err)
	}
	v, err := x.Verifications.Get(tb.Context(), id)
	if err != nil {
		tb.Fatal(err)
	}
	var out object
	if err := json.Unmarshal([]byte(v.Value), &out); err != nil {
		tb.Fatal(err)
	}
	return out
}

func inForm(in *clientInput) { in.AuthMethod = ptr("client_secret_post") }

func TestIssueCode(t *testing.T) {
	t.Parallel()
	x := coding(t, &coder{}, anyResource)
	if _, err := x.createResource(t, files, settings{}); err != nil {
		t.Fatal(err)
	}
	c, pub, inHeader := x.client(t, inForm), x.client(t, public), x.client(t)

	t.Run("same as after a redirect", func(t *testing.T) {
		t.Parallel()
		change := params{"scope": "openid profile", "resource": files, "claims": `{"userinfo":{"email":null}}`}
		r := x.issue(t, ask(c, change)).Want(t, 200)
		issued := r.Decode[object](t)
		stored := x.row(t, issued["code"].(string))
		if want := x.row(t, x.code(t, c, change)); !equalJSON(t, stored, want) {
			t.Errorf("stored %v, want %v", stored, want)
		}
		// Servers of Better Auth redeem it as well.
		delete(stored, "sessionId")
		want := object{"type": "authorization_code", "userId": x.userID(t), "authTime": stored["authTime"], "resource": list(files), "query": object{
			"response_type": "code", "client_id": c.ClientID, "redirect_uri": callback, "scope": "openid profile", "state": "state-1", "resource": files,
			"code_challenge": oauth.CodeChallenge(verifier), "code_challenge_method": "S256", "claims": change["claims"],
		}}
		if at, ok := stored["authTime"].(float64); !ok || at < 1e12 || !equalJSON(t, stored, want) {
			t.Errorf("stored %v, want %v", stored, want)
		}
		if q := stored["query"].(map[string]any); q["client_secret"] != nil || stored["serverContext"] != nil || stored["acr"] != nil {
			t.Errorf("stored %v", stored)
		}
		u, err := url.Parse(issued["redirect"].(string))
		if err != nil || page(u) != callback {
			t.Fatal(u, err)
		}
		wantQuery(t, u, params{"code": issued["code"].(string), "state": "state-1", "iss": x.BaseURL})
		expires, err := time.Parse(time.RFC3339, issued["expires"].(string))
		if err != nil || !within(time.Until(expires), 10*time.Minute, 5*time.Second) {
			t.Errorf("expires at %s, %v", expires, err)
		}
		decodeTokens(t, x.token(t, c, exchange(issued["code"].(string), form{"client_id": c.ClientID, "client_secret": c.Secret})))
	})
	t.Run("without a redirect URI", func(t *testing.T) {
		t.Parallel()
		r := x.issue(t, ask(pub, params{"redirect_uri": "-"})).Want(t, 200)
		if got := r.Decode[object](t); got["redirect"] != "" {
			t.Errorf("got %v", got)
		}
		code := x.got(t, r)
		if _, ok := x.row(t, code)["query"].(map[string]any)["redirect_uri"]; ok {
			t.Error("a redirect URI is stored")
		}
		decodeTokens(t, x.token(t, pub, exchange(code, form{"redirect_uri": "-"})))
		wantError(t, x.token(t, pub, exchange(code, form{"redirect_uri": "-"})), 400, "invalid_grant", "")
	})
	t.Run("client", func(t *testing.T) {
		t.Parallel()
		in := ask(c, nil)
		delete(in, "client_secret")
		wantError(t, x.issue(t, in), 400, "invalid_client", "")
		wantError(t, x.issue(t, ask(pub, nil), basic(inHeader)), 401, "invalid_client", "")
		code := x.got(t, x.issue(t, ask(inHeader, params{"client_id": ""}), basic(inHeader)))
		if got := x.row(t, code)["query"].(map[string]any)["client_id"]; got != inHeader.ClientID {
			t.Errorf("client_id is %v", got)
		}
	})
	t.Run("DPoP", func(t *testing.T) {
		t.Parallel()
		key, other := newProofKey(t), newProofKey(t)
		proof := func() betterauthtest.RequestOption {
			return withProof(key.proof(t, "POST", x.BaseURL+issuePath, ""))
		}
		bound := func(code string) {
			t.Helper()
			if got := x.row(t, code)["query"].(map[string]any)["dpop_jkt"]; got != key.thumbprint(t) {
				t.Errorf("dpop_jkt is %v", got)
			}
			wantError(t, x.token(t, pub, exchange(code)), 400, "invalid_dpop_proof", "")
			decodeTokens(t, x.token(t, pub, exchange(code), key.forToken(t, x.env)))
		}
		bound(x.got(t, x.issue(t, ask(pub, params{"dpop_jkt": key.thumbprint(t)}))))
		bound(x.got(t, x.issue(t, ask(pub, nil), proof())))
		refused := proof()
		wantError(t, x.issue(t, ask(pub, params{"dpop_jkt": other.thumbprint(t)}), refused), 400, "invalid_dpop_proof", "")
		bound(x.got(t, x.issue(t, ask(pub, nil), refused)))
		wantError(t, x.issue(t, ask(pub, nil), refused), 400, "invalid_dpop_proof", "")
	})
	t.Run("consent", func(t *testing.T) {
		t.Parallel()
		c := x.client(t, inForm, needsConsent)
		wantError(t, x.issue(t, ask(c, nil)), 400, "consent_required", "End-User consent is required")
		userID := x.userID(t)
		if err := x.DB().Insert(t.Context(), &oauthprovider.Consent{ClientID: c.ClientID, UserID: &userID, Scopes: []string{"openid"}, CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		x.got(t, x.issue(t, ask(c, nil)))
		wantError(t, x.issue(t, ask(c, params{"scope": "openid email"})), 400, "consent_required", "")
	})
	for name, tc := range map[string]struct {
		change params
		code   string
	}{
		"foreign redirect URI": {params{"redirect_uri": "https://evil.example.com/callback"}, "invalid_redirect"},
		"no challenge":         {params{"code_challenge": "-", "code_challenge_method": "-"}, "invalid_request"},
		"scope":                {params{"scope": "openid nothing"}, "invalid_scope"},
		"resource":             {params{"resource": "https://unknown.example.com"}, "invalid_target"},
		"claims":               {params{"claims": "{}", "scope": "profile"}, "invalid_request"},
		"request_uri":          {params{"request_uri": uriPrefix + "abc"}, "invalid_request"},
		"request object":       {params{"request": "x.y.z"}, "request_not_supported"},
		"prompt":               {params{"prompt": "consent"}, "interaction_required"},
		"new sign-in":          {params{"prompt": "login"}, "login_required"},
		"max_age":              {params{"max_age": "0"}, "login_required"},
		"unknown client":       {params{"client_id": "nobody"}, "invalid_client"},
	} {
		t.Run("refuses/"+name, func(t *testing.T) {
			t.Parallel()
			in := ask(c, tc.change)
			r := wantError(t, x.issue(t, in), 400, tc.code, "")
			if r.Location() != "" {
				t.Errorf("sent to %s", r.Location())
			}
			// What does not depend on the user is known before.
			check := x.user.Post(t, "/test/check-code", in)
			if slices.Contains([]string{"prompt", "new sign-in", "max_age"}, name) {
				check.Want(t, 200)
			} else {
				wantError(t, check, 400, tc.code, "")
			}
		})
	}
	t.Run("another user", func(t *testing.T) {
		t.Parallel()
		// An endpoint that mixes sessions up, or keeps one for too long.
		x := coding(t, &coder{}, nil)
		c := x.client(t, inForm)
		s := &betterauth.SessionUser{Session: betterauth.Session{ID: "x", UserID: "somebody", ExpiresAt: time.Now().Add(time.Hour)}, User: betterauth.User{ID: "else"}}
		call := func(s *betterauth.SessionUser) error {
			var err error
			x.plugin.before = func(ctx context.Context, r *betterauth.Request, q netx.Query) (netx.Query, error) {
				_, err = x.p.IssueCode(ctx, r, oauthprovider.CodeInput{Query: q, Session: s})
				return q, err
			}
			x.issue(t, ask(c, nil))
			return err
		}
		wantCallError(t, call(s), 400, "login_required")
		s.User.ID, s.Session.ExpiresAt = "somebody", time.Now().Add(-time.Second)
		wantCallError(t, call(s), 400, "login_required")
		if call(nil) == nil {
			t.Error("a code without a session")
		}
	})
	t.Run("without codes", func(t *testing.T) {
		t.Parallel()
		x := coding(t, &coder{}, func(c *config) { c.GrantTypes = []string{oauth.GrantClientCredentials} })
		in := object{"client_id": "x"}
		wantError(t, x.issue(t, in), 400, "unsupported_response_type", "the authorization_code grant is disabled")
		wantError(t, x.user.Post(t, "/test/check-code", in), 400, "unsupported_response_type", "")
	})
	t.Run("vetoed", func(t *testing.T) {
		t.Parallel()
		x := coding(t, &coder{}, nil, options{server: func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return betterauth.ErrCancelWrite }
		}})
		wantError(t, x.issue(t, ask(x.client(t, inForm), nil)), 500, "server_error", "unable to issue an authorization code")
	})
	// A server that accepts only pushed requests: this one comes from the client, too.
	t.Run("pushed requests", func(t *testing.T) {
		t.Parallel()
		for name, change := range map[string]func(in *clientInput){"by the server": nil, "by the client": func(in *clientInput) { in.RequirePushedRequests = ptr(true) }} {
			x := coding(t, &coder{}, func(c *config) { pushing(c); c.PushedRequests.Required = change == nil })
			if change == nil {
				change = func(*clientInput) {}
			}
			c := x.client(t, inForm, change)
			wantQuery(t, x.open(t, x.user, c, nil), params{"error": "invalid_request"})
			x.got(t, x.issue(t, ask(c, nil)))
			in := ask(c, nil)
			delete(in, "client_secret")
			wantError(t, x.issue(t, in), 400, "invalid_client", "")
			uri := x.push(t, c, params{"client_secret": c.Secret})
			wantError(t, x.issue(t, object{"client_id": c.ClientID, "client_secret": c.Secret, "request_uri": uri}), 400, "invalid_request", "pass the authorization request parameters, not a request_uri")
			if t.Failed() {
				t.Fatal(name)
			}
		}
	})
}

func equalJSON(tb testing.TB, a, b any) bool {
	tb.Helper()
	x, err := json.Marshal(a, json.Deterministic(true))
	if err != nil {
		tb.Fatal(err)
	}
	y, err := json.Marshal(b, json.Deterministic(true))
	if err != nil {
		tb.Fatal(err)
	}
	return string(x) == string(y)
}

// TestIssueCodePolicy asks the callbacks of the configuration.
func TestIssueCodePolicy(t *testing.T) {
	t.Parallel()
	const high = "urn:example:acr:mfa"
	step := func(i oauthprovider.Interaction) string { return parameter(i.Query, "step") }
	var strong atomic.Bool
	var seen betterauthtest.Recorder[attempt]
	var policy atomic.Pointer[func() (bool, error)]
	allow := func() (bool, error) { return false, nil }
	policy.Store(&allow)
	x := coding(t, &coder{}, func(c *config) {
		c.SignUp.Next = func(_ context.Context, i oauthprovider.Interaction) (string, error) {
			if step(i) == "sign-up" {
				return "/complete", nil
			}
			i.Query.Del("client_id") // it is only a copy
			return "", nil
		}
		c.PostLogin = oauthprovider.PostLogin{Page: "/post", Needed: func(_ context.Context, i oauthprovider.Interaction) (bool, error) {
			i.Query.Set("reference", "changed")
			return step(i) == "post-login", nil
		}, Reference: func(_ context.Context, i oauthprovider.Interaction) (string, error) {
			if parameter(i.Query, "client_id") == "" {
				return "changed", nil
			}
			return parameter(i.Query, "reference"), nil
		}}
		c.AuthContext = oauthprovider.AuthContextConfig{Supported: []string{"0", high}, Resolve: func(context.Context, oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
			if strong.Load() {
				return oauthprovider.AuthContext{ACR: high}, nil
			}
			return oauthprovider.AuthContext{}, nil
		}}
		c.BeforeAuthorization = func(ctx context.Context, a attempt) (bool, error) {
			if err := seen.Record(ctx, a); err != nil {
				return false, err
			}
			return (*policy.Load())()
		}
	})
	c := x.client(t, inForm)
	const essential = `{"id_token":{"acr":{"essential":true,"values":["` + high + `"]}}}`
	// The outcome is the same as for a browser that must not show a page.
	for _, tc := range []struct {
		change params
		strong bool
		want   string // the error
	}{
		{nil, false, ""}, {params{"max_age": "0"}, false, "login_required"}, {params{"max_age": "3600"}, false, ""},
		{params{"claims": essential}, false, "access_denied"}, {params{"claims": essential}, true, ""},
		{params{"step": "sign-up"}, false, "interaction_required"}, {params{"step": "post-login"}, false, "interaction_required"},
	} {
		strong.Store(tc.strong)
		change := params{"prompt": "none"}
		maps.Copy(change, tc.change)
		if u := wantPage(t, x.open(t, x.user, c, change), callback); u.Query().Get("error") != tc.want {
			t.Errorf("%v: sent to %s", tc, u)
		}
		r := x.issue(t, ask(c, tc.change))
		if tc.want == "" {
			x.got(t, r)
		} else {
			wantError(t, r, 400, tc.want, "")
		}
	}
	strong.Store(false)
	if got := x.row(t, x.got(t, x.issue(t, ask(c, params{"reference": "org"})))); got["referenceId"] != "org" {
		t.Errorf("stored %v", got)
	}

	seen.Reset()
	x.got(t, x.issue(t, ask(c, params{"max_age": "300"})))
	if a := seen.Last(t); a.Pushed || a.Session.User.ID != x.userID(t) || parameter(a.Query, "max_age") != "300" || parameter(a.Query, "client_secret") != "" {
		t.Errorf("asked about %+v", a)
	}
	refuse := func() (bool, error) { return false, oauthprovider.Error(400, "access_denied", "") }
	policy.Store(&refuse)
	wantError(t, x.issue(t, ask(c, nil)), 400, "access_denied", "the authorization request was refused")
	again := func() (bool, error) { return true, nil }
	policy.Store(&again)
	wantError(t, x.issue(t, ask(c, nil)), 400, "login_required", "beforeAuthorization requires a new sign-in")
}

// TestIssueCodeAfterSignIn signs the user in with the request that issues the code.
func TestIssueCodeAfterSignIn(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var forced atomic.Bool
		var seen betterauthtest.Recorder[attempt]
		x := coding(t, &coder{signIn: true}, func(c *config) {
			c.BeforeAuthorization = func(ctx context.Context, a attempt) (bool, error) { return forced.Load(), seen.Record(ctx, a) }
		}, options{server: func(c *betterauth.Config) { c.Session.UpdateAge = -1 }})
		c := x.client(t, inForm)
		time.Sleep(time.Minute)
		for _, change := range []params{{"prompt": "login"}, {"max_age": "0"}, {"prompt": "login", "max_age": "300"}} {
			r := x.issue(t, ask(c, change))
			stored := x.row(t, x.got(t, r))
			q := stored["query"].(map[string]any)
			if q["prompt"] != nil || q["max_age"] != nil || stored["sessionId"] != r.Decode[object](t)["session"] || stored["authTime"] != float64(time.Now().UnixMilli()) {
				t.Errorf("stored %v", stored)
			}
			// The hook sees what the client has sent.
			if a := seen.Last(t); parameter(a.Query, "prompt") != change["prompt"] || parameter(a.Query, "max_age") != change["max_age"] {
				t.Errorf("asked about %s", a.Query)
			}
		}
		wantError(t, x.issue(t, ask(c, params{"prompt": "login consent"})), 400, "interaction_required", "")
		// It would be asked about the new session, which cannot happen here.
		forced.Store(true)
		wantError(t, x.issue(t, ask(c, nil)), 400, "login_required", "")
		forced.Store(false)
		// The session of the browser was only extended.
		x.plugin.signIn = false
		time.Sleep(time.Minute)
		r := wantError(t, x.issue(t, ask(c, params{"prompt": "login"})), 400, "login_required", "the request requires a new sign-in")
		if r.Header.Get("Set-Cookie") == "" {
			t.Error("the session was not extended")
		}
	})
}

// TestIssueCodeFollowUp issues the code in a later request, for a client that the
// endpoint remembers.
func TestIssueCodeFollowUp(t *testing.T) {
	t.Parallel()
	stored := netx.Query{}
	x := coding(t, &coder{before: func(_ context.Context, _ *betterauth.Request, q netx.Query) (netx.Query, error) {
		for _, p := range stored {
			q.Set(p.Name, p.Value)
		}
		return q, nil
	}}, nil)
	c, pub, key, other := x.client(t, inForm), x.client(t, public), newProofKey(t), newProofKey(t)
	without := func(c *oauthprovider.ClientInfo) object {
		in := ask(c, nil)
		delete(in, "client_id")
		return in
	}
	stored = netx.Params("client_id", pub.ClientID)
	if got := x.row(t, x.got(t, x.issue(t, without(pub))))["query"].(map[string]any)["client_id"]; got != pub.ClientID {
		t.Errorf("client_id is %v", got)
	}
	wantError(t, x.issue(t, ask(c, nil)), 400, "invalid_client", "")
	stored = netx.Params("client_id", pub.ClientID, "dpop_jkt", key.thumbprint(t))
	proof := func(k proofKey) betterauthtest.RequestOption {
		return withProof(k.proof(t, "POST", x.BaseURL+issuePath, ""))
	}
	wantError(t, x.issue(t, without(pub), proof(other)), 400, "invalid_dpop_proof", "")
	for _, opts := range [][]betterauthtest.RequestOption{{proof(key)}, nil} { // the key is known without a proof
		if got := x.row(t, x.got(t, x.issue(t, without(pub), opts...)))["query"].(map[string]any)["dpop_jkt"]; got != key.thumbprint(t) {
			t.Errorf("dpop_jkt is %v", got)
		}
	}
	stored = netx.Params("client_id", c.ClientID)
	in := without(c)
	x.got(t, x.issue(t, in))
	delete(in, "client_secret")
	wantError(t, x.issue(t, in), 400, "invalid_client", "")
}

// TestIssueCodeProven has an endpoint that authenticates the client and its key before.
func TestIssueCodeProven(t *testing.T) {
	t.Parallel()
	replace := netx.Query{}
	plugin := &coder{}
	plugin.before = func(ctx context.Context, r *betterauth.Request, q netx.Query) (netx.Query, error) {
		member := func(name string) *string { s, _ := r.Body()[name].(string); return &s }
		_, err := plugin.p.AuthenticateClient(ctx, r, oauthprovider.ClientCredentials{
			ClientID: member("client_id"), ClientAssertion: member("client_assertion"), ClientAssertionType: member("client_assertion_type"),
		}, oauthprovider.ClientAuthOptions{AllowPublic: true})
		if err != nil {
			return nil, err
		}
		if _, err := plugin.p.VerifyProof(ctx, r, oauthprovider.ProofOptions{}); err != nil {
			return nil, err
		}
		for _, p := range replace {
			q.Set(p.Name, p.Value)
		}
		return q, nil
	}
	x := coding(t, plugin, nil)
	signs, key, other := newSigner(t, "code"), newProofKey(t), newProofKey(t)
	c, pub := x.client(t, withKeys(t, signs)), x.client(t, public)
	// Both work only once.
	send := func(change params) reply {
		in := ask(c, change)
		for name, v := range asserted(signs.assertion(t, c.ClientID, x.BaseURL, nil), nil) {
			in[name] = v
		}
		return x.issue(t, in, withProof(key.proof(t, "POST", x.BaseURL+issuePath, "")))
	}
	stored := x.row(t, x.got(t, send(nil)))["query"].(map[string]any)
	if stored["dpop_jkt"] != key.thumbprint(t) || stored["client_id"] != c.ClientID || stored["client_assertion"] != nil {
		t.Errorf("stored %v", stored)
	}
	wantError(t, send(params{"dpop_jkt": other.thumbprint(t)}), 400, "invalid_dpop_proof", "DPoP proof key does not match dpop_jkt")
	replace = netx.Params("client_id", pub.ClientID)
	wantError(t, send(nil), 400, "invalid_client", "client_id does not match the authenticated client")
	// What one request has proven says nothing about the next.
	replace = nil
	in := ask(c, nil)
	wantError(t, x.issue(t, in), 400, "invalid_client", "")
}

// TestIssueCodeNested calls another server while a request is answered.
func TestIssueCodeNested(t *testing.T) {
	t.Parallel()
	inner := start(t, pushing)
	secret := inner.client(t, inForm)
	var nested error
	x := coding(t, &coder{before: func(ctx context.Context, _ *betterauth.Request, q netx.Query) (netx.Query, error) {
		in := oauthprovider.PushInput{Parameters: map[string]any{}}
		for _, p := range q {
			in.Parameters[p.Name] = p.Value
		}
		_, nested = inner.p.API.Push.Call(ctx, in)
		return q, nil
	}}, nil)
	pub := x.client(t, public)
	// It has a client with the same id, which is public only on the outer server.
	patch[oauthprovider.Client](t, x.env, db.Patch{"clientId": secret.ClientID}, db.Eq("clientId", pub.ClientID))
	pub.ClientID = secret.ClientID
	x.got(t, x.issue(t, ask(pub, nil)))
	wantCallError(t, nested, 400, "invalid_client")
}

func TestIssueCodeNonce(t *testing.T) {
	t.Parallel()
	x := coding(t, &coder{}, func(c *config) { c.DPoP.Nonce.Required = true })
	signs, key := newSigner(t, "code"), newProofKey(t)
	c := x.client(t, withKeys(t, signs))
	in := ask(c, nil)
	for name, v := range asserted(signs.assertion(t, c.ClientID, x.BaseURL, nil), nil) {
		in[name] = v
	}
	send := func(nonce string) reply {
		proof, err := oauth.NewDPoPProof(key.Key, oauth.DPoPProofRequest{Method: "POST", URL: x.BaseURL + issuePath, Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		return x.issue(t, in, withProof(proof))
	}
	r := wantError(t, send(""), 400, "use_dpop_nonce", "")
	x.got(t, send(r.Header.Get("DPoP-Nonce")))
}

func TestIssueCodeMethods(t *testing.T) {
	t.Parallel()
	var asked betterauthtest.Recorder[[]string]
	resolve := func(c *config) {
		c.AuthContext = oauthprovider.AuthContextConfig{Supported: []string{"0"}, Resolve: func(ctx context.Context, in oauthprovider.AuthContextInput) (oauthprovider.AuthContext, error) {
			return oauthprovider.AuthContext{AMR: []string{"mfa"}}, asked.Record(ctx, in.AMR)
		}}
	}
	for name, tc := range map[string]struct {
		change func(c *config)
		want   []string
	}{"as they are": {nil, []string{"pwd", "otp"}}, "judged": {resolve, []string{"mfa"}}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			x := coding(t, &coder{amr: []string{"pwd", "otp"}}, func(c *config) {
				anyResource(c)
				if tc.change != nil {
					tc.change(c)
				}
			})
			if _, err := x.createResource(t, files, settings{}); err != nil {
				t.Fatal(err)
			}
			c := x.client(t, inForm)
			credentials := form{"client_id": c.ClientID, "client_secret": c.Secret}
			code := x.got(t, x.issue(t, ask(c, params{"resource": files})))
			tokens := decodeTokens(t, x.token(t, c, exchange(code, credentials)))
			id := claimsOf(t, tokens.IDToken)
			if !slices.Equal(texts(id["amr"]), tc.want) || claimsOf(t, tokens.AccessToken)["amr"] != nil {
				t.Errorf("claims are %v", id)
			}
			// The time of the sign-in is that of the session, whatever the endpoint says.
			session := x.user.Get(t, "/get-session").Decode[betterauth.SessionUser](t).Session
			if id["auth_time"] != float64(session.CreatedAt.Unix()) {
				t.Errorf("auth_time is %v", id["auth_time"])
			}
			if stored := x.row(t, x.got(t, x.issue(t, ask(c, params{"scope": "profile"})))); stored["amr"] != nil || stored["acr"] != nil {
				t.Errorf("stored %v", stored)
			}
		})
	}
	t.Cleanup(func() {
		if got := asked.All(); len(got) != 1 || !slices.Equal(got[0], []string{"pwd", "otp"}) {
			t.Errorf("asked about %v", got)
		}
	})
}

// TestIssueCodeServerData keeps data of the endpoint with the code.
func TestIssueCodeServerData(t *testing.T) {
	t.Parallel()
	var seen betterauthtest.Recorder[map[string]any]
	x := coding(t, &coder{}, func(c *config) {
		c.ResponseFields = func(ctx context.Context, in oauthprovider.Issuance) (map[string]any, error) {
			if in.Code == nil {
				return nil, nil
			}
			return map[string]any{"auth_session": in.Code.ServerData["row"]}, seen.Record(ctx, in.Code.ServerData)
		}
	})
	c := x.client(t, inForm)
	credentials := form{"client_id": c.ClientID, "client_secret": c.Secret}
	data := map[string]any{"row": "row-1", "userId": "somebody", "query": map[string]any{"scope": "admin"}, "type": "x"}
	x.plugin.data = data
	code := x.got(t, x.issue(t, ask(c, nil)))
	stored := x.row(t, code)
	if !equalJSON(t, stored["serverContext"], data) || stored["userId"] != x.userID(t) || stored["type"] != "authorization_code" {
		t.Errorf("stored %v", stored)
	}
	r := x.token(t, c, exchange(code, credentials))
	if tokens := decodeTokens(t, r); claimsOf(t, tokens.IDToken)["sub"] != x.userID(t) || tokens.Scope != "openid" || r.Decode[object](t)["auth_session"] != "row-1" || !equalJSON(t, seen.Last(t), data) {
		t.Errorf("got %s", r.Body)
	}
	x.plugin.data = nil
	for _, code := range []string{x.got(t, x.issue(t, ask(c, nil))), x.code(t, c, params{"serverContext": "x"})} {
		if _, ok := x.row(t, code)["serverContext"]; ok {
			t.Errorf("stored %v", x.row(t, code))
		}
		if decodeTokens(t, x.token(t, c, exchange(code, credentials))); seen.Last(t) != nil {
			t.Errorf("seen %v", seen.Last(t))
		}
	}
	// A mistake of the endpoint does not cost the client its proof.
	x.plugin.data = map[string]any{"f": func() {}}
	proof := withProof(newProofKey(t).proof(t, "POST", x.BaseURL+issuePath, ""))
	x.issue(t, ask(c, nil), proof).Want(t, 500)
	x.plugin.data = nil
	x.got(t, x.issue(t, ask(c, nil), proof))
}

func TestCheckAuthorization(t *testing.T) {
	t.Parallel()
	x := coding(t, &coder{}, nil)
	c := x.client(t, inForm)
	before := count[betterauth.Verification](t, x.env)
	check := func(in object) reply { return x.user.Post(t, "/test/check-code", in) }
	got := check(ask(c, params{"scope": "-", "redirect_uri": "-", "custom": "a|b", "client_assertion": "x", "client_assertion_type": "y"})).Want(t, 200).Decode[object](t)
	q, err := url.ParseQuery(got["query"].(string))
	if err != nil || got["client"] != c.ClientID || q.Get("scope") != allScopes || q.Has("redirect_uri") || !slices.Equal(q["custom"], []string{"a", "b"}) ||
		q.Has("client_secret") || q.Has("client_assertion") || q.Has("client_assertion_type") {
		t.Errorf("got %v, %v", got, err)
	}
	in := ask(c, nil)
	delete(in, "client_id")
	wantError(t, check(in), 400, "invalid_request", "client_id is required")
	// The result can be kept and used later.
	pub := x.client(t, public)
	got = check(ask(pub, params{"scope": "openid profile"})).Want(t, 200).Decode[object](t)
	later := object{}
	for _, p := range netx.ParseQuery(got["query"].(string)) {
		later[p.Name] = p.Value
	}
	if n := count[betterauth.Verification](t, x.env); n != before {
		t.Errorf("%d values, %d before", n, before)
	}
	x.got(t, x.issue(t, later))
}
