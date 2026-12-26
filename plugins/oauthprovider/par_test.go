package oauthprovider_test

import (
	"context"
	"net/url"
	"strings"
	"sync"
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

const uriPrefix = "urn:ietf:params:oauth:request_uri:"

func pushing(c *config) { c.PushedRequests.Enabled = true }

// pushForm holds the parameters of authorizePath.
func pushForm(c *oauthprovider.ClientInfo, change params) form {
	_, query, _ := strings.Cut(authorizePath(c, change), "?")
	q, _ := url.ParseQuery(query)
	f := form{}
	for name, v := range q {
		f[name] = strings.Join(v, "|")
	}
	return f
}

// push returns the request_uri for an authorization request.
func (e *env) push(tb testing.TB, c *oauthprovider.ClientInfo, change params, opts ...betterauthtest.RequestOption) string {
	tb.Helper()
	r := e.post(tb, "/oauth2/par", c, pushForm(c, change), opts...).Want(tb, 201)
	wantNoStore(tb, r)
	got := r.Decode[oauthprovider.PushResult](tb)
	if id, ok := strings.CutPrefix(got.RequestURI, uriPrefix); !ok || len(id) != 32 {
		tb.Fatalf("got %s", r.Body)
	}
	return got.RequestURI
}

// visit opens the authorization endpoint with a request_uri.
func (e *env) visit(tb testing.TB, b browser, c *oauthprovider.ClientInfo, uri string, change ...params) *url.URL {
	tb.Helper()
	q := url.Values{"client_id": {c.ClientID}, "request_uri": {uri}}
	for _, more := range change {
		for name, v := range more {
			q.Set(name, v)
		}
	}
	return target(tb, b.Open(tb, "/oauth2/authorize?"+q.Encode()))
}

func wantUsed(tb testing.TB, u *url.URL) {
	tb.Helper()
	wantQuery(tb, u, params{"error": "invalid_request_uri", "error_description": "request_uri is invalid or expired", "code": ""})
}

func TestPushedRequest(t *testing.T) {
	t.Parallel()
	e := start(t, pushing)
	c := e.client(t)

	t.Run("metadata", func(t *testing.T) {
		t.Parallel()
		openID, server := e.documents(t)
		for _, doc := range []object{openID, server} {
			contains(t, doc, object{"pushed_authorization_request_endpoint": e.BaseURL + "/oauth2/par", "require_pushed_authorization_requests": false})
		}
		if openID["request_uri_parameter_supported"] != false { // about documents of the client
			t.Errorf("document is %v", openID)
		}
	})
	t.Run("code", func(t *testing.T) {
		t.Parallel()
		r := e.post(t, "/oauth2/par", c, pushForm(c, nil)).Want(t, 201)
		if got := r.Decode[object](t); got["expires_in"] != 60.0 || len(got) != 2 {
			t.Errorf("got %s", r.Body)
		}
		uri := r.Decode[oauthprovider.PushResult](t).RequestURI
		u := wantPage(t, e.visit(t, e.user, c, uri, params{"state": "tampered", "scope": "openid email"}), callback)
		wantQuery(t, u, params{"state": "state-1"})
		if tokens := decodeTokens(t, e.token(t, c, exchange(u.Query().Get("code")))); tokens.TokenType != "Bearer" || tokens.Scope != "openid" {
			t.Errorf("got %+v", tokens)
		}
		wantUsed(t, wantPage(t, e.visit(t, e.user, c, uri), e.BaseURL+"/error"))
	})
	t.Run("one of concurrent visits", func(t *testing.T) {
		t.Parallel()
		uri, codes := e.push(t, c, nil), 0
		for _, r := range parallel(6, func(int) reply {
			return e.user.Open(t, "/oauth2/authorize?"+url.Values{"client_id": {c.ClientID}, "request_uri": {uri}}.Encode())
		}) {
			if u := target(t, r); u.Query().Has("code") {
				codes++
			} else if u.Query().Get("error") != "invalid_request_uri" {
				t.Errorf("sent to %s", u)
			}
		}
		if codes != 1 {
			t.Errorf("%d codes", codes)
		}
	})
	t.Run("reload", func(t *testing.T) {
		t.Parallel()
		uri := e.push(t, c, nil)
		for range 2 {
			wantPage(t, e.visit(t, e.Client(), c, uri), "/login")
		}
		u := wantPage(t, e.visit(t, e.user, c, uri), callback)
		decodeTokens(t, e.token(t, c, exchange(u.Query().Get("code"))))
		wantUsed(t, e.visit(t, e.user, c, uri))
	})
	t.Run("continued twice", func(t *testing.T) {
		t.Parallel()
		page := wantPage(t, e.visit(t, e.Client(), c, e.push(t, c, nil)), "/login")
		signIn := func() *url.URL { return result(t, e.Client().Post(t, "/sign-in/email", signInBody(page))) }
		if u := wantPage(t, signIn(), callback); u.Query().Get("code") == "" {
			t.Errorf("sent to %s", u)
		}
		u := wantPage(t, signIn(), callback)
		wantUsed(t, u)
		wantQuery(t, u, params{"state": "state-1", "iss": e.BaseURL})
	})
	t.Run("other client", func(t *testing.T) {
		t.Parallel()
		other := e.client(t)
		for name, visited := range map[string]bool{"first visit": false, "after a visit": true} {
			uri := e.push(t, c, nil)
			if visited {
				wantPage(t, e.visit(t, e.Client(), c, uri), "/login")
			}
			wantUsed(t, wantPage(t, e.visit(t, e.user, other, uri), e.BaseURL+"/error"))
			wantUsed(t, e.visit(t, e.user, c, uri)) // it is gone
			if t.Failed() {
				t.Fatal(name)
			}
		}
	})
	t.Run("not a code", func(t *testing.T) {
		t.Parallel()
		code := e.code(t, c, nil)
		wantUsed(t, e.visit(t, e.user, c, uriPrefix+code))
		decodeTokens(t, e.token(t, c, exchange(code)))
		uri := e.push(t, c, nil)
		wantError(t, e.token(t, c, exchange(strings.TrimPrefix(uri, uriPrefix))), 400, "invalid_grant", "invalid code")
		wantPage(t, e.visit(t, e.user, c, uri), callback)
	})
	t.Run("no credentials are stored", func(t *testing.T) {
		t.Parallel()
		inForm := e.client(t, func(in *clientInput) { in.AuthMethod = ptr("client_secret_post") })
		uri := e.push(t, inForm, params{"client_secret": inForm.Secret})
		rows, err := e.DB().Find[betterauth.Verification](t.Context(), db.HasPrefix("identifier", "pushed_authorization_request:"))
		if err != nil || len(rows) == 0 {
			t.Fatal(len(rows), err)
		}
		for _, v := range rows {
			if strings.Contains(v.Value, inForm.Secret) || strings.Contains(v.Identifier+v.Value, strings.TrimPrefix(uri, uriPrefix)) {
				t.Errorf("stored %+v", v)
			}
		}
		wantPage(t, e.visit(t, e.user, inForm, uri), callback)
	})
	t.Run("public client", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, public)
		decodeTokens(t, e.token(t, c, exchange(e.visit(t, e.user, c, e.push(t, c, nil)).Query().Get("code"))))
	})
	t.Run("resources", func(t *testing.T) {
		t.Parallel()
		// Only a resource may be there twice, and nothing empty counts.
		wantError(t, e.post(t, "/oauth2/par", c, pushForm(c, params{"resource": api + "|" + files})), 400, "invalid_target", "requested resource "+api+" is not configured")
		wantError(t, e.post(t, "/oauth2/par", c, pushForm(c, params{"state": "a|b"})), 400, "invalid_request", "state must not be repeated")
		e.push(t, c, params{"state": "a|", "nonce": ""})
	})
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		in := map[string]any{"client_secret": c.Secret, "resource": []any{}}
		for name, v := range pushForm(c, nil) {
			in[name] = v
		}
		delete(in, "resource")
		inForm := e.client(t, func(in *clientInput) { in.AuthMethod = ptr("client_secret_post") })
		in["client_id"], in["client_secret"] = inForm.ClientID, inForm.Secret
		got, err := e.p.API.Push.Call(t.Context(), oauthprovider.PushInput{Parameters: in})
		if err != nil {
			t.Fatal(err)
		}
		wantPage(t, e.visit(t, e.user, inForm, got.RequestURI), callback)
		in["client_id"] = 5
		_, err = e.p.API.Push.Call(t.Context(), oauthprovider.PushInput{Parameters: in})
		wantCallError(t, err, 400, "invalid_request")
	})

	basicOnly := e.client(t)
	other := e.client(t)
	for name, tc := range map[string]struct {
		client            *oauthprovider.ClientInfo
		change            form
		status            int
		code, description string
	}{
		"request_uri":         {c, form{"request_uri": uriPrefix + "abc"}, 400, "invalid_request", "request_uri must not be pushed"},
		"request object":      {c, form{"request": "eyJhbGciOiJub25lIn0.e30."}, 400, "request_not_supported", "request object not supported"},
		"no secret":           {&oauthprovider.ClientInfo{ClientID: basicOnly.ClientID}, nil, 400, "invalid_client", ""},
		"wrong secret":        {&oauthprovider.ClientInfo{ClientID: basicOnly.ClientID, Secret: "wrong"}, nil, 401, "invalid_client", ""},
		"client_id of others": {c, form{"client_id": other.ClientID}, 401, "invalid_client", ""},
		"foreign redirect":    {c, form{"redirect_uri": "https://evil.example.com/callback"}, 400, "invalid_redirect", "invalid redirect uri"},
		"no redirect":         {c, form{"redirect_uri": "-"}, 400, "invalid_redirect", ""},
		"scope":               {c, form{"scope": "openid nothing"}, 400, "invalid_scope", "The following scopes are invalid: nothing"},
		"response type":       {c, form{"response_type": "token"}, 400, "unsupported_response_type", ""},
		"no response type":    {c, form{"response_type": "-"}, 400, "invalid_request", "response_type is required"},
		"no challenge":        {c, form{"code_challenge": "-"}, 400, "invalid_request", "pkce is required for this client"},
		"claims":              {c, form{"claims": `{"id_token":{"acr":{"essential":true,"value":"high"}}}`}, 400, "access_denied", "essential acr requirement cannot be met"},
		"grant":               {e.client(t, func(in *clientInput) { in.GrantTypes = []string{"client_credentials"} }), nil, 400, "unauthorized_client", ""},
	} {
		t.Run("refuses/"+name, func(t *testing.T) {
			t.Parallel()
			f := pushForm(tc.client, nil)
			for k, v := range tc.change {
				f[k] = v
			}
			r := wantError(t, e.post(t, "/oauth2/par", tc.client, f), tc.status, tc.code, tc.description)
			if r.Location() != "" || r.Header.Get("Cache-Control") != "no-store" {
				t.Errorf("headers are %v", r.Header)
			}
		})
	}
}

func TestPushedRequestLifetime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, pushing)
		c := e.client(t)
		uri := e.push(t, c, nil)
		time.Sleep(61 * time.Second)
		wantUsed(t, e.visit(t, e.user, c, uri))
		// Once the browser has come with it, the user may take as long as for any other
		// request, but reloading does not extend that.
		uri = e.push(t, c, nil)
		b := e.Client()
		page := wantPage(t, e.visit(t, b, c, uri), "/login")
		time.Sleep(2 * time.Minute)
		wantPage(t, result(t, b.Post(t, "/sign-in/email", signInBody(page))), callback)

		uri = e.push(t, c, nil)
		wantPage(t, e.visit(t, e.Client(), c, uri), "/login")
		time.Sleep(9 * time.Minute)
		wantPage(t, e.visit(t, e.Client(), c, uri), "/login")
		time.Sleep(61 * time.Second)
		wantUsed(t, e.visit(t, e.user, c, uri))
	})
}

func TestPushedRequestKeys(t *testing.T) {
	t.Parallel()
	e := start(t, pushing)
	c := e.client(t)
	key, other := newProofKey(t), newProofKey(t)
	proof := func(k proofKey, url string) betterauthtest.RequestOption {
		return withProof(k.proof(t, "POST", url, ""))
	}
	endpoint := e.BaseURL + "/oauth2/par"

	// The code belongs to the key, also after the page was loaded again.
	uri := e.push(t, c, nil, proof(key, endpoint))
	wantPage(t, e.visit(t, e.Client(), c, uri), "/login")
	code := e.visit(t, e.user, c, uri).Query().Get("code")
	wantError(t, e.token(t, c, exchange(code), other.forToken(t, e)), 400, "invalid_dpop_proof", "")
	if tokens := decodeTokens(t, e.token(t, c, exchange(code), key.forToken(t, e))); tokens.TokenType != "DPoP" {
		t.Errorf("got %+v", tokens)
	}
	// dpop_jkt does without a proof.
	code = e.visit(t, e.user, c, e.push(t, c, params{"dpop_jkt": key.thumbprint(t)})).Query().Get("code")
	wantError(t, e.token(t, c, exchange(code)), 400, "invalid_dpop_proof", "")

	refused := proof(key, endpoint)
	wantError(t, e.post(t, "/oauth2/par", c, pushForm(c, params{"dpop_jkt": other.thumbprint(t)}), refused), 400, "invalid_dpop_proof", "")
	e.push(t, c, nil, refused) // it was not used up
	wantError(t, e.post(t, "/oauth2/par", c, pushForm(c, nil), refused), 400, "invalid_dpop_proof", "")
	wantError(t, e.post(t, "/oauth2/par", c, pushForm(c, nil), key.forToken(t, e)), 400, "invalid_dpop_proof", "")
}

func TestPushWithNonce(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { pushing(c); c.DPoP.Nonce.Required = true })
	signs := newSigner(t, "par")
	key, c := newProofKey(t), e.client(t, withKeys(t, signs))
	f := pushForm(c, nil)
	for name, v := range asserted(signs.assertion(t, c.ClientID, e.BaseURL, nil), nil) {
		f[name] = v
	}
	send := func(nonce string) reply {
		proof, err := oauth.NewDPoPProof(key.Key, oauth.DPoPProofRequest{Method: "POST", URL: e.BaseURL + "/oauth2/par", Nonce: nonce})
		if err != nil {
			t.Fatal(err)
		}
		return e.post(t, "/oauth2/par", nil, f, withProof(proof))
	}
	r := wantError(t, send(""), 400, "use_dpop_nonce", "")
	wantNoStore(t, r)
	nonce := r.Header.Get("DPoP-Nonce")
	// The assertion works only once. It was not used up.
	r = send(nonce).Want(t, 201)
	if wantNoStore(t, r); nonce == "" || r.Header.Get("DPoP-Nonce") == "" {
		t.Errorf("headers are %v", r.Header)
	}
	wantError(t, send(nonce), 400, "invalid_client", "")
}

func TestPushAssertion(t *testing.T) {
	t.Parallel()
	e := start(t, pushing)
	signs := newSigner(t, "par")
	c := e.client(t, withKeys(t, signs))
	for audience, status := range map[string]int{e.BaseURL: 201, e.BaseURL + "/oauth2/token": 401, e.BaseURL + "/oauth2/par": 401} {
		f := pushForm(c, params{"client_id": "-"})
		for name, v := range asserted(signs.assertion(t, c.ClientID, audience, nil), nil) {
			f[name] = v
		}
		e.post(t, "/oauth2/par", nil, f).Want(t, status)
	}
}

// failingKV is a secondary storage with problems.
type failingKV struct {
	db.KV
	mu     sync.Mutex
	set    func(key, value string) error
	missed func(key string)
}

func (s *failingKV) on(set func(key, value string) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set = set
}

func (s *failingKV) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	s.mu.Lock()
	f := s.set
	s.mu.Unlock()
	if f != nil {
		if err := f(key, value); err != nil {
			return err
		}
	}
	return s.KV.Set(ctx, key, value, ttl)
}

func (s *failingKV) GetAndDelete(ctx context.Context, key string) (string, bool, error) {
	v, ok, err := s.KV.GetAndDelete(ctx, key)
	if s.missed != nil && !ok && err == nil {
		s.missed(key)
	}
	return v, ok, err
}

func once(f func()) func() {
	var o sync.Once
	return func() { o.Do(f) }
}

func TestPushInSecondaryStorage(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, inDatabase bool) (*env, *failingKV, *oauthprovider.ClientInfo) {
		kv := &failingKV{KV: db.NewMemoryKV()}
		e := start(t, pushing, options{server: func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase, c.Verification.StoreInDatabase = kv, true, inDatabase
		}})
		return e, kv, e.client(t)
	}
	isLoaded := func(key string) bool { return strings.HasSuffix(key, ":loaded") }

	// The first visit is stuck while it moves the request, and a second one passes it.
	t.Run("overlapping visits", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e, kv, c := setup(t, false)
			for _, b := range []browser{e.user, e.Client()} {
				uri := e.push(t, c, nil)
				release := make(chan struct{})
				var stuck atomic.Bool
				kv.on(func(key, _ string) error {
					if isLoaded(key) && stuck.CompareAndSwap(false, true) {
						<-release
					}
					return nil
				})
				first := make(chan *url.URL)
				go func() { first <- e.visit(t, b, c, uri) }()
				synctest.Wait()
				wantUsed(t, e.visit(t, b, c, uri)) // nobody has stored it yet
				close(release)
				if u := <-first; b == e.user {
					wantPage(t, u, callback)
				} else {
					wantPage(t, u, "/login")
				}
			}
		})
	})
	t.Run("visit that has lost", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e, kv, c := setup(t, false)
			uri := e.push(t, c, nil)
			release, stored := make(chan struct{}), make(chan struct{})
			kv.on(func(key, _ string) error {
				if isLoaded(key) {
					<-release
				}
				return nil
			})
			lost := once(func() { close(release); <-stored })
			kv.missed = func(key string) {
				if strings.Contains(key, "pushed_authorization_request:") && !isLoaded(key) {
					lost()
				}
			}
			visit := func(done func()) chan *url.URL {
				out := make(chan *url.URL, 1)
				go func() { out <- e.visit(t, e.Client(), c, uri); done() }()
				return out
			}
			first := visit(func() { close(stored) })
			synctest.Wait()
			second := visit(func() {})
			wantPage(t, <-first, "/login")
			wantPage(t, <-second, "/login")
		})
	})
	t.Run("first visit cannot store", func(t *testing.T) {
		t.Parallel()
		for inDatabase, codes := range map[bool]int{false: 0, true: 1} {
			e, kv, c := setup(t, inDatabase)
			uri := e.push(t, c, nil)
			fail := true
			kv.on(func(key, _ string) error {
				if isLoaded(key) && fail {
					fail = false
					return errStore
				}
				return nil
			})
			e.user.Open(t, "/oauth2/authorize?"+url.Values{"client_id": {c.ClientID}, "request_uri": {uri}}.Encode()).Want(t, 500)
			got := 0
			for range 3 {
				if u := e.visit(t, e.user, c, uri); u.Query().Has("code") {
					got++
				} else {
					wantUsed(t, u)
				}
			}
			if got != codes {
				t.Errorf("in the database: %t, %d codes", inDatabase, got)
			}
		}
	})
	t.Run("code cannot be stored", func(t *testing.T) {
		t.Parallel()
		e, kv, c := setup(t, false)
		uri := e.push(t, c, nil)
		fail := true
		kv.on(func(_, value string) error {
			if strings.Contains(value, "authorization_code") && fail {
				fail = false
				return errStore
			}
			return nil
		})
		e.user.Open(t, "/oauth2/authorize?"+url.Values{"client_id": {c.ClientID}, "request_uri": {uri}}.Encode()).Want(t, 500)
		wantPage(t, e.visit(t, e.user, c, uri), callback)
	})
}

// TestPushVetoed keeps values from being stored with a hook.
func TestPushVetoed(t *testing.T) {
	t.Parallel()
	veto := func(string) bool { return false }
	e := start(t, func(c *config) {
		pushing(c)
		c.ResolveRequestURI = nil
	}, options{server: func(c *betterauth.Config) {
		c.DatabaseHooks.Verification.BeforeCreate = func(_ context.Context, v *betterauth.Verification) error {
			if veto(v.Identifier) {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
	}})
	c := e.client(t)
	veto = func(string) bool { return true }
	wantError(t, e.post(t, "/oauth2/par", c, pushForm(c, nil)), 500, "server_error", "unable to store the pushed authorization request")
	veto = func(string) bool { return false }
	uri := e.push(t, c, nil)
	veto = func(id string) bool { return strings.HasSuffix(id, ":loaded") }
	wantUsed(t, e.visit(t, e.Client(), c, uri))
	// The code is vetoed. The request can be used later.
	veto = func(string) bool { return false }
	uri = e.push(t, c, nil)
	veto = func(id string) bool { return !strings.HasPrefix(id, "pushed_authorization_request:") }
	wantQuery(t, wantPage(t, e.visit(t, e.user, c, uri), callback), params{"error": "server_error", "error_description": "unable to issue an authorization code", "state": "state-1"})
	veto = func(string) bool { return false }
	wantPage(t, e.visit(t, e.user, c, uri), callback)
}

func TestPushRequired(t *testing.T) {
	t.Parallel()
	strict := func(in *clientInput) { in.RequirePushedRequests = ptr(true) }
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil)
		c := e.client(t)
		e.post(t, "/oauth2/par", c, pushForm(c, nil)).Want(t, 404)
		openID, server := e.documents(t)
		for _, doc := range []object{openID, server} {
			for _, name := range []string{"pushed_authorization_request_endpoint", "require_pushed_authorization_requests"} {
				if _, ok := doc[name]; ok {
					t.Errorf("%s in %v", name, doc)
				}
			}
		}
		in := oauthprovider.AdminCreateClientInput{ClientMetadata: oauthprovider.ClientMetadata{RedirectURIs: []string{callback}}}
		strict(&in)
		_, err := e.p.API.AdminCreateClient.Call(t.Context(), in, as(e.user))
		wantCallError(t, err, 400, "invalid_client_metadata")
	})
	t.Run("without codes", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { pushing(c); c.GrantTypes = []string{oauth.GrantClientCredentials} })
		e.post(t, "/oauth2/par", nil, form{"client_id": "x"}).Want(t, 404)
	})
	t.Run("by the server", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { pushing(c); c.PushedRequests.Required, c.RequireOpenID = true, true })
		c := e.client(t, needsConsent)
		wantError(t, e.post(t, "/oauth2/par", c, pushForm(c, params{"scope": "profile"})), 400, "invalid_scope", "the openid scope is required")
		if _, server := e.documents(t); server["require_pushed_authorization_requests"] != true {
			t.Errorf("document is %v", server)
		}
		wantQuery(t, wantPage(t, e.open(t, e.user, c, nil), callback), params{
			"error": "invalid_request", "error_description": "pushed authorization request is required", "state": "state-1", "code": "",
		})
		b := e.Client()
		page := wantPage(t, e.visit(t, b, c, e.push(t, c, nil)), "/login")
		wantQuery(t, page, params{"state": "state-1"})
		u := wantPage(t, result(t, b.Post(t, "/sign-in/email", signInBody(page))), "/consent")
		if u = wantPage(t, answer(t, b, u, nil), callback); u.Query().Get("code") == "" {
			t.Errorf("sent to %s", u)
		}
	})
	t.Run("by the client", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { pushing(c); opened(c) })
		if c := e.client(t, strict); c.RequirePushedRequests == nil || !*c.RequirePushedRequests || !e.open(t, e.user, c, nil).Query().Has("error") {
			t.Errorf("client is %+v", c)
		}
		loose := e.client(t)
		if loose.RequirePushedRequests != nil && *loose.RequirePushedRequests {
			t.Errorf("client is %+v", loose)
		}
		wantPage(t, e.open(t, e.user, loose, params{"state": "x"}), callback)
		c := e.register(t, nil, object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "none", "require_pushed_authorization_requests": true}).
			Want(t, 201).Decode[oauthprovider.ClientInfo](t)
		wantQuery(t, wantPage(t, e.open(t, e.user, &c, nil), callback), params{"error": "invalid_request"})
		// An administrator can change that.
		if _, err := e.update(t, e.user, loose.ClientID, oauthprovider.AdminClientUpdate{RequirePushedRequests: ptr(true)}); err != nil {
			t.Fatal(err)
		}
		wantQuery(t, e.open(t, e.user, loose, nil), params{"error": "invalid_request"})
	})
	for name, change := range map[string]func(c *config){
		"PushedRequests.Required needs PushedRequests.Enabled": func(c *config) { c.PushedRequests.Required = true },
		"below ten minutes":   func(c *config) { c.PushedRequests.ExpiresIn = 10 * time.Minute },
		"at least a second":   func(c *config) { c.PushedRequests.ExpiresIn = -time.Second },
		"must be at least a ": func(c *config) { c.PushedRequests.ExpiresIn = time.Millisecond },
	} {
		wantStartError(t, nil, change, name)
	}
}

func TestPushAndResolver(t *testing.T) {
	t.Parallel()
	const hosted = "urn:example:app-hosted"
	var asked betterauthtest.Recorder[oauthprovider.RequestURI]
	e := start(t, func(c *config) {
		pushing(c)
		c.ResolveRequestURI = func(ctx context.Context, u oauthprovider.RequestURI) (netx.Query, error) {
			if u.URI != hosted {
				return nil, asked.Record(ctx, u)
			}
			_, query, _ := strings.Cut(authorizePath(&oauthprovider.ClientInfo{ClientID: u.ClientID}, params{"state": "hosted", "request_uri": hosted}), "?")
			return netx.ParseQuery(query), asked.Record(ctx, u)
		}
	})
	c := e.client(t)
	wantQuery(t, wantPage(t, e.visit(t, e.user, c, e.push(t, c, nil)), callback), params{"state": "state-1"})
	if asked.Len() != 0 {
		t.Errorf("the application was asked for %v", asked.All())
	}
	wantQuery(t, wantPage(t, e.visit(t, e.user, c, hosted), callback), params{"state": "hosted"})
	if got := asked.All(); len(got) != 1 || got[0] != (oauthprovider.RequestURI{URI: hosted, ClientID: c.ClientID}) {
		t.Errorf("the application was asked for %v", got)
	}
	wantUsed(t, e.visit(t, e.user, c, "urn:example:other"))
}

func TestPushRateLimit(t *testing.T) {
	t.Parallel()
	limited := func(c *betterauth.Config) { c.RateLimit.Enabled = betterauth.On; c.RateLimit.Max = 1000 }
	for want, change := range map[int]func(c *config){
		20: pushing, 3: func(c *config) { pushing(c); c.RateLimits.Push.Max = 3 },
	} {
		e := start(t, change, options{server: limited, noUser: true})
		n := 0
		for n <= want && e.post(t, "/oauth2/par", nil, form{"client_id": "nobody"}).Status != 429 {
			n++
		}
		if n != want {
			t.Errorf("%d requests, want %d", n, want)
		}
	}
}
