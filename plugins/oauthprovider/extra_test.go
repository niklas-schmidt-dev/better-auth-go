package oauthprovider_test

import (
	"context"
	"encoding/json/v2"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

func TestClientDocument(t *testing.T) {
	t.Parallel()
	plan := bind.MustFor[oauthprovider.ClientDocument]()
	for name, tc := range map[string]struct {
		change object
		ok     bool
	}{
		"least": {object{}, true}, "no id": {object{"client_id": " "}, false}, "empty name": {object{"client_name": " "}, false},
		"malformed redirect URI": {object{"redirect_uris": list("x")}, false}, "unknown member": {object{"x": "y"}, true}, "subject type": {object{"subject_type": "x"}, false},
	} {
		in := object{"client_id": discoveredID, "redirect_uris": list(callback)}
		for k, v := range tc.change {
			in[k] = v
		}
		got, err := plan.DecodeValue(map[string]any(in))
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
		if name == "unknown member" && got.Extra["x"] != "y" {
			t.Errorf("the document has %v", got.Extra)
		}
	}
	for name, want := range map[string]bool{"skip_consent": true, "clientSecret": true, "client_name": false, "redirect_uris": false, "x": false} {
		if oauthprovider.IsServerField(name) != want {
			t.Errorf("%s: want %t", name, want)
		}
	}
}

// watching is a plugin that looks for the client a user signs in for.
type watching struct{ seen []string }

func (*watching) ID() string { return "watching" }
func (w *watching) Register(reg *betterauth.Registry) error {
	reg.After(func(r *betterauth.Request) bool { return r.Path == "/sign-in/email" }, func(_ context.Context, r *betterauth.Request) error {
		id := "none"
		if q, ok := oauthprovider.AuthorizationQuery(r); ok {
			id, _ = q.Get("client_id")
			for _, p := range q {
				if p.Name == "sig" || p.Name == "exp" || strings.HasPrefix(p.Name, "ba_") {
					id += " with " + p.Name
				}
			}
		}
		w.seen = append(w.seen, id)
		return nil
	})
	return nil
}

func TestAuthorizationQuery(t *testing.T) {
	t.Parallel()
	w := &watching{}
	e := start(t, nil, options{plugins: []betterauth.Plugin{w}})
	c := e.client(t)
	w.seen = nil
	b := e.Client()
	b.Post(t, "/sign-in/email", signInBody(wantPage(t, e.open(t, b, c, nil), "/login"))).Want(t, 200)
	e.SignIn(t)
	if !slices.Equal(w.seen, []string{c.ClientID, "none"}) {
		t.Errorf("saw %v", w.seen)
	}
}

func TestConflictingClaims(t *testing.T) {
	t.Parallel()
	var log logs
	adding := func(v string) *oauthprovider.Extension {
		claims := func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
			return map[string]any{"shared": v, v: true}, nil
		}
		return &oauthprovider.Extension{AccessTokenClaims: claims, IDTokenClaims: claims}
	}
	e := start(t, func(c *config) {
		anyResource(c)
		c.Extensions = []*oauthprovider.Extension{adding("first"), adding("second")}
	}, options{server: log.use})
	tokens := e.grant(t, e.client(t), params{"resource": api})
	for _, token := range []string{tokens.AccessToken, tokens.IDToken} {
		contains(t, claimsOf(t, token), object{"shared": "first", "first": true, "second": true})
	}
	log.want(t, `two OAuth provider extensions contribute the same claim and the first one wins" claim=shared`)
}

// TestExternalSigner has the private key in another place than the server.
func TestExternalSigner(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		alg  jose.Algorithm
		size int // of at_hash, in bytes
		ok   bool
	}{"ES256": {jose.ES256, 16, true}, "ES512": {jose.ES512, 32, true}, "another algorithm": {jose.ES256, 0, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			key, err := jose.GenerateKey(tc.alg)
			if err != nil {
				t.Fatal(err)
			}
			announced := tc.alg
			if !tc.ok {
				announced = jose.EdDSA
			}
			e := start(t, nil, options{jwt: jwt.Config{
				Keys: jwt.Keys{RemoteURL: "https://keys.example.com/jwks", KeyPair: jwt.KeyPair{Algorithm: announced}},
				Signer: func(_ context.Context, r jwt.SignRequest) (string, error) {
					return jose.Sign(key.WithID("hsm"), jose.Header{Type: r.Type}, r.Claims)
				},
			}})
			c := e.client(t)
			r := e.token(t, c, exchange(e.code(t, c, nil)))
			if !tc.ok {
				r.Want(t, 500)
				return
			}
			token := decodeTokens(t, r).IDToken
			hash, _ := claimsOf(t, token)["at_hash"].(string)
			if got := len(hash) * 3 / 4; got != tc.size || headerOf(t, token).KeyID != "hsm" {
				t.Errorf("at_hash %q has %d bytes", hash, got)
			}
		})
	}
}

func TestBoundRefreshToken(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c, key := e.client(t), newProofKey(t)
	tokens := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"scope": "openid offline_access", "resource": api})), key.forToken(t, e)))
	for _, token := range []string{tokens.RefreshToken, tokens.AccessToken} {
		in := e.introspect(t, c, token)
		if contains(t, in, object{"active": true, "token_type": "DPoP", "cnf": object{"jkt": key.thumbprint(t)}}); in["cnf"] == nil {
			t.Errorf("introspection is %v", in)
		}
	}
}

// TestConfirmationAfterSession confirms a logout when the session is over.
func TestConfirmationAfterSession(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t, mayEnd)
	b := e.SignIn(t)
	b.Open(t, endPath(url.Values{"client_id": {c.ClientID}, "post_logout_redirect_uri": {afterLogout}})).Want(t, 200)
	if err := e.Sessions.DeleteByUser(t.Context(), e.userID(t)); err != nil {
		t.Fatal(err)
	}
	if to := confirm(t, b).Location(); to != afterLogout {
		t.Errorf("sent to %q", to)
	}
	b.Open(t, "/oauth2/end-session").Want(t, 200)
	wantHTML(t, confirm(t, b), 200, loggedOut)
}

func TestDecodedInputs(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{`{"userinfo":{"name":null}}`: "", `"{\"userinfo\":{}}"`: "", `"no"`: "claims must be a valid Claims request object", `[]`: "Invalid input", `5`: "Invalid input"} {
		var v any
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Fatal(err)
		}
		var p oauthprovider.ClaimsParam
		err := p.UnmarshalValue(v)
		if (err == nil) != (want == "") || err != nil && err.Error() != want {
			t.Errorf("%s: %v", in, err)
		}
		if err == nil {
			if b, err := json.Marshal(p); err != nil || string(b) != in {
				t.Errorf("%s encodes as %s, %v", in, b, err)
			}
		}
	}
	if b, _ := json.Marshal(struct{ A oauthprovider.Strings }{}); string(b) != `{"A":null}` {
		t.Errorf("no list encodes as %s", b)
	}
}

// TestLongOutage keeps the memory of failures bounded.
func TestLongOutage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		key := newSigner(t, "k")
		x := discover(t, func(d *oauthprovider.ClientDiscovery) { d.KeysStaleIfError = 24 * time.Hour })
		id := func(i int) string {
			return "https://client-" + strings.Repeat("x", i%50+1) + ".example.com/" + string(rune('a'+i/50)) + "/client.json"
		}
		x.host.set(document(set(t, key)))
		const clients = 505
		for i := range clients {
			x.stored(t, id(i), keysURL(id(i)), nil)
		}
		first := id(0)
		decodeTokens(t, x.request(t, key, first))
		time.Sleep(11 * time.Minute)
		x.host.set(status(404)) // withdrawn
		wantError(t, x.request(t, key, first), 400, "invalid_client", "")
		x.host.set(status(503))
		for i := 1; i < clients; i++ {
			wantError(t, x.request(t, key, id(i)), 400, "invalid_client", "")
		}
		// Even if the server has forgotten why, it must not use the keys again.
		wantError(t, x.request(t, key, first), 400, "invalid_client", "")
	})
}

func TestIssuerOfRequest(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{noUser: true, jwt: jwt.Config{Issuer: "https://auth.example.com/tenant/?x=1#y"}})
	if got := e.p.Issuer(&betterauth.Request{}); got != "https://auth.example.com/tenant" {
		t.Errorf("issuer is %s", got)
	}
	doc, _ := e.documents(t)
	if doc["issuer"] != "https://auth.example.com/tenant" {
		t.Errorf("issuer is %v", doc["issuer"])
	}
	wantStartError(t, func(c *betterauth.Config) {
		c.Plugins = append([]betterauth.Plugin{jwt.New(jwt.Config{Issuer: "not-a-valid-url"})}, c.Plugins[1:]...)
	}, nil, "the Issuer of the jwt plugin must be a URL")
}

func TestTokenOfDeletedUser(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, nil, options{server: database.use})
	c := e.client(t)
	tokens := e.grant(t, c, params{"scope": "openid offline_access"})
	database.on(func(_ context.Context, statement string) error {
		if statement == "select user" {
			return db.ErrNotFound
		}
		return nil
	})
	wantError(t, e.token(t, c, refresh(tokens.RefreshToken)), 400, "invalid_request", "user not found")
	wantError(t, e.userInfo(t, tokens.AccessToken), 401, "invalid_token", "Invalid access token")
	inactive(t, e.introspect(t, c, tokens.AccessToken))
}
