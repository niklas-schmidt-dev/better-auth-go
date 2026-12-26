package oauthprovider_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// TestEmptyClaims has users without a name or a picture.
func TestEmptyClaims(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	token := e.grant(t, e.client(t), params{"scope": "openid profile email"}).AccessToken
	for name, tc := range map[string]struct {
		set  db.Patch
		want map[string]any // nil is an absent claim
	}{
		"empty":   {db.Patch{"name": "", "image": ""}, map[string]any{"name": nil, "picture": nil, "given_name": nil, "email_verified": false}},
		"null":    {db.Patch{"image": nil}, map[string]any{"picture": nil}},
		"values":  {db.Patch{"name": "Ada Lovelace", "image": "https://example.com/ada.png"}, map[string]any{"name": "Ada Lovelace", "picture": "https://example.com/ada.png", "given_name": "Ada"}},
		"a space": {db.Patch{"name": " ", "image": " "}, map[string]any{"name": " ", "picture": " ", "given_name": nil}},
	} {
		patch[betterauth.User](t, e, tc.set)
		got := e.userInfo(t, token).Want(t, 200).Decode[object](t)
		for claim, want := range tc.want {
			if v, ok := got[claim]; v != want || ok != (want != nil) {
				t.Errorf("%s: %s is %v, want %v", name, claim, v, want)
			}
		}
	}
}

// TestConfiguredIssuer has an issuer that is not written as the discovery document has
// it.
func TestConfiguredIssuer(t *testing.T) {
	t.Parallel()
	const issuer = "https://issuer.example.com"
	verify := func(t *testing.T, e *env, c oauth.AccessTokenConfig, iss string) error {
		t.Helper()
		c.Expect.Audiences = []string{api}
		v, err := e.p.AccessTokenVerifier(c)
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.VerifyBearer(t.Context(), signedFor(t, e, iss))
		return err
	}
	t.Run("own keys", func(t *testing.T) {
		t.Parallel()
		e := start(t, anyResource, options{jwt: jwt.Config{Issuer: issuer + "/"}})
		c, received := e.client(t, tellsClient), receiver(e, nil)
		tokens := e.grant(t, c, params{"scope": offline, "resource": api})
		for _, token := range []string{tokens.AccessToken, tokens.IDToken} {
			if claims := claimsOf(t, token); claims["iss"] != issuer {
				t.Errorf("iss is %v", claims["iss"])
			}
		}
		opaque := e.grant(t, c, nil)
		for _, token := range []string{tokens.AccessToken, tokens.RefreshToken, opaque.AccessToken} {
			if in := e.introspect(t, c, token); in["iss"] != issuer {
				t.Errorf("introspection is %v", in)
			}
		}
		// Tokens of older versions have the issuer as it is configured.
		for iss, ok := range map[string]bool{issuer: true, issuer + "/": true, "https://other.example.com": false, "HTTPS://ISSUER.example.com": false} {
			if active := e.introspect(t, c, signedFor(t, e, iss, c.ClientID))["active"]; active != ok {
				t.Errorf("a token of %s is active: %v", iss, active)
			}
			if err := verify(t, e, oauth.AccessTokenConfig{}, iss); (err == nil) != ok {
				t.Errorf("a token of %s: %v", iss, err)
			}
			// With keys that are published somewhere, only the published issuer counts.
			j, _ := e.Auth.Plugin[*jwt.Plugin]()
			if err := verify(t, e, oauth.AccessTokenConfig{Keys: j.PublishedKeys()}, iss); (err == nil) != (iss == issuer) {
				t.Errorf("a token of %s with other keys: %v", iss, err)
			}
		}
		e.user.Post(t, "/sign-out", nil).Want(t, 200)
		if got := received(); len(got) != 1 || claimsOf(t, got[0].Form().Get("logout_token"))["iss"] != issuer {
			t.Errorf("%d logout tokens, or a wrong iss", len(got))
		}
		if m, err := e.p.ResourceMetadata(t.Context(), oauthprovider.ResourceMetadata{Resource: api}); err != nil || len(m.AuthorizationServers) != 1 || m.AuthorizationServers[0] != issuer {
			t.Errorf("metadata %+v, %v", m, err)
		}
	})
	// Somebody who has the keys at another place must not accept what only this server
	// can explain.
	t.Run("keys elsewhere", func(t *testing.T) {
		t.Parallel()
		key, err := jose.GenerateKey(jose.EdDSA)
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.WithID("k").PublicJWK()
		if err != nil {
			t.Fatal(err)
		}
		e := start(t, anyResource, options{jwt: jwt.Config{Issuer: issuer + "/", Keys: jwt.Keys{RemoteURL: "https://keys.example.com/jwks", KeyPair: jwt.KeyPair{Algorithm: jose.EdDSA}}}})
		e.Network.Handle("keys.example.com", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			res, err := betterauth.JSON(200, map[string]any{"keys": []any{public}})
			if err != nil {
				t.Error(err)
				return
			}
			res.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		}))
		for iss, ok := range map[string]bool{issuer: true, issuer + "/": false} {
			token, err := jose.Sign(key.WithID("k"), jose.Header{Type: "at+jwt"}, accessClaims(iss, "client"))
			if err != nil {
				t.Fatal(err)
			}
			v, err := e.p.AccessTokenVerifier(oauth.AccessTokenConfig{Expect: jose.Expect{Audiences: []string{api}}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.VerifyBearer(t.Context(), token); (err == nil) != ok {
				t.Errorf("a token of %s: %v", iss, err)
			}
		}
	})
}

func accessClaims(iss, clientID string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"iss": iss, "sub": "x", "aud": api, "azp": clientID, "scope": "openid", "iat": now, "exp": now + 60}
}

// signedFor returns an access token with the keys of the server.
func signedFor(t *testing.T, e *env, iss string, clientID ...string) string {
	t.Helper()
	j, _ := e.Auth.Plugin[*jwt.Plugin]()
	token, err := j.Sign(t.Context(), accessClaims(iss, strings.Join(append(clientID, ""), "")), jwt.SignOptions{Type: "at+jwt"})
	if err != nil {
		t.Fatal(err)
	}
	return token
}
