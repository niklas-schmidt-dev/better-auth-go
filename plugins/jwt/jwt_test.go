package jwt_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const origin = betterauthtest.BaseURL

func start(t *testing.T, c jwt.Config, more ...func(*betterauth.Config)) (*jwt.Plugin, *betterauthtest.Instance) {
	t.Helper()
	p := jwt.New(c)
	configure := append([]func(*betterauth.Config){func(cfg *betterauth.Config) { cfg.Plugins = append(cfg.Plugins, p) }}, more...)
	return p, betterauthtest.New(t, configure...)
}

func only(alg jose.Algorithm) jwt.Keys { return jwt.Keys{KeyPair: jwt.KeyPair{Algorithm: alg}} }

func token(t *testing.T, c *betterauthtest.Client) string {
	t.Helper()
	return c.Get(t, "/token").Want(t, 200).Decode[jwt.TokenResult](t).Token
}

// verify checks a token like another service would, with the published keys.
func verify(t *testing.T, srv *betterauthtest.Instance, path, token string) *jose.Token[map[string]any] {
	t.Helper()
	keys := srv.Client().Get(t, path).Want(t, 200).Decode[jose.KeySet](t)
	v, err := jose.Verify[map[string]any](t.Context(), token, &keys, jose.Expect{})
	if err != nil {
		t.Fatalf("verify %s: %v", token, err)
	}
	return v
}

func header(t *testing.T, token string) jose.Header {
	t.Helper()
	h, err := jose.ParseHeader(token)
	if err != nil {
		t.Fatalf("%q: %v", token, err)
	}
	return h
}

func sign(t *testing.T, p *jwt.Plugin, sel jwt.KeySelector) string {
	t.Helper()
	s, err := p.Sign(t.Context(), map[string]any{"sub": "u1", "iat": time.Now().Unix()}, jwt.SignOptions{KeySelector: sel})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSessionTokens(t *testing.T) {
	t.Parallel()
	for _, alg := range []jose.Algorithm{jose.EdDSA, jose.ES256, jose.ES512, jose.PS256, jose.RS256} {
		for _, plaintext := range []bool{false, true} {
			name := string(alg)
			if plaintext {
				name += "_plaintext"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				keys := only(alg)
				if plaintext {
					keys.Storage = secret.Plain
				}
				_, srv := start(t, jwt.Config{Keys: keys})
				browser := srv.SignIn(t)
				reply := browser.Get(t, "/get-session").Want(t, 200)
				user := reply.Decode[betterauth.GetSessionResult](t).User

				for _, got := range []string{token(t, browser), reply.Header.Get("set-auth-jwt")} {
					v := verify(t, srv, "/jwks", got)
					if v.Header.Algorithm != alg || v.Header.KeyID == "" {
						t.Errorf("header %+v", v.Header)
					}
					c := v.Claims
					if c["sub"] != user.ID || c["id"] != user.ID || c["email"] != user.Email || c["iss"] != origin || c["aud"] != origin {
						t.Errorf("claims %v", c)
					}
					if c["exp"].(float64)-c["iat"].(float64) != 15*60 {
						t.Errorf("lifetime of %v", c)
					}
				}
				if got := reply.Header.Get("Access-Control-Expose-Headers"); got != "set-auth-jwt" {
					t.Errorf("exposed headers %q", got)
				}

				row, err := srv.DB().First[jwt.Key](t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(row.PrivateKey, `"kty"`) != plaintext {
					t.Error("the private key is not stored as configured")
				}
			})
		}
	}
}

func TestKeySet(t *testing.T) {
	t.Parallel()
	want := map[jose.Algorithm]struct {
		kind, curve string
		length      int
	}{
		jose.EdDSA: {"OKP", "Ed25519", 43}, jose.ES256: {"EC", "P-256", 43}, jose.ES512: {"EC", "P-521", 88},
		jose.PS256: {"RSA", "", 512}, jose.RS256: {"RSA", "", 512},
	}
	for alg, want := range want {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			_, srv := start(t, jwt.Config{Keys: only(alg)})
			set := srv.Client().Get(t, "/jwks").Want(t, 200).Decode[jose.KeySet](t)
			if len(set.Keys) != 1 {
				t.Fatalf("%d keys, want one to be created", len(set.Keys))
			}
			k := set.Keys[0]
			if k.Type != want.kind || k.Curve != want.curve || k.Algorithm != alg || k.ID == "" || k.Private() {
				t.Errorf("key %+v", k)
			}
			for _, member := range []string{k.X, k.Y, k.N} {
				if member != "" && len(member) != want.length {
					t.Errorf("a member has %d characters, want %d", len(member), want.length)
				}
			}
			row, err := srv.DB().First[jwt.Key](t.Context())
			if err != nil || row.ID != k.ID || row.Algorithm != alg || row.Curve != want.curve {
				t.Errorf("stored %+v, %v", row, err)
			}
		})
	}
}

func TestRSABits(t *testing.T) {
	t.Parallel()
	keys := only(jose.RS256)
	keys.RSABits = 2048
	_, srv := start(t, jwt.Config{Keys: keys})
	set := srv.Client().Get(t, "/jwks").Want(t, 200).Decode[jose.KeySet](t)
	if n, _ := base64.RawURLEncoding.DecodeString(set.Keys[0].N); len(n)*8 != 2048 {
		t.Errorf("a modulus of %d bits", len(n)*8)
	}
}

func TestNoTokenWithoutSession(t *testing.T) {
	t.Parallel()
	t.Run("signed_out", func(t *testing.T) {
		t.Parallel()
		_, srv := start(t, jwt.Config{})
		srv.Client().Get(t, "/token").Want(t, 401)
		if got := srv.Client().Get(t, "/get-session").Want(t, 200).Header.Get("set-auth-jwt"); got != "" {
			t.Errorf("header %q", got)
		}
	})
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			_, srv := start(t, jwt.Config{})
			browser := srv.SignIn(t)
			if _, err := srv.DB().UpdateAll[betterauth.Session](t.Context(), db.Patch{"expiresAt": time.Now().Add(-time.Second)}, db.Ne("id", "")); err != nil {
				t.Fatal(err)
			}
			r := browser.Get(t, "/get-session").Want(t, 200)
			if string(r.Body) != "null" || r.Header.Get("set-auth-jwt") != "" {
				t.Errorf("body %s, header %q", r.Body, r.Header.Get("set-auth-jwt"))
			}
		})
	})
	t.Run("revoked_after_a_hook_loaded_it", func(t *testing.T) {
		t.Parallel()
		_, srv := start(t, jwt.Config{}, func(c *betterauth.Config) {
			c.Hooks.Before = func(ctx context.Context, r *betterauth.Request) error {
				if r.Path != "/get-session" {
					return nil
				}
				s, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
				if err != nil {
					return err
				}
				return r.Auth().Sessions.Delete(ctx, s.Session.Token)
			}
		})
		r := srv.SignIn(t).Get(t, "/get-session").Want(t, 200)
		if string(r.Body) != "null" || r.Header.Get("set-auth-jwt") != "" {
			t.Errorf("body %s, header %q", r.Body, r.Header.Get("set-auth-jwt"))
		}
	})
	t.Run("revoked_during_refresh", func(t *testing.T) {
		t.Parallel()
		var srv *betterauthtest.Instance
		var revoke string
		_, srv = start(t, jwt.Config{}, func(c *betterauth.Config) {
			c.Session.UpdateAge = -1
			c.DatabaseHooks.Session.BeforeUpdate = func(ctx context.Context, _ *betterauth.Update[betterauth.Session]) error {
				if revoke == "" {
					return nil
				}
				return srv.Sessions.Delete(ctx, revoke)
			}
		})
		browser := srv.SignIn(t)
		revoke = browser.Get(t, "/get-session?disableRefresh=true").Decode[betterauth.GetSessionResult](t).Session.Token
		if r := browser.Get(t, "/get-session").Want(t, 401); r.Header.Get("set-auth-jwt") != "" {
			t.Error("a token was issued")
		}
	})
	t.Run("header_disabled", func(t *testing.T) {
		t.Parallel()
		_, srv := start(t, jwt.Config{DisableSessionHeader: true})
		if got := srv.SignIn(t).Get(t, "/get-session").Header.Get("set-auth-jwt"); got != "" {
			t.Errorf("header %q", got)
		}
	})
}

func TestClaims(t *testing.T) {
	t.Parallel()
	c := jwt.Config{
		Issuer: "https://issuer.example.com", Audience: []string{"api", "web"}, ExpiresIn: time.Hour,
		Claims: func(_ context.Context, s *betterauth.SessionUser) (map[string]any, error) {
			return map[string]any{"email": s.User.Email, "since": s.User.CreatedAt}, nil
		},
		Subject: func(_ context.Context, s *betterauth.SessionUser) (string, error) {
			return "session:" + s.Session.ID, nil
		},
	}
	p, srv := start(t, c)
	browser := srv.SignIn(t)
	got := token(t, browser)
	claims := verify(t, srv, "/jwks", got).Claims
	session := browser.Get(t, "/get-session").Decode[betterauth.GetSessionResult](t)
	if claims["sub"] != "session:"+session.Session.ID || claims["email"] != session.User.Email || claims["iss"] != c.Issuer || claims["name"] != nil {
		t.Errorf("claims %v", claims)
	}
	if want := session.User.CreatedAt.UTC().Format("2006-01-02T15:04:05.000Z"); claims["since"] != want {
		t.Errorf("a time is encoded as %v, want %s", claims["since"], want)
	}
	if claims["exp"].(float64)-claims["iat"].(float64) != 3600 || len(claims["aud"].([]any)) != 2 {
		t.Errorf("claims %v", claims)
	}
	type sessionClaims struct {
		jose.Claims
		Email string `json:"email"`
	}
	v, err := p.Verify[sessionClaims](t.Context(), got, jose.Expect{})
	if err != nil || v.Claims.Email != session.User.Email {
		t.Errorf("Verify = %+v, %v", v, err)
	}
	if _, err := p.Verify[sessionClaims](t.Context(), got, jose.Expect{Audiences: []string{"other"}}); err == nil {
		t.Error("another audience was accepted")
	}
}

// TestClaimsAreCopied covers callbacks that return the same map each time, or none.
func TestClaimsAreCopied(t *testing.T) {
	t.Parallel()
	shared := map[string]any{"role": "admin", "iat": 1000, "n": 5}
	for name, own := range map[string]map[string]any{"shared": shared, "nil": nil} {
		_, srv := start(t, jwt.Config{Claims: func(context.Context, *betterauth.SessionUser) (map[string]any, error) { return own, nil }})
		before := maps.Clone(own)
		got := token(t, srv.SignIn(t))
		if !maps.Equal(own, before) {
			t.Errorf("%s: the map of the application is changed: %v", name, own)
		}
		v, err := jose.DecodeUnverified[map[string]any](got)
		if err != nil {
			t.Fatal(err)
		}
		c := v.Claims
		if c["sub"] == nil || c["iss"] != origin || c["exp"].(float64)-c["iat"].(float64) != 15*60 {
			t.Errorf("%s: claims %v", name, c)
		}
		if own != nil && (c["role"] != "admin" || c["n"] != 5.0 || c["iat"] != 1000.0) {
			t.Errorf("%s: claims %v", name, c)
		}
	}
}

// TestDynamicBaseURL makes sure that tokens name the host of their request.
func TestDynamicBaseURL(t *testing.T) {
	t.Parallel()
	_, srv := start(t, jwt.Config{}, func(c *betterauth.Config) {
		c.BaseURL, c.DynamicBaseURL = "", &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"a.example.com", "b.example.com"}, Protocol: betterauth.HTTPS}
	})
	cookies := srv.SignIn(t).Header().Get("Cookie")
	for _, host := range []string{"a.example.com", "b.example.com", "a.example.com"} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host+"/api/auth/token", nil)
		req.Header.Set("Cookie", cookies)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		var res jwt.TokenResult
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != 200 {
			t.Fatalf("status %d: %s", w.Code, w.Body)
		}
		v, err := jose.DecodeUnverified[map[string]any](res.Token)
		if err != nil || v.Claims["iss"] != "https://"+host || v.Claims["aud"] != "https://"+host {
			t.Errorf("%s: claims %v, %v", host, v, err)
		}
	}
}

// TestSessionTokenAllocations guards the way from a user to a token, which has the
// claims in JSON once and not twice.
func TestSessionTokenAllocations(t *testing.T) {
	p, srv := start(t, jwt.Config{})
	u, err := srv.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email)
	if err != nil {
		t.Fatal(err)
	}
	s := &betterauth.SessionUser{User: *u}
	n := testing.AllocsPerRun(20, func() {
		if _, err := p.SessionToken(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	})
	if n > 100 {
		t.Errorf("%v allocations", n)
	}
}

func TestSignEndpoint(t *testing.T) {
	t.Parallel()
	for _, alg := range []jose.Algorithm{jose.EdDSA, jose.ES256, jose.ES512, jose.PS256, jose.RS256} {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			p, srv := start(t, jwt.Config{Keys: only(alg)})
			now := time.Now().Unix()
			res, err := p.API.Sign.Call(t.Context(), jwt.SignInput{Payload: map[string]any{
				"sub": "123", "exp": now + 600, "iat": now, "iss": "https://example.com", "aud": "https://example.com", "custom": "custom",
			}})
			if err != nil {
				t.Fatal(err)
			}
			v := verify(t, srv, "/jwks", res.Token)
			if v.Header.Algorithm != alg || v.Claims["custom"] != "custom" || v.Claims["iss"] != "https://example.com" || v.Claims["exp"] != float64(now+600) {
				t.Errorf("token %+v", v)
			}
			// An expired token can be signed as well.
			if _, err := p.API.Sign.Call(t.Context(), jwt.SignInput{Payload: map[string]any{"sub": "123", "iat": 1000, "exp": 1000}}); err != nil {
				t.Error(err)
			}
			srv.Client().Post(t, "/sign-jwt", map[string]any{"payload": map[string]any{"sub": "123"}}).Want(t, 404)
		})
	}
	t.Run("defaults", func(t *testing.T) {
		t.Parallel()
		p, _ := start(t, jwt.Config{})
		res, err := p.API.Sign.Call(t.Context(), jwt.SignInput{
			Payload:  map[string]any{"sub": "123", "iss": nil},
			Override: &jwt.OverrideOptions{JWT: &jwt.TokenDefaults{Issuer: "other", Audience: []string{"api"}, ExpiresAt: 5}},
		})
		if err != nil {
			t.Fatal(err)
		}
		v, err := jose.DecodeUnverified[map[string]any](res.Token)
		if err != nil || v.Claims["iss"] != "other" || v.Claims["aud"] != "api" || v.Claims["exp"] != 5.0 || v.Claims["iat"] != nil {
			t.Errorf("%+v, %v", v, err)
		}
	})
	t.Run("bad_claims", func(t *testing.T) {
		t.Parallel()
		p, _ := start(t, jwt.Config{})
		for _, claims := range []any{"text", []string{"a"}, map[string]any{"exp": "1h"}, map[string]any{"iat": true}} {
			if s, err := p.Sign(t.Context(), claims, jwt.SignOptions{}); err == nil {
				t.Errorf("%v was signed: %s", claims, s)
			}
		}
	})
}

func TestVerifyEndpoint(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, srv := start(t, jwt.Config{})
		valid := token(t, srv.SignIn(t))
		accepted := func(token string, issuer *string) bool {
			t.Helper()
			res, err := p.API.Verify.Call(t.Context(), jwt.VerifyInput{Token: token, Issuer: issuer})
			if err != nil {
				t.Fatal(err)
			}
			return res.Payload != nil
		}
		if !accepted(valid, nil) {
			t.Error("a valid token was refused")
		}
		other, own := "https://other.example.com", origin
		if accepted(valid, &other) || !accepted(valid, &own) {
			t.Error("the issuer is not checked")
		}
		noSubject, err := p.Sign(t.Context(), map[string]any{"a": 1}, jwt.SignOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for name, bad := range map[string]string{
			"garbage": "garbage", "signature": valid[:len(valid)-4] + "AAAA", "no subject": noSubject, "empty": "",
		} {
			if accepted(bad, nil) {
				t.Errorf("%s was accepted", name)
			}
		}
		time.Sleep(16 * time.Minute)
		if accepted(valid, nil) {
			t.Error("an expired token was accepted")
		}
	})
}

func TestConfiguration(t *testing.T) {
	t.Parallel()
	signer := func(context.Context, jwt.SignRequest) (string, error) { return "123", nil }
	remote := func(url string, alg jose.Algorithm) jwt.Keys {
		k := only(alg)
		k.RemoteURL = url
		return k
	}
	for name, test := range map[string]struct {
		config jwt.Config
		want   string // part of the error
	}{
		"signer without a remote URL":      {jwt.Config{Signer: signer}, "Signer needs Keys.RemoteURL"},
		"remote URL without an algorithm":  {jwt.Config{Keys: remote("https://example.com/jwks", "")}, "needs an explicit Keys.Algorithm"},
		"remote URL":                       {jwt.Config{Keys: remote("https://example.com/v1/keys?version=1&format=json", jose.RS256)}, ""},
		"remote URL with a port":           {jwt.Config{Keys: remote("https://example.com:8080/jwks.json", jose.PS256)}, ""},
		"remote URL and EdDSA":             {jwt.Config{Keys: remote("https://auth.example.com/jwks", jose.EdDSA)}, ""},
		"remote URL and ES512":             {jwt.Config{Keys: remote("https://auth.example.com/jwks", jose.ES512)}, ""},
		"remote URL that is none":          {jwt.Config{Keys: remote("not-a-url", jose.ES256)}, ""},
		"unsupported algorithm":            {jwt.Config{Keys: only(jose.HS256)}, "not one of"},
		"unsupported additional algorithm": {jwt.Config{Keys: jwt.Keys{Additional: []jwt.KeyPair{{Algorithm: "none"}}}}, "not one of"},
		"small RSA key":                    {jwt.Config{Keys: jwt.Keys{KeyPair: jwt.KeyPair{Algorithm: jose.RS256, RSABits: 1024}}}, "at least 2048"},
		"path without a slash":             {jwt.Config{Keys: jwt.Keys{Path: "jwks"}}, "Keys.Path"},
		"path that climbs":                 {jwt.Config{Keys: jwt.Keys{Path: "/../jwks"}}, "Keys.Path"},
		"session cache without its format": {jwt.Config{SignSessionCache: true}, "CacheJWT"},
		"hashed keys":                      {jwt.Config{Keys: jwt.Keys{Storage: secret.Hashed}}, "must not hash"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, err := betterauth.New(t.Context(), betterauth.Config{
				BaseURL: origin, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{jwt.New(test.config)},
				Logger: slog.New(slog.DiscardHandler),
			})
			if a != nil {
				defer a.Close(t.Context())
			}
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Errorf("error %v, want %q", err, test.want)
			}
		})
	}
}

func TestRemoteURL(t *testing.T) {
	t.Parallel()
	keys := only(jose.ES256)
	keys.RemoteURL = "https://keys.example.com/jwks.json"
	t.Run("stored_keys", func(t *testing.T) {
		t.Parallel()
		p, srv := start(t, jwt.Config{Keys: keys})
		browser := srv.SignIn(t)
		browser.Get(t, "/jwks").Want(t, 404)
		if browser.Get(t, "/get-session").Header.Get("set-auth-jwt") == "" {
			t.Error("the session endpoint returns no token")
		}
		got := token(t, browser)
		if header(t, got).Algorithm != jose.ES256 {
			t.Errorf("header %+v", header(t, got))
		}
		// The application publishes the keys itself.
		srv.Network.Handle("keys.example.com", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			row, err := srv.DB().First[jwt.Key](context.Background())
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			_, _ = w.Write([]byte(`{"keys":[` + strings.Replace(row.PublicKey, "{", `{"kid":"`+row.ID+`",`, 1) + `]}`))
		}))
		if _, err := jose.Verify[jose.Claims](t.Context(), got, p.PublishedKeys(), jose.Expect{}); err != nil {
			t.Error(err)
		}
		if set, err := p.KeySet(t.Context()); err != nil || len(set.Keys) != 1 {
			t.Errorf("KeySet = %+v, %v", set, err)
		}
	})
	t.Run("signer", func(t *testing.T) {
		t.Parallel()
		var calls []jwt.SignRequest
		p, srv := start(t, jwt.Config{Keys: keys, Signer: func(_ context.Context, r jwt.SignRequest) (string, error) {
			calls = append(calls, r)
			return "signed.by.kms", nil
		}})
		if got := token(t, srv.SignIn(t)); got != "signed.by.kms" {
			t.Errorf("token %q", got)
		}
		if c := calls[0]; c.Claims["iss"] != origin || c.Claims["exp"] == nil || c.Claims["sub"] == "" || c.KeySelector != (jwt.KeySelector{}) {
			t.Errorf("request %+v", c)
		}
		sel := jwt.KeySelector{ID: "kms-key-1", Algorithm: jose.ES512}
		if _, err := p.Sign(t.Context(), map[string]any{"sub": "u1"}, jwt.SignOptions{KeySelector: sel, Type: "logout+jwt"}); err != nil {
			t.Fatal(err)
		}
		if c := calls[1]; c.KeySelector != sel || c.Type != "logout+jwt" || c.Claims["sub"] != "u1" {
			t.Errorf("request %+v", c)
		}
		if key, err := p.SigningKey(t.Context(), sel); key != nil || err != nil {
			t.Errorf("SigningKey = %v, %v", key, err)
		}
		if n, _ := srv.DB().Count[jwt.Key](t.Context()); n != 0 {
			t.Errorf("%d keys were created", n)
		}
	})
}

func TestPath(t *testing.T) {
	t.Parallel()
	_, srv := start(t, jwt.Config{Keys: jwt.Keys{Path: "/.well-known/jwks.json"}})
	verify(t, srv, "/.well-known/jwks.json", token(t, srv.SignIn(t)))
	srv.Client().Get(t, "/jwks").Want(t, 404)
}

func TestTableOptions(t *testing.T) {
	t.Parallel()
	p, srv := start(t, jwt.Config{Keys: jwt.Keys{Table: db.TableOptions{Name: "signing_keys", Columns: map[string]string{"publicKey": "public_key"}}}})
	sign(t, p, jwt.KeySelector{})
	table := srv.Schema().Table("jwks")
	if table.Name != "signing_keys" || table.Column("publicKey").Physical() != "public_key" {
		t.Errorf("table %+v", table)
	}
}

// logBuffer collects log output of a server.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) take() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.b.String()
	l.b.Reset()
	return s
}

func TestUnknownBaseURL(t *testing.T) {
	t.Parallel()
	var logs logBuffer
	p, srv := start(t, jwt.Config{}, func(c *betterauth.Config) {
		c.BaseURL = ""
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	logs.take()
	res, err := p.API.Sign.Call(t.Context(), jwt.SignInput{Payload: map[string]any{"sub": "u1"}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := jose.DecodeUnverified[map[string]any](res.Token)
	if err != nil || v.Claims["iss"] != "" || v.Claims["aud"] != "" {
		t.Errorf("%+v, %v", v, err)
	}
	if out := logs.take(); !strings.Contains(out, "without an issuer or audience") {
		t.Errorf("log %q", out)
	}
	if res, err := p.API.Verify.Call(t.Context(), jwt.VerifyInput{Token: res.Token}); err != nil || res.Payload != nil {
		t.Errorf("%+v, %v", res, err)
	}
	logs.take()

	res, err = p.API.Sign.Call(t.Context(), jwt.SignInput{Payload: map[string]any{"sub": "u1", "iss": "https://other.example", "aud": "other"}})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := p.API.Verify.Call(t.Context(), jwt.VerifyInput{Token: res.Token}); err != nil || res.Payload["aud"] != "other" {
		t.Errorf("%+v, %v", res, err)
	}
	if out := logs.take(); !strings.Contains(out, "without checking its issuer") {
		t.Errorf("log %q", out)
	}
	// A request has a base URL.
	if c := verify(t, srv, "/jwks", token(t, srv.SignIn(t))).Claims; c["iss"] != origin || c["aud"] != origin {
		t.Errorf("claims %v", c)
	}
}

func TestSessionCache(t *testing.T) {
	t.Parallel()
	cached := func(c *betterauth.Config) {
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: betterauth.CacheJWT}
	}
	p, srv := start(t, jwt.Config{SignSessionCache: true}, cached)
	browser := srv.SignIn(t)
	value := browser.Cookie("better-auth.session_data")
	h := header(t, value)
	if h.Type != betterauth.SessionCacheTokenType || h.Algorithm != jose.EdDSA || h.KeyID == "" {
		t.Errorf("header %+v", h)
	}
	claims := verify(t, srv, "/jwks", value).Claims
	user := claims["user"].(map[string]any)
	if claims["iss"] != origin || claims["aud"] != betterauth.SessionCacheAudience || claims["sub"] != user["id"] || claims["sid"] != claims["session"].(map[string]any)["token"] {
		t.Errorf("claims %v", claims)
	}

	request := func(value string) *http.Request {
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, origin, nil)
		r.AddCookie(&http.Cookie{Name: "better-auth.session_data", Value: value})
		return r
	}
	// Another service reads it with the published keys.
	reader, err := betterauth.NewSessionReader(betterauth.SessionReaderConfig{Strategy: betterauth.CacheJWT, Keys: p.PublishedKeys(), Issuer: origin})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := reader.Read(request(value)); err != nil || s == nil || s.User.Email != betterauthtest.TestUser().Email {
		t.Errorf("Read = %+v, %v", s, err)
	}

	// The server trusts the cookie and asks no table, unless it is not one of
	// its own.
	if _, err := srv.DB().Delete[betterauth.Session](t.Context(), db.Ne("id", "")); err != nil {
		t.Fatal(err)
	}
	if r := browser.Get(t, "/get-session"); string(r.Body) == "null" {
		t.Error("the cached session was not used")
	}
	sameClaims := map[string]any{}
	for k, v := range claims {
		sameClaims[k] = v
	}
	plain, err := p.Sign(t.Context(), sameClaims, jwt.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if s, err := srv.CachedSession(request(plain)); s != nil || err != nil {
		t.Errorf("a token of another type was accepted: %+v, %v", s, err)
	}
	stranger, err := jose.GenerateKey(jose.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := jose.Sign(stranger, h, sameClaims)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := srv.CachedSession(request(forged)); s != nil || err != nil {
		t.Errorf("a forged token was accepted: %+v, %v", s, err)
	}
}

// An RSA key fits two algorithms and an Ed25519 key two names. Neither may be
// chosen by the token.
func TestAlgorithmComesFromTheKey(t *testing.T) {
	t.Parallel()
	ed, rsa := storedKey(t, jose.EdDSA), storedKey(t, jose.RS256)
	ed.key.ID, rsa.key.ID, rsa.key.Algorithm, rsa.key.CreatedAt = "ed-key", "rsa-key", "", time.Unix(0, 0)
	p, srv := start(t, jwt.Config{
		Keys: jwt.Keys{Storage: secret.Plain, Store: keyring{ed.key, rsa.key}}, SignSessionCache: true,
	}, func(c *betterauth.Config) {
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: betterauth.CacheJWT}
	})

	valid := sign(t, p, jwt.KeySelector{})
	v, err := p.Verify[map[string]any](t.Context(), valid, jose.Expect{})
	if err != nil {
		t.Fatal(err)
	}
	relabeled := resign(t, ed.private, jose.Ed25519, "ed-key", "", v.Claims)
	if _, err := p.Verify[map[string]any](t.Context(), relabeled, jose.Expect{}); err == nil {
		t.Error("a token with another name for the algorithm was accepted")
	}

	value := srv.SignIn(t).Cookie("better-auth.session_data")
	c, err := jose.DecodeUnverified[map[string]any](value)
	if err != nil {
		t.Fatal(err)
	}
	for alg, want := range map[jose.Algorithm]bool{jose.RS256: true, jose.PS256: false} {
		signed := resign(t, rsa.private, alg, "rsa-key", betterauth.SessionCacheTokenType, c.Claims)
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, origin, nil)
		r.AddCookie(&http.Cookie{Name: "better-auth.session_data", Value: signed})
		s, err := srv.CachedSession(r)
		if err != nil || (s != nil) != want {
			t.Errorf("%s: accepted is %t, want %t (%v)", alg, s != nil, want, err)
		}
	}
}

func resign(t *testing.T, private jose.JWK, alg jose.Algorithm, id, typ string, claims map[string]any) string {
	t.Helper()
	private.Algorithm, private.ID = "", id
	key, err := private.Key(alg)
	if err != nil {
		t.Fatal(err)
	}
	s, err := jose.Sign(key, jose.Header{Type: typ}, claims)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPublishedKeys(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		p, _ := start(t, jwt.Config{Keys: jwt.Keys{RotationInterval: time.Hour, GracePeriod: time.Hour}})
		old, err := p.Sign(t.Context(), map[string]any{"exp": time.Now().Add(24 * time.Hour).Unix()}, jwt.SignOptions{})
		if err != nil {
			t.Fatal(err)
		}
		check := func(keys jose.KeySource) error {
			_, err := jose.Verify[jose.Claims](t.Context(), old, keys, jose.Expect{})
			return err
		}
		if err := check(p.PublishedKeys()); err != nil {
			t.Error(err)
		}
		time.Sleep(2*time.Hour + time.Second)
		if err := check(p.PublishedKeys()); err != jose.ErrNoKey {
			t.Errorf("after the grace period: %v", err)
		}
		if err := check(p.StoredKeys()); err != nil {
			t.Errorf("a stored key: %v", err)
		}
	})
}

func TestAlgorithms(t *testing.T) {
	t.Parallel()
	p, _ := start(t, jwt.Config{Keys: jwt.Keys{Additional: []jwt.KeyPair{{Algorithm: jose.RS256}, {Algorithm: jose.EdDSA}}}})
	if got := p.Algorithms(); !slices.Equal(got, []jose.Algorithm{jose.EdDSA, jose.RS256}) {
		t.Errorf("Algorithms = %v", got)
	}
}
