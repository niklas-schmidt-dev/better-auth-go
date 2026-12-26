package oauthprovider_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// patient is a server that repeats the answer to a refresh, on a database without
// transactions.
func patient(t *testing.T) (*env, *oauthprovider.ClientInfo, *tap) {
	var database tap
	e := start(t, func(c *config) { c.ReuseInterval = 30 * time.Second }, options{server: database.use})
	return e, e.client(t), &database
}

func wantSame(t *testing.T, a, b *tokens) {
	t.Helper()
	if a.AccessToken != b.AccessToken || a.RefreshToken != b.RefreshToken || a.IDToken != b.IDToken || a.ExpiresAt != b.ExpiresAt {
		t.Errorf("got %+v\nand %+v", a, b)
	}
}

// TestConcurrentReplay has a second request that comes before the first is done.
func TestConcurrentReplay(t *testing.T) {
	t.Parallel()
	t.Run("both have read the token", func(t *testing.T) {
		t.Parallel()
		e, c, database := patient(t)
		token := e.grant(t, c, params{"scope": offline}).RefreshToken
		var faster *tokens
		database.once("update oauthRefreshToken", func() { faster = decodeTokens(t, e.token(t, c, refresh(token))) })
		wantSame(t, faster, decodeTokens(t, e.token(t, c, refresh(token))))
		if n := count[oauthprovider.RefreshToken](t, e, db.Eq("revoked", nil)); n != 1 {
			t.Errorf("%d refresh tokens", n)
		}
	})
	t.Run("another request", func(t *testing.T) {
		t.Parallel()
		e, c, database := patient(t)
		token := e.grant(t, c, params{"scope": "openid email offline_access"}).RefreshToken
		database.once("update oauthRefreshToken", func() { decodeTokens(t, e.token(t, c, refresh(token))) })
		wantError(t, e.token(t, c, refresh(token, form{"scope": offline})), 400, "invalid_grant", "invalid refresh token")
	})
	t.Run("without an interval", func(t *testing.T) {
		t.Parallel()
		var database tap
		e := start(t, nil, options{server: database.use})
		c := e.client(t)
		token := e.grant(t, c, params{"scope": offline}).RefreshToken
		database.once("update oauthRefreshToken", func() { decodeTokens(t, e.token(t, c, refresh(token))) })
		wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "invalid refresh token")
	})
	t.Run("refusal of a callback", func(t *testing.T) {
		t.Parallel()
		refuse := false
		var database tap
		e := start(t, func(c *config) {
			c.ReuseInterval = 30 * time.Second
			c.ResponseFields = func(context.Context, oauthprovider.Issuance) (map[string]any, error) {
				if refuse {
					return nil, oauthprovider.Error(400, "invalid_grant", "callback failed")
				}
				return nil, nil
			}
		}, options{server: database.use})
		c := e.client(t)
		token := e.grant(t, c, params{"scope": offline}).RefreshToken
		database.once("select user", func() {
			decodeTokens(t, e.token(t, c, refresh(token)))
			refuse = true
		})
		wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "callback failed")
	})
	t.Run("proofs", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e, c, database := patient(t)
			key := newProofKey(t)
			token := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"scope": offline})), key.forToken(t, e))).RefreshToken
			var faster *tokens
			database.once("update oauthRefreshToken", func() {
				faster = decodeTokens(t, e.token(t, c, refresh(token), key.forToken(t, e)))
				time.Sleep(20 * time.Second)
			})
			// The proof was verified before. It may be too old by now.
			slow := e.token(t, c, refresh(token), key.forToken(t, e))
			wantSame(t, faster, decodeTokens(t, slow))
			wantError(t, e.token(t, c, refresh(token), newProofKey(t).forToken(t, e)), 400, "invalid_dpop_proof", "")
		})
	})
}

// TestReplayOfOtherServer has rotations of a server that writes the answer after the
// rotation.
func TestReplayOfOtherServer(t *testing.T) {
	t.Parallel()
	const unavailable = "unavailable"
	run := func(name string, f func(t *testing.T, e *env, c *oauthprovider.ClientInfo, token string, answer string, first *tokens)) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				e, c, _ := patient(t)
				token := e.grant(t, c, params{"scope": offline}).RefreshToken
				first := decodeTokens(t, e.token(t, c, refresh(token)))
				used := db.Ne("rotatedAt", nil)
				answer := *only[oauthprovider.RefreshToken](t, e, used).Replay
				patch[oauthprovider.RefreshToken](t, e, db.Patch{"rotationReplayResponse": nil}, used)
				f(t, e, c, token, answer, first)
			})
		})
	}
	write := func(t *testing.T, e *env, after time.Duration, answer string) {
		go func() {
			time.Sleep(after)
			patch[oauthprovider.RefreshToken](t, e, db.Patch{"rotationReplayResponse": answer}, db.Ne("rotatedAt", nil))
		}()
	}
	for _, after := range []time.Duration{10 * time.Millisecond, 3 * time.Second} {
		run("comes after "+after.String(), func(t *testing.T, e *env, c *oauthprovider.ClientInfo, token, answer string, first *tokens) {
			write(t, e, after, answer)
			begin := time.Now()
			wantSame(t, first, decodeTokens(t, e.token(t, c, refresh(token))))
			if d := time.Since(begin); d < after || d > after+400*time.Millisecond {
				t.Errorf("answered after %v", d)
			}
		})
	}
	run("never comes", func(t *testing.T, e *env, c *oauthprovider.ClientInfo, token, _ string, _ *tokens) {
		begin := time.Now()
		wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "invalid refresh token")
		if d := time.Since(begin); d != 5*time.Second {
			t.Errorf("answered after %v", d)
		}
	})
	run("interval ends", func(t *testing.T, e *env, c *oauthprovider.ClientInfo, token, _ string, _ *tokens) {
		time.Sleep(28 * time.Second)
		begin := time.Now()
		wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "invalid refresh token")
		if d := time.Since(begin); d > 2*time.Second+time.Millisecond {
			t.Errorf("answered after %v", d)
		}
	})
	run("has failed", func(t *testing.T, e *env, c *oauthprovider.ClientInfo, token, _ string, _ *tokens) {
		write(t, e, time.Second, unavailable)
		begin := time.Now()
		wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "invalid refresh token")
		if d := time.Since(begin); d > 1400*time.Millisecond {
			t.Errorf("answered after %v", d)
		}
	})
	run("grant ends", func(t *testing.T, e *env, c *oauthprovider.ClientInfo, token, _ string, _ *tokens) {
		go func() { time.Sleep(time.Second); remove[oauthprovider.RefreshToken](t, e) }()
		wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "invalid refresh token")
	})
}

// TestFailedRotation has a database that fails in the middle.
func TestFailedRotation(t *testing.T) {
	t.Parallel()
	for _, interval := range []time.Duration{0, 30 * time.Second} {
		t.Run(fmt.Sprintf("without transactions, %v", interval), func(t *testing.T) {
			t.Parallel()
			var database tap
			e := start(t, func(c *config) { c.ReuseInterval = interval }, options{server: database.use})
			c := e.client(t)
			token := e.grant(t, c, params{"scope": offline}).RefreshToken
			database.on(func(_ context.Context, statement string) error {
				if statement == "insert oauthAccessToken" {
					return errStore
				}
				return nil
			})
			e.token(t, c, refresh(token)).Want(t, 500)
			database.on(nil)
			row := only[oauthprovider.RefreshToken](t, e, db.Ne("rotatedAt", nil))
			if replay := row.Replay; interval == 0 && replay != nil || interval > 0 && (replay == nil || *replay != "unavailable") {
				t.Errorf("the answer is %v", replay)
			}
			wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "invalid refresh token")
		})
	}
	// A transaction undoes the rotation, so that the client can try again.
	t.Run("with transactions", func(t *testing.T) {
		t.Parallel()
		same := true
		e := start(t, func(c *config) {
			c.GenerateAccessToken = func(context.Context) (string, error) {
				if same {
					return "always-the-same", nil // the second insert fails
				}
				return "another", nil
			}
		})
		c := e.client(t)
		token := e.grant(t, c, params{"scope": offline}).RefreshToken
		e.token(t, c, refresh(token)).Want(t, 500)
		same = false
		decodeTokens(t, e.token(t, c, refresh(token)))
	})
}

// TestLateIssuance has a rotation that takes longer than a mark of a revocation lives.
func TestLateIssuance(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var database tap
		e := start(t, func(c *config) { c.Lifetimes.AccessToken = time.Minute }, options{server: database.use})
		c := e.client(t)
		token := e.grant(t, c, params{"scope": offline}).RefreshToken
		// A mark that was written at the beginning could be gone by now.
		database.once("insert oauthAccessToken", func() { time.Sleep(time.Minute) })
		wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "grant revoked during token issuance")
		if a, r := count[oauthprovider.AccessToken](t, e), count[oauthprovider.RefreshToken](t, e, db.Eq("revoked", nil)); a != 1 || r != 0 {
			t.Errorf("%d access and %d refresh tokens are left", a, r)
		}
	})
}

// TestEmptyScope has codes without scopes.
func TestEmptyScope(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	for name, change := range map[string]func(in *clientInput){"trusted": func(*clientInput) {}, "public": public} {
		c := e.client(t, change)
		got := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"scope": ""}))))
		if got.Scope != "" || got.IDToken != "" || got.RefreshToken != "" {
			t.Errorf("%s: got %+v", name, got)
		}
		if in := e.introspect(t, e.client(t), got.AccessToken); in["active"] != false { // another client
			t.Errorf("%s: %v", name, in)
		}
		if row := only[oauthprovider.AccessToken](t, e); len(row.Scopes) != 0 {
			t.Errorf("%s: scopes %q", name, row.Scopes)
		}
		wantError(t, e.userInfo(t, got.AccessToken), 403, "insufficient_scope", "")
		remove[oauthprovider.AccessToken](t, e)
	}
	asking := e.client(t, needsConsent)
	u := wantPage(t, e.open(t, e.user, asking, params{"scope": ""}), "/consent")
	u = target(t, e.user.Post(t, "/oauth2/consent", object{"accept": true, "oauth_query": u.RawQuery}))
	if got := decodeTokens(t, e.token(t, asking, exchange(u.Query().Get("code")))); got.Scope != "" {
		t.Errorf("after a consent the scope is %q", got.Scope)
	}
	// The client may have lost a scope in the meantime.
	c := e.client(t, func(in *clientInput) { in.Scope = ptr("openid email") })
	code := e.code(t, c, params{"scope": "openid email"})
	patch[oauthprovider.Client](t, e, db.Patch{"scopes": []string{"openid"}}, db.Eq("clientId", c.ClientID))
	wantError(t, e.token(t, c, exchange(code)), 400, "invalid_scope", "client does not allow scope email")
}

func TestIDTokenAlgorithm(t *testing.T) {
	t.Parallel()
	algorithm := func(alg jose.Algorithm) func(in *clientInput) {
		return func(in *clientInput) { in.IDTokenAlgorithm = &alg }
	}
	t.Run("keys", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil, options{jwt: jwt.Config{Keys: jwt.Keys{Additional: []jwt.KeyPair{{Algorithm: jose.ES256}}}}})
		check := func(c *oauthprovider.ClientInfo, want jose.Algorithm) {
			t.Helper()
			got := e.grant(t, c, nil)
			header := headerOf(t, got.IDToken)
			if header.Algorithm != want {
				t.Errorf("signed with %s, want %s", header.Algorithm, want)
			}
			if hash := claimsOf(t, got.IDToken)["at_hash"]; want == jose.ES256 && hash != accessHash(got.AccessToken) {
				t.Errorf("at_hash is %v", hash)
			}
			j, _ := e.Auth.Plugin[*jwt.Plugin]()
			if _, err := jose.Verify[map[string]any](t.Context(), got.IDToken, j.PublishedKeys(), jose.Expect{}); err != nil {
				t.Error(err)
			}
		}
		c := e.client(t, algorithm(jose.ES256))
		check(c, jose.ES256)
		check(e.client(t), jose.EdDSA)
		// A value from a time without the jwt plugin.
		patch[oauthprovider.Client](t, e, db.Patch{"idTokenSignedResponseAlg": "HS256"}, db.Eq("clientId", c.ClientID))
		check(c, jose.EdDSA)
	})
	t.Run("signer", func(t *testing.T) {
		t.Parallel()
		var log logs
		var asked []jwt.SignRequest
		key, err := jose.GenerateKey(jose.EdDSA)
		if err != nil {
			t.Fatal(err)
		}
		second, err := jose.GenerateKey(jose.ES256)
		if err != nil {
			t.Fatal(err)
		}
		e := start(t, anyResource, options{server: log.use, jwt: jwt.Config{
			Keys: jwt.Keys{Algorithm: jose.EdDSA, RemoteURL: "https://keys.example.com/jwks", Additional: []jwt.KeyPair{{Algorithm: jose.ES256}}},
			Signer: func(_ context.Context, r jwt.SignRequest) (string, error) {
				asked = append(asked, r)
				k := key
				if r.Algorithm == jose.ES256 {
					k = second
				}
				return jose.Sign(k.WithID("k"), jose.Header{Type: r.Type}, r.Claims)
			},
		}})
		log.want(t, "access tokens without the type at+jwt are not accepted")
		e.grant(t, e.client(t), nil)
		if last := asked[len(asked)-1]; last.Algorithm != "" || last.ID != "" {
			t.Errorf("asked for %+v", last)
		}
		if got := e.grant(t, e.client(t, algorithm(jose.ES256)), nil); headerOf(t, got.IDToken).Algorithm != jose.ES256 || asked[len(asked)-1].Algorithm != jose.ES256 {
			t.Errorf("signed with %s", headerOf(t, got.IDToken).Algorithm)
		}
	})
}

func accessHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

// TestDeletedWhileRotating has an application that deletes tokens by itself, which
// leaves no mark.
func TestDeletedWhileRotating(t *testing.T) {
	t.Parallel()
	for name, of := range map[string]db.Query{"all": db.Everything(), "the used one": db.Ne("revoked", nil), "the new one": db.Eq("revoked", nil)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var database tap
			e := start(t, nil, options{server: database.use})
			c := e.client(t)
			token := e.grant(t, c, params{"scope": offline}).RefreshToken
			remove[oauthprovider.AccessToken](t, e)
			database.once("insert oauthAccessToken", func() { remove[oauthprovider.RefreshToken](t, e, of) })
			wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "grant revoked during token issuance")
			if a, r := count[oauthprovider.AccessToken](t, e), count[oauthprovider.RefreshToken](t, e, db.Eq("revoked", nil)); a != 0 || r != 0 {
				t.Errorf("%d access and %d refresh tokens are left", a, r)
			}
		})
	}
}
