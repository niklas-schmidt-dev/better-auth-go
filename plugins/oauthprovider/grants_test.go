package oauthprovider_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/emailotp"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// feed is a server that reports revocations.
type feed struct {
	*env
	events *betterauthtest.Recorder[oauthprovider.RevokedToken]
	c      *oauthprovider.ClientInfo
}

func revocable(t *testing.T, change func(c *config), opts ...options) *feed {
	t.Helper()
	f := &feed{events: &betterauthtest.Recorder[oauthprovider.RevokedToken]{}}
	f.env = start(t, func(c *config) {
		anyResource(c)
		c.RevocableJWTs, c.OnTokenRevoked = true, f.events.Record
		if change != nil {
			change(c)
		}
	}, opts...)
	f.c = f.client(t)
	return f
}

const offline = "openid offline_access"

// want compares the events since the last call. Times are checked by themselves.
func (f *feed) want(t *testing.T, want ...oauthprovider.RevokedToken) {
	t.Helper()
	got := slices.Clone(f.events.All())
	f.events.Reset()
	if len(got) != len(want) {
		t.Fatalf("%d events, want %d: %+v", len(got), len(want), got)
	}
	for i, e := range got {
		if d := time.Until(e.ExpiresAt); d <= 0 || d > time.Hour+2*time.Second {
			t.Errorf("event %+v ends after %v", e, d)
		}
		e.ExpiresAt = time.Time{}
		if e != want[i] {
			t.Errorf("event %+v\nwant  %+v", e, want[i])
		}
	}
}

func (f *feed) revoke(t *testing.T, token string) { f.revokeFor(t, f.c, token) }

func (f *feed) revokeFor(t *testing.T, c *oauthprovider.ClientInfo, token string) {
	t.Helper()
	f.post(t, "/oauth2/revoke", c, form{"token": token}).Want(t, 200)
}

func (f *feed) active(t *testing.T, token string) bool {
	t.Helper()
	active, _ := f.introspect(t, f.c, token)["active"].(bool)
	if ok := f.userInfo(t, token).Status == 200; ok != active {
		t.Errorf("UserInfo accepts the token: %v, but introspection says %v", ok, active)
	}
	return active
}

func grantOf(t *testing.T, tokens *tokens) string {
	t.Helper()
	id, _ := claimsOf(t, tokens.AccessToken)["grant_id"].(string)
	return id
}

func TestRevokeJWT(t *testing.T) {
	t.Parallel()
	for name, server := range map[string]func(c *betterauth.Config){
		"database": nil,
		"hashed identifiers": func(c *betterauth.Config) {
			c.Verification.Identifiers = map[string]secret.Storage{"": secret.Hashed}
		},
		"secondary storage": func(c *betterauth.Config) {
			c.SecondaryStorage, c.Session.StoreInDatabase = db.NewMemoryKV(), true
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := revocable(t, nil, options{server: server})
			token := f.grant(t, f.c, params{"resource": api}).AccessToken
			other := f.grant(t, f.c, params{"resource": api}).AccessToken
			if !f.active(t, token) {
				t.Fatal("the token is not active")
			}
			f.revoke(t, token)
			id, _ := claimsOf(t, token)["jti"].(string)
			f.want(t, oauthprovider.RevokedToken{Kind: oauthprovider.KindAccessToken, ClientID: f.c.ClientID, TokenID: id})
			for range 2 {
				if f.active(t, token) || !f.active(t, other) {
					t.Error("the wrong token was revoked")
				}
				f.revoke(t, token) // unknown by now
			}
			f.want(t)
			if in, err := f.p.Introspect(t.Context(), token); err != nil || in["active"] != false {
				t.Errorf("in this process: %v, %v", in, err)
			}
			mark, err := f.Verifications.Get(t.Context(), "oauth-revoked-access-token:"+id)
			if err != nil {
				t.Fatal(err)
			}
			tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
			f.revoke(t, tokens.RefreshToken)
			if f.active(t, tokens.AccessToken) {
				t.Error("the token of the grant is active")
			}
			if m, err := f.Verifications.Get(t.Context(), "oauth-revoked-grant:"+grantOf(t, tokens)); err != nil || !within(time.Until(m.ExpiresAt), time.Hour, 5*time.Second) {
				t.Errorf("the mark of the grant is %+v, %v", m, err)
			}
			if exp := claimsOf(t, token)["exp"].(float64); mark.Value != f.c.ClientID || mark.ExpiresAt.Unix() != int64(exp)+1 {
				t.Errorf("the mark is %+v", mark)
			}
		})
	}
	t.Run("other client", func(t *testing.T) {
		t.Parallel()
		f := revocable(t, nil)
		token := f.grant(t, f.c, params{"resource": api}).AccessToken
		wantError(t, f.post(t, "/oauth2/revoke", f.client(t), form{"token": token}), 400, "invalid_request", "")
		f.want(t)
		if !f.active(t, token) {
			t.Error("the token was revoked")
		}
	})
	t.Run("turned off", func(t *testing.T) {
		t.Parallel()
		f := revocable(t, func(c *config) { c.RevocableJWTs = false })
		tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
		if grantOf(t, tokens) != "" {
			t.Error("the token has a grant id")
		}
		wantError(t, f.post(t, "/oauth2/revoke", f.c, form{"token": tokens.AccessToken}), 400, "unsupported_token_type", "")
		f.want(t)
		f.revoke(t, tokens.RefreshToken)
		if !f.active(t, tokens.AccessToken) {
			t.Error("the token is not active")
		}
	})
}

// TestRevokeGrant ends a grant in every way there is, and looks at all tokens it has
// had, and at those of another grant of the same user to the same client.
func TestRevokeGrant(t *testing.T) {
	t.Parallel()
	type grant struct {
		code, id    string
		first, last *tokens
	}
	refreshToken := func(reused bool) oauthprovider.RevokedToken {
		return oauthprovider.RevokedToken{Kind: oauthprovider.KindRefreshToken, Reused: reused}
	}
	for name, tc := range map[string]struct {
		end   func(t *testing.T, f *feed, g *grant)
		event oauthprovider.RevokedToken
	}{
		"the last token": {func(t *testing.T, f *feed, g *grant) { f.revoke(t, g.last.RefreshToken) }, refreshToken(false)},
		"a used token":   {func(t *testing.T, f *feed, g *grant) { f.revoke(t, g.first.RefreshToken) }, refreshToken(true)},
		"a used token is used again": {func(t *testing.T, f *feed, g *grant) {
			wantError(t, f.token(t, f.c, refresh(g.first.RefreshToken)), 400, "invalid_grant", "invalid refresh token")
		}, refreshToken(true)},
		"the code is used again": {func(t *testing.T, f *feed, g *grant) {
			wantError(t, f.token(t, f.c, exchange(g.code)), 400, "invalid_grant", "invalid code")
		}, oauthprovider.RevokedToken{Kind: oauthprovider.KindCode, Reused: true}},
	} {
		for _, resource := range []string{"-", api} {
			t.Run(fmt.Sprintf("%s/resource %s", name, resource), func(t *testing.T) {
				t.Parallel()
				f := revocable(t, nil)
				begin := func() *grant {
					g := &grant{code: f.code(t, f.c, params{"scope": offline, "resource": resource})}
					g.first = decodeTokens(t, f.token(t, f.c, exchange(g.code)))
					g.id = *only[oauthprovider.RefreshToken](t, f.env).GrantID
					g.last = g.first
					for range 2 {
						g.last = decodeTokens(t, f.token(t, f.c, refresh(g.last.RefreshToken)))
						if resource == api && grantOf(t, g.last) != g.id {
							t.Errorf("the token has the grant %q, want %q", grantOf(t, g.last), g.id)
						}
					}
					if n := count[oauthprovider.RefreshToken](t, f.env, db.Eq("grantId", g.id)); g.id == "" || n != 3 {
						t.Errorf("%d tokens have the grant %q", n, g.id)
					}
					return g
				}
				ended := begin()
				// The rows of the first grant do not disturb the second one.
				other := f.grant(t, f.c, params{"scope": offline, "resource": resource})
				f.want(t)
				tc.end(t, f, ended)
				event := tc.event
				event.ClientID, event.GrantID = f.c.ClientID, ended.id
				if event.Kind == oauthprovider.KindRefreshToken {
					event.UserID = f.userID(t)
				}
				f.want(t, event)
				if f.active(t, ended.first.AccessToken) || f.active(t, ended.last.AccessToken) {
					t.Error("an access token of the grant is active")
				}
				if n := count[oauthprovider.AccessToken](t, f.env, db.Eq("grantId", ended.id)); n != 0 {
					t.Errorf("%d access tokens are left", n)
				}
				if n := count[oauthprovider.RefreshToken](t, f.env, db.Eq("grantId", ended.id), db.Eq("revoked", nil)); n != 0 {
					t.Errorf("%d refresh tokens are left", n)
				}
				if !f.active(t, other.AccessToken) {
					t.Error("the other grant has ended as well")
				}
				decodeTokens(t, f.token(t, f.c, refresh(other.RefreshToken)))
				// Its last token is unknown or revoked. That is no news.
				f.revoke(t, ended.last.RefreshToken)
				mark, err := f.Verifications.Get(t.Context(), "oauth-revoked-grant:"+ended.id)
				if err != nil {
					t.Fatal(err)
				}
				if d := mark.ExpiresAt.Sub(mark.CreatedAt); mark.Value != f.c.ClientID || !within(d, time.Hour+time.Second, 5*time.Second) {
					t.Errorf("the mark is %+v", mark)
				}
			})
		}
	}
}

// TestOldGrants has tokens from before there were grant ids.
func TestOldGrants(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T) (f *feed, g *tokens) {
		f = revocable(t, nil)
		g = f.grant(t, f.c, params{"scope": offline, "resource": api})
		age(t, f.env)
		return f, g
	}
	t.Run("rotation starts one", func(t *testing.T) {
		t.Parallel()
		f, old := begin(t)
		next := decodeTokens(t, f.token(t, f.c, refresh(old.RefreshToken)))
		id := grantOf(t, next)
		if id == "" {
			t.Error("the token has no grant id")
		}
		if n := count[oauthprovider.RefreshToken](t, f.env, db.Eq("grantId", id)); n != 2 {
			t.Errorf("%d refresh tokens have it", n)
		}
		other := f.grant(t, f.c, params{"scope": offline, "resource": api})
		f.revoke(t, old.RefreshToken)
		if f.active(t, next.AccessToken) || !f.active(t, other.AccessToken) {
			t.Error("the wrong grant has ended")
		}
	})
	t.Run("rotation wins against revocation", func(t *testing.T) {
		t.Parallel()
		var database tap
		f := revocable(t, nil, options{server: database.use})
		old := f.grant(t, f.c, params{"scope": offline, "resource": api})
		age(t, f.env)
		var next *tokens
		database.once("update oauthRefreshToken", func() { next = decodeTokens(t, f.token(t, f.c, refresh(old.RefreshToken))) })
		f.revoke(t, old.RefreshToken)
		database.on(nil)
		if f.active(t, next.AccessToken) {
			t.Error("the token of the rotation is active")
		}
		f.want(t, oauthprovider.RevokedToken{Kind: oauthprovider.KindRefreshToken, ClientID: f.c.ClientID, UserID: f.userID(t), GrantID: grantOf(t, next)})
	})
	// Such a token does not tell which grant it is from. All of the user to the client
	// end, but none of other clients.
	t.Run("used token without one", func(t *testing.T) {
		t.Parallel()
		f, old := begin(t)
		decodeTokens(t, f.token(t, f.c, refresh(old.RefreshToken)))
		age(t, f.env)
		current := f.grant(t, f.c, params{"scope": offline, "resource": api})
		opaque := f.grant(t, f.c, params{"scope": offline})
		alone := f.grant(t, f.c, nil)
		c := f.client(t)
		other := f.grant(t, c, params{"scope": offline})
		wantError(t, f.token(t, f.c, refresh(old.RefreshToken)), 400, "invalid_grant", "")
		f.want(t, oauthprovider.RevokedToken{Kind: oauthprovider.KindRefreshToken, Reused: true, ClientID: f.c.ClientID, UserID: f.userID(t)})
		if f.active(t, current.AccessToken) || f.active(t, opaque.AccessToken) || !f.active(t, alone.AccessToken) {
			t.Error("the wrong tokens are active")
		}
		if n := count[oauthprovider.RefreshToken](t, f.env, db.Eq("clientId", f.c.ClientID)); n != 0 {
			t.Errorf("%d refresh tokens are left", n)
		}
		decodeTokens(t, f.token(t, c, refresh(other.RefreshToken)))
	})
	t.Run("revoked token without one", func(t *testing.T) {
		t.Parallel()
		f := revocable(t, nil)
		old := f.grant(t, f.c, params{"scope": offline})
		age(t, f.env)
		other := f.grant(t, f.c, params{"scope": offline})
		f.revoke(t, old.RefreshToken)
		if f.active(t, old.AccessToken) || !f.active(t, other.AccessToken) {
			t.Error("the wrong tokens are active")
		}
	})
	t.Run("rotated before and after", func(t *testing.T) {
		t.Parallel()
		f := revocable(t, nil, options{server: func(c *betterauth.Config) { c.Advanced.DefaultFindLimit = 1 }})
		first := f.grant(t, f.c, params{"scope": offline})
		second := decodeTokens(t, f.token(t, f.c, refresh(first.RefreshToken)))
		age(t, f.env)
		third := decodeTokens(t, f.token(t, f.c, refresh(second.RefreshToken)))
		other := f.grant(t, f.c, params{"scope": offline})
		wantError(t, f.token(t, f.c, refresh(second.RefreshToken)), 400, "invalid_grant", "")
		for _, token := range []string{first.AccessToken, second.AccessToken, third.AccessToken} {
			if f.active(t, token) {
				t.Error("an access token is active")
			}
		}
		if n := count[oauthprovider.RefreshToken](t, f.env); n != 1 {
			t.Errorf("%d refresh tokens are left, want that of the other grant", n)
		}
		if !f.active(t, other.AccessToken) {
			t.Error("the other grant has ended")
		}
	})
}

// age removes all grant ids.
func age(t *testing.T, e *env) {
	t.Helper()
	patch[oauthprovider.RefreshToken](t, e, db.Patch{"grantId": nil})
	if _, err := e.DB().UpdateAll[oauthprovider.AccessToken](t.Context(), db.Patch{"grantId": nil}, db.Everything()); err != nil {
		t.Fatal(err)
	}
}

func TestReportedRevocations(t *testing.T) {
	t.Parallel()
	t.Run("opaque token", func(t *testing.T) {
		t.Parallel()
		f := revocable(t, nil)
		token := f.grant(t, f.c, nil).AccessToken
		f.revoke(t, token)
		f.want(t, oauthprovider.RevokedToken{Kind: oauthprovider.KindAccessToken, ClientID: f.c.ClientID})
		f.revoke(t, token)
		f.revoke(t, "unknown")
		expired := f.grant(t, f.c, nil).AccessToken
		patch[oauthprovider.AccessToken](t, f.env, db.Patch{"expiresAt": time.Now().Add(-time.Second)})
		f.revoke(t, expired)
		f.want(t)
		if n := count[oauthprovider.AccessToken](t, f.env); n != 0 {
			t.Errorf("%d tokens are left", n)
		}
	})
	t.Run("refresh token twice", func(t *testing.T) {
		t.Parallel()
		f := revocable(t, nil)
		tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
		want := oauthprovider.RevokedToken{Kind: oauthprovider.KindRefreshToken, ClientID: f.c.ClientID, UserID: f.userID(t), GrantID: grantOf(t, tokens)}
		f.revoke(t, tokens.RefreshToken)
		f.revoke(t, tokens.RefreshToken)
		f.want(t, want, want)
	})
	t.Run("session is over", func(t *testing.T) {
		t.Parallel()
		f := revocable(t, nil)
		tokens := f.grant(t, f.c, params{"scope": "openid profile offline_access", "resource": api})
		narrowed := decodeTokens(t, f.token(t, f.c, refresh(tokens.RefreshToken, form{"scope": "openid profile"})))
		user := f.userID(t)
		f.user.Post(t, "/sign-out", nil).Want(t, 200)
		wantError(t, f.token(t, f.c, refresh(narrowed.RefreshToken)), 400, "invalid_grant", "invalid refresh token")
		f.want(t)
		f.revoke(t, narrowed.RefreshToken)
		f.want(t, oauthprovider.RevokedToken{Kind: oauthprovider.KindRefreshToken, ClientID: f.c.ClientID, UserID: user, GrantID: grantOf(t, tokens)})
	})
	t.Run("nothing to report", func(t *testing.T) {
		t.Parallel()
		f := revocable(t, func(c *config) { c.ReuseInterval = 30 * time.Second })
		tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
		first := decodeTokens(t, f.token(t, f.c, refresh(tokens.RefreshToken)))
		if again := decodeTokens(t, f.token(t, f.c, refresh(tokens.RefreshToken))); again.AccessToken != first.AccessToken {
			t.Error("the answer has changed")
		}
		alone := f.grant(t, f.c, params{"resource": api}).AccessToken
		for _, step := range []struct {
			name string
			end  func()
		}{
			{"consent", func() {
				consent := betterauthtest.Add(t, f.Auth, &oauthprovider.Consent{ClientID: f.c.ClientID, UserID: ptr(f.userID(t)), Scopes: []string{"openid"}, CreatedAt: time.Now(), UpdatedAt: time.Now()})
				f.user.Post(t, "/oauth2/delete-consent", object{"id": consent.ID}).Want(t, 200)
			}},
			{"client disabled", func() {
				patch[oauthprovider.Client](t, f.env, db.Patch{"disabled": true}, db.Eq("clientId", f.c.ClientID))
			}},
			{"resource deleted", func() {
				patch[oauthprovider.Client](t, f.env, db.Patch{"disabled": false}, db.Eq("clientId", f.c.ClientID))
				remove[oauthprovider.Resource](t, f.env, db.Eq("identifier", api))
			}},
			{"client deleted", func() { remove[oauthprovider.Client](t, f.env, db.Eq("clientId", f.c.ClientID)) }},
		} {
			step.end()
			if f.userInfo(t, first.AccessToken).Status == 200 {
				t.Errorf("%s: the token is still active", step.name)
			}
			if f.userInfo(t, alone).Status == 200 != (step.name == "consent") { // nothing is stored about this one
				t.Errorf("%s: the token without a grant is not as expected", step.name)
			}
			if strings.HasPrefix(step.name, "client") {
				wantError(t, f.token(t, f.c, refresh(first.RefreshToken)), 401, "invalid_client", "")
			}
		}
		f.want(t)
	})
	t.Run("feed is broken", func(t *testing.T) {
		t.Parallel()
		var log logs
		f := revocable(t, func(c *config) {
			c.OnTokenRevoked = func(context.Context, oauthprovider.RevokedToken) error { return errors.New("feed unavailable") }
		}, options{server: log.use})
		tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
		f.revoke(t, tokens.AccessToken)
		next := decodeTokens(t, f.token(t, f.c, refresh(tokens.RefreshToken)))
		wantError(t, f.token(t, f.c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "")
		if f.active(t, tokens.AccessToken) || f.active(t, next.AccessToken) {
			t.Error("a token is active")
		}
		log.want(t, `msg="OnTokenRevoked has failed" error="feed unavailable"`)
	})
	t.Run("the longest token counts", func(t *testing.T) {
		t.Parallel()
		f := revocable(t, func(c *config) {
			c.Lifetimes.MaxAccessToken = 10 * time.Minute
			c.Lifetimes.ForGrant = func(context.Context, oauthprovider.LifetimeInput) (time.Duration, error) {
				return 30 * time.Second, nil
			}
		})
		tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
		f.revoke(t, tokens.RefreshToken)
		if d := time.Until(f.events.Last(t).ExpiresAt); !within(d, 10*time.Minute, 5*time.Second) {
			t.Errorf("the event ends after %v", d)
		}
		mark, err := f.Verifications.Get(t.Context(), "oauth-revoked-grant:"+grantOf(t, tokens))
		if err != nil || !within(time.Until(mark.ExpiresAt), 10*time.Minute, 5*time.Second) {
			t.Errorf("the mark is %+v, %v", mark, err)
		}
	})
}

// TestReusedCode has codes that are presented a second time.
func TestReusedCode(t *testing.T) {
	t.Parallel()
	f := revocable(t, nil)
	begin := func(t *testing.T, change ...func(in *clientInput)) (*oauthprovider.ClientInfo, string, *tokens) {
		c := f.client(t, change...)
		code := f.code(t, c, params{"scope": offline})
		return c, code, decodeTokens(t, f.token(t, c, exchange(code)))
	}
	works := func(t *testing.T, tokens *tokens, want bool) {
		t.Helper()
		if got := f.userInfo(t, tokens.AccessToken).Status == 200; got != want {
			t.Errorf("the access token works: %v", got)
		}
	}
	t.Run("by nobody else", func(t *testing.T) {
		t.Parallel()
		for name, change := range map[string]func(in *clientInput){"public": public, "confidential": func(*clientInput) {}} {
			c, code, tokens := begin(t, change)
			wantError(t, f.token(t, f.c, exchange(code)), 400, "invalid_grant", "invalid code") // another client, with the verifier
			wantError(t, f.token(t, c, exchange(code, form{"code_verifier": strings.Repeat("x", 43)})), 400, "invalid_grant", "invalid code")
			if name == "confidential" {
				wantError(t, f.token(t, c, exchange(code, form{"code_verifier": "-"})), 400, "invalid_grant", "invalid code")
			}
			works(t, tokens, true)
			wantError(t, f.token(t, c, exchange(code)), 400, "invalid_grant", "invalid code")
			works(t, tokens, false)
		}
	})
	t.Run("without PKCE", func(t *testing.T) {
		t.Parallel()
		c := f.client(t, noPKCE)
		request := params{"code_challenge": "-", "code_challenge_method": "-"}
		code := f.code(t, c, request)
		tokens := decodeTokens(t, f.token(t, c, exchange(code, form{"code_verifier": "-"})))
		wantError(t, f.token(t, c, exchange(code, form{"code_verifier": "-"})), 400, "invalid_grant", "invalid code")
		works(t, tokens, false)
	})
	t.Run("long after", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			const day = 24 * time.Hour
			e := start(t, nil)
			c := e.client(t, public)
			code := e.code(t, c, params{"scope": offline})
			tokens := decodeTokens(t, e.token(t, c, exchange(code)))
			// Each rotation extends the record of the code.
			time.Sleep(20 * day)
			tokens = decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken)))
			time.Sleep(20 * day)
			wantError(t, e.token(t, c, exchange(code)), 400, "invalid_grant", "invalid code")
			wantError(t, e.token(t, c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "session not found")
		})
	})
	t.Run("recorded first", func(t *testing.T) {
		t.Parallel()
		var database tap
		e := start(t, nil, options{server: database.use})
		c := e.client(t)
		code := e.code(t, c, nil)
		id, err := e.p.StoredToken(t.Context(), oauthprovider.Token{Kind: oauthprovider.KindCode, Value: code})
		if err != nil {
			t.Fatal(err)
		}
		recorded := ""
		looking := false
		database.on(func(_ context.Context, statement string) error {
			if statement == "delete verification" && !looking {
				looking = true
				if v, err := e.Verifications.Get(t.Context(), "oauth_consumed_code:"+id); err == nil {
					recorded = v.Value
				}
				looking = false
			}
			return nil
		})
		decodeTokens(t, e.token(t, c, exchange(code)))
		if want := `{"clientId":"` + c.ClientID + `","codeChallenge":"`; !strings.HasPrefix(recorded, want) || !strings.HasSuffix(recorded, `","codeChallengeMethod":"S256"}`) {
			t.Errorf("the record is %q", recorded)
		}
	})
}

// vetoing is a server that refuses to store some verification values.
func vetoing(t *testing.T, prefix string, veto error) (*feed, *bool, *logs) {
	on, log := false, &logs{}
	f := revocable(t, nil, options{server: func(c *betterauth.Config) {
		log.use(c)
		c.DatabaseHooks.Verification.BeforeCreate = func(_ context.Context, v *betterauth.Verification) error {
			if on && strings.HasPrefix(v.Identifier, prefix) {
				return veto
			}
			return nil
		}
	}})
	return f, &on, log
}

// TestUnrecordedRevocation has a revocation that cannot be written down. Nobody may be
// told that it has happened.
func TestUnrecordedRevocation(t *testing.T) {
	t.Parallel()
	const unrecorded = "unable to record the revocation"
	for name, veto := range map[string]error{"veto": betterauth.ErrCancelWrite, "failure": errStore} {
		refused := func(t *testing.T, r reply) {
			t.Helper()
			if veto == errStore {
				if r.Status != 500 || strings.Contains(string(r.Body), errStore.Error()) {
					t.Errorf("answered with %d %s", r.Status, r.Body)
				}
				return
			}
			wantError(t, r, 500, "server_error", unrecorded)
		}
		t.Run(name+"/JWT", func(t *testing.T) {
			t.Parallel()
			f, on, _ := vetoing(t, "oauth-revoked-access-token:", veto)
			token := f.grant(t, f.c, params{"resource": api}).AccessToken
			*on = true
			refused(t, f.post(t, "/oauth2/revoke", f.c, form{"token": token}))
			f.want(t)
			if !f.active(t, token) {
				t.Error("the token is not active")
			}
		})
		t.Run(name+"/refresh token", func(t *testing.T) {
			t.Parallel()
			f, on, _ := vetoing(t, "oauth-revoked-grant:", veto)
			tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
			*on = true
			refused(t, f.post(t, "/oauth2/revoke", f.c, form{"token": tokens.RefreshToken}))
			f.want(t)
			if row := only[oauthprovider.RefreshToken](t, f.env); row.RevokedAt != nil {
				t.Error("the refresh token is revoked")
			}
			*on = false
			f.revoke(t, tokens.RefreshToken)
			if f.active(t, tokens.AccessToken) {
				t.Error("the second attempt did nothing")
			}
		})
		// Here the tokens go in any case.
		t.Run(name+"/used token", func(t *testing.T) {
			t.Parallel()
			f, on, _ := vetoing(t, "oauth-revoked-grant:", veto)
			tokens := f.grant(t, f.c, params{"scope": offline})
			next := decodeTokens(t, f.token(t, f.c, refresh(tokens.RefreshToken)))
			*on = true
			refused(t, f.token(t, f.c, refresh(tokens.RefreshToken)))
			f.want(t)
			if f.active(t, next.AccessToken) || count[oauthprovider.RefreshToken](t, f.env) != 0 {
				t.Error("tokens are left")
			}
		})
		t.Run(name+"/used code", func(t *testing.T) {
			t.Parallel()
			f, on, _ := vetoing(t, "oauth-revoked-grant:", veto)
			code := f.code(t, f.c, params{"scope": offline})
			tokens := decodeTokens(t, f.token(t, f.c, exchange(code)))
			*on = true
			refused(t, f.token(t, f.c, exchange(code)))
			f.want(t)
			if f.active(t, tokens.AccessToken) || count[oauthprovider.RefreshToken](t, f.env) != 0 {
				t.Error("tokens are left")
			}
		})
		t.Run(name+"/consent", func(t *testing.T) {
			t.Parallel()
			f, on, _ := vetoing(t, "oauth-revoked-grant:", veto)
			tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
			consent := betterauthtest.Add(t, f.Auth, &oauthprovider.Consent{ClientID: f.c.ClientID, UserID: ptr(f.userID(t)), Scopes: []string{"openid"}, CreatedAt: time.Now(), UpdatedAt: time.Now()})
			*on = true
			refused(t, f.user.Post(t, "/oauth2/delete-consent", object{"id": consent.ID}))
			if count[oauthprovider.Consent](t, f.env) != 1 || count[oauthprovider.RefreshToken](t, f.env) != 1 || !f.active(t, tokens.AccessToken) {
				t.Error("the consent or its tokens are gone")
			}
			*on = false
			f.user.Post(t, "/oauth2/delete-consent", object{"id": consent.ID}).Want(t, 200)
			if count[oauthprovider.Consent](t, f.env) != 0 || count[oauthprovider.RefreshToken](t, f.env) != 0 || f.active(t, tokens.AccessToken) {
				t.Error("the second attempt did nothing")
			}
		})
		t.Run(name+"/record of a code", func(t *testing.T) {
			t.Parallel()
			f, on, log := vetoing(t, "oauth_consumed_code:", veto)
			code := f.code(t, f.c, nil)
			*on = true
			tokens := decodeTokens(t, f.token(t, f.c, exchange(code)))
			log.want(t, "failed to remember a used authorization code")
			wantError(t, f.token(t, f.c, exchange(code)), 400, "invalid_grant", "invalid code")
			f.want(t)
			if !f.active(t, tokens.AccessToken) {
				t.Error("the token was revoked")
			}
		})
	}
}

// TestFailingDeletion has a database that refuses to delete the tokens for a while.
func TestFailingDeletion(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(t *testing.T, f *feed, old *tokens) reply{
		"revoked": func(t *testing.T, f *feed, old *tokens) reply {
			return f.post(t, "/oauth2/revoke", f.c, form{"token": old.RefreshToken})
		},
		"used again": func(t *testing.T, f *feed, old *tokens) reply { return f.token(t, f.c, refresh(old.RefreshToken)) },
	} {
		for _, table := range []string{"oauthAccessToken", "oauthRefreshToken"} {
			for failures, ok := range map[int]bool{1: true, 2: true, 3: false} {
				t.Run(fmt.Sprintf("%s/%s/%d times", name, table, failures), func(t *testing.T) {
					t.Parallel()
					var database tap
					f := revocable(t, nil, options{server: database.use})
					old := f.grant(t, f.c, params{"scope": offline})
					decodeTokens(t, f.token(t, f.c, refresh(old.RefreshToken)))
					left := failures
					database.on(func(_ context.Context, statement string) error {
						if statement == "delete "+table && left > 0 {
							left--
							return errStore
						}
						return nil
					})
					r := end(t, f, old)
					database.on(nil)
					switch {
					case !ok:
						if r.Status != 500 {
							t.Errorf("answered with %d %s", r.Status, r.Body)
						}
						f.want(t)
						return
					case name == "revoked":
						r.Want(t, 200)
					default:
						wantError(t, r, 400, "invalid_grant", "invalid refresh token")
					}
					if a, r := count[oauthprovider.AccessToken](t, f.env), count[oauthprovider.RefreshToken](t, f.env); a != 0 || r != 0 {
						t.Errorf("%d access and %d refresh tokens are left", a, r)
					}
					f.want(t, oauthprovider.RevokedToken{Kind: oauthprovider.KindRefreshToken, Reused: true, ClientID: f.c.ClientID, UserID: f.userID(t), GrantID: f.grantOfUser(t, old)})
				})
			}
		}
	}
}

// grantOfUser returns the id of a grant whose tokens are gone, by its mark.
func (f *feed) grantOfUser(t *testing.T, _ *tokens) string {
	t.Helper()
	mark := only[betterauth.Verification](t, f.env, db.HasPrefix("identifier", "oauth-revoked-grant:"))
	return strings.TrimPrefix(mark.Identifier, "oauth-revoked-grant:")
}

func TestGrantIDInCallbacks(t *testing.T) {
	t.Parallel()
	for _, revocable := range []bool{false, true} {
		t.Run(fmt.Sprintf("revocable %v", revocable), func(t *testing.T) {
			t.Parallel()
			var seen map[string]string
			note := func(name string, add map[string]any) func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
				return func(_ context.Context, in oauthprovider.ClaimsInput) (map[string]any, error) {
					seen[name] = in.GrantID
					return add, nil
				}
			}
			x := &oauthprovider.Extension{AccessTokenClaims: note("extension access", nil), IDTokenClaims: note("extension ID", nil)}
			e := start(t, func(c *config) {
				withScopes("read")(c)
				anyResource(c)
				c.RevocableJWTs, c.Extensions = revocable, []*oauthprovider.Extension{x}
				c.AccessTokenClaims = note("access", map[string]any{"grant_id": "mine", "reference_id": "mine", "act": "mine"})
				c.IDTokenClaims = note("ID", nil)
				c.ResponseFields = func(_ context.Context, in oauthprovider.Issuance) (map[string]any, error) {
					seen["response"] = in.GrantID
					return nil, nil
				}
				c.UserInfoClaims = func(_ context.Context, in oauthprovider.UserInfoInput) (map[string]any, error) {
					seen["userinfo"] = in.GrantID
					return nil, nil
				}
			})
			c := e.client(t)
			run := func(f func() *tokens) (string, *tokens) {
				t.Helper()
				seen = map[string]string{}
				tokens := f()
				id := seen["response"]
				for name, got := range seen {
					if got != id {
						t.Errorf("%s got %q, but the response %q", name, got, id)
					}
				}
				return id, tokens
			}
			ids := map[string]bool{}
			for _, change := range []params{{"scope": offline}, {"scope": offline}, {"scope": offline, "resource": api}, {}, {"resource": api}} {
				id, issued := run(func() *tokens { return e.grant(t, c, change) })
				if id == "" || ids[id] {
					t.Errorf("%v: the grant id is %q", change, id)
				}
				ids[id] = true
				for name, f := range map[string]func(){
					"UserInfo":      func() { e.userInfo(t, issued.AccessToken).Want(t, 200) },
					"introspection": func() { e.introspect(t, c, issued.AccessToken) },
				} {
					clear(seen)
					f()
					want := id
					if change["resource"] == api && !revocable {
						want = "" // the token does not have it
					}
					for callback, got := range seen {
						if got != want {
							t.Errorf("%v: at %s %s got %q, want %q", change, name, callback, got, want)
						}
					}
				}
				if issued.RefreshToken != "" {
					if next, _ := run(func() *tokens { return decodeTokens(t, e.token(t, c, refresh(issued.RefreshToken))) }); next != id {
						t.Errorf("the grant id changes from %q to %q", id, next)
					}
				}
				if change["resource"] == api {
					claims := claimsOf(t, issued.AccessToken)
					if want := map[bool]string{true: id, false: "mine"}[revocable]; claims["grant_id"] != want || claims["reference_id"] != nil || claims["act"] != nil {
						t.Errorf("the token has %v", claims)
					}
				}
			}
			clear(seen)
			decodeTokens(t, e.token(t, e.client(t, machine("read")), form{"grant_type": "client_credentials"}))
			if seen["response"] != "" {
				t.Errorf("a client without a user has the grant %q", seen["response"])
			}
		})
	}
}

// TestOpaqueGrantID looks at the rows.
func TestOpaqueGrantID(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	e.grant(t, c, nil)
	if row := only[oauthprovider.AccessToken](t, e); row.GrantID != nil {
		t.Errorf("a token without a refresh token has the grant %q", *row.GrantID)
	}
	remove[oauthprovider.AccessToken](t, e)
	e.grant(t, c, params{"scope": offline})
	access, refresh := only[oauthprovider.AccessToken](t, e), only[oauthprovider.RefreshToken](t, e)
	if access.GrantID == nil || refresh.GrantID == nil || *access.GrantID != *refresh.GrantID {
		t.Errorf("the grants are %v and %v", access.GrantID, refresh.GrantID)
	}
}

func TestPasswordReset(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		keepSessions, disabled, ended bool
	}{
		"default":           {ended: true},
		"sessions stay":     {keepSessions: true},
		"turned off":        {disabled: true},
		"both are the same": {keepSessions: true, disabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := revocable(t, func(c *config) { c.DisableRevokeOnPasswordReset = tc.disabled }, options{server: func(c *betterauth.Config) {
				c.EmailPassword.RevokeSessionsOnReset = !tc.keepSessions
			}})
			signed := f.grant(t, f.c, params{"scope": offline, "resource": api})
			opaque := f.grant(t, f.c, params{"scope": offline})
			another := f.signUpAnother(t, "another@example.com")
			kept := decodeTokens(t, f.token(t, f.c, exchange(f.open(t, another, f.c, params{"scope": offline}).Query().Get("code"))))
			user := f.userID(t)
			// No session is needed for a grant, nor for its end.
			f.user.Post(t, "/sign-out", nil).Want(t, 200)
			if err := f.ResetPassword(t.Context(), user, "hash", nil); err != nil {
				t.Fatal(err)
			}
			for _, token := range []string{signed.RefreshToken, opaque.RefreshToken} {
				if r := f.token(t, f.c, refresh(token)); (r.Status != 200) != tc.ended {
					t.Errorf("a refresh is answered with %d %s", r.Status, r.Body)
				}
			}
			decodeTokens(t, f.token(t, f.c, refresh(kept.RefreshToken)))
			f.want(t) // the client has not asked
		})
	}
}

// TestInTransaction calls the provider from Go in a transaction of the application.
func TestInTransaction(t *testing.T) {
	t.Parallel()
	e := start(t, withScopes("read"))
	c := e.client(t, machine("read"))
	call := func(ctx context.Context) error {
		_, err := e.p.API.Token.Call(ctx, oauthprovider.TokenInput{GrantType: "client_credentials", ClientCredentials: oauthprovider.ClientCredentials{ClientID: &c.ClientID, ClientSecret: &c.Secret}},
			betterauth.WithHeader(map[string][]string{}))
		return err
	}
	if err := e.DB().InTx(t.Context(), call); err == nil || !strings.Contains(err.Error(), "inside a transaction") {
		t.Errorf("error %v", err)
	}
}

// TestRevokeInTransaction has a plugin that resets something for a user within a
// transaction, where the revocation cannot be seen by others yet.
func TestRevokeInTransaction(t *testing.T) {
	t.Parallel()
	f := revocable(t, nil)
	tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
	user := f.userID(t)
	err := f.DB().InTx(t.Context(), func(ctx context.Context) error { return f.p.RevokeUser(ctx, user) })
	if err != nil {
		t.Fatal(err)
	}
	if f.active(t, tokens.AccessToken) || count[oauthprovider.RefreshToken](t, f.env) != 0 {
		t.Error("the grant goes on")
	}
	tokens = f.grant(t, f.c, params{"scope": offline, "resource": api})
	if err := f.DB().InTx(t.Context(), func(ctx context.Context) error {
		if err := f.p.RevokeUser(ctx, user); err != nil {
			return err
		}
		return errStore
	}); !errors.Is(err, errStore) {
		t.Fatal(err)
	}
	if !f.active(t, tokens.AccessToken) {
		t.Error("the grant has ended although the transaction was rolled back")
	}
}

// TestDeleteConsent ends what was issued under a consent, and nothing else.
func TestDeleteConsent(t *testing.T) {
	t.Parallel()
	begin := func(t *testing.T, change func(c *config), opts ...options) (*feed, func(reference string) *oauthprovider.Consent, func(reference string, change params) *tokens) {
		f := revocable(t, func(c *config) {
			c.PostLogin.Reference = func(_ context.Context, i oauthprovider.Interaction) (string, error) {
				reference, _ := i.Query.Get("team")
				return reference, nil
			}
			if change != nil {
				change(c)
			}
		}, opts...)
		f.c = f.client(t, needsConsent)
		consent := func(reference string) *oauthprovider.Consent {
			c := &oauthprovider.Consent{ClientID: f.c.ClientID, UserID: ptr(f.userID(t)), Scopes: []string{"openid", "offline_access"}, Resources: []string{api}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
			if reference != "" {
				c.ReferenceID = &reference
			}
			return betterauthtest.Add(t, f.Auth, c)
		}
		return f, consent, func(reference string, change params) *tokens {
			change["team"] = reference
			return f.grant(t, f.c, change)
		}
	}
	remove := func(t *testing.T, f *feed, c *oauthprovider.Consent) reply {
		return f.user.Post(t, "/oauth2/delete-consent", object{"id": c.ID})
	}
	t.Run("references", func(t *testing.T) {
		t.Parallel()
		f, consent, grant := begin(t, nil)
		none, team := consent(""), consent("a")
		consent("b")
		issue := func(reference string) []*tokens {
			signed := grant(reference, params{"scope": offline, "resource": api})
			rotated := decodeTokens(t, f.token(t, f.c, refresh(signed.RefreshToken)))
			return []*tokens{signed, rotated, grant(reference, params{"scope": offline}), grant(reference, params{})}
		}
		check := func(list []*tokens, want bool) {
			t.Helper()
			for i, tokens := range list {
				if f.active(t, tokens.AccessToken) != want {
					t.Errorf("token %d is active: %v", i, !want)
				}
				if tokens.RefreshToken != "" && i > 0 {
					if r := f.token(t, f.c, refresh(tokens.RefreshToken)); (r.Status == 200) != want {
						t.Errorf("token %d: a refresh is answered with %d %s", i, r.Status, r.Body)
					}
				}
			}
		}
		ofNone, ofA, ofB := issue(""), issue("a"), issue("b")
		remove(t, f, team).Want(t, 200)
		check(ofA, false)
		remove(t, f, none).Want(t, 200)
		check(ofNone, false)
		check(ofB, true)
	})
	t.Run("old tokens", func(t *testing.T) {
		t.Parallel()
		f, consent, grant := begin(t, nil)
		c := consent("")
		tokens := grant("", params{"scope": offline})
		age(t, f.env)
		remove(t, f, c).Want(t, 200)
		if f.active(t, tokens.AccessToken) || count[oauthprovider.RefreshToken](t, f.env) != 0 {
			t.Error("tokens are left")
		}
	})
	t.Run("failure", func(t *testing.T) {
		t.Parallel()
		var database tap
		f, consent, grant := begin(t, nil, options{server: database.use})
		c := consent("")
		tokens := grant("", params{"scope": offline})
		database.on(func(_ context.Context, statement string) error {
			if statement == "delete oauthRefreshToken" {
				return errStore
			}
			return nil
		})
		remove(t, f, c).Want(t, 500)
		database.on(nil)
		if count[oauthprovider.Consent](t, f.env) != 1 {
			t.Error("the consent is gone")
		}
		remove(t, f, c).Want(t, 200)
		wantError(t, f.token(t, f.c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "session not found")
	})
	t.Run("JWTs that cannot be revoked", func(t *testing.T) {
		t.Parallel()
		f, consent, grant := begin(t, func(c *config) { c.RevocableJWTs = false })
		c := consent("")
		tokens := grant("", params{"scope": offline, "resource": api})
		remove(t, f, c).Want(t, 200)
		wantError(t, f.token(t, f.c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "session not found")
		if !f.active(t, tokens.AccessToken) {
			t.Error("the JWT is not active")
		}
	})
}

// TestOtherGrantDuringTeardown lets a rotation of one grant finish while another grant
// of the same user is being ended.
func TestOtherGrantDuringTeardown(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, nil, options{server: database.use})
	c := e.client(t)
	ended, other := e.grant(t, c, params{"scope": offline}), e.grant(t, c, params{"scope": offline})
	decodeTokens(t, e.token(t, c, refresh(ended.RefreshToken)))
	var next *tokens
	database.once("delete oauthRefreshToken", func() { next = decodeTokens(t, e.token(t, c, refresh(other.RefreshToken))) })
	wantError(t, e.token(t, c, refresh(ended.RefreshToken)), 400, "invalid_grant", "")
	database.on(nil)
	e.userInfo(t, next.AccessToken).Want(t, 200)
	decodeTokens(t, e.token(t, c, refresh(next.RefreshToken)))
}

// TestNoPasswordReset changes a password in ways that prove the old one, or that are no
// change, and resets one with a code.
func TestPasswordResetByOthers(t *testing.T) {
	t.Parallel()
	var codes betterauthtest.Recorder[emailotp.Mail]
	f := revocable(t, nil, options{
		plugins: []betterauth.Plugin{emailotp.New(emailotp.Config{Send: codes.Record})},
		server:  func(c *betterauth.Config) { c.EmailPassword.RevokeSessionsOnReset = true },
	})
	tokens := f.grant(t, f.c, params{"scope": offline, "resource": api})
	f.user.Post(t, "/change-password", object{"currentPassword": betterauthtest.TestUser().Password, "newPassword": "another-password", "revokeOtherSessions": true}).Want(t, 200)
	f.user.Post(t, "/email-otp/send-verification-otp", object{"email": betterauthtest.TestUser().Email, "type": "sign-in"}).Want(t, 200)
	tokens = decodeTokens(t, f.token(t, f.c, refresh(tokens.RefreshToken)))

	f.app.Post(t, "/email-otp/request-password-reset", object{"email": betterauthtest.TestUser().Email}).Want(t, 200)
	f.app.Post(t, "/email-otp/reset-password", object{"email": betterauthtest.TestUser().Email, "otp": codes.Last(t).Code, "password": "a-third-password"}).Want(t, 200)
	wantError(t, f.token(t, f.c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "session not found")
	if f.active(t, tokens.AccessToken) {
		t.Error("the JWT is active")
	}
}

// TestRevokeCodeJWT has a grant without a refresh token, of which nothing is stored.
func TestRevokeCodeJWT(t *testing.T) {
	t.Parallel()
	f := revocable(t, nil)
	code := f.code(t, f.c, params{"resource": api})
	token := decodeTokens(t, f.token(t, f.c, exchange(code))).AccessToken
	if n := count[oauthprovider.AccessToken](t, f.env) + count[oauthprovider.RefreshToken](t, f.env); n != 0 || !f.active(t, token) {
		t.Errorf("%d tokens are stored", n)
	}
	wantError(t, f.token(t, f.c, exchange(code)), 400, "invalid_grant", "invalid code")
	if f.active(t, token) {
		t.Error("the token is active")
	}
}

// TestFailedCleanup has an issuance that finds its grant revoked, and a database that
// refuses to delete the tokens at first.
func TestFailedCleanup(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"oauthAccessToken", "oauthRefreshToken"} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			var database tap
			f := revocable(t, nil, options{server: database.use})
			tokens := f.grant(t, f.c, params{"scope": offline})
			began, revoked, failed := false, false, false
			database.on(func(_ context.Context, statement string) error {
				switch {
				case statement == "insert oauthAccessToken" && !began:
					began = true
					f.revoke(t, tokens.RefreshToken)
					revoked = true
				case statement == "delete "+table && revoked && !failed: // by the issuance
					failed = true
					return errStore
				}
				return nil
			})
			wantError(t, f.token(t, f.c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "grant revoked during token issuance")
			database.on(nil)
			if !failed {
				t.Error("no deletion has failed")
			}
			if a, r := count[oauthprovider.AccessToken](t, f.env), count[oauthprovider.RefreshToken](t, f.env, db.Eq("revoked", nil)); a != 0 || r != 0 {
				t.Errorf("%d access and %d refresh tokens are left", a, r)
			}
		})
	}
}

// TestFailedCodeCleanup reports a code that was used twice also if its tokens cannot be
// deleted: the mark has ended the grant.
func TestFailedCodeCleanup(t *testing.T) {
	t.Parallel()
	var database tap
	var log logs
	f := revocable(t, nil, options{server: func(c *betterauth.Config) { database.use(c); log.use(c) }})
	code := f.code(t, f.c, params{"resource": api})
	token := decodeTokens(t, f.token(t, f.c, exchange(code)))
	database.on(func(_ context.Context, statement string) error {
		if statement == "delete oauthAccessToken" {
			return errStore
		}
		return nil
	})
	wantError(t, f.token(t, f.c, exchange(code)), 400, "invalid_grant", "invalid code")
	database.on(nil)
	log.want(t, "failed to revoke the tokens of a replayed authorization code")
	f.want(t, oauthprovider.RevokedToken{Kind: oauthprovider.KindCode, Reused: true, ClientID: f.c.ClientID, GrantID: grantOf(t, token)})
	if f.active(t, token.AccessToken) {
		t.Error("the token is active")
	}
}
