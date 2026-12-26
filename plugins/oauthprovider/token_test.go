package oauthprovider_test

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const challenge = `Basic realm="oauth"`

func anyResource(c *config) {
	c.Resources = append(c.Resources, oauthprovider.ResourceConfig{Identifier: api}, oauthprovider.ResourceConfig{Identifier: "https://b.example.com"})
	c.AnyClientResource = true
}

func TestCodeExchange(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c := e.client(t)
	userID := e.userID(t)
	for name, tc := range map[string]struct {
		change  params
		refresh bool
		jwt     bool
	}{
		"openid":                  {change: params{}},
		"without state":           {change: params{"state": "-"}},
		"openid profile":          {change: params{"scope": "openid profile"}},
		"openid email":            {change: params{"scope": "openid email"}},
		"offline_access":          {change: params{"scope": "openid offline_access"}, refresh: true},
		"offline_access resource": {change: params{"scope": "openid offline_access", "resource": api}, refresh: true, jwt: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := e.grant(t, c, tc.change)
			scope := or(tc.change["scope"], "openid")
			if got.Scope != scope || got.TokenType != "Bearer" || got.ExpiresIn != 3600 || (got.RefreshToken != "") != tc.refresh {
				t.Errorf("got %+v", got)
			}
			id := claimsOf(t, got.IDToken)
			if id["sub"] != userID || id["aud"] != c.ClientID || id["iss"] != e.BaseURL || id["name"] != nil || id["email"] != nil || id["acr"] != "0" {
				t.Errorf("ID token has %v", id)
			}
			if !tc.jwt {
				if strings.Contains(got.AccessToken, ".") {
					t.Errorf("access token is %s", got.AccessToken)
				}
				return
			}
			access := claimsOf(t, got.AccessToken)
			if access["azp"] != c.ClientID || access["client_id"] != c.ClientID || access["sub"] != userID || access["scope"] != scope ||
				access["exp"] != float64(got.ExpiresAt) || access["iat"] == nil || !same(audience(access), []string{api, e.BaseURL + "/oauth2/userinfo"}) {
				t.Errorf("access token has %v", access)
			}
			if typ := headerOf(t, got.AccessToken).Type; typ != "at+jwt" {
				t.Errorf("typ is %q", typ)
			}
			if names := slices.Sorted(maps.Keys(access)); !slices.Equal(names, []string{"aud", "azp", "client_id", "exp", "iat", "iss", "jti", "scope", "sid", "sub"}) {
				t.Errorf("access token has %v", names)
			}
		})
	}
}

func TestCodeStaysAfterRefusal(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	code := e.code(t, c, nil)
	wantError(t, e.token(t, c, exchange(code, form{"code_verifier": strings.Repeat("x", 43)})), http.StatusBadRequest, "invalid_grant", "code verification failed")
	decodeTokens(t, e.token(t, c, exchange(code)))
	wantError(t, e.token(t, c, exchange(code)), http.StatusBadRequest, "invalid_grant", "invalid code")
}

func TestCodeRefusals(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c, other := e.client(t), e.client(t)
	for name, tc := range map[string]struct {
		client *oauthprovider.ClientInfo
		change form
		status int
		code   string
		text   string
	}{
		"other client":           {other, nil, 400, "invalid_grant", "invalid client_id"},
		"unknown code":           {c, form{"code": "no-such-code"}, 400, "invalid_grant", "invalid code"},
		"no code":                {c, form{"code": "-"}, 400, "invalid_request", "code is required"},
		"no redirect_uri":        {c, form{"redirect_uri": "-"}, 400, "invalid_request", "redirect_uri is required"},
		"other redirect_uri":     {c, form{"redirect_uri": "https://other.example.com/callback"}, 400, "invalid_grant", "redirect_uri mismatch"},
		"almost the same":        {c, form{"redirect_uri": callback + "/"}, 400, "invalid_grant", "redirect_uri mismatch"},
		"redirect_uri malformed": {c, form{"redirect_uri": "javascript:alert(1)"}, 400, "invalid_request", ""},
		"no verifier":            {c, form{"code_verifier": "-"}, 400, "invalid_request", "PKCE is required for this client"},
		"unknown resource":       {c, form{"resource": "https://unknown.example.com"}, 400, "invalid_target", "requested resource https://unknown.example.com is not configured"},
		"unknown client":         {&oauthprovider.ClientInfo{ClientID: "nobody"}, nil, 400, "invalid_client", "client not found"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantError(t, e.token(t, tc.client, exchange(e.code(t, c, nil), tc.change)), tc.status, tc.code, tc.text)
		})
	}
	t.Run("other than the authorized resource", func(t *testing.T) {
		t.Parallel()
		r := e.token(t, c, exchange(e.code(t, c, params{"resource": api}), form{"resource": "https://b.example.com"}))
		wantError(t, r, 400, "invalid_target", "requested resource not authorized")
	})
	t.Run("user is gone", func(t *testing.T) {
		t.Parallel()
		b := e.signUpAnother(t, "gone@example.com")
		u := e.open(t, b, c, nil)
		id := b.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User.ID
		if err := e.Users.Delete(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		wantError(t, e.token(t, c, exchange(u.Query().Get("code"))), 400, "invalid_user", "missing user, user may have been deleted")
	})
	t.Run("session is over", func(t *testing.T) {
		t.Parallel()
		b := e.SignIn(t)
		u := e.open(t, b, c, nil)
		b.Post(t, "/sign-out", nil).Want(t, http.StatusOK)
		wantError(t, e.token(t, c, exchange(u.Query().Get("code"))), 400, "invalid_request", "session no longer exists")
	})
	t.Run("client disabled meanwhile", func(t *testing.T) {
		t.Parallel()
		c := e.client(t)
		code := e.code(t, c, nil)
		patch[oauthprovider.Client](t, e, db.Patch{"disabled": true}, db.Eq("clientId", c.ClientID))
		wantError(t, e.token(t, c, exchange(code)), 401, "invalid_client", "client is disabled")
	})
}

func TestCodeExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, nil)
		c := e.client(t)
		code := e.code(t, c, nil)
		time.Sleep(10*time.Minute + time.Second)
		wantError(t, e.token(t, c, exchange(code)), 400, "invalid_grant", "invalid code")
	})
}

// TestHeadlessCode has codes of authorization requests without a redirect URI,
// which come from other endpoints than the authorization endpoint.
func TestHeadlessCode(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	issue := func(t *testing.T) string {
		s := e.user.Get(t, "/get-session").Decode[betterauth.SessionUser](t)
		code := "headless-" + t.Name()
		grant := oauthprovider.CodeGrant{UserID: s.User.ID, SessionID: s.Session.ID, Request: oauthprovider.AuthorizationRequest{
			ClientID: c.ClientID, ResponseType: ptr("code"), Scope: ptr("openid"), CodeChallenge: ptr(oauth.CodeChallenge(verifier)), CodeChallengeMethod: ptr("S256"),
		}}
		value, err := grant.Encode()
		if err != nil {
			t.Fatal(err)
		}
		id, err := e.p.StoredToken(t.Context(), oauthprovider.Token{Kind: oauthprovider.KindCode, Value: code})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.DB().Insert(t.Context(), &betterauth.Verification{Identifier: id, Value: value, ExpiresAt: time.Now().Add(time.Minute), CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		return code
	}
	t.Run("without redirect_uri", func(t *testing.T) {
		t.Parallel()
		decodeTokens(t, e.token(t, c, exchange(issue(t), form{"redirect_uri": "-"})))
	})
	t.Run("with redirect_uri", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.token(t, c, exchange(issue(t))), 400, "invalid_grant", "redirect_uri mismatch")
	})
}

func TestStoredCode(t *testing.T) {
	t.Parallel()
	const user = `"userId":"u1","sessionId":"s1"`
	for name, c := range map[string]struct {
		value string
		valid bool
	}{
		"complete":           {`{"type":"authorization_code","query":{"response_type":"code","client_id":"c","redirect_uri":"https://a.example/cb","scope":"openid","state":"abc"},` + user + `}`, true},
		"no state":           {`{"type":"authorization_code","query":{"response_type":"code","client_id":"c","redirect_uri":"https://a.example/cb","scope":"openid"},` + user + `}`, true},
		"no redirect_uri":    {`{"type":"authorization_code","query":{"response_type":"code","client_id":"c","scope":"openid"},` + user + `}`, true},
		"claims":             {`{"type":"authorization_code","query":{"client_id":"c","claims":"{\"userinfo\":{\"name\":{\"essential\":true}}}"},` + user + `}`, true},
		"unknown member":     {`{"type":"authorization_code","query":{"client_id":"c"},` + user + `,"futureField":"x"}`, true},
		"max_age as text":    {`{"type":"authorization_code","query":{"client_id":"c","max_age":"30"},` + user + `}`, true},
		"prompts":            {`{"type":"authorization_code","query":{"client_id":"c","prompt":"consent login"},` + user + `}`, true},
		"malformed claims":   {`{"type":"authorization_code","query":{"client_id":"c","claims":"not-json"},` + user + `}`, false},
		"other type":         {`{"type":"password_reset","query":{"client_id":"c"},` + user + `}`, false},
		"no user":            {`{"type":"authorization_code","query":{"client_id":"c"}}`, false},
		"negative max_age":   {`{"type":"authorization_code","query":{"client_id":"c","max_age":-1},` + user + `}`, false},
		"empty max_age":      {`{"type":"authorization_code","query":{"client_id":"c","max_age":""},` + user + `}`, false},
		"blank max_age":      {`{"type":"authorization_code","query":{"client_id":"c","max_age":"   "},` + user + `}`, false},
		"none with prompts":  {`{"type":"authorization_code","query":{"client_id":"c","prompt":"none login"},` + user + `}`, false},
		"plain code":         {`"some-other-value"`, false},
		"not JSON":           {`some-other-value`, false},
		"redirect with data": {`{"type":"authorization_code","query":{"client_id":"c","redirect_uri":"data:text/html,x"},` + user + `}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g, err := oauthprovider.DecodeGrant(c.value)
			if (err == nil) != c.valid {
				t.Fatalf("error %v", err)
			}
			if name == "max_age as text" && (g.Request.MaxAge == nil || *g.Request.MaxAge != 30) {
				t.Errorf("max_age is %v", g.Request.MaxAge)
			}
		})
	}
}

func TestConcurrentCodeExchange(t *testing.T) {
	t.Parallel()
	for name, database := range map[string]func(c *betterauth.Config){"default": nil, "no transactions": new(tap).use} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, nil, options{server: database})
			c := e.client(t)
			for range 5 {
				code := e.code(t, c, params{"scope": "openid offline_access"})
				won := 0
				for _, r := range parallel(8, func(int) reply { return e.token(t, c, exchange(code)) }) {
					if r.Status == http.StatusOK {
						won++
					} else {
						wantError(t, r, 400, "invalid_grant", "")
					}
				}
				if won > 1 {
					t.Fatalf("%d requests got tokens", won)
				}
				// The refused requests have revoked the tokens, while the first request was
				// still storing them or later.
				if a, r := count[oauthprovider.AccessToken](t, e), count[oauthprovider.RefreshToken](t, e); a != 0 || r != 0 {
					t.Fatalf("%d access and %d refresh tokens are left", a, r)
				}
			}
		})
	}
}

func TestCodeReplay(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	code := e.code(t, c, params{"scope": "openid offline_access"})
	tokens := decodeTokens(t, e.token(t, c, exchange(code)))
	e.userInfo(t, tokens.AccessToken).Want(t, http.StatusOK)
	other := e.grant(t, c, params{"scope": "openid offline_access"})

	wantError(t, e.token(t, c, exchange(code)), 400, "invalid_grant", "invalid code")
	wantError(t, e.userInfo(t, tokens.AccessToken), 401, "invalid_token", "")
	wantError(t, e.token(t, c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "session not found")
	e.userInfo(t, other.AccessToken).Want(t, http.StatusOK)
	decodeTokens(t, e.token(t, c, refresh(other.RefreshToken)))
}

func TestCodeReplayRevokesRotated(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	code := e.code(t, c, params{"scope": "openid offline_access"})
	tokens := decodeTokens(t, e.token(t, c, exchange(code)))
	rotated := decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken)))
	wantError(t, e.token(t, c, exchange(code)), 400, "invalid_grant", "")
	wantError(t, e.token(t, c, refresh(rotated.RefreshToken)), 400, "invalid_grant", "")
	wantError(t, e.userInfo(t, rotated.AccessToken), 401, "invalid_token", "")
}

func TestCodeReplayCleanupFailure(t *testing.T) {
	t.Parallel()
	var database tap
	var log logs
	e := start(t, nil, options{server: func(c *betterauth.Config) { database.use(c); log.use(c) }})
	c := e.client(t)
	code := e.code(t, c, params{"scope": "openid offline_access"})
	tokens := decodeTokens(t, e.token(t, c, exchange(code)))
	database.on(func(_ context.Context, statement string) error {
		if statement == "delete oauthAccessToken" {
			return errStore
		}
		return nil
	})
	r := wantError(t, e.token(t, c, exchange(code)), 400, "invalid_grant", "invalid code")
	if strings.Contains(string(r.Body), errStore.Error()) {
		t.Errorf("the cause is in the answer: %s", r.Body)
	}
	log.want(t, "failed to revoke the tokens of a replayed authorization code")
	log.want(t, errStore.Error())
	wantError(t, e.token(t, c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "")
	for _, s := range []string{code, tokens.AccessToken, tokens.RefreshToken, c.Secret} {
		if strings.Contains(log.String(), s) {
			t.Errorf("a credential is in the log")
		}
	}
}

// TestRevokedWhileIssuing lets a second request with the same code or refresh
// token arrive between the writes of the first, on a database without
// transactions.
func TestRevokedWhileIssuing(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		statement string
		rotation  bool
	}{
		"code before the refresh token":    {"insert oauthRefreshToken", false},
		"code before the access token":     {"insert oauthAccessToken", false},
		"rotation before the access token": {"insert oauthAccessToken", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var database tap
			e := start(t, nil, options{server: database.use})
			c := e.client(t)
			code := e.code(t, c, params{"scope": "openid offline_access"})
			request := exchange(code)
			if tc.rotation {
				request = refresh(decodeTokens(t, e.token(t, c, request)).RefreshToken)
			}
			var second reply
			database.once(tc.statement, func() { second = e.token(t, c, request) })
			first := e.token(t, c, request)
			database.on(nil)
			wantError(t, second, 400, "invalid_grant", "")
			if tc.statement == "insert oauthAccessToken" {
				wantError(t, first, 400, "invalid_grant", "grant revoked during token issuance")
				if a, r := count[oauthprovider.AccessToken](t, e), count[oauthprovider.RefreshToken](t, e); a != 0 || r != 0 {
					t.Errorf("%d access and %d refresh tokens are left", a, r)
				}
			}
		})
	}
}

// TestAccessTokenDuringRevocation adds an access token between the two rounds of
// a revocation.
func TestAccessTokenDuringRevocation(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, nil, options{server: database.use})
	c := e.client(t)
	first := e.grant(t, c, params{"scope": "openid offline_access"})
	second := decodeTokens(t, e.token(t, c, refresh(first.RefreshToken)))
	database.once("delete oauthRefreshToken", func() {
		wantError(t, e.token(t, c, refresh(second.RefreshToken)), 400, "invalid_grant", "grant revoked during token issuance")
	})
	wantError(t, e.token(t, c, refresh(first.RefreshToken)), 400, "invalid_grant", "invalid refresh token")
	database.on(nil)
	if a, r := count[oauthprovider.AccessToken](t, e), count[oauthprovider.RefreshToken](t, e); a != 0 || r != 0 {
		t.Errorf("%d access and %d refresh tokens are left", a, r)
	}
}

func TestLargeFamily(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{server: func(c *betterauth.Config) { c.Advanced.DefaultFindLimit = 2 }})
	c := e.client(t)
	first := e.grant(t, c, params{"scope": "openid offline_access"})
	last := first
	for range 6 {
		last = decodeTokens(t, e.token(t, c, refresh(last.RefreshToken)))
	}
	alone := e.grant(t, c, nil)
	wantError(t, e.token(t, c, refresh(first.RefreshToken)), 400, "invalid_grant", "")
	if n := count[oauthprovider.RefreshToken](t, e); n != 0 {
		t.Errorf("%d refresh tokens are left", n)
	}
	left := only[oauthprovider.AccessToken](t, e)
	if left.RefreshID != nil {
		t.Errorf("an access token of the grant is left")
	}
	e.userInfo(t, alone.AccessToken).Want(t, http.StatusOK)
}

func TestReuseWithSerialIDs(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{server: func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs }})
	c := e.client(t)
	alone := e.grant(t, c, nil)
	family := e.grant(t, c, params{"scope": "openid offline_access"})
	decodeTokens(t, e.token(t, c, refresh(family.RefreshToken)))
	wantError(t, e.token(t, c, refresh(family.RefreshToken)), 400, "invalid_grant", "")
	if left := only[oauthprovider.AccessToken](t, e); left.RefreshID != nil {
		t.Errorf("the wrong token is left: %+v", left)
	}
	e.userInfo(t, alone.AccessToken).Want(t, http.StatusOK)
}

func TestRefresh(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c := e.client(t)
	const all = "openid profile offline_access"
	for name, tc := range map[string]struct {
		change form
		scope  string
	}{
		"same scopes":         {form{"scope": all}, all},
		"no scope":            {nil, all},
		"fewer scopes":        {form{"scope": "openid offline_access"}, "openid offline_access"},
		"JWT":                 {form{"scope": all, "resource": api}, all},
		"JWT, fewer scopes":   {form{"scope": "openid offline_access", "resource": api}, "openid offline_access"},
		"no longer offline":   {form{"scope": "openid"}, "openid"},
		"scopes other order":  {form{"scope": "offline_access openid"}, "offline_access openid"},
		"credentials in form": {form{"client_id": c.ClientID, "client_secret": c.Secret}, all},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			change := params{"scope": all}
			first := e.grant(t, c, change)
			authTime := claimsOf(t, first.IDToken)["auth_time"]
			if _, given := tc.change["client_secret"]; given {
				// The registered method is client_secret_basic.
				wantError(t, e.token(t, c, refresh(first.RefreshToken, tc.change)), 400, "invalid_client", "")
				return
			}
			got := decodeTokens(t, e.token(t, c, refresh(first.RefreshToken, tc.change)))
			if got.Scope != tc.scope || got.RefreshToken == "" || got.RefreshToken == first.RefreshToken || got.AccessToken == first.AccessToken {
				t.Errorf("got %+v", got)
			}
			if id := claimsOf(t, got.IDToken); authTime == nil || id["auth_time"] != authTime || id["nonce"] != nil {
				t.Errorf("ID token has %v, auth_time was %v", id, authTime)
			}
			if tc.change["resource"] == "" {
				return
			}
			access := claimsOf(t, got.AccessToken)
			if access["azp"] != c.ClientID || access["sub"] == nil || access["scope"] != tc.scope || access["exp"] != float64(got.ExpiresAt) || access["sid"] != e.sessionID(t) {
				t.Errorf("access token has %v", access)
			}
		})
	}
}

func TestRefreshRefusals(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: "https://b.example.com"}}
		c.AnyClientResource = true
	})
	c, other := e.client(t), e.client(t)
	unknown := &oauthprovider.ClientInfo{ClientID: "nobody"}
	for name, tc := range map[string]struct {
		client *oauthprovider.ClientInfo
		change form
		status int
		code   string
		text   string
	}{
		"more scopes":            {c, form{"scope": "openid email offline_access"}, 400, "invalid_scope", "unable to issue scope email"},
		"other client":           {other, form{"scope": "openid profile offline_access"}, 400, "invalid_grant", "invalid refresh token"},
		"other resource":         {c, form{"resource": "https://b.example.com"}, 400, "invalid_target", "requested resource invalid"},
		"no token":               {c, form{"refresh_token": "-"}, 400, "invalid_request", "Missing a required refresh_token for refresh_token grant"},
		"unknown token":          {c, form{"refresh_token": "no-such-token"}, 400, "invalid_grant", "session not found"},
		"no client":              {nil, nil, 400, "invalid_request", "Missing required client_id"},
		"unknown public client":  {unknown, form{"refresh_token": "no-such-token"}, 400, "invalid_client", "client not found"},
		"unknown client, header": {&oauthprovider.ClientInfo{ClientID: "nobody", Secret: "x"}, form{"refresh_token": "no-such-token"}, 401, "invalid_client", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first := e.grant(t, c, params{"scope": "openid profile offline_access", "resource": api})
			r := wantError(t, e.token(t, tc.client, refresh(first.RefreshToken, tc.change)), tc.status, tc.code, tc.text)
			if got := r.Header.Get("WWW-Authenticate"); (got == challenge) != (tc.status == 401) {
				t.Errorf("challenge is %q", got)
			}
			// A refused request does not cost the client its token.
			decodeTokens(t, e.token(t, c, refresh(first.RefreshToken)))
		})
	}
}

func TestRefreshExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, func(c *config) { c.Lifetimes.RefreshToken = 48 * time.Hour })
		c := e.client(t)
		tokens := e.grant(t, c, params{"scope": "openid offline_access"})
		for range 3 { // each use extends the grant
			time.Sleep(40 * time.Hour)
			tokens = decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken)))
		}
		time.Sleep(48*time.Hour + time.Second)
		wantError(t, e.token(t, c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "invalid refresh token")
	})
}

func TestRefreshReuse(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	first := e.grant(t, c, params{"scope": "openid profile offline_access"})
	second := decodeTokens(t, e.token(t, c, refresh(first.RefreshToken)))
	wantError(t, e.token(t, c, refresh(first.RefreshToken)), 400, "invalid_grant", "invalid refresh token")
	wantError(t, e.token(t, c, refresh(second.RefreshToken)), 400, "invalid_grant", "")
	wantError(t, e.userInfo(t, second.AccessToken), 401, "invalid_token", "")
}

func TestRefreshAfterRevocation(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	tokens := e.grant(t, c, params{"scope": "openid offline_access"})
	e.post(t, "/oauth2/revoke", c, form{"token": tokens.RefreshToken, "token_type_hint": "refresh_token"}).Want(t, 200)
	if row := only[oauthprovider.RefreshToken](t, e); row.RevokedAt == nil {
		t.Error("the token is not marked as revoked")
	}
	wantError(t, e.token(t, c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "invalid refresh token")
}

func TestConcurrentRefresh(t *testing.T) {
	t.Parallel()
	for name, database := range map[string]func(c *betterauth.Config){"default": nil, "no transactions": new(tap).use} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, nil, options{server: database})
			c := e.client(t)
			for range 5 {
				token := e.grant(t, c, params{"scope": "openid offline_access"}).RefreshToken
				won := 0
				for _, r := range parallel(8, func(int) reply { return e.token(t, c, refresh(token)) }) {
					if r.Status == http.StatusOK {
						won++
					} else {
						wantError(t, r, 400, "invalid_grant", "")
					}
				}
				if won > 1 {
					t.Fatalf("%d requests got tokens", won)
				}
			}
		})
	}
}

// TestRefreshRace has two requests that both read the token before one of them
// changes it.
func TestRefreshRace(t *testing.T) {
	t.Parallel()
	// The first request stops before it writes, the second runs meanwhile.
	race := func(t *testing.T, first, second func(e *env, c *oauthprovider.ClientInfo, token string) reply) (a, b reply, e *env, c *oauthprovider.ClientInfo, token string) {
		var database tap
		e = start(t, nil, options{server: database.use})
		c = e.client(t)
		token = e.grant(t, c, params{"scope": "openid offline_access"}).RefreshToken
		database.once("update oauthRefreshToken", func() { b = second(e, c, token) })
		a = first(e, c, token)
		database.on(nil)
		return a, b, e, c, token
	}
	rotate := func(e *env, c *oauthprovider.ClientInfo, token string) reply { return e.token(t, c, refresh(token)) }
	revoke := func(e *env, c *oauthprovider.ClientInfo, token string) reply {
		return e.post(t, "/oauth2/revoke", c, form{"token": token, "token_type_hint": "refresh_token"})
	}

	t.Run("two rotations", func(t *testing.T) {
		t.Parallel()
		lost, won, e, c, token := race(t, rotate, rotate)
		wantError(t, lost, 400, "invalid_grant", "invalid refresh token")
		next := decodeTokens(t, rotate(e, c, decodeTokens(t, won).RefreshToken))
		wantError(t, rotate(e, c, token), 400, "invalid_grant", "")
		wantError(t, rotate(e, c, next.RefreshToken), 400, "invalid_grant", "")
	})
	t.Run("rotation wins against revocation", func(t *testing.T) {
		t.Parallel()
		revoked, rotated, e, c, token := race(t, revoke, rotate)
		wantError(t, rotated, 400, "invalid_grant", "grant revoked during token issuance")
		revoked.Want(t, 200)
		wantError(t, rotate(e, c, token), 400, "invalid_grant", "")
		if a, r := count[oauthprovider.AccessToken](t, e), count[oauthprovider.RefreshToken](t, e); a != 0 || r != 0 {
			t.Errorf("%d access and %d refresh tokens are left", a, r)
		}
	})
	t.Run("revocation wins against rotation", func(t *testing.T) {
		t.Parallel()
		rotated, revoked, e, c, token := race(t, rotate, revoke)
		revoked.Want(t, http.StatusOK)
		wantError(t, rotated, 400, "invalid_grant", "invalid refresh token")
		wantError(t, rotate(e, c, token), 400, "invalid_grant", "")
	})
}

// TestRefreshWithoutSession covers grants after their session has ended: those
// with offline_access go on without a sid, others end with it.
func TestRefreshWithoutSession(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c := e.client(t)
	type signIn struct {
		browser browser
		session string
		tokens  *tokens
	}
	const all = "openid profile offline_access"
	begin := func(t *testing.T) *signIn {
		b := e.SignIn(t)
		s := b.Get(t, "/get-session").Decode[betterauth.SessionUser](t)
		code := e.open(t, b, c, params{"scope": all, "resource": api}).Query().Get("code")
		return &signIn{b, s.Session.ID, decodeTokens(t, e.token(t, c, exchange(code)))}
	}
	renew := func(t *testing.T, token string, change form) reply {
		f := form{"resource": api}
		maps.Copy(f, change)
		return e.token(t, c, refresh(token, f))
	}
	// A refresh with fewer scopes leaves a token without offline_access.
	narrow := func(t *testing.T, s *signIn) string {
		return decodeTokens(t, renew(t, s.tokens.RefreshToken, form{"scope": "openid profile"})).RefreshToken
	}

	for name, end := range map[string]func(t *testing.T, s *signIn){
		"live":    func(*testing.T, *signIn) {},
		"expired": func(t *testing.T, s *signIn) { e.expire(t, s.session) },
		"deleted": func(t *testing.T, s *signIn) { remove[betterauth.Session](t, e, db.Eq("id", s.session)) },
		"link cleared": func(t *testing.T, s *signIn) {
			patch[oauthprovider.RefreshToken](t, e, db.Patch{"sessionId": nil}, db.Eq("sessionId", s.session))
			remove[betterauth.Session](t, e, db.Eq("id", s.session))
		},
	} {
		t.Run("offline/"+name, func(t *testing.T) {
			t.Parallel()
			s := begin(t)
			end(t, s)
			got := decodeTokens(t, renew(t, s.tokens.RefreshToken, nil))
			want := any(nil)
			if name == "live" {
				want = s.session
			}
			if sid := claimsOf(t, got.AccessToken)["sid"]; sid != want {
				t.Errorf("sid is %v, want %v", sid, want)
			}
			in := e.introspect(t, c, got.AccessToken)
			if in["active"] != true || in["sid"] != want {
				t.Errorf("introspection is %v", in)
			}
			e.userInfo(t, got.AccessToken).Want(t, 200)
		})
		if name == "live" {
			continue
		}
		t.Run("not offline/"+name, func(t *testing.T) {
			t.Parallel()
			s := begin(t)
			token := narrow(t, s)
			end(t, s)
			wantError(t, renew(t, token, nil), 400, "invalid_grant", "invalid refresh token")
			if in := e.introspect(t, c, token, form{"token_type_hint": "refresh_token"}); in["active"] != false {
				t.Errorf("introspection is %v", in)
			}
		})
	}
	t.Run("no theft after sign-out", func(t *testing.T) {
		t.Parallel()
		offline, over := begin(t), begin(t)
		token := narrow(t, over)
		over.browser.Post(t, "/sign-out", nil).Want(t, 200)
		wantError(t, renew(t, token, nil), 400, "invalid_grant", "invalid refresh token")
		decodeTokens(t, renew(t, offline.tokens.RefreshToken, nil))
	})
	t.Run("no theft of a revoked token", func(t *testing.T) {
		t.Parallel()
		offline, over := begin(t), begin(t)
		token := narrow(t, over)
		patch[oauthprovider.RefreshToken](t, e, db.Patch{"revoked": time.Now()}, db.Eq("sessionId", over.session))
		e.expire(t, over.session)
		wantError(t, renew(t, token, nil), 400, "invalid_grant", "invalid refresh token")
		decodeTokens(t, renew(t, offline.tokens.RefreshToken, nil))
	})
	t.Run("cannot drop offline_access", func(t *testing.T) {
		t.Parallel()
		s := begin(t)
		e.expire(t, s.session)
		wantError(t, renew(t, s.tokens.RefreshToken, form{"scope": "openid profile"}), 400, "invalid_grant", "invalid refresh token")
		if got := decodeTokens(t, renew(t, s.tokens.RefreshToken, nil)); !strings.Contains(got.Scope, "offline_access") {
			t.Errorf("scope is %q", got.Scope)
		}
	})
}

// TestRefreshPolicyWithoutSession has a resource that stops to allow
// offline_access.
func TestRefreshPolicyWithoutSession(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	c := e.client(t)
	tokens := e.grant(t, c, params{"scope": "openid profile offline_access", "resource": api})
	e.expire(t, e.sessionID(t))
	allow := func(scopes any) {
		patch[oauthprovider.Resource](t, e, db.Patch{"allowedScopes": scopes}, db.Eq("identifier", api))
	}
	allow([]string{"openid", "profile"})
	wantError(t, e.token(t, c, refresh(tokens.RefreshToken)), 400, "invalid_grant", "invalid refresh token")
	allow(nil)
	decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken)))
}

func TestSignOutDuringRefresh(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, nil, options{server: database.use})
	c := e.client(t)
	tokens := e.grant(t, c, params{"scope": "openid profile offline_access"})
	narrowed := decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken, form{"scope": "openid profile"})))
	database.once("select session", func() { e.user.Post(t, "/sign-out", nil).Want(t, 200) })
	wantError(t, e.token(t, c, refresh(narrowed.RefreshToken)), 400, "invalid_grant", "")
}

func TestReuseInterval(t *testing.T) {
	t.Parallel()
	const all = "openid profile offline_access"
	type server struct {
		*env
		calls *betterauthtest.Recorder[string]
	}
	begin := func(t *testing.T) server {
		var calls betterauthtest.Recorder[string]
		e := start(t, func(c *config) {
			anyResource(c)
			c.ReuseInterval = 30 * time.Second
			c.ResponseFields = func(ctx context.Context, in oauthprovider.Issuance) (map[string]any, error) {
				if in.GrantType != oauth.GrantRefreshToken {
					return nil, nil
				}
				_ = calls.Record(ctx, in.GrantType)
				return map[string]any{"refresh_call": calls.Len()}, nil
			}
		})
		return server{e, &calls}
	}
	equal := func(t *testing.T, a, b *tokens) {
		t.Helper()
		if a.AccessToken != b.AccessToken || a.RefreshToken != b.RefreshToken || a.IDToken != b.IDToken || a.Scope != b.Scope ||
			a.TokenType != b.TokenType || a.ExpiresAt != b.ExpiresAt || b.ExpiresIn > a.ExpiresIn || a.Extra["refresh_call"] != b.Extra["refresh_call"] {
			t.Errorf("got %+v\nand %+v", a, b)
		}
	}

	t.Run("same answer", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := begin(t)
			c := e.client(t)
			token := e.grant(t, c, params{"scope": all}).RefreshToken
			first := decodeTokens(t, e.token(t, c, refresh(token)))
			time.Sleep(10 * time.Second)
			again := decodeTokens(t, e.token(t, c, refresh(token)))
			equal(t, first, again)
			if again.ExpiresIn != first.ExpiresIn-10 || e.calls.Len() != 1 {
				t.Errorf("expires_in is %d after %d, issued %d times", again.ExpiresIn, first.ExpiresIn, e.calls.Len())
			}
			next := decodeTokens(t, e.token(t, c, refresh(first.RefreshToken)))
			if next.RefreshToken == first.RefreshToken {
				t.Error("the new token was not rotated")
			}
		})
	})
	t.Run("order does not matter", func(t *testing.T) {
		t.Parallel()
		e := begin(t)
		c := e.client(t)
		token := e.grant(t, c, params{"scope": all, "resource": api + "|https://b.example.com"}).RefreshToken
		first := decodeTokens(t, e.token(t, c, refresh(token, form{"scope": "profile openid offline_access", "resource": api + "|https://b.example.com"})))
		again := decodeTokens(t, e.token(t, c, refresh(token, form{"scope": "offline_access profile openid", "resource": "https://b.example.com|" + api})))
		equal(t, first, again)
		if e.calls.Len() != 1 {
			t.Errorf("issued %d times", e.calls.Len())
		}
	})
	t.Run("other request", func(t *testing.T) {
		t.Parallel()
		e := begin(t)
		c := e.client(t)
		token := e.grant(t, c, params{"scope": all, "resource": api + "|https://b.example.com"}).RefreshToken
		first := decodeTokens(t, e.token(t, c, refresh(token, form{"resource": api})))
		wantError(t, e.token(t, c, refresh(token, form{"resource": "https://b.example.com"})), 400, "invalid_grant", "invalid refresh token")
		wantError(t, e.token(t, c, refresh(token, form{"resource": api, "scope": "openid offline_access"})), 400, "invalid_grant", "invalid refresh token")
		decodeTokens(t, e.token(t, c, refresh(first.RefreshToken)))
	})
	t.Run("over", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := begin(t)
			c := e.client(t)
			token := e.grant(t, c, params{"scope": all}).RefreshToken
			first := decodeTokens(t, e.token(t, c, refresh(token)))
			time.Sleep(32 * time.Second)
			wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "invalid refresh token")
			wantError(t, e.token(t, c, refresh(first.RefreshToken)), 400, "invalid_grant", "")
		})
	})
	t.Run("answers are encrypted", func(t *testing.T) {
		t.Parallel()
		e := begin(t)
		c := e.client(t)
		token := e.grant(t, c, params{"scope": all}).RefreshToken
		first := decodeTokens(t, e.token(t, c, refresh(token)))
		row := only[oauthprovider.RefreshToken](t, e.env, db.Ne("rotationReplayResponse", nil))
		if strings.Contains(*row.Replay, first.AccessToken) || strings.Contains(*row.Replay, "access_token") {
			t.Error("the tokens are readable in the database")
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		t.Parallel()
		e := begin(t)
		c := e.client(t)
		token := e.grant(t, c, params{"scope": all}).RefreshToken
		got := map[string]bool{}
		for _, r := range parallel(8, func(int) reply { return e.token(t, c, refresh(token)) }) {
			if r.Status == 200 {
				got[decodeTokens(t, r).RefreshToken] = true
			} else {
				wantError(t, r, 400, "invalid_grant", "")
			}
		}
		if len(got) != 1 {
			t.Fatalf("%d different answers", len(got))
		}
		for token := range got {
			decodeTokens(t, e.token(t, c, refresh(token)))
		}
	})
	t.Run("unreadable answer", func(t *testing.T) {
		t.Parallel()
		e := begin(t)
		c := e.client(t)
		token := e.grant(t, c, params{"scope": all}).RefreshToken
		first := decodeTokens(t, e.token(t, c, refresh(token)))
		patch[oauthprovider.RefreshToken](t, e.env, db.Patch{"rotationReplayResponse": "garbage"}, db.Ne("rotationReplayResponse", nil))
		wantError(t, e.token(t, c, refresh(token)), 400, "invalid_grant", "invalid refresh token")
		decodeTokens(t, e.token(t, c, refresh(first.RefreshToken)))
	})
}

func TestMachineTokens(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		anyResource(c)
		withScopes("read:posts", "write:posts", "delete:posts")(c)
	})
	c := e.client(t, machine("read:posts", "write:posts"))
	request := func(change form) form {
		f := form{"grant_type": "client_credentials"}
		maps.Copy(f, change)
		return f
	}

	for name, tc := range map[string]struct {
		change form
		scope  string
		jwt    bool
	}{
		"opaque":     {form{"scope": "read:posts"}, "read:posts", false},
		"all scopes": {nil, "read:posts write:posts", false},
		"JWT":        {form{"scope": "read:posts", "resource": api}, "read:posts", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := decodeTokens(t, e.token(t, c, request(tc.change)))
			if got.Scope != tc.scope || got.IDToken != "" || got.RefreshToken != "" || got.ExpiresIn != 3600 || got.ExpiresAt == 0 {
				t.Errorf("got %+v", got)
			}
			if !tc.jwt {
				return
			}
			claims := claimsOf(t, got.AccessToken)
			if claims["azp"] != c.ClientID || claims["sub"] != c.ClientID || claims["scope"] != tc.scope || claims["exp"] != float64(got.ExpiresAt) || claims["sid"] != nil {
				t.Errorf("access token has %v", claims)
			}
		})
	}
	t.Run("scope beyond those of the client", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.token(t, c, request(form{"scope": "delete:posts"})), 400, "invalid_scope", "The following scopes are invalid: delete:posts")
	})
	t.Run("empty scope", func(t *testing.T) {
		t.Parallel()
		if got := decodeTokens(t, e.token(t, c, request(form{"scope": ""}))); got.Scope != "read:posts write:posts" {
			t.Errorf("scope is %q", got.Scope)
		}
	})
	t.Run("no client", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.token(t, nil, request(nil)), 400, "invalid_request", "Missing required client_id")
	})
	t.Run("client without the grant", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.token(t, e.client(t), request(nil)), 400, "unauthorized_client", "client is not authorized to use grant type client_credentials")
	})
	t.Run("client without scopes", func(t *testing.T) {
		t.Parallel()
		bare := e.client(t, machine())
		if got := bare.MachineScopes; got == nil || len(got) != 0 {
			t.Errorf("client has %v", got)
		}
		wantError(t, e.token(t, bare, request(nil)), 400, "unauthorized_client", "client has no authorized client_credentials scopes")
		patch[oauthprovider.Client](t, e, db.Patch{"clientCredentialsScopes": nil}, db.Eq("clientId", bare.ClientID))
		wantError(t, e.token(t, bare, request(nil)), 400, "unauthorized_client", "client has no authorized client_credentials scopes")
	})
	t.Run("public client", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, public, func(in *clientInput) { in.GrantTypes = []string{oauth.GrantAuthorizationCode} })
		patch[oauthprovider.Client](t, e, db.Patch{"clientCredentialsScopes": []string{"read:posts"}, "grantTypes": []string{oauth.GrantClientCredentials}}, db.Eq("clientId", c.ClientID))
		wantError(t, e.token(t, c, request(nil)), 400, "unauthorized_client", "public clients cannot use the client_credentials grant")
	})
	t.Run("scopes once", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, machine("read:posts", "read:posts"))
		if !slices.Equal(c.MachineScopes, []string{"read:posts"}) {
			t.Errorf("client has %v", c.MachineScopes)
		}
		if got := decodeTokens(t, e.token(t, c, request(nil))); got.Scope != "read:posts" {
			t.Errorf("scope is %q", got.Scope)
		}
	})
}

func TestDisabledClient(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		anyResource(c)
		withScopes("read:posts")(c)
	})
	c, other := e.client(t, machine("read:posts")), e.client(t, linked(api))
	request := form{"grant_type": "client_credentials", "resource": api}
	issued := decodeTokens(t, e.token(t, c, request)).AccessToken
	if in := e.introspect(t, other, issued); in["active"] != true {
		t.Errorf("introspection is %v", in)
	}
	set := func(disabled bool) {
		t.Helper()
		in := oauthprovider.AdminUpdateClientInput{ClientID: c.ClientID, Update: oauthprovider.AdminClientUpdate{Disabled: &disabled}}
		got, err := e.p.API.AdminUpdateClient.Call(t.Context(), in, as(e.user))
		if err != nil || got.Disabled == nil || *got.Disabled != disabled {
			t.Errorf("update returned %+v, %v", got, err)
		}
	}
	set(true)
	wantError(t, e.token(t, c, request), 401, "invalid_client", "client is disabled")
	if in := e.introspect(t, other, issued); in["active"] != false || len(in) != 1 {
		t.Errorf("introspection is %v", in)
	}
	wantError(t, e.post(t, "/oauth2/introspect", c, form{"token": issued}), 401, "invalid_client", "client is disabled")
	set(false)
	decodeTokens(t, e.token(t, c, request))
}

func TestTokenLifetimes(t *testing.T) {
	t.Parallel()
	const payments, writing = "read:payments", "write:payments"
	e := start(t, func(c *config) {
		anyResource(c)
		withScopes(payments, writing, "read:profile")(c)
		c.Lifetimes = oauthprovider.Lifetimes{
			AccessToken: 50 * time.Minute, MachineToken: 40 * time.Minute, IDToken: 2 * time.Hour,
			Scopes: map[string]time.Duration{payments: 30 * time.Minute, writing: 5 * time.Minute},
		}
	})
	check := func(t *testing.T, got *tokens, want time.Duration) {
		t.Helper()
		claims := claimsOf(t, got.AccessToken)
		if got.ExpiresIn != int64(want.Seconds()) || claims["exp"].(float64)-claims["iat"].(float64) != want.Seconds() {
			t.Errorf("lives %d seconds, want %s", got.ExpiresIn, want)
		}
	}
	m, u := e.client(t, machine(payments, writing, "read:profile")), e.client(t)
	for scope, want := range map[string]time.Duration{payments: 30 * time.Minute, payments + " " + writing: 5 * time.Minute, "read:profile": 40 * time.Minute} {
		t.Run("machine/"+scope, func(t *testing.T) {
			t.Parallel()
			check(t, decodeTokens(t, e.token(t, m, form{"grant_type": "client_credentials", "scope": scope, "resource": api})), want)
		})
	}
	for scope, want := range map[string]time.Duration{payments: 30 * time.Minute, payments + " " + writing: 5 * time.Minute, "profile": 50 * time.Minute} {
		t.Run("user/"+scope, func(t *testing.T) {
			t.Parallel()
			got := e.grant(t, u, params{"scope": scope + " offline_access", "resource": api})
			check(t, got, want)
			check(t, decodeTokens(t, e.token(t, u, refresh(got.RefreshToken, form{"resource": api}))), want)
		})
	}
	t.Run("ID token", func(t *testing.T) {
		t.Parallel()
		id := claimsOf(t, e.grant(t, u, nil).IDToken)
		if id["exp"].(float64)-id["iat"].(float64) != 7200 {
			t.Errorf("ID token has %v", id)
		}
	})
}

func TestPrefixes(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		withScopes("read")(c)
		c.Prefix = oauthprovider.Prefix{AccessToken: "hello_at_", RefreshToken: "hello_rt_", ClientSecret: "hello_cs_"}
	})
	c, m := e.client(t), e.client(t, machine("read"))
	if !strings.HasPrefix(c.Secret, "hello_cs_") || !strings.HasPrefix(m.Secret, "hello_cs_") {
		t.Errorf("secrets are %q and %q", c.Secret, m.Secret)
	}
	if got := decodeTokens(t, e.token(t, m, form{"grant_type": "client_credentials"})); !strings.HasPrefix(got.AccessToken, "hello_at_") {
		t.Errorf("got %+v", got)
	}
	got := e.grant(t, c, params{"scope": "openid offline_access"})
	for range 2 {
		if !strings.HasPrefix(got.AccessToken, "hello_at_") || !strings.HasPrefix(got.RefreshToken, "hello_rt_") {
			t.Errorf("got %+v", got)
		}
		e.userInfo(t, got.AccessToken).Want(t, 200)
		wantError(t, e.userInfo(t, strings.TrimPrefix(got.AccessToken, "hello_at_")), 401, "invalid_token", "")
		wantError(t, e.token(t, c, refresh(strings.TrimPrefix(got.RefreshToken, "hello_rt_"))), 400, "invalid_grant", "session not found")
		got = decodeTokens(t, e.token(t, c, refresh(got.RefreshToken)))
	}
	t.Run("secret without prefix", func(t *testing.T) {
		t.Parallel()
		bare := *m
		bare.Secret = strings.TrimPrefix(m.Secret, "hello_cs_")
		r := wantError(t, e.token(t, &bare, form{"grant_type": "client_credentials"}), 401, "invalid_client", "")
		if r.Header.Get("WWW-Authenticate") != challenge {
			t.Error("no challenge")
		}
		post := e.client(t, machine("read"), func(in *clientInput) { in.AuthMethod = ptr("client_secret_post") })
		r = wantError(t, e.token(t, post, form{"grant_type": "client_credentials", "client_id": post.ClientID, "client_secret": strings.TrimPrefix(post.Secret, "hello_cs_")}), 400, "invalid_client", "")
		if r.Header.Get("WWW-Authenticate") != "" {
			t.Error("challenge for a secret in the form")
		}
	})
}

func TestRefreshFormat(t *testing.T) {
	t.Parallel()
	var e *env
	var sessions betterauthtest.Recorder[string]
	e = start(t, func(c *config) {
		c.Prefix.RefreshToken = "rt_"
		c.RefreshFormat = &oauthprovider.RefreshFormat{
			Encode: func(ctx context.Context, t oauthprovider.SessionToken) (string, error) {
				_ = sessions.Record(ctx, t.SessionID)
				return "enc." + e.Keys().Encrypt(t.Token), nil
			},
			Decode: func(_ context.Context, s string) (string, error) {
				s, ok := strings.CutPrefix(s, "enc.")
				if !ok {
					return "", oauthprovider.ErrForeignToken
				}
				return e.Keys().Decrypt(s)
			},
		}
	})
	c := e.client(t)
	got := e.grant(t, c, params{"scope": "openid offline_access"})
	for range 2 {
		if !strings.HasPrefix(got.RefreshToken, "rt_enc.") {
			t.Errorf("token is %s", got.RefreshToken)
		}
		if sessions.Last(t) != e.sessionID(t) {
			t.Errorf("session is %q", sessions.Last(t))
		}
		got = decodeTokens(t, e.token(t, c, refresh(got.RefreshToken)))
	}
	wantError(t, e.token(t, c, refresh("rt_foreign")), 400, "invalid_grant", "session not found")
}

func TestGenerators(t *testing.T) {
	t.Parallel()
	fixed := func(s string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return s, nil }
	}
	e := start(t, func(c *config) {
		c.GenerateClientID, c.GenerateClientSecret, c.GenerateAccessToken, c.GenerateRefreshToken = fixed("my-id"), fixed("my-secret"), fixed("my-access"), fixed("my-refresh")
	})
	c := e.client(t)
	got := e.grant(t, c, params{"scope": "openid offline_access"})
	if c.ClientID != "my-id" || c.Secret != "my-secret" || got.AccessToken != "my-access" || got.RefreshToken != "my-refresh" {
		t.Errorf("client %+v, tokens %+v", c, got)
	}
}

func TestHashToken(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		c.HashToken = func(_ context.Context, token oauthprovider.Token) (string, error) {
			return string(token.Kind) + ":" + strings.ToUpper(token.Value), nil
		}
	})
	c := e.client(t)
	got := e.grant(t, c, params{"scope": "openid offline_access"})
	if row := only[oauthprovider.RefreshToken](t, e); row.Token != "refresh_token:"+strings.ToUpper(got.RefreshToken) || !strings.HasPrefix(*row.CodeID, "authorization_code:") {
		t.Errorf("stored %+v", row)
	}
	if row := only[oauthprovider.AccessToken](t, e); row.Token != "access_token:"+strings.ToUpper(got.AccessToken) {
		t.Errorf("stored %+v", row)
	}
	e.userInfo(t, got.AccessToken).Want(t, 200)
	decodeTokens(t, e.token(t, c, refresh(got.RefreshToken)))
}

func TestIDTokenClaims(t *testing.T) {
	t.Parallel()
	var input betterauthtest.Recorder[oauthprovider.ClaimsInput]
	var log logs
	e := start(t, func(c *config) {
		c.IDTokenClaims = func(ctx context.Context, in oauthprovider.ClaimsInput) (map[string]any, error) {
			_ = input.Record(ctx, in)
			return map[string]any{
				"given_name": "CustomFirst", "family_name": "CustomLast", "https://example.com/custom": "safe",
				"sub": "evil", "iss": "https://evil.com", "aud": "evil", "nonce": "evil", "iat": 0, "nbf": 0, "exp": 0, "jti": "evil", "azp": "evil", "sid": "evil",
				"at_hash": "evil", "c_hash": "evil", "s_hash": "evil", "acr": "evil", "auth_time": 0, "amr": []string{"evil"},
			}, nil
		}
	}, options{server: log.use})
	c := e.client(t, func(in *clientInput) { in.Metadata = map[string]any{"tenant": "a"} })
	tokens := e.grant(t, c, params{"scope": "openid profile", "nonce": "n-1"})
	id := claimsOf(t, tokens.IDToken)
	if id["given_name"] != "CustomFirst" || id["family_name"] != "CustomLast" || id["https://example.com/custom"] != "safe" || id["name"] != nil {
		t.Errorf("ID token has %v", id)
	}
	for name, v := range id {
		if v == "evil" || v == "https://evil.com" || v == 0.0 {
			t.Errorf("%s was replaced", name)
		}
	}
	for _, absent := range []string{"amr", "nbf", "jti", "azp", "sid", "c_hash", "s_hash"} {
		if id[absent] != nil {
			t.Errorf("%s is %v", absent, id[absent])
		}
	}
	if id["acr"] != "0" || id["nonce"] != "n-1" || id["sub"] != e.userID(t) {
		t.Errorf("ID token has %v", id)
	}
	sum := sha512.Sum512([]byte(tokens.AccessToken))
	if want := base64.RawURLEncoding.EncodeToString(sum[:32]); id["at_hash"] != want {
		t.Errorf("at_hash is %v, want %s", id["at_hash"], want)
	}
	log.want(t, "dropped custom claims that only the OAuth provider may set")
	if in := input.Last(t); in.User == nil || in.User.ID != e.userID(t) || !slices.Equal(in.Scopes, []string{"openid", "profile"}) || in.Client.Metadata["tenant"] != "a" {
		t.Errorf("the function got %+v", in)
	}
}

func TestNoIDTokenWithoutOpenID(t *testing.T) {
	t.Parallel()
	e := start(t, anyResource)
	if got := e.grant(t, e.client(t), params{"scope": "offline_access", "resource": api}); got.IDToken != "" || got.RefreshToken == "" {
		t.Errorf("got %+v", got)
	}
}

func TestResponseFields(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		withScopes("service:read")(c)
		c.ResponseFields = func(_ context.Context, in oauthprovider.Issuance) (map[string]any, error) {
			return map[string]any{"server_time": "2024-01-01", "grant": in.GrantType, "code": in.Code != nil, "access_token": "ignored", "token_type": "ignored", "scope": "ignored"}, nil
		}
	})
	got := e.grant(t, e.client(t), nil)
	if got.AccessToken == "ignored" || got.TokenType != "Bearer" || got.Scope != "openid" || got.Extra["server_time"] != "2024-01-01" || got.Extra["grant"] != "authorization_code" || got.Extra["code"] != true {
		t.Errorf("got %+v", got)
	}
	got = decodeTokens(t, e.token(t, e.client(t, machine("service:read")), form{"grant_type": "client_credentials"}))
	if got.AccessToken == "ignored" || got.Extra["server_time"] != "2024-01-01" || got.Extra["code"] != false {
		t.Errorf("got %+v", got)
	}
}

func TestLoopbackCodeExchange(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t, public, func(in *clientInput) {
		in.ApplicationType, in.RedirectURIs = ptr(oauthprovider.ApplicationNative), []string{"http://127.0.0.1:3000/callback", "http://[::1]:3000/callback"}
	})
	for _, host := range []string{"127.0.0.1", "[::1]"} {
		t.Run(host, func(t *testing.T) {
			t.Parallel()
			uri := "http://" + host + ":49152/callback"
			e.grant(t, c, params{"redirect_uri": uri})
			// The exchange needs the very URI of the request.
			code := e.code(t, c, params{"redirect_uri": uri})
			wantError(t, e.token(t, c, exchange(code, form{"redirect_uri": "http://" + host + ":3000/callback"})), 400, "invalid_grant", "redirect_uri mismatch")
		})
	}
	t.Run("other path", func(t *testing.T) {
		t.Parallel()
		u := wantPage(t, e.open(t, e.user, c, params{"redirect_uri": "http://127.0.0.1:49152/other"}), e.BaseURL+"/error")
		wantQuery(t, u, params{"error": "invalid_redirect", "code": ""})
	})
}

func TestTokenRequestFormat(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t)
	wantError(t, e.token(t, c, form{}), 400, "invalid_request", "")
	wantNoStore(t, wantError(t, e.token(t, c, form{"grant_type": "urn:unknown"}), 400, "unsupported_grant_type", "unsupported grant_type urn:unknown"))
	wantError(t, e.token(t, c, form{"grant_type": "client_credentials", "resource": "relative"}), 400, "invalid_target", "resource: resource must be an absolute URI")
	if r := e.app.Post(t, "/oauth2/token", map[string]any{"grant_type": "client_credentials"}, backend); r.Status != http.StatusUnsupportedMediaType {
		t.Errorf("JSON is answered with %d %s", r.Status, r.Body)
	}
	for _, path := range []string{"/oauth2/token", "/oauth2/introspect", "/oauth2/revoke"} {
		for _, name := range []string{"client_id", "client_secret", "client_assertion", "client_assertion_type"} {
			t.Run(path+"/two "+name, func(t *testing.T) {
				t.Parallel()
				body := url.Values{"grant_type": {"client_credentials"}, "token": {"x"}, "client_id": {"a"}, name: {"first", "second"}}
				wantError(t, e.app.Post(t, path, body, backend), 400, "invalid_request", "")
			})
		}
	}
}

func TestDisabledGrantTypes(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { c.GrantTypes = []string{oauth.GrantAuthorizationCode} })
	c := e.client(t)
	wantError(t, e.token(t, c, form{"grant_type": "client_credentials"}), 400, "unsupported_grant_type", "")
	wantError(t, e.token(t, c, refresh("x")), 400, "unsupported_grant_type", "")
	e.grant(t, c, nil)
}
