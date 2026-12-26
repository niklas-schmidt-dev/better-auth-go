package oauthprovider_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	loggedOut   = `data-oidc-logout-state="logged-out"`
	asksUser    = `<form method="post" data-oidc-logout-confirmation`
	afterLogout = "https://rp.example.com/logged-out"
)

// mayEnd lets a client sign users out.
func mayEnd(in *clientInput) {
	in.EnableEndSession, in.PostLogoutRedirectURIs = ptr(true), []string{afterLogout}
}

func alive(tb testing.TB, b browser) bool {
	tb.Helper()
	return string(b.Get(tb, "/get-session").Want(tb, 200).Body) != "null"
}

func endPath(q url.Values) string { return "/oauth2/end-session?" + q.Encode() }

// session signs in and returns the browser with an ID token.
func (e *env) session(tb testing.TB, c *oauthprovider.ClientInfo) (browser, *tokens) {
	tb.Helper()
	b := e.SignIn(tb)
	code := e.open(tb, b, c, params{"scope": allScopes}).Query().Get("code")
	return b, decodeTokens(tb, e.token(tb, c, exchange(code)))
}

func wantHTML(tb testing.TB, r reply, status int, parts ...string) reply {
	tb.Helper()
	r.Want(tb, status)
	for _, part := range parts {
		if !strings.Contains(string(r.Body), part) {
			tb.Errorf("%q is not in %s", part, r.Body)
		}
	}
	if r.Location() != "" || r.Header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/html") {
		tb.Errorf("headers are %v", r.Header)
	}
	policy := "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	if strings.Contains(string(r.Body), asksUser) {
		policy = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
	}
	if got := r.Header.Get("Content-Security-Policy"); got != policy {
		tb.Errorf("policy is %q", got)
	}
	return r
}

// html makes the request that of a form.
func html(r *http.Request) {
	r.Header.Set("Accept", "text/html,application/xhtml+xml")
	r.Header.Set("Sec-Fetch-Mode", "navigate")
}

// copyCookies gives b the cookies of a reply to another browser.
func copyCookies(b browser, r reply, prefix string) {
	for _, line := range r.Header.Values("Set-Cookie") {
		pair, _, _ := strings.Cut(line, ";")
		name, value, _ := strings.Cut(pair, "=")
		b.SetCookie(name, prefix+value)
	}
}

func confirm(tb testing.TB, b browser, opts ...betterauthtest.RequestOption) reply {
	tb.Helper()
	return b.Post(tb, "/oauth2/end-session/confirm", url.Values{"action": {"confirm"}}, append([]betterauthtest.RequestOption{html}, opts...)...)
}

func TestLogoutWithoutHint(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t, mayEnd)

	t.Run("asks", func(t *testing.T) {
		t.Parallel()
		b := e.SignIn(t)
		wantHTML(t, b.Open(t, "/oauth2/end-session"), 200, asksUser, `name="action" value="confirm"`)
		if !alive(t, b) {
			t.Error("signed out without a confirmation")
		}
		wantHTML(t, confirm(t, b), 200, loggedOut, "Logged out")
		if alive(t, b) {
			t.Error("the session is still there")
		}
	})
	t.Run("POST asks", func(t *testing.T) {
		t.Parallel()
		b := e.SignIn(t)
		wantHTML(t, b.Post(t, "/oauth2/end-session", url.Values{}, html), 200, asksUser)
		if !alive(t, b) {
			t.Error("signed out without a confirmation")
		}
	})
	// A form of another site does not send the cookie of the session.
	t.Run("POST from another site", func(t *testing.T) {
		t.Parallel()
		b, bare := e.SignIn(t), e.Client()
		r := wantHTML(t, bare.Post(t, "/oauth2/end-session", url.Values{}, html, betterauthtest.WithHeader("Origin", "https://rp.example")), 200, asksUser)
		copyCookies(b, r, "")
		wantHTML(t, confirm(t, b), 200, loggedOut)
		if alive(t, b) {
			t.Error("the session is still there")
		}
	})
	t.Run("confirmation without or with a changed cookie", func(t *testing.T) {
		t.Parallel()
		b := e.SignIn(t)
		wantHTML(t, confirm(t, b), 400, "The logout confirmation is invalid or expired")
		copyCookies(b, b.Clone().Open(t, "/oauth2/end-session"), "x")
		wantHTML(t, confirm(t, b), 400, "The logout confirmation is invalid or expired")
		if !alive(t, b) {
			t.Error("signed out")
		}
	})
	t.Run("confirmation of another session", func(t *testing.T) {
		t.Parallel()
		a, b := e.SignIn(t), e.SignIn(t)
		copyCookies(b, a.Open(t, "/oauth2/end-session"), "")
		confirm(t, b).Want(t, 400)
		if !alive(t, a) || !alive(t, b) {
			t.Error("signed out")
		}
	})
	t.Run("confirmation from another site", func(t *testing.T) {
		t.Parallel()
		b := e.SignIn(t)
		b.Open(t, "/oauth2/end-session")
		confirm(t, b, betterauthtest.WithHeader("Origin", "https://attacker.example")).Want(t, 403)
		if !alive(t, b) {
			t.Error("signed out")
		}
	})
	t.Run("redirect without a client", func(t *testing.T) {
		t.Parallel()
		b := e.SignIn(t)
		r := wantHTML(t, b.Open(t, endPath(url.Values{"post_logout_redirect_uri": {afterLogout}, "state": {"opaque-state"}})), 200, asksUser)
		if strings.Contains(string(r.Body), "opaque-state") || strings.Contains(string(r.Body), afterLogout) || !alive(t, b) {
			t.Errorf("got %s", r.Body)
		}
		wantHTML(t, confirm(t, b), 200, loggedOut)
	})
	t.Run("redirect of a client", func(t *testing.T) {
		t.Parallel()
		b := e.SignIn(t)
		wantHTML(t, b.Open(t, endPath(url.Values{"client_id": {c.ClientID}, "post_logout_redirect_uri": {afterLogout}, "state": {"s-1"}})), 200, asksUser)
		if to := confirm(t, b).Want(t, 302).Location(); to != afterLogout+"?state=s-1" || alive(t, b) {
			t.Errorf("sent to %q", to)
		}
	})
	t.Run("client changes in the meantime", func(t *testing.T) {
		t.Parallel()
		b, c := e.SignIn(t), e.client(t, mayEnd)
		b.Open(t, endPath(url.Values{"client_id": {c.ClientID}, "post_logout_redirect_uri": {afterLogout}, "state": {"stale"}}))
		patch[oauthprovider.Client](t, e, db.Patch{"postLogoutRedirectUris": []string{}}, db.Eq("clientId", c.ClientID))
		r := wantHTML(t, confirm(t, b), 200, loggedOut, "The requested post-logout redirect was not registered.")
		if strings.Contains(string(r.Body), "stale") || alive(t, b) {
			t.Errorf("got %s", r.Body)
		}
	})
	t.Run("only state", func(t *testing.T) {
		t.Parallel()
		b := e.SignIn(t)
		r := wantHTML(t, b.Open(t, endPath(url.Values{"state": {"opaque-state"}})), 200, asksUser)
		if strings.Contains(string(r.Body), "opaque-state") || !alive(t, b) {
			t.Errorf("got %s", r.Body)
		}
	})
	t.Run("script", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.SignIn(t).Get(t, "/oauth2/end-session"), 400, "invalid_request", "User confirmation is required to complete logout")
		wantError(t, e.Client().Get(t, "/oauth2/end-session"), 400, "invalid_request", "No active session is available for logout")
	})
	t.Run("unknown client", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.SignIn(t).Get(t, endPath(url.Values{"client_id": {"nobody"}})), 400, "invalid_client", "The logout client does not exist")
	})
}

func TestLogoutConfirmationExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, nil)
		e.user.Open(t, "/oauth2/end-session")
		time.Sleep(5*time.Minute + time.Second)
		confirm(t, e.user).Want(t, 400)
		if !alive(t, e.user) {
			t.Error("signed out")
		}
	})
}

func TestLogoutWithHint(t *testing.T) {
	t.Parallel()
	for name, opaque := range map[string]bool{"signed by the server": false, "signed with the secret": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			testLogoutWithHint(t, start(t, func(c *config) { c.OpaqueTokens = opaque }))
		})
	}
}

func testLogoutWithHint(t *testing.T, e *env) {
	c := e.client(t, mayEnd)
	t.Run("signs out", func(t *testing.T) {
		t.Parallel()
		b, tokens := e.session(t, c)
		if sid := claimsOf(t, tokens.IDToken)["sid"]; sid != b.Get(t, "/get-session").Decode[betterauth.SessionUser](t).Session.ID {
			t.Errorf("sid is %v", sid)
		}
		if r := b.Get(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}})).Want(t, 200); alive(t, b) {
			t.Errorf("still signed in after %s", r.Body)
		}
	})
	t.Run("POST", func(t *testing.T) {
		t.Parallel()
		b, tokens := e.session(t, c)
		b.Post(t, "/oauth2/end-session", url.Values{"id_token_hint": {tokens.IDToken}}, html).Want(t, 200)
		if alive(t, b) {
			t.Error("still signed in")
		}
	})
	t.Run("without cookies", func(t *testing.T) {
		t.Parallel()
		b, tokens := e.session(t, c)
		e.app.Get(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}}), backend).Want(t, 200)
		if alive(t, b) {
			t.Error("still signed in")
		}
	})
	t.Run("redirect", func(t *testing.T) {
		t.Parallel()
		b, tokens := e.session(t, c)
		to := b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {afterLogout}, "state": {"123"}})).Want(t, 302).Location()
		if to != afterLogout+"?state=123" || alive(t, b) {
			t.Errorf("sent to %q", to)
		}
		b, tokens = e.session(t, c)
		res := b.Get(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {afterLogout}}))
		if got := target(t, res).String(); got != afterLogout {
			t.Errorf("sent to %q", got)
		}
	})
	for name, uri := range map[string]string{"foreign": "https://evil.example/attacker", "with a query": afterLogout + "?attacker=1"} {
		t.Run("redirect "+name, func(t *testing.T) {
			t.Parallel()
			b, tokens := e.session(t, c)
			r := wantHTML(t, b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {uri}, "state": {"attacker"}})), 200, loggedOut, "Logged out")
			if strings.Contains(string(r.Body), "attacker") || strings.Contains(string(r.Body), "evil") || alive(t, b) {
				t.Errorf("got %s", r.Body)
			}
		})
	}
	t.Run("of another session", func(t *testing.T) {
		t.Parallel()
		a, tokens := e.session(t, c)
		b := e.SignIn(t)
		wantHTML(t, b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}})), 200, asksUser)
		if !alive(t, a) || !alive(t, b) {
			t.Error("signed out")
		}
	})
	t.Run("client may not", func(t *testing.T) {
		t.Parallel()
		c := e.client(t)
		b, tokens := e.session(t, c)
		if claimsOf(t, tokens.IDToken)["sid"] != nil {
			t.Error("the ID token has a sid")
		}
		wantError(t, b.Get(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}})), 401, "invalid_client", "The client is not allowed to initiate logout")
		if !alive(t, b) {
			t.Error("signed out")
		}
	})
	t.Run("disabled client", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, mayEnd)
		b, tokens := e.session(t, c)
		patch[oauthprovider.Client](t, e, db.Patch{"disabled": true}, db.Eq("clientId", c.ClientID))
		wantError(t, b.Get(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}})), 400, "invalid_client", "The logout client is disabled")
	})
	_, tokens := e.session(t, c)
	parts := strings.Split(tokens.IDToken, ".")
	foreign, err := jose.GenerateKey(jose.EdDSA)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := jose.Sign(foreign, jose.Header{}, claimsOf(t, tokens.IDToken))
	if err != nil {
		t.Fatal(err)
	}
	for name, hint := range map[string]string{
		"empty": "", "garbage": "garbage", "alg none": "eyJhbGciOiJub25lIn0." + parts[1] + ".", "forged": forged, "signature": parts[0] + "." + parts[1] + "." + strings.Repeat("A", len(parts[2])),
	} {
		t.Run("invalid/"+name, func(t *testing.T) {
			t.Parallel()
			b := e.SignIn(t)
			if r := b.Get(t, endPath(url.Values{"id_token_hint": {hint}})); r.Status < 400 || r.Status >= 500 {
				t.Errorf("answered with %d %s", r.Status, r.Body)
			}
			r := wantHTML(t, b.Open(t, endPath(url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"https://evil.example"}})), 200, asksUser)
			if strings.Contains(string(r.Body), "evil.example") || !alive(t, b) {
				t.Errorf("got %s", r.Body)
			}
		})
	}
}

func TestLogoutHintAudiences(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, nil, options{server: database.use})
	c := e.client(t, mayEnd)
	b, tokens := e.session(t, c)
	claims := claimsOf(t, tokens.IDToken)

	foreign := newSigner(t, "x")
	lookups := 0
	database.on(func(_ context.Context, statement string) error {
		if statement == "select oauthClient" {
			lookups++
		}
		return nil
	})
	many := make([]string, 50)
	for i := range many {
		many[i] = strings.Repeat("c", i+1)
	}
	hint := foreign.assertion(t, "x", "", map[string]any{"aud": many})
	wantHTML(t, b.Open(t, endPath(url.Values{"id_token_hint": {hint}})), 200, asksUser)
	if lookups != 0 {
		t.Errorf("%d lookups for a forged token", lookups)
	}

	j, _ := e.Auth.Plugin[*jwt.Plugin]()
	claims["aud"], claims["azp"] = []string{c.ClientID, "https://api.example.com"}, c.ClientID
	hint, err := j.Sign(t.Context(), claims, jwt.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantHTML(t, b.Open(t, endPath(url.Values{"id_token_hint": {hint}})), 200, loggedOut)
	if alive(t, b) {
		t.Error("still signed in")
	}
}

func TestLogoutFailure(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, nil, options{server: database.use})
	c := e.client(t, mayEnd)
	b, tokens := e.session(t, c)
	database.on(func(_ context.Context, statement string) error {
		if statement == "delete session" {
			return errStore
		}
		return nil
	})
	r := wantError(t, b.Get(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {afterLogout}})), 500, "server_error", "Unable to complete logout")
	if strings.Contains(string(r.Body), errStore.Error()) || !alive(t, b) {
		t.Errorf("got %s", r.Body)
	}
}

func TestLogoutBasePath(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{noUser: true, server: func(c *betterauth.Config) { c.BasePath = "/custom/auth" }})
	r := wantHTML(t, e.Client().Open(t, "/oauth2/end-session"), 200, `action="`+e.BaseURL+`/oauth2/end-session/confirm"`)
	if !strings.HasSuffix(e.BaseURL, "/custom/auth") {
		t.Fatalf("base URL is %s", e.BaseURL)
	}
	if ck, ok := r.Cookie("better-auth.session_token.oauth_logout_confirmation"); !ok || ck.Path != "/custom/auth/oauth2/end-session/confirm" || !ck.HTTPOnly {
		t.Errorf("cookies are %+v", r.Cookies())
	}
}

func TestLogoutHTTPRedirect(t *testing.T) {
	t.Parallel()
	const private = "http://rp.internal.example.com/logged-out"
	allowed := true
	e := start(t, func(c *config) {
		c.AllowHTTPRedirect = func(_ context.Context, u *netURL) (bool, error) {
			return allowed && u.Scheme == "http" && u.Hostname == "rp.internal.example.com", nil
		}
	})
	c := e.client(t, mayEnd, func(in *clientInput) { in.PostLogoutRedirectURIs = []string{private} })
	b, tokens := e.session(t, c)
	if to := b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {private}})).Location(); to != private {
		t.Errorf("sent to %q", to)
	}
	// The policy changes while the user is asked, and for later requests.
	b = e.SignIn(t)
	query := url.Values{"client_id": {c.ClientID}, "post_logout_redirect_uri": {private}}
	wantHTML(t, b.Open(t, endPath(query)), 200, asksUser)
	allowed = false
	wantHTML(t, confirm(t, b), 200, loggedOut, "was not registered")
	b = e.SignIn(t)
	wantHTML(t, b.Open(t, endPath(query)), 400, `data-oidc-logout-state="error"`)
	wantError(t, b.Get(t, endPath(query)), 400, "invalid_request", "Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)")
}

const backchannel = "https://rp.example.com/logout/backchannel"

func tellsClient(in *clientInput) { in.BackchannelLogoutURI = ptr(backchannel) }

// receiver answers logout tokens.
func receiver(e *env, answer http.HandlerFunc) func() []betterauthtest.OutgoingRequest {
	if answer == nil {
		answer = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
	}
	e.Network.Handle("rp.example.com", answer)
	return func() []betterauthtest.OutgoingRequest { return e.Network.Requests("rp.example.com") }
}

func TestBackchannelLogout(t *testing.T) {
	t.Parallel()
	t.Run("token", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil)
		received := receiver(e, nil)
		c := e.client(t, tellsClient)
		b, tokens := e.session(t, c)
		b.Post(t, "/sign-out", nil).Want(t, 200)
		if len(received()) != 1 {
			t.Fatalf("%d requests", len(received()))
		}
		r := received()[0]
		if r.Method != "POST" || r.URL.String() != backchannel || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("request is %+v", r)
		}
		j, _ := e.Auth.Plugin[*jwt.Plugin]()
		token, err := jose.Verify[map[string]any](t.Context(), r.Form().Get("logout_token"), j.PublishedKeys(), jose.Expect{Issuers: []string{e.BaseURL}, Audiences: []string{c.ClientID}, Type: "logout+jwt"})
		if err != nil {
			t.Fatal(err)
		}
		claims, id := token.Claims, claimsOf(t, tokens.IDToken)
		events, _ := claims["events"].(map[string]any)
		if _, ok := events["http://schemas.openid.net/event/backchannel-logout"].(map[string]any); !ok || len(events) != 1 {
			t.Errorf("events are %v", events)
		}
		if claims["sub"] != id["sub"] || claims["sid"] != id["sid"] || claims["sid"] == nil || claims["jti"] == nil || claims["nonce"] != nil ||
			claims["exp"].(float64)-claims["iat"].(float64) > 120 {
			t.Errorf("logout token has %v, the ID token %v", claims, id)
		}
	})
	t.Run("logout by a client", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil)
		received := receiver(e, nil)
		b, tokens := e.session(t, e.client(t, tellsClient, mayEnd))
		b.Get(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}})).Want(t, 200)
		if len(received()) != 1 {
			t.Errorf("%d requests", len(received()))
		}
	})
	t.Run("client without an URI", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil)
		received := receiver(e, nil)
		b, _ := e.session(t, e.client(t))
		b.Post(t, "/sign-out", nil).Want(t, 200)
		if len(received()) != 0 {
			t.Errorf("%d requests", len(received()))
		}
	})
	for name, answer := range map[string]http.HandlerFunc{
		"client fails": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/followed", http.StatusTemporaryRedirect)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log logs
			e := start(t, nil, options{server: log.use})
			received := receiver(e, answer)
			b, _ := e.session(t, e.client(t, tellsClient))
			b.Post(t, "/sign-out", nil).Want(t, 200)
			if len(received()) != 1 {
				t.Errorf("%d requests", len(received()))
			}
			log.want(t, "back-channel logout failed")
			if strings.Contains(log.String(), "eyJ") {
				t.Error("a token is in the log")
			}
		})
	}
	t.Run("slow client", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			e := start(t, nil)
			receiver(e, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
			b, _ := e.session(t, e.client(t, tellsClient))
			begin := time.Now()
			b.Post(t, "/sign-out", nil).Want(t, 200)
			if d := time.Since(begin); d > 6*time.Second {
				t.Errorf("signing out took %s", d)
			}
		})
	})
	// The subject of one client cannot be computed. The others are told.
	t.Run("broken client", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.PairwiseSecret = pairwiseSecret })
		received := receiver(e, nil)
		good, bad := e.client(t, tellsClient), e.client(t, tellsClient, func(in *clientInput) { in.SubjectType = ptr("pairwise") })
		b, _ := e.session(t, good)
		decodeTokens(t, e.token(t, bad, exchange(e.open(t, b, bad, nil).Query().Get("code"))))
		patch[oauthprovider.Client](t, e, db.Patch{"redirectUris": []string{}, "sectorIdentifier": nil}, db.Eq("clientId", bad.ClientID))
		b.Post(t, "/sign-out", nil).Want(t, 200)
		if len(received()) != 1 {
			t.Errorf("%d requests", len(received()))
		}
		if n := count[oauthprovider.AccessToken](t, e, db.Eq("revoked", nil)); n != 0 {
			t.Errorf("%d access tokens are not revoked", n)
		}
	})
	t.Run("pairwise subject", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.PairwiseSecret = pairwiseSecret })
		received := receiver(e, nil)
		b, tokens := e.session(t, e.client(t, tellsClient, func(in *clientInput) { in.SubjectType = ptr("pairwise") }))
		b.Post(t, "/sign-out", nil).Want(t, 200)
		if got, want := claimsOf(t, received()[0].Form().Get("logout_token"))["sub"], claimsOf(t, tokens.IDToken)["sub"]; got != want || got == e.userID(t) {
			t.Errorf("sub is %v, want %v", got, want)
		}
	})
}

// TestTokensEndWithSession covers which tokens are revoked at the end of a
// session.
func TestTokensEndWithSession(t *testing.T) {
	t.Parallel()
	preserved := func(c *betterauth.Config) {
		c.SecondaryStorage, c.Session.StoreInDatabase, c.Session.PreserveInDatabase = db.NewMemoryKV(), true, true
	}
	for name, tc := range map[string]struct {
		change func(c *config)
		server func(c *betterauth.Config)
	}{
		"default":           {},
		"without jwt":       {change: func(c *config) { c.OpaqueTokens = true }},
		"rows of the past":  {change: func(c *config) { c.OpaqueTokens = true }, server: preserved},
		"no transactions":   {server: new(tap).use},
		"background":        {server: func(c *betterauth.Config) { c.Advanced.RunInBackground = true }},
		"secondary storage": {server: func(c *betterauth.Config) { c.SecondaryStorage, c.Session.StoreInDatabase = db.NewMemoryKV(), true }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, tc.change, options{server: tc.server})
			c := e.client(t)
			b, offline := e.session(t, c)
			code := e.open(t, b, c, params{"scope": allScopes}).Query().Get("code")
			narrowed := decodeTokens(t, e.token(t, c, refresh(decodeTokens(t, e.token(t, c, exchange(code))).RefreshToken, form{"scope": "openid"})))
			alone := decodeTokens(t, e.token(t, c, exchange(e.open(t, b, c, nil).Query().Get("code"))))
			b.Post(t, "/sign-out", nil).Want(t, 200)
			if err := e.Close(t.Context()); err != nil { // waits for the background
				t.Fatal(err)
			}
			for _, token := range []string{offline.AccessToken, narrowed.AccessToken, alone.AccessToken} {
				inactive(t, e.introspect(t, c, token))
			}
			if n := count[oauthprovider.AccessToken](t, e, db.Eq("revoked", nil)); n != 0 {
				t.Errorf("%d access tokens are not revoked", n)
			}
			wantError(t, e.token(t, c, refresh(narrowed.RefreshToken)), 400, "invalid_grant", "")
			decodeTokens(t, e.token(t, c, refresh(offline.RefreshToken)))
		})
	}
	t.Run("all sessions of a user", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil)
		received := receiver(e, nil)
		c := e.client(t, tellsClient)
		_, first := e.session(t, c)
		_, second := e.session(t, c)
		if err := e.Sessions.DeleteByUser(t.Context(), e.userID(t)); err != nil {
			t.Fatal(err)
		}
		for _, tokens := range []*tokens{first, second} {
			inactive(t, e.introspect(t, c, tokens.AccessToken))
		}
		if len(received()) != 2 {
			t.Errorf("%d requests", len(received()))
		}
	})
}

// TestSessionEndInTransaction ends a session in a transaction of the
// application.
func TestSessionEndInTransaction(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	received := receiver(e, nil)
	c := e.client(t, tellsClient)
	b, tokens := e.session(t, c)
	token := b.Get(t, "/get-session").Decode[betterauth.SessionUser](t).Session.Token
	rollBack := errors.New("roll back")
	end := func(result error) error {
		return e.DB().InTx(t.Context(), func(ctx context.Context) error {
			if err := e.Sessions.Delete(ctx, token); err != nil {
				t.Error(err)
			}
			if len(received()) != 0 {
				t.Error("the client is told before the commit")
			}
			return result
		})
	}
	if err := end(rollBack); !errors.Is(err, rollBack) {
		t.Fatal(err)
	}
	if n := count[oauthprovider.AccessToken](t, e, db.Eq("revoked", nil)); n != 1 || len(received()) != 0 || !alive(t, b) {
		t.Errorf("%d access tokens and %d requests after the rollback", n, len(received()))
	}
	if err := end(nil); err != nil {
		t.Fatal(err)
	}
	if len(received()) != 1 || alive(t, b) {
		t.Errorf("%d requests after the commit", len(received()))
	}
	inactive(t, e.introspect(t, c, tokens.AccessToken))
}

func TestVetoedSessionEnd(t *testing.T) {
	t.Parallel()
	veto := false
	e := start(t, nil, options{server: func(c *betterauth.Config) {
		c.DatabaseHooks.Session.BeforeDelete = func(context.Context, *betterauth.Session) error {
			if veto {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
	}})
	received := receiver(e, nil)
	c := e.client(t, tellsClient)
	b, tokens := e.session(t, c)
	token := b.Get(t, "/get-session").Decode[betterauth.SessionUser](t).Session.Token
	veto = true
	_ = e.Sessions.Delete(t.Context(), token)
	if len(received()) != 0 || !alive(t, b) {
		t.Errorf("%d requests although the session goes on", len(received()))
	}
	e.userInfo(t, tokens.AccessToken).Want(t, 200)
}
