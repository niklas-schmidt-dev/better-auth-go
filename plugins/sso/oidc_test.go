package sso_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

// configured is a provider in the configuration that finds its endpoints itself.
func configured(changes func(*sso.ConfiguredProvider)) sso.ConfiguredProvider {
	p := sso.ConfiguredProvider{ID: "corp", Domain: "example.com", OIDC: &sso.OIDCConfig{Issuer: issuer, ClientID: "corp-client", ClientSecret: "corp-secret"}}
	if changes != nil {
		changes(&p)
	}
	return p
}

// complete runs a whole flow and returns the browser and where it ends.
func (s *server) complete(t *testing.T, in object) (*betterauthtest.Client, string) {
	t.Helper()
	browser := s.Client()
	return browser, browser.Follow(t, signIn(t, browser, in)).Location()
}

func TestChooseProvider(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{
		{ID: "code", Domain: "code.example.com, other.example.org", OIDC: &sso.OIDCConfig{Issuer: issuer, ClientID: "code-client"}},
	}}, withOrganizations)
	owner := s.register(t, oidc(nil, nil))
	id := s.organization(t, owner, "acme")
	owner.Post(t, "/sso/register", oidc(object{"clientId": "acme-client"}, object{"providerId": "acme", "domain": "acme.com,sub.acme.com", "organizationId": id})).Want(t, 200)
	owner.Post(t, "/sso/register", s.samlInput(nil, object{"domain": "saml.com"})).Want(t, 200)

	for name, c := range map[string]struct {
		in     object
		client string // "" for SAML
	}{
		"email":                          {object{"email": "ada@example.com"}, "corp-client"},
		"email below the domain":         {object{"email": "ada@eu.example.com"}, "corp-client"},
		"email with an uppercase domain": {object{"email": "Ada@Example.COM"}, "corp-client"},
		"domain":                         {object{"domain": "example.com"}, "corp-client"},
		"domain of several":              {object{"domain": "sub.acme.com"}, "acme-client"},
		"provider id":                    {object{"providerId": "corp"}, "corp-client"},
		"id before email":                {object{"providerId": "acme", "email": "ada@example.com"}, "acme-client"},
		"organization slug":              {object{"organizationSlug": "acme"}, "acme-client"},
		"configured by id":               {object{"providerId": "code"}, "code-client"},
		"configured by email":            {object{"email": "ada@code.example.com"}, "code-client"},
		"configured by second domain":    {object{"email": "ada@mail.other.example.org"}, "code-client"},
		"SAML":                           {object{"providerId": "saml"}, ""},
		"SAML by type":                   {object{"providerId": "saml", "providerType": "saml"}, ""},
		"OIDC by type":                   {object{"providerId": "corp", "providerType": "oidc"}, "corp-client"},
	} {
		t.Run(name, func(t *testing.T) {
			u := signIn(t, s.Client(), c.in)
			if c.client == "" {
				if !strings.HasPrefix(u, s.saml.SignOnURL+"?SAMLRequest=") {
					t.Errorf("sent to %s", u)
				}
				return
			}
			q := query(t, u)
			if !strings.HasPrefix(u, issuer+"/authorize?") || q.Get("client_id") != c.client {
				t.Errorf("sent to %s", u)
			}
		})
	}
	for name, c := range map[string]struct {
		in      object
		status  int
		message string
	}{
		"unknown domain":   {object{"email": "ada@nowhere.com"}, 404, "No provider found for the issuer"},
		"similar domain":   {object{"domain": "badexample.com"}, 404, "No provider found for the issuer"},
		"unknown id":       {object{"providerId": "x"}, 404, "No provider found for the issuer"},
		"unknown slug":     {object{"organizationSlug": "x", "email": "a@nowhere.com"}, 404, "No provider found for the issuer"},
		"nothing":          {object{}, 400, "providerId, orgId or domain is required"},
		"no SAML":          {object{"providerId": "corp", "providerType": "saml"}, 400, "SAML provider is not configured"},
		"no OIDC":          {object{"providerId": "saml", "providerType": "oidc"}, 400, "OIDC provider is not configured"},
		"unknown type":     {object{"providerId": "corp", "providerType": "x"}, 400, `[body.providerType] Invalid option: expected one of "oidc"|"saml"`},
		"foreign callback": {object{"providerId": "corp", "callbackURL": "https://evil.example.com"}, 403, "Invalid callbackURL"},
	} {
		t.Run(name, func(t *testing.T) {
			in := merge(object{"callbackURL": "/dashboard"}, c.in)
			if r := s.Client().Post(t, "/sign-in/sso", in).Want(t, c.status); r.Message() != c.message {
				t.Errorf("message %q", r.Message())
			}
		})
	}

	plain := start(t, sso.Config{})
	if r := plain.Client().Post(t, "/sign-in/sso", object{"callbackURL": "/x"}).Want(t, 400); r.Message() != "email, organizationSlug, domain or providerId is required" {
		t.Errorf("message %q", r.Message())
	}
	plain.Client().Post(t, "/sign-in/sso", object{"organizationSlug": "acme", "callbackURL": "/x"}).Want(t, 500)
}

func TestAuthorizationURL(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	owner := s.register(t, oidc(nil, nil))
	owner.Post(t, "/sso/register", oidc(object{"pkce": false, "scopes": []string{"openid", "groups"}}, object{"providerId": "plain", "domain": "plain.com"})).Want(t, 200)

	q := query(t, signIn(t, s.Client(), object{"email": "ada@example.com", "additionalParams": object{"prompt": "login", "acr_values": "x"}}))
	for name, want := range map[string]string{
		"client_id": "corp-client", "response_type": "code", "redirect_uri": home + "/api/auth/sso/callback/corp", "login_hint": "ada@example.com",
		"scope": "openid email profile offline_access", "code_challenge_method": "S256", "prompt": "login", "acr_values": "x",
	} {
		if q.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, q.Get(name), want)
		}
	}
	if len(q.Get("state")) != 32 || len(q.Get("code_challenge")) != 43 {
		t.Errorf("state %q, challenge %q", q.Get("state"), q.Get("code_challenge"))
	}
	q = query(t, signIn(t, s.Client(), object{"email": "ada@plain.com", "loginHint": "ada"}))
	if q.Has("code_challenge") || q.Get("scope") != "openid groups" || q.Get("login_hint") != "ada" {
		t.Errorf("query %v", q)
	}
	if q = query(t, signIn(t, s.Client(), object{"providerId": "plain", "scopes": []string{"openid"}})); q.Get("scope") != "openid" || q.Has("login_hint") {
		t.Errorf("query %v", q)
	}
	for _, name := range []string{"state", "client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "scope"} {
		in := object{"providerId": "corp", "callbackURL": "/x", "additionalParams": object{name: "x"}}
		if r := s.Client().Post(t, "/sign-in/sso", in).Want(t, 400); !strings.Contains(r.Message(), name) {
			t.Errorf("%s: message %q", name, r.Message())
		}
	}
}

// exchangeBody returns the last request to the token endpoint.
func (s *server) exchange(t *testing.T) betterauthtest.OutgoingRequest {
	t.Helper()
	var last *betterauthtest.OutgoingRequest
	for _, r := range s.Network.Requests("idp.example.com") {
		if r.URL.Path == "/token" {
			last = &r
		}
	}
	if last == nil {
		t.Fatal("no request to the token endpoint")
	}
	return *last
}

func TestOIDCSignIn(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	s.register(t, oidc(nil, nil))
	s.idp.SetUser(object{"sub": "42", "email": "Grace@Example.COM", "email_verified": true, "name": "Grace Hopper", "picture": "https://idp.example.com/g.png"})
	browser, target := s.complete(t, object{"email": "grace@example.com"})
	if target != "/welcome" {
		t.Fatalf("a new user ends at %s", target)
	}
	session := browser.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.SessionUser](t)
	u := session.User
	// The address counts as verified only if the plugin is told to believe it.
	if u.Email != "grace@example.com" || u.Name != "Grace Hopper" || *u.Image != "https://idp.example.com/g.png" || u.EmailVerified {
		t.Errorf("user %+v", u)
	}
	accounts, err := s.Accounts.ByUser(t.Context(), u.ID)
	if err != nil || len(accounts) != 1 || accounts[0].AccountID != "42" || accounts[0].ProviderID != "corp" || accounts[0].AccessToken == nil || accounts[0].IDToken == nil {
		t.Errorf("accounts %+v, error %v", accounts, err)
	}
	req := s.exchange(t)
	if id, secret, err := oauth.DecodeBasicCredentials(req.Header.Get("Authorization")); err != nil || id != "corp-client" || secret != "corp-secret" {
		t.Errorf("credentials %s %s, error %v", id, secret, err)
	}
	if f := req.Form(); f.Get("code_verifier") == "" || f.Has("client_secret") || f.Get("redirect_uri") != home+"/api/auth/sso/callback/corp" {
		t.Errorf("form %v", f)
	}
	again, target := s.complete(t, object{"email": "grace@example.com"})
	if target != "/dashboard" || signedIn(t, again) != "grace@example.com" {
		t.Errorf("a known user ends at %s", target)
	}
	if n := s.count[betterauth.User](t); n != 2 {
		t.Errorf("%d users", n)
	}

	t.Run("client_secret_post", func(t *testing.T) {
		s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) {
			p.OIDC.TokenEndpointAuth, p.OIDC.DisablePKCE = oauth.AuthPost, true
		})}})
		s.complete(t, object{"providerId": "corp"})
		if r := s.exchange(t); r.Form().Get("client_secret") != "corp-secret" || r.Header.Get("Authorization") != "" || r.Form().Has("code_verifier") {
			t.Errorf("form %v", r.Form())
		}
	})
}

func TestClaims(t *testing.T) {
	t.Parallel()
	full := object{"sub": "42", "email": "grace@example.com", "email_verified": true, "name": "Grace"}
	for name, c := range map[string]struct {
		config  sso.Config
		change  func(*sso.OIDCConfig)
		claims  object
		email   string // "" if it fails
		failure string
		check   func(*testing.T, *betterauth.User)
	}{
		"address of a list": {
			change: func(c *sso.OIDCConfig) { c.Mapping = &sso.OIDCMapping{Email: "emails"} },
			claims: object{"sub": "42", "emails": []string{"", "Jane@example.com", "x@example.com"}}, email: "jane@example.com",
		},
		"mapping": {
			config: sso.Config{TrustEmailVerified: true},
			change: func(c *sso.OIDCConfig) {
				c.Mapping = &sso.OIDCMapping{Email: "mail", EmailVerified: "ok", Name: "nick", Image: "photo"}
			},
			claims: object{"sub": "42", "mail": "m@example.com", "ok": "true", "nick": "M", "photo": "https://x.example.com/p"}, email: "m@example.com",
			check: func(t *testing.T, u *betterauth.User) {
				if u.Name != "M" || *u.Image != "https://x.example.com/p" || !u.EmailVerified {
					t.Errorf("user %+v", u)
				}
			},
		},
		"only extra fields are mapped": {
			change: func(c *sso.OIDCConfig) { c.Mapping = &sso.OIDCMapping{ExtraFields: map[string]string{"x": "y"}} },
			claims: full, email: "grace@example.com",
		},
		"verified address without trust": {claims: full, email: "grace@example.com", check: func(t *testing.T, u *betterauth.User) {
			if u.EmailVerified {
				t.Error("the address counts as verified")
			}
		}},
		"no address":              {claims: object{"sub": "42"}, failure: "missing_user_info"},
		"address of another type": {claims: object{"sub": "42", "email": 7}, failure: "missing_user_info"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.config.Providers = []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) {
				if c.change != nil {
					c.change(p.OIDC)
				}
			})}
			s := start(t, c.config)
			s.idp.SetUser(c.claims)
			_, target := s.complete(t, object{"providerId": "corp"})
			if c.failure != "" {
				wantFailure(t, target, "invalid_provider", c.failure)
				return
			}
			u, err := s.Users.ByEmail(t.Context(), c.email)
			if err != nil {
				t.Fatalf("ended at %s: %v", target, err)
			}
			if c.check != nil {
				c.check(t, u)
			}
		})
	}
}

// TestIDToken covers what a token must fulfill. Every case differs from a valid
// flow in one point.
func TestIDToken(t *testing.T) {
	t.Parallel()
	otherKey, err := jose.GenerateRSAKey(jose.RS256, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edit := func(changes object) func(*server) {
		return func(s *server) {
			s.idp.EditIDToken = func(claims map[string]any) {
				for name, v := range changes {
					claims[name] = v
				}
			}
		}
	}
	noUserInfo := func(c *sso.OIDCConfig) { c.UserInfoURL = "" }
	for name, c := range map[string]struct {
		prepare func(*server)
		change  func(*sso.OIDCConfig)
		failure string // "" for success
	}{
		"valid":                          {},
		"client among the audiences":     {prepare: edit(object{"aud": []string{"api", "corp-client"}, "azp": "corp-client"})},
		"one audience with azp":          {prepare: edit(object{"azp": "corp-client"})},
		"no userinfo endpoint":           {change: noUserInfo},
		"expired within the leeway":      {prepare: func(s *server) { edit(object{"exp": time.Now().Add(-10 * time.Second).Unix()})(s) }},
		"other issuer":                   {prepare: edit(object{"iss": "https://evil.example.com"}), failure: "token_not_verified"},
		"issuer with a slash":            {prepare: edit(object{"iss": issuer + "/"}), failure: "token_not_verified"},
		"other audience":                 {prepare: edit(object{"aud": "other"}), failure: "token_not_verified"},
		"several audiences without azp":  {prepare: edit(object{"aud": []string{"corp-client", "api"}}), failure: "token_not_verified"},
		"several audiences, other azp":   {prepare: edit(object{"aud": []string{"corp-client", "api"}, "azp": "api"}), failure: "token_not_verified"},
		"one audience, other azp":        {prepare: edit(object{"azp": "api"}), failure: "token_not_verified"},
		"azp of another type":            {prepare: edit(object{"azp": 7}), failure: "token_not_verified"},
		"expired":                        {prepare: edit(object{"exp": time.Now().Add(-time.Minute).Unix()}), failure: "token_not_verified"},
		"no exp":                         {prepare: edit(object{"exp": nil}), failure: "token_not_verified"},
		"no iat":                         {prepare: edit(object{"iat": nil}), failure: "token_not_verified"},
		"no subject":                     {prepare: edit(object{"sub": nil}), failure: "token_not_verified"},
		"empty subject":                  {prepare: edit(object{"sub": ""}), failure: "id_token_subject_missing"},
		"other subject than at userinfo": {prepare: edit(object{"sub": "7"}), failure: "id_token_userinfo_subject_mismatch"},
		"userinfo without a subject": {
			prepare: func(s *server) { s.idp.EditUserInfo = func(c map[string]any) { delete(c, "sub") } }, failure: "id_token_userinfo_subject_mismatch",
		},
		"signed with another key": {prepare: func(s *server) {
			s.idp.EditTokens = func(res map[string]any) {
				res["id_token"], _ = jose.Sign(otherKey.WithID("test-key"), jose.Header{}, object{"iss": issuer, "aud": "corp-client", "sub": "idp-user-1", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()})
			}
		}, failure: "token_not_verified"},
		"forged": {prepare: func(s *server) {
			s.idp.EditTokens = func(res map[string]any) { res["id_token"] = betterauthtest.ForgedIDToken(object{"iss": issuer}) }
		}, failure: "token_not_verified"},
		"no token": {prepare: func(s *server) {
			s.idp.EditTokens = func(res map[string]any) { delete(res, "id_token") }
		}},
		"neither token nor userinfo": {prepare: func(s *server) {
			s.idp.EditTokens = func(res map[string]any) { delete(res, "id_token") }
		}, change: noUserInfo, failure: "user_info_endpoint_not_found"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) {
				// With all endpoints set there is no discovery that adds userinfo.
				p.OIDC.AuthorizationURL, p.OIDC.TokenURL = issuer+"/authorize", issuer+"/token"
				p.OIDC.UserInfoURL, p.OIDC.KeysURL = issuer+"/userinfo", issuer+"/jwks"
				if c.change != nil {
					c.change(p.OIDC)
				}
			})}})
			if c.prepare != nil {
				c.prepare(s)
			}
			browser, target := s.complete(t, object{"providerId": "corp"})
			if c.failure == "" {
				if target != "/welcome" || signedIn(t, browser) != "ada@example.com" {
					t.Errorf("ended at %s", target)
				}
				return
			}
			wantFailure(t, target, "invalid_provider", c.failure)
			if n := s.count[betterauth.Account](t, db.Eq("providerId", "corp")); n != 0 || signedIn(t, browser) != "" {
				t.Errorf("%d accounts, signed in as %q", n, signedIn(t, browser))
			}
		})
	}
}

// TestNoClientID covers a provider whose tokens could be for anybody.
func TestNoClientID(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) { p.OIDC.ClientID = "" })}})
	s.Client().Post(t, "/sign-in/sso", object{"providerId": "corp", "callbackURL": "/x"}).Want(t, 500)
}

func TestProviderFailures(t *testing.T) {
	t.Parallel()
	answer := func(status int, body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		})
	}
	for name, c := range map[string]struct {
		path              string
		handler           http.Handler
		code, description string
	}{
		"token error":         {"/token", answer(401, `{"error":"invalid_client","error_description":"client rejected by issuer"}`), "invalid_provider", "client rejected by issuer"},
		"token without words": {"/token", answer(500, `{}`), "invalid_provider", "Internal Server Error"},
		"token, not JSON":     {"/token", answer(502, `<html>`), "invalid_provider", "Bad Gateway"},
		"token, nested error": {"/token", answer(400, `{"error":{"message":"nested"}}`), "invalid_provider", "nested"},
		"token redirects":     {"/token", http.RedirectHandler(issuer+"/other", http.StatusTemporaryRedirect), "invalid_provider", "The tokenEndpoint (" + issuer + "/token) returned an HTTP 307 redirect. Configure the final OIDC endpoint URL instead of a redirecting URL."},
		"userinfo error":      {"/userinfo", answer(403, `{"error":"insufficient_scope"}`), "invalid_provider", "Forbidden"},
		"userinfo redirects":  {"/userinfo", http.RedirectHandler("/x", http.StatusFound), "invalid_provider", "The userInfoEndpoint (" + issuer + "/userinfo) returned an HTTP 302 redirect. Configure the final OIDC endpoint URL instead of a redirecting URL."},
		"userinfo is null":    {"/userinfo", answer(200, `null`), "invalid_provider", "userinfo_response_not_found"},
		"userinfo is no JSON": {"/userinfo", answer(200, `x`), "invalid_provider", "userinfo_response_error"},
		"keys redirect":       {"/jwks", http.RedirectHandler("/x", http.StatusMovedPermanently), "invalid_provider", "The jwksEndpoint (" + issuer + "/jwks) returned an HTTP 301 redirect. Configure the final OIDC endpoint URL instead of a redirecting URL."},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(nil)}})
			s.idp.Handle(c.path, c.handler)
			_, target := s.complete(t, object{"providerId": "corp"})
			wantFailure(t, target, c.code, c.description)
			if !strings.HasPrefix(target, "/failed?") {
				t.Errorf("ended at %s", target)
			}
		})
	}
	for name, change := range map[string]func(*sso.OIDCConfig){
		"token endpoint is down":    func(c *sso.OIDCConfig) { c.TokenURL = "https://down.example.com/token" },
		"userinfo endpoint is down": func(c *sso.OIDCConfig) { c.UserInfoURL = "https://down.example.com/userinfo" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) {
				p.OIDC.AuthorizationURL, p.OIDC.TokenURL, p.OIDC.KeysURL = issuer+"/authorize", issuer+"/token", issuer+"/jwks"
				change(p.OIDC)
			})}})
			_, target := s.complete(t, object{"providerId": "corp"})
			// The cause belongs into the log, not into a URL.
			wantFailure(t, target, "invalid_provider", "fetch failed")
		})
	}
}

func TestCallbackErrors(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	s.register(t, oidc(nil, nil))
	callback := func(t *testing.T, browser *betterauthtest.Client) url.URL {
		t.Helper()
		target, err := s.idp.Authorize(signIn(t, browser, object{"providerId": "corp"}))
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(target)
		if err != nil {
			t.Fatal(err)
		}
		return *u
	}
	open := func(t *testing.T, browser *betterauthtest.Client, u url.URL, change func(url.Values)) string {
		t.Helper()
		q := u.Query()
		change(q)
		u.RawQuery = q.Encode()
		return browser.Open(t, u.String()).Want(t, 302).Location()
	}

	browser := s.Client()
	wantFailure(t, open(t, browser, callback(t, browser), func(q url.Values) { q.Del("code") }), "invalid_request", "authorization_code_not_found")
	browser = s.Client()
	got := open(t, browser, callback(t, browser), func(q url.Values) { q.Del("code"); q.Set("error", "access_denied") })
	wantFailure(t, got, "access_denied", "access_denied")
	browser = s.Client()
	got = open(t, browser, callback(t, browser), func(q url.Values) { q.Set("error", "access_denied"); q.Set("error_description", "No & never") })
	wantFailure(t, got, "access_denied", "No & never")
	browser = s.Client()
	if code, _ := failure(t, open(t, browser, callback(t, browser), func(q url.Values) { q.Set("state", "x") })); code != "please_restart_the_process" && code != "state_mismatch" {
		t.Errorf("error %q", code)
	}
	// Somebody else's browser cannot finish the flow.
	if code, _ := failure(t, open(t, s.Client(), callback(t, s.Client()), func(url.Values) {})); code != "state_mismatch" {
		t.Errorf("error %q", code)
	}
	browser = s.Client()
	u := callback(t, browser)
	if got := browser.Open(t, u.String()).Location(); got != "/welcome" {
		t.Errorf("ended at %s", got)
	}
	if got := browser.Open(t, u.String()).Location(); !strings.Contains(got, "error=") {
		t.Errorf("a state worked twice: %s", got)
	}

	t.Run("another provider in the path", func(t *testing.T) {
		s.SignIn(t).Post(t, "/sso/register", oidc(nil, object{"providerId": "other"})).Want(t, 200)
		browser := s.Client()
		u := callback(t, browser)
		u.Path = strings.Replace(u.Path, "/corp", "/other", 1)
		wantFailure(t, browser.Open(t, u.String()).Location(), "invalid_state", "sso_provider_changed_during_authentication")
		u = callback(t, browser)
		u.Path = strings.Replace(u.Path, "/corp", "/unknown", 1)
		wantFailure(t, browser.Open(t, u.String()).Location(), "invalid_provider", "provider not found")
	})
	t.Run("the shared path", func(t *testing.T) {
		browser := s.Client()
		u := callback(t, browser)
		u.Path = strings.TrimSuffix(u.Path, "/corp")
		// The redirect_uri differs from the one of the authorization.
		if got := browser.Open(t, u.String()).Location(); got != "/dashboard" {
			t.Errorf("ended at %s", got)
		}
	})
	t.Run("flow of another plugin", func(t *testing.T) {
		browser := s.Client()
		res := browser.Post(t, "/sign-in/social", object{"provider": "google", "callbackURL": "/dashboard", "errorCallbackURL": "/failed"}).Want(t, 200).Decode[struct {
			URL string `json:"url"`
		}](t)
		state := query(t, res.URL).Get("state")
		got := browser.Get(t, "/sso/callback?code=x&state="+state).Location()
		wantFailure(t, got, "invalid_state", "missing_sso_provider_reference")
	})
	t.Run("changed configuration", func(t *testing.T) {
		browser := s.Client()
		u := callback(t, browser)
		s.change(t, "corp", db.Patch{"domain": "changed.example.com"})
		wantFailure(t, browser.Open(t, u.String()).Location(), "invalid_state", "sso_provider_changed_during_authentication")
	})
}

func TestSharedRedirectURI(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ config, want string }{
		"path": {"/sso/callback", home + "/api/auth/sso/callback"},
		"URL":  {"https://app.example.com/api/auth/sso/callback", "https://app.example.com/api/auth/sso/callback"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{RedirectURI: c.config})
			owner := s.SignIn(t)
			if r := owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 200).Decode[sso.RegisteredProvider](t); r.RedirectURI != c.want {
				t.Errorf("redirectURI %q", r.RedirectURI)
			}
			browser := s.Client()
			u := signIn(t, browser, object{"providerId": "corp"})
			if got := query(t, u).Get("redirect_uri"); got != c.want {
				t.Errorf("redirect_uri %q", got)
			}
			if name == "path" {
				if got := browser.Follow(t, u).Location(); got != "/welcome" || signedIn(t, browser) != "ada@example.com" {
					t.Errorf("ended at %s", got)
				}
			}
		})
	}
}

func TestConfiguredOIDC(t *testing.T) {
	t.Parallel()
	explicit := func(p *sso.ConfiguredProvider) {
		p.OIDC.AuthorizationURL, p.OIDC.TokenURL = issuer+"/authorize", issuer+"/token"
		p.OIDC.UserInfoURL, p.OIDC.KeysURL = issuer+"/userinfo", issuer+"/jwks"
	}
	for name, c := range map[string]struct {
		change    func(*sso.ConfiguredProvider)
		in        object
		discovery bool
	}{
		"by id":                 {nil, object{"providerId": "corp"}, true},
		"by domain":             {nil, object{"email": "ada@example.com"}, true},
		"by one of the domains": {func(p *sso.ConfiguredProvider) { p.Domain = "https://a.com, Example.COM" }, object{"email": "ada@Sub.example.com"}, true},
		"with all endpoints":    {explicit, object{"providerId": "corp"}, false},
		"with another document": {func(p *sso.ConfiguredProvider) {
			p.OIDC.DiscoveryURL = issuer + "/.well-known/openid-configuration"
		}, object{"providerId": "corp"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(c.change)}})
			browser, target := s.complete(t, c.in)
			if target != "/welcome" || signedIn(t, browser) != "ada@example.com" {
				t.Errorf("ended at %s", target)
			}
			found := false
			for _, r := range s.Network.Requests("idp.example.com") {
				found = found || strings.HasPrefix(r.URL.Path, "/.well-known")
			}
			if found != c.discovery {
				t.Errorf("discovery %v", found)
			}
		})
	}
	t.Run("a configured one wins", func(t *testing.T) {
		t.Parallel()
		s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(nil)}})
		s.insert(t, &sso.Provider{ProviderID: "corp"}, &sso.OIDCConfig{ClientID: "stored-client"})
		if got := query(t, signIn(t, s.Client(), object{"providerId": "corp"})).Get("client_id"); got != "corp-client" {
			t.Errorf("client %q", got)
		}
	})
}

func TestUserInfoWithoutIDToken(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(nil)}})
	s.idp.EditTokens = func(res map[string]any) { delete(res, "id_token") }
	if browser, target := s.complete(t, object{"providerId": "corp"}); target != "/welcome" || signedIn(t, browser) != "ada@example.com" {
		t.Errorf("ended at %s", target)
	}
	a, err := s.DB().First[betterauth.Account](t.Context(), db.Eq("providerId", "corp"))
	if err != nil || a.AccountID != "idp-user-1" {
		t.Errorf("account %+v, error %v", a, err)
	}
}

func TestPrivateKeyJWT(t *testing.T) {
	t.Parallel()
	newKey := func(algorithm jose.Algorithm, private any) *jose.Key {
		t.Helper()
		k, err := jose.NewKey(algorithm, private)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	rsaPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecPrivate, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(rsaPrivate)
	if err != nil {
		t.Fatal(err)
	}
	fromPEM, err := jose.ParsePEM(jose.RS256, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, ecKey := newKey(jose.RS256, rsaPrivate), newKey(jose.ES256, ecPrivate)
	run := func(t *testing.T, configure func(*sso.Config, *sso.ConfiguredProvider)) (*server, string) {
		t.Helper()
		p := configured(func(p *sso.ConfiguredProvider) {
			p.OIDC.TokenEndpointAuth, p.OIDC.ClientSecret = oauth.AuthPrivateKeyJWT, ""
		})
		c := sso.Config{}
		configure(&c, &p)
		c.Providers = []sso.ConfiguredProvider{p}
		s := start(t, c)
		_, target := s.complete(t, object{"providerId": "corp"})
		return s, target
	}
	for name, c := range map[string]struct {
		key       *jose.Key
		kid       string
		configure func(*sso.Config, *sso.ConfiguredProvider)
	}{
		"key in the configuration": {rsaKey, "kid-1", func(_ *sso.Config, p *sso.ConfiguredProvider) {
			p.PrivateKey = rsaKey.WithID("kid-1")
		}},
		"key of the callback": {ecKey, "kid-2", func(c *sso.Config, p *sso.ConfiguredProvider) {
			p.OIDC.PrivateKeyID, p.OIDC.PrivateKeyAlgorithm = "kid-2", jose.ES256
			c.ResolvePrivateKey = func(_ context.Context, r sso.PrivateKeyRequest) (*jose.Key, error) {
				if r != (sso.PrivateKeyRequest{ProviderID: "corp", KeyID: "kid-2", Issuer: issuer}) {
					t.Errorf("request %+v", r)
				}
				return ecKey.WithID("overridden"), nil
			}
		}},
		"PEM": {rsaKey, "", func(_ *sso.Config, p *sso.ConfiguredProvider) { p.PrivateKey = fromPEM }},
		"algorithm of the provider": {newKey(jose.PS256, rsaPrivate), "kid-3", func(_ *sso.Config, p *sso.ConfiguredProvider) {
			p.PrivateKey, p.OIDC.PrivateKeyAlgorithm = rsaKey.WithID("kid-3"), jose.PS256
		}},
		"unknown algorithm": {rsaKey, "", func(_ *sso.Config, p *sso.ConfiguredProvider) {
			p.PrivateKey, p.OIDC.PrivateKeyAlgorithm = rsaKey.WithID(""), "RSA1"
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, target := run(t, c.configure)
			if target != "/welcome" {
				t.Fatalf("ended at %s", target)
			}
			r := s.exchange(t)
			f := r.Form()
			if f.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || f.Has("client_secret") || r.Header.Get("Authorization") != "" {
				t.Errorf("form %v", f)
			}
			got, err := jose.Verify[map[string]any](t.Context(), f.Get("client_assertion"), c.key, jose.Expect{
				Algorithms: []jose.Algorithm{c.key.Algorithm()}, Issuers: []string{"corp-client"}, Audiences: []string{issuer + "/token"}, Required: []string{"exp", "jti", "sub"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if got.Header.KeyID != c.kid || got.Claims["sub"] != "corp-client" {
				t.Errorf("kid %q, claims %v", got.Header.KeyID, got.Claims)
			}
		})
	}
	t.Run("audience", func(t *testing.T) {
		t.Parallel()
		for asked, want := range map[oauth.AssertionAudience]string{"": issuer + "/token", oauth.AudienceTokenEndpoint: issuer + "/token", oauth.AudienceIssuer: issuer} {
			s := start(t, sso.Config{ResolvePrivateKey: func(context.Context, sso.PrivateKeyRequest) (*jose.Key, error) { return rsaKey, nil }})
			s.register(t, oidc(object{"clientSecret": nil, "tokenEndpointAuthentication": "private_key_jwt"}, nil))
			if asked != "" {
				owner := s.SignIn(t)
				info := owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "oidcConfig": object{"clientAssertionAudience": asked}}).Want(t, 200).Decode[sso.ProviderInfo](t)
				if info.OIDC.AssertionAudience == nil || *info.OIDC.AssertionAudience != asked {
					t.Errorf("the provider has the audience %v", info.OIDC.AssertionAudience)
				}
				owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "oidcConfig": object{"clientAssertionAudience": issuer}}).Want(t, 400)
			}
			// Only the issuer of the provider counts, not a copy of it.
			config := stored(t, s.provider(t, "corp").OIDCConfig)
			config["issuer"] = "https://stale.example.com"
			s.change(t, "corp", db.Patch{"oidcConfig": string(marshal(t, config))})
			if _, target := s.complete(t, object{"providerId": "corp"}); target != "/welcome" {
				t.Fatalf("ended at %s", target)
			}
			assertion, err := jose.DecodeUnverified[map[string]any](s.exchange(t).Form().Get("client_assertion"))
			if err != nil {
				t.Fatal(err)
			}
			if typ := map[bool]string{false: "JWT", true: "client-authentication+jwt"}[want == issuer]; assertion.Claims["aud"] != want || assertion.Header.Type != typ {
				t.Errorf("%q: aud %v, typ %s", asked, assertion.Claims["aud"], assertion.Header.Type)
			}
		}
	})
	t.Run("no key", func(t *testing.T) {
		t.Parallel()
		_, target := run(t, func(c *sso.Config, _ *sso.ConfiguredProvider) {
			c.ResolvePrivateKey = func(context.Context, sso.PrivateKeyRequest) (*jose.Key, error) {
				return nil, nil
			}
		})
		wantFailure(t, target, "invalid_provider", "no_private_key_available")
	})
	t.Run("key without its private part", func(t *testing.T) {
		t.Parallel()
		_, target := run(t, func(_ *sso.Config, p *sso.ConfiguredProvider) { p.PrivateKey = newKey(jose.RS256, rsaPrivate.Public()) })
		wantFailure(t, target, "invalid_provider", "token_response_error")
	})
}

func TestIDPInitiatedOIDC(t *testing.T) {
	t.Parallel()
	allowed := configured(func(p *sso.ConfiguredProvider) { p.OIDC.AllowIDPInitiated = true })
	strict := configured(func(p *sso.ConfiguredProvider) { p.ID = "strict" })
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{allowed, strict}})
	browser := s.Client()
	r := browser.Get(t, "/sso/callback/corp?code=from-the-provider").Want(t, 302)
	q := query(t, r.Location())
	if !strings.HasPrefix(r.Location(), issuer+"/authorize?") || q.Get("client_id") != "corp-client" || len(q.Get("state")) != 32 || q.Has("code") {
		t.Errorf("sent to %s", r.Location())
	}
	browser.Follow(t, r.Location())
	if signedIn(t, browser) != "ada@example.com" {
		t.Error("the flow does not end with a session")
	}
	for path, code := range map[string]string{
		"/sso/callback/corp?code=":         "state_not_found",
		"/sso/callback/corp?code=x&state=": "state_not_found",
		"/sso/callback/corp?error=x":       "state_not_found",
		"/sso/callback/strict?code=x":      "state_not_found",
		"/sso/callback/unknown?code=x":     "state_not_found",
	} {
		if got := s.Client().Get(t, path).Want(t, 302).Location(); !strings.Contains(got, code) || strings.HasPrefix(got, issuer) {
			t.Errorf("%s ends at %s", path, got)
		}
	}

	t.Run("shared", func(t *testing.T) {
		s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{allowed}, RedirectURI: "/sso/callback"})
		browser := s.Client()
		r := browser.Get(t, "/sso/callback/corp?code=x").Want(t, 302)
		if got := query(t, r.Location()).Get("redirect_uri"); got != home+"/api/auth/sso/callback" {
			t.Errorf("redirect_uri %q", got)
		}
		browser.Follow(t, r.Location())
		if signedIn(t, browser) != "ada@example.com" {
			t.Error("the flow does not end with a session")
		}
	})
	t.Run("without discovery", func(t *testing.T) {
		s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{allowed}})
		s.idp.Handle("/.well-known/openid-configuration", http.NotFoundHandler())
		if got := s.Client().Get(t, "/sso/callback/corp?code=x").Want(t, 302).Location(); !strings.Contains(got, "state_not_found") {
			t.Errorf("ended at %s", got)
		}
	})
}

func TestSignUpRules(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{DisableImplicitSignUp: true, Providers: []sso.ConfiguredProvider{configured(nil)}})
	if _, target := s.complete(t, object{"providerId": "corp"}); target != "/failed?error=signup+disabled" {
		t.Errorf("ended at %s", target)
	}
	if _, target := s.complete(t, object{"providerId": "corp", "requestSignUp": true}); target != "/welcome" {
		t.Errorf("ended at %s", target)
	}
	if _, target := s.complete(t, object{"providerId": "corp"}); target != "/dashboard" {
		t.Errorf("a known user ends at %s", target)
	}
}

// TestAccountTakeover covers when a provider may sign in to a user that exists
// with the same address.
func TestAccountTakeover(t *testing.T) {
	t.Parallel()
	everyone := func(b *betterauth.Config) { b.Account.Linking.TrustedProviders = []string{"corp"} }
	for name, c := range map[string]struct {
		config    sso.Config
		email     string
		verified  bool // the domain of the provider
		configure func(*betterauth.Config)
		linked    bool
	}{
		"an address the provider calls verified": {email: "ada@example.com"},
		"told to believe it":                     {config: sso.Config{TrustEmailVerified: true}, email: "ada@example.com", linked: true},
		"verified domain":                        {config: sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}}, email: "ada@example.com", verified: true, linked: true},
		"below a verified domain":                {config: sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}}, email: "ada@eu.example.com", verified: true, linked: true},
		"other than the verified domain":         {config: sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}}, email: "ada@example.org", verified: true},
		"the id is trusted by the core":          {email: "ada@example.com", configure: everyone},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if c.configure == nil {
				c.configure = func(*betterauth.Config) {}
			}
			s := start(t, c.config, c.configure)
			// Registration refuses an id that is trusted, but the row may be older.
			p := &sso.Provider{ProviderID: "corp"}
			if c.config.DomainVerification.Enabled {
				p.Extra = db.Values{"domainVerified": c.verified}
			}
			s.insert(t, p, &sso.OIDCConfig{ClientID: "corp-client", ClientSecret: "corp-secret"})
			s.user(t, c.email)
			s.verify(t, c.email)
			s.idp.SetUser(object{"sub": "attacker", "email": c.email, "email_verified": true})
			browser, target := s.complete(t, object{"providerId": "corp"})
			if c.linked {
				if target != "/dashboard" || signedIn(t, browser) != c.email {
					t.Errorf("ended at %s", target)
				}
				return
			}
			if target != "/failed?error=account+not+linked" || signedIn(t, browser) != "" {
				t.Errorf("ended at %s", target)
			}
		})
	}
}

func TestUpdateUserInfo(t *testing.T) {
	t.Parallel()
	for _, override := range []bool{false, true} {
		s := start(t, sso.Config{UpdateUserInfo: override})
		s.register(t, oidc(nil, nil))
		s.complete(t, object{"providerId": "corp"})
		s.idp.SetUser(object{"sub": "idp-user-1", "email": "ada@example.com", "name": "New Name"})
		s.complete(t, object{"providerId": "corp"})
		u, err := s.Users.ByEmail(t.Context(), "ada@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if (u.Name == "New Name") != override {
			t.Errorf("override %v: name %q", override, u.Name)
		}
	}
}

func TestHookErrorRedirect(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{configured(nil)}}, func(c *betterauth.Config) {
		c.DatabaseHooks.Session.BeforeCreate = func(ctx context.Context, _ *betterauth.Session) error {
			if r, ok := betterauth.RequestFrom(ctx); ok && strings.HasPrefix(r.Path, "/sso/callback") {
				return &betterauth.Error{Status: 403, Code: "HOOK_REJECTED", Message: "SSO hook rejected this user"}
			}
			return nil
		}
	})
	_, target := s.complete(t, object{"providerId": "corp", "callbackURL": "https://app.example.com/dashboard", "errorCallbackURL": "https://app.example.com/auth-error?source=sso#retry"})
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Host != "app.example.com" || u.Path != "/auth-error" || q.Get("source") != "sso" || q.Get("error") != "HOOK_REJECTED" || q.Get("error_description") != "SSO hook rejected this user" || u.Fragment != "retry" {
		t.Errorf("ended at %s", target)
	}
}

func TestProvisionUser(t *testing.T) {
	t.Parallel()
	for _, always := range []bool{false, true} {
		var seen betterauthtest.Recorder[sso.Provisioning]
		s := start(t, sso.Config{
			ProvisionOnEverySignIn: always,
			ProvisionUser:          func(ctx context.Context, p sso.Provisioning) error { return seen.Record(ctx, p) },
			Providers: []sso.ConfiguredProvider{configured(func(p *sso.ConfiguredProvider) {
				p.OIDC.Mapping = &sso.OIDCMapping{ExtraFields: map[string]string{"department": "dept", "none": "none", "id": "dept"}}
			})},
		})
		s.idp.SetUser(object{"sub": "42", "email": "ada@example.com", "name": "Ada", "dept": "math"})
		s.complete(t, object{"providerId": "corp"})
		p := seen.Last(t)
		equalJSON(t, p.UserInfo, object{"id": "42", "email": "ada@example.com", "emailVerified": false, "name": "Ada", "department": "math"})
		if p.User.Email != "ada@example.com" || p.Tokens.AccessToken == "" || p.Provider.ProviderID != "corp" {
			t.Errorf("provisioning %+v", p)
		}
		s.complete(t, object{"providerId": "corp"})
		if want := map[bool]int{false: 1, true: 2}[always]; seen.Len() != want {
			t.Errorf("%d calls, want %d", seen.Len(), want)
		}
	}
	s := start(t, sso.Config{
		ProvisionUser: func(context.Context, sso.Provisioning) error { return errors.New("directory is down") },
		Providers:     []sso.ConfiguredProvider{configured(nil)},
	})
	browser := s.Client()
	if r := browser.Follow(t, signIn(t, browser, object{"providerId": "corp"})); strings.Contains(string(r.Body)+r.Location(), "directory") {
		t.Errorf("the cause is shown: %s %s", r.Location(), r.Body)
	}
	if signedIn(t, browser) != "" {
		t.Error("signed in")
	}
}
