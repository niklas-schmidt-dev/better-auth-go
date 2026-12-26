package betterauthtest

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// IdentityProvider is a fake OAuth 2.0 and OpenID Connect server. Its user
// approves every authorization request at once. It checks what a real one checks:
// client credentials, redirect URIs, PKCE, and that a code is used once.
//
// It is an http.Handler. Put it into a [Network] with Network.Add, or serve it
// with httptest. Set the fields before the first request; the methods are safe
// for concurrent use.
type IdentityProvider struct {
	// Issuer is the iss claim, and where discovery is served.
	Issuer string
	// Endpoints may leave out all but the first two. PushedAuthorizationURL is not
	// set by default.
	Endpoints oauth.Endpoints
	// ClientID and ClientSecret are the accepted credentials. Empty ones accept
	// any client, for tests with several.
	ClientID     string
	ClientSecret string
	// Key signs ID tokens. The default is an RS256 key.
	Key *jose.Key
	// Discovery adds or replaces members of the discovery document; nil removes
	// one.
	Discovery map[string]any
	// SendIssuer adds the iss parameter of RFC 9207 to callbacks.
	SendIssuer bool

	// EditIDToken, EditTokens and EditUserInfo may change the claims of an ID
	// token, the token response and the userinfo response.
	EditIDToken  func(claims map[string]any)
	EditTokens   func(response map[string]any)
	EditUserInfo func(claims map[string]any)

	mu       sync.Mutex
	user     map[string]any
	deny     string
	handlers map[string]http.Handler
	pushed   map[string]url.Values // by request_uri
	codes    map[string]grant      // by authorization code
	access   map[string]grant      // by access token
	refresh  map[string]grant      // by refresh token
}

// grant is what an authorization request turned into.
type grant struct {
	user                         map[string]any
	clientID, redirectURI, scope string
	nonce, challenge, method     string
}

// signingKey is shared, since creating an RSA key is slow.
var signingKey = sync.OnceValue(func() *jose.Key {
	key, err := jose.GenerateRSAKey(jose.RS256, 2048)
	if err != nil {
		panic(err)
	}
	return key.WithID("test-key")
})

// NewIdentityProvider returns a provider that serves all endpoints below the
// issuer, an absolute URL. The user is [TestUser] with a verified address.
func NewIdentityProvider(issuer string) *IdentityProvider {
	issuer = strings.TrimSuffix(issuer, "/")
	return &IdentityProvider{
		Issuer: issuer,
		Endpoints: oauth.Endpoints{
			AuthorizationURL: issuer + "/authorize", TokenURL: issuer + "/token",
			UserInfoURL: issuer + "/userinfo", KeysURL: issuer + "/jwks",
		},
		user: map[string]any{
			"sub": "idp-user-1", "name": TestUser().Name, "email": TestUser().Email, "email_verified": true,
			"picture": "https://images.example.com/idp-user-1.png",
		},
	}
}

// NewGoogle returns a fake of Google for social.Google with its default
// endpoints and the client credentials "test".
func NewGoogle() *IdentityProvider {
	p := NewIdentityProvider("https://accounts.google.com")
	p.ClientID, p.ClientSecret = "test", "test"
	p.Endpoints = oauth.Endpoints{
		AuthorizationURL: "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:         "https://oauth2.googleapis.com/token",
		UserInfoURL:      "https://openidconnect.googleapis.com/v1/userinfo",
		KeysURL:          "https://www.googleapis.com/oauth2/v3/certs",
	}
	p.SetUser(map[string]any{
		"sub": "google-1234567890", "name": "Google User", "email": "google-user@example.com", "email_verified": true,
		"picture": "https://lh3.googleusercontent.com/photo.jpg",
	})
	return p
}

// NewGitHub returns a fake of GitHub for social.GitHub with its default
// endpoints and the client credentials "test". Its user has one verified address,
// the member "email".
func NewGitHub() *IdentityProvider {
	p := NewIdentityProvider("https://github.com")
	p.ClientID, p.ClientSecret = "test", "test"
	p.Endpoints = oauth.Endpoints{
		AuthorizationURL: "https://github.com/login/oauth/authorize",
		TokenURL:         "https://github.com/login/oauth/access_token",
		UserInfoURL:      "https://api.github.com/user",
	}
	p.SetUser(map[string]any{
		"id": 583231, "login": "octocat", "name": "GitHub User", "email": "github-user@example.com",
		"avatar_url": "https://avatars.githubusercontent.com/u/583231",
	})
	p.Handle("/user/emails", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g, ok := p.granted(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"message": "Bad credentials"})
			return
		}
		writeJSON(w, http.StatusOK, []any{map[string]any{"email": g.user["email"], "primary": true, "verified": true}})
	}))
	return p
}

// SetUser replaces the user that approves later authorization requests. The
// claims appear in ID tokens and the userinfo response.
func (p *IdentityProvider) SetUser(claims map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.user = maps.Clone(claims)
}

// Deny makes later authorization requests fail with an OAuth error code, such as
// "access_denied". An empty code approves them again.
func (p *IdentityProvider) Deny(code string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deny = code
}

// Handle answers a path with h instead of the built-in endpoint, to add others
// or to simulate failures. A nil handler restores the built-in one.
func (p *IdentityProvider) Handle(path string, h http.Handler) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.handlers == nil {
		p.handlers = map[string]http.Handler{}
	}
	if h == nil {
		delete(p.handlers, path)
		return
	}
	p.handlers[path] = h
}

// ServeHTTP implements http.Handler.
func (p *IdentityProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	h := p.handlers[r.URL.Path]
	p.mu.Unlock()
	if h != nil {
		h.ServeHTTP(w, r)
		return
	}
	switch r.URL.Path {
	case pathOf(p.Issuer) + "/.well-known/openid-configuration":
		writeJSON(w, http.StatusOK, p.discovery())
	case pathOf(p.Endpoints.AuthorizationURL):
		target, err := p.Authorize(r.URL.String())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusFound)
	case pathOf(p.Endpoints.TokenURL):
		p.serveToken(w, r)
	case pathOf(p.Endpoints.PushedAuthorizationURL):
		p.servePush(w, r)
	case pathOf(p.Endpoints.UserInfoURL):
		g, ok := p.granted(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
			return
		}
		claims := maps.Clone(g.user)
		if p.EditUserInfo != nil {
			p.EditUserInfo(claims)
		}
		writeJSON(w, http.StatusOK, claims)
	case pathOf(p.Endpoints.KeysURL):
		jwk, err := p.key().PublicJWK()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, jose.KeySet{Keys: []jose.JWK{jwk}})
	default:
		http.NotFound(w, r)
	}
}

func pathOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(u.Path, "/")
}

func (p *IdentityProvider) key() *jose.Key {
	if p.Key != nil {
		return p.Key
	}
	return signingKey()
}

func (p *IdentityProvider) discovery() map[string]any {
	doc := map[string]any{
		"issuer":                                p.Issuer,
		"authorization_endpoint":                p.Endpoints.AuthorizationURL,
		"token_endpoint":                        p.Endpoints.TokenURL,
		"userinfo_endpoint":                     p.Endpoints.UserInfoURL,
		"jwks_uri":                              p.Endpoints.KeysURL,
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []jose.Algorithm{p.key().Algorithm()},
		"token_endpoint_auth_methods_supported": []oauth.AuthMethod{oauth.AuthBasic, oauth.AuthPost},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"openid", "email", "profile", "offline_access"},
	}
	if p.SendIssuer {
		doc["authorization_response_iss_parameter_supported"] = true
	}
	if p.Endpoints.PushedAuthorizationURL != "" {
		doc["pushed_authorization_request_endpoint"] = p.Endpoints.PushedAuthorizationURL
	}
	for name, value := range p.Discovery {
		if value == nil {
			delete(doc, name)
			continue
		}
		doc[name] = value
	}
	return doc
}

// Authorize answers an authorization request, given by its URL, and returns the
// callback URL the browser is sent to.
func (p *IdentityProvider) Authorize(authorizationURL string) (string, error) {
	u, err := url.Parse(authorizationURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if uri := q.Get("request_uri"); uri != "" {
		p.mu.Lock()
		pushed := p.pushed[uri]
		delete(p.pushed, uri)
		p.mu.Unlock()
		if pushed == nil || pushed.Get("client_id") != q.Get("client_id") {
			return "", fmt.Errorf("unknown request_uri %q", uri)
		}
		q = pushed
	}
	callback, err := url.Parse(q.Get("redirect_uri"))
	switch {
	case err != nil || !callback.IsAbs():
		return "", fmt.Errorf("invalid redirect_uri %q", q.Get("redirect_uri"))
	case p.ClientID != "" && q.Get("client_id") != p.ClientID:
		return "", fmt.Errorf("unknown client_id %q", q.Get("client_id"))
	case q.Get("response_type") != "code":
		return "", fmt.Errorf("unsupported response_type %q", q.Get("response_type"))
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	params := callback.Query()
	if state := q.Get("state"); state != "" {
		params.Set("state", state)
	}
	if p.SendIssuer {
		params.Set("iss", p.Issuer)
	}
	if p.deny != "" {
		params.Set("error", p.deny)
	} else {
		code := rand.Text()
		if p.codes == nil {
			p.codes = map[string]grant{}
		}
		p.codes[code] = grant{
			user: maps.Clone(p.user), clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri"),
			scope: q.Get("scope"), nonce: q.Get("nonce"),
			challenge: q.Get("code_challenge"), method: q.Get("code_challenge_method"),
		}
		params.Set("code", code)
	}
	callback.RawQuery = params.Encode()
	return callback.String(), nil
}

// client returns the id of the client that has sent a form, or answers the
// request itself.
func (p *IdentityProvider) client(w http.ResponseWriter, r *http.Request) (id string, ok bool) {
	fail := func(status int, code string) { writeJSON(w, status, map[string]any{"error": code}) }
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		fail(http.StatusBadRequest, "invalid_request")
		return "", false
	}
	id, given := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if h := r.Header.Get("Authorization"); h != "" {
		var err error
		if id, given, err = oauth.DecodeBasicCredentials(h); err != nil {
			fail(http.StatusUnauthorized, "invalid_client")
			return "", false
		}
	}
	asserted := r.PostForm.Get("client_assertion") != ""
	if p.ClientID != "" && id != p.ClientID && !asserted || p.ClientSecret != "" && !secret.Equal(given, p.ClientSecret) && !asserted {
		fail(http.StatusUnauthorized, "invalid_client")
		return "", false
	}
	return id, true
}

// servePush remembers an authorization request (RFC 9126).
func (p *IdentityProvider) servePush(w http.ResponseWriter, r *http.Request) {
	id, ok := p.client(w, r)
	if !ok {
		return
	}
	request, uri := maps.Clone(r.PostForm), "urn:ietf:params:oauth:request_uri:"+rand.Text()
	request.Set("client_id", id)
	p.mu.Lock()
	if p.pushed == nil {
		p.pushed = map[string]url.Values{}
	}
	p.pushed[uri] = request
	p.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"request_uri": uri, "expires_in": 60})
}

func (p *IdentityProvider) serveToken(w http.ResponseWriter, r *http.Request) {
	id, ok := p.client(w, r)
	if !ok {
		return
	}
	fail := func(status int, code string) { writeJSON(w, status, map[string]any{"error": code}) }

	p.mu.Lock()
	var g grant
	ok = false
	switch r.PostForm.Get("grant_type") {
	case oauth.GrantAuthorizationCode:
		code := r.PostForm.Get("code")
		g, ok = p.codes[code]
		delete(p.codes, code)
		ok = ok && g.redirectURI == r.PostForm.Get("redirect_uri") && g.verify(r.PostForm.Get("code_verifier"))
	case oauth.GrantRefreshToken:
		g, ok = p.refresh[r.PostForm.Get("refresh_token")]
	case oauth.GrantClientCredentials:
		g, ok = grant{clientID: id, scope: r.PostForm.Get("scope")}, true
	default:
		p.mu.Unlock()
		fail(http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	p.mu.Unlock()
	if !ok {
		fail(http.StatusBadRequest, "invalid_grant")
		return
	}
	res, err := p.issue(g)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (g grant) verify(verifier string) bool {
	switch {
	case g.challenge == "":
		return true
	case g.method == "S256":
		return oauth.CodeChallenge(verifier) == g.challenge
	}
	return verifier == g.challenge
}

// Tokens returns a token response for the current user without a flow.
func (p *IdentityProvider) Tokens(scopes ...string) (map[string]any, error) {
	p.mu.Lock()
	g := grant{user: maps.Clone(p.user), clientID: p.ClientID, scope: strings.Join(scopes, " ")}
	p.mu.Unlock()
	return p.issue(g)
}

func (p *IdentityProvider) issue(g grant) (map[string]any, error) {
	access, refresh := "access-"+rand.Text(), "refresh-"+rand.Text()
	res := map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 3600, "scope": g.scope}
	p.mu.Lock()
	if p.access == nil {
		p.access, p.refresh = map[string]grant{}, map[string]grant{}
	}
	p.access[access] = g
	if g.user != nil {
		p.refresh[refresh] = g
		res["refresh_token"] = refresh
	}
	p.mu.Unlock()
	if g.user != nil && slices.Contains(strings.Fields(g.scope), "openid") {
		claims := maps.Clone(g.user)
		claims["aud"] = g.clientID
		if g.nonce != "" {
			claims["nonce"] = g.nonce
		}
		token, err := p.IDToken(claims)
		if err != nil {
			return nil, err
		}
		res["id_token"] = token
	}
	if p.EditTokens != nil {
		p.EditTokens(res)
	}
	return res, nil
}

// IDToken returns a signed ID token for the current user, for sign-in with a
// directly posted token. The claims are added to the standard ones and replace
// them; nil removes one.
func (p *IdentityProvider) IDToken(claims map[string]any) (string, error) {
	all := map[string]any{}
	p.mu.Lock()
	maps.Copy(all, p.user)
	p.mu.Unlock()
	now := time.Now()
	all["iss"], all["aud"] = p.Issuer, p.ClientID
	all["iat"], all["exp"] = now.Unix(), now.Add(time.Hour).Unix()
	maps.Copy(all, claims)
	if p.EditIDToken != nil {
		p.EditIDToken(all)
	}
	maps.DeleteFunc(all, func(_ string, v any) bool { return v == nil })
	return jose.Sign(p.key(), jose.Header{Type: "JWT"}, all)
}

func (p *IdentityProvider) granted(r *http.Request) (grant, bool) {
	token := oauth.ParseAuthorization(r.Header.Get("Authorization")).Token
	p.mu.Lock()
	defer p.mu.Unlock()
	g, ok := p.access[token]
	return g, ok && g.user != nil
}

// ForgedIDToken returns a token with the claims and a signature that does not
// verify, for tests that must reject it.
func ForgedIDToken(claims map[string]any) string {
	part := func(v any) string {
		b, _ := jsonx.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return part(jose.Header{Algorithm: jose.RS256, KeyID: "test-key"}) + "." + part(claims) + "." +
		base64.RawURLEncoding.EncodeToString(make([]byte, 256))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := jsonx.Marshal(v)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
