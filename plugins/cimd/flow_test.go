package cimd_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	origin  = "https://client.example.com"
	keysURL = origin + "/.well-known/jwks.json"
)

func (e *env) wantConsent(t *testing.T, id string, change map[string]string) *url.URL {
	t.Helper()
	u := location(t, e.authorize(t, id, change))
	if u.Path != "/consent" || u.Query().Get("client_id") != id {
		t.Errorf("sent to %s", u)
	}
	return u
}

// wantAnswer checks an answer in the format of RFC 6749 §5.2.
func wantAnswer(t *testing.T, r reply, status int, code, reason string) {
	t.Helper()
	got := r.Want(t, status).Decode[object](t)
	if got["error"] != code || reason != "" && got["error_description"] != reason {
		t.Errorf("answer %s, want %s (%s)", r.Body, code, reason)
	}
}

func TestFlow(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	e.web.set(clientID, document(object{"grant_types": []string{"authorization_code", "refresh_token"}}))

	config, err := e.provider.API.ServerMetadata.Call(t.Context(), betterauth.None{})
	if err != nil || config.Extra["client_id_metadata_document_supported"] != true || config.RegistrationEndpoint != "" || !slices.Contains(config.AuthMethods, "none") {
		t.Errorf("metadata %+v, %v", config, err)
	}
	e.wantConsent(t, clientID, nil)
	if c := e.stored(t, clientID); *c.ApplicationType != "native" || *c.DiscoveryID != "cimd" || !c.Public() || c.UserID != nil {
		t.Errorf("stored %+v", c)
	}

	scope := map[string]string{"scope": "openid email profile offline_access"}
	r := e.exchange(t, clientID, e.code(t, clientID, scope), nil)
	tokens := r.Want(t, 200).Decode[oauthprovider.TokenResponse](t)
	if tokens.AccessToken == "" || tokens.RefreshToken == "" || tokens.TokenType != "Bearer" || tokens.ExpiresIn <= 0 {
		t.Fatalf("tokens %s", r.Body)
	}
	info := e.app.Get(t, "/oauth2/userinfo", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tokens.AccessToken) }).Want(t, 200).Decode[object](t)
	if info["email"] != "test@test.com" || info["sub"] == "" {
		t.Errorf("user info %v", info)
	}
	next := e.post(t, "/oauth2/token", map[string]string{"grant_type": "refresh_token", "refresh_token": tokens.RefreshToken, "client_id": clientID}).Want(t, 200).Decode[oauthprovider.TokenResponse](t)
	if next.AccessToken == "" || next.AccessToken == tokens.AccessToken {
		t.Error("no new access token")
	}
	e.fetched(t, clientID, 1)
}

func TestAuthorize(t *testing.T) {
	t.Parallel()
	const https = origin + "/callback"
	redirect := func(uris ...string) object { return object{"redirect_uris": uris} }
	with := func(o object, more object) object { maps.Copy(o, more); return o }
	bound := func(c *cimd.Config) { c.OriginBound = []string{"client_uri"} }
	for name, tc := range map[string]struct {
		configure func(c *cimd.Config)
		change    object
		redirect  string
		// Exactly one of these: the answer of the server, the error the client is
		// told, or what is stored.
		code, reason string
		redirected   string
		stored       func(c *client) bool
	}{
		"no application type": {change: object{"application_type": nil}, redirect: callback, stored: func(c *client) bool { return c.ApplicationType == nil }},
		"home page elsewhere": {
			change: object{"client_uri": "https://www.example.org/about"}, redirect: callback,
			stored: func(c *client) bool { return *c.URI == "https://www.example.org/about" },
		},
		"web client on loopback": {change: object{"application_type": "web"}, redirect: callback, code: "invalid_redirect_uri", reason: "web clients require https redirect URIs on non-loopback hosts: " + callback},
		"redirect to another origin": {
			change: with(redirect("https://callback.example/callback"), object{"application_type": "web"}), redirect: "https://callback.example/callback",
			stored: func(c *client) bool {
				return slices.Equal(c.RedirectURIs, []string{"https://callback.example/callback"})
			},
		},
		"redirect that is not listed": {change: redirect("https://callback.example/callback"), redirect: "https://callback.example/other", redirected: "invalid_redirect"},
		"keys on the own origin": {
			change: with(redirect(https), object{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": keysURL}), redirect: https,
			stored: func(c *client) bool { return *c.AuthMethod == "private_key_jwt" && *c.KeysURI == keysURL },
		},
		"logout elsewhere": {
			change: object{"post_logout_redirect_uris": []string{"https://www.example.org/logout"}}, redirect: callback, code: "invalid_client",
			reason: `post_logout_redirect_uris value "https://www.example.org/logout" must have the same origin as client_id (https://client.example.com)`,
		},
		"bound home page": {
			configure: bound, change: object{"client_uri": "https://www.example.org/about"}, redirect: callback, code: "invalid_client",
			reason: `client_uri value "https://www.example.org/about" must have the same origin as client_id (https://client.example.com)`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, tc.configure)
			e.web.set(clientID, document(tc.change))
			r := e.authorize(t, clientID, map[string]string{"redirect_uri": tc.redirect})
			c := e.stored(t, clientID)
			switch {
			case tc.code != "":
				if wantAnswer(t, r, 400, tc.code, tc.reason); c != nil {
					t.Error("the client was stored")
				}
			case tc.redirected != "":
				u := location(t, r)
				if u.Query().Get("error") != tc.redirected || u.Path == "/consent" || u.Query().Has("code") || c == nil {
					t.Errorf("sent to %s, stored %+v", u, c)
				}
			default:
				if u := location(t, r); u.Path != "/consent" || c == nil || !tc.stored(c) {
					t.Errorf("sent to %s, stored %+v", u, c)
				}
			}
		})
	}
	t.Run("managed client", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil)
		if err := e.DB().Insert(t.Context(), &client{ClientID: clientID, Name: ptr("Managed"), RedirectURIs: []string{callback}, AuthMethod: ptr("none"), GrantTypes: oauthprovider.Strings{"authorization_code"}, ResponseTypes: oauthprovider.Strings{"code"}}); err != nil {
			t.Fatal(err)
		}
		e.web.set(clientID, named("Taken over"))
		e.wantConsent(t, clientID, nil)
		if c := e.stored(t, clientID); *c.Name != "Managed" || c.DiscoveryID != nil {
			t.Errorf("stored %+v", c)
		}
		e.fetched(t, clientID, 0)
	})
}

// signer is the key of a client.
type signer struct{ key *jose.Key }

func newSigner(t *testing.T, id string) signer {
	t.Helper()
	k, err := jose.GenerateKey(jose.ES256)
	if err != nil {
		t.Fatal(err)
	}
	return signer{k.WithID(id)}
}

// set is a JWK set with public keys.
func set(t *testing.T, signers ...signer) object {
	t.Helper()
	var keys []any
	for _, s := range signers {
		jwk, err := s.key.PublicJWK()
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(jwk)
		if err != nil {
			t.Fatal(err)
		}
		var key object
		if err := json.Unmarshal(b, &key); err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	return keySet(keys...)
}

func (s signer) authenticate(t *testing.T, e *env, id string) map[string]string {
	t.Helper()
	now := time.Now().Unix()
	token, err := jose.Sign(s.key, jose.Header{}, object{"iss": id, "sub": id, "aud": e.BaseURL, "iat": now, "exp": now + 60, "jti": secret.RandomString(16)})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"client_assertion": token, "client_assertion_type": oauth.ClientAssertionType}
}

func withKeysAt(uri string) object {
	return object{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": uri}
}

func TestKeys(t *testing.T) {
	t.Parallel()
	key := newSigner(t, "key")
	for name, tc := range map[string]struct {
		id, at  string
		headers []string
		server  func(c *betterauth.Config)
	}{
		"same origin":                {id: clientID, at: keysURL},
		"client id in capitals":      {id: "HTTPS://client.example.com/client.json", at: keysURL},
		"document that is not kept":  {id: clientID, at: keysURL, headers: []string{"Cache-Control", "private, max-age=0, must-revalidate"}},
		"origin the server trusts":   {id: clientID, at: "https://kms.example.com/keys", server: func(c *betterauth.Config) { c.TrustedOrigins = []string{"https://kms.example.com"} }},
		"trusted origin, not cached": {id: clientID, at: "https://kms.example.com/keys", headers: []string{"Cache-Control", "no-store"}, server: func(c *betterauth.Config) { c.TrustedOrigins = []string{"https://kms.example.com"} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, nil, options{server: tc.server})
			doc := withKeysAt(tc.at)
			doc["client_id"] = tc.id
			e.web.set(clientID, document(doc, tc.headers...))
			e.web.set(tc.at, jsonPage(set(t, key)))
			r := e.exchange(t, tc.id, e.code(t, tc.id, nil), key.authenticate(t, e, tc.id)).Want(t, 200)
			if tokens := r.Decode[oauthprovider.TokenResponse](t); tokens.AccessToken == "" {
				t.Errorf("answer %s", r.Body)
			}
			e.fetched(t, tc.at, 1)
			if n := e.web.count(clientID); (n > 1) != (tc.headers != nil) {
				t.Errorf("%d requests for the document", n)
			}
		})
	}
	padded := set(t, key)
	padded["padding"] = strings.Repeat("x", 70<<10)
	for name, p := range map[string]page{
		"redirect":   status(302, "Location", "https://client.example.com/other"),
		"wrong type": respond(200, `{"keys":[]}`, "Content-Type", "text/plain"),
		"too large":  jsonPage(padded),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, nil)
			e.web.set(clientID, document(withKeysAt(keysURL)))
			e.web.set(keysURL, p)
			wantAnswer(t, e.exchange(t, clientID, e.code(t, clientID, nil), key.authenticate(t, e, clientID)), 400, "invalid_client", "")
			e.fetched(t, keysURL, 1)
		})
	}
}

func TestAllowKeysURI(t *testing.T) {
	t.Parallel()
	const elsewhere = "https://keys.example/jwks.json"
	const refused = "jwks_uri must belong to a trusted origin or the Client ID Metadata Document origin"
	key := newSigner(t, "key")
	type allow = func(ctx context.Context, clientID, keysURI string) (bool, error)
	open := func(t *testing.T, at string, f allow) (e *env, calls *[][3]string) {
		calls = &[][3]string{}
		e = start(t, func(c *cimd.Config) {
			if f == nil {
				return
			}
			c.AllowKeysURI = func(ctx context.Context, k oauthprovider.ClientKeysURI) (bool, error) {
				path := ""
				if r, ok := betterauth.RequestFrom(ctx); ok {
					path = r.Path
				}
				*calls = append(*calls, [3]string{k.ClientID, k.URI, path})
				return f(ctx, k.ClientID, k.URI)
			}
		}, options{server: func(c *betterauth.Config) { c.TrustedOrigins = []string{"https://trusted-keys.example"} }})
		e.web.set(clientID, document(withKeysAt(at)))
		e.web.set(at, jsonPage(set(t, key)))
		return e, calls
	}
	yes := func(context.Context, string, string) (bool, error) { return true, nil }
	for name, f := range map[string]allow{
		"not set": nil,
		"no":      func(context.Context, string, string) (bool, error) { return false, nil },
		"error":   func(context.Context, string, string) (bool, error) { return true, errors.New("policy unavailable") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, calls := open(t, elsewhere, f)
			wantAnswer(t, e.authorize(t, clientID, nil), 400, "invalid_client_metadata", refused)
			if e.stored(t, clientID) != nil {
				t.Error("the client was stored")
			}
			if want := [3]string{clientID, elsewhere, "/oauth2/authorize"}; f != nil && (len(*calls) != 1 || (*calls)[0] != want) {
				t.Errorf("calls %q", *calls)
			}
		})
	}
	t.Run("yes", func(t *testing.T) {
		t.Parallel()
		e, calls := open(t, elsewhere, yes)
		e.exchange(t, clientID, e.code(t, clientID, nil), key.authenticate(t, e, clientID)).Want(t, 200)
		if c := e.stored(t, clientID); *c.KeysURI != elsewhere {
			t.Errorf("stored %+v", c)
		}
		if last := (*calls)[len(*calls)-1]; last != [3]string{clientID, elsewhere, "/oauth2/token"} {
			t.Errorf("last call %q", last)
		}
		e.fetched(t, elsewhere, 1)
	})
	t.Run("not any more", func(t *testing.T) {
		t.Parallel()
		e, _ := open(t, elsewhere, func(ctx context.Context, _, _ string) (bool, error) {
			r, _ := betterauth.RequestFrom(ctx)
			return r.Path != "/oauth2/token", nil
		})
		wantAnswer(t, e.exchange(t, clientID, e.code(t, clientID, nil), key.authenticate(t, e, clientID)), 400, "invalid_client", "client jwks_uri is not trusted")
		e.fetched(t, elsewhere, 0)
	})
	t.Run("not needed", func(t *testing.T) {
		t.Parallel()
		for _, at := range []string{origin + "/same/jwks.json", "https://trusted-keys.example/jwks.json"} {
			e, calls := open(t, at, func(context.Context, string, string) (bool, error) { return false, nil })
			e.wantConsent(t, clientID, nil)
			if len(*calls) != 0 {
				t.Errorf("%s: calls %q", at, *calls)
			}
		}
	})
	t.Run("private address", func(t *testing.T) {
		t.Parallel()
		e, calls := open(t, "https://169.254.169.254/jwks.json", yes)
		wantAnswer(t, e.authorize(t, clientID, nil), 400, "invalid_client_metadata", "jwks_uri must not point to a private or reserved address")
		if len(*calls) != 0 || e.stored(t, clientID) != nil {
			t.Errorf("calls %q", *calls)
		}
	})
}

// TestKeysDuringOutage is about keys that are older than the 10 minutes the
// provider allows by itself.
func TestKeysDuringOutage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		stale time.Duration
		page  page
		works bool
	}{
		"timeout":                {time.Hour, hanging(true), true},
		"gone":                   {time.Hour, status(404), false},
		"timeout, by default":    {0, hanging(true), false},
		"refused by a transport": {time.Hour, failing(errNetwork), false},
	} {
		inTime(t, name, func(t *testing.T) {
			key := newSigner(t, "key")
			e := start(t, func(c *cimd.Config) { c.StaleIfError = tc.stale })
			e.web.set(clientID, document(withKeysAt(keysURL)))
			e.web.set(keysURL, jsonPage(set(t, key)))
			exchange := func() reply {
				return e.exchange(t, clientID, e.code(t, clientID, nil), key.authenticate(t, e, clientID))
			}
			exchange().Want(t, 200)
			time.Sleep(11 * minute)
			e.web.set(keysURL, tc.page)
			if r := exchange(); tc.works {
				r.Want(t, 200)
			} else {
				wantAnswer(t, r, 400, "invalid_client", "failed to fetch client JWKS")
			}
		})
	}
}

func TestEvents(t *testing.T) {
	t.Parallel()
	var created, refreshed []cimd.Event
	e := start(t, func(c *cimd.Config) {
		always(c)
		c.OnCreated = func(ctx context.Context, e cimd.Event) error {
			if _, ok := betterauth.RequestFrom(ctx); ok {
				created = append(created, e)
			}
			return errors.New("sink one unavailable")
		}
		c.OnRefreshed = func(ctx context.Context, e cimd.Event) error {
			if _, ok := betterauth.RequestFrom(ctx); ok {
				refreshed = append(refreshed, e)
			}
			return errors.New("sink two unavailable")
		}
	})
	e.web.set(clientID, named("First"))
	e.wantConsent(t, clientID, nil)
	if len(created) != 1 || len(refreshed) != 0 || *created[0].Client.Name != "First" || created[0].Previous != nil || created[0].Document.ClientID != clientID {
		t.Fatalf("created %+v, refreshed %+v", created, refreshed)
	}
	e.web.set(clientID, named("Second"))
	e.wantConsent(t, clientID, nil)
	if len(created) != 1 || len(refreshed) != 1 || *refreshed[0].Client.Name != "Second" || *refreshed[0].Previous.Name != "First" || *refreshed[0].Document.Name != "Second" {
		t.Fatalf("created %+v, refreshed %+v", created, refreshed)
	}
	e.logs.want(t, "sink one unavailable")
	e.logs.want(t, "sink two unavailable")
}

// TestOperatorSettings changes a discovered client. Its document must neither set
// nor reset that.
func TestOperatorSettings(t *testing.T) {
	t.Parallel()
	settings := db.Patch{"disabled": true, "skipConsent": true, "enableEndSession": true}
	check := func(t *testing.T, c *client) {
		t.Helper()
		if !*c.Disabled || !*c.SkipConsent || !*c.EnableEndSession || !slices.Equal(c.MachineScopes, []string{"service:read"}) {
			t.Errorf("client is %+v", c)
		}
	}
	provider := options{provider: func(c *oauthprovider.Config) {
		c.Scopes = append(oauthprovider.DefaultScopes(), "service:read")
		c.AuthorizeClient = func(context.Context, oauthprovider.ClientAction) (bool, error) { return true, nil }
	}}
	t.Run("before", func(t *testing.T) {
		t.Parallel()
		var previous *client
		e := start(t, func(c *cimd.Config) {
			always(c)
			c.OnRefreshed = func(_ context.Context, e cimd.Event) error { previous = e.Previous; return nil }
		}, provider)
		e.web.set(clientID, document(object{
			"clientCredentialsScopes": []string{"admin"}, "client_credentials_scopes": []string{"admin"}, "name": "Ignored",
			"grant_types": []string{"authorization_code", "client_credentials"}, "token_endpoint_auth_method": "private_key_jwt", "jwks": set(t, newSigner(t, "key")),
		}))
		e.wantConsent(t, clientID, nil)
		if c := e.stored(t, clientID); c.MachineScopes == nil || len(c.MachineScopes) != 0 || *c.Name != "Client" {
			t.Errorf("stored %+v", c)
		}
		in := oauthprovider.AdminUpdateClientInput{ClientID: clientID}
		in.Update.MachineScopes = []string{"service:read"}
		info, err := e.provider.API.AdminUpdateClient.Call(t.Context(), in, betterauth.WithHeader(e.user.Header()))
		if err != nil || !slices.Equal(info.MachineScopes, []string{"service:read"}) {
			t.Fatalf("client is %+v, %v", info, err)
		}
		e.patch(t, clientID, settings)
		n := e.web.count(clientID)
		e.authorize(t, clientID, nil)
		if e.web.count(clientID) == n {
			t.Error("not refreshed")
		}
		check(t, e.stored(t, clientID))
		check(t, previous)
	})
	t.Run("during the refresh", func(t *testing.T) {
		t.Parallel()
		e := start(t, always, provider)
		e.web.set(clientID, named("Client"))
		e.wantConsent(t, clientID, nil)
		e.web.set(clientID, func(req *http.Request) (*http.Response, error) {
			change := maps.Clone(settings)
			change["clientCredentialsScopes"] = []string{"service:read"}
			e.patch(t, clientID, change)
			return named("Client")(req)
		})
		e.authorize(t, clientID, nil)
		check(t, e.stored(t, clientID))
	})
}

// TestDocumentChanges compares what is stored with what the document says now.
func TestDocumentChanges(t *testing.T) {
	t.Parallel()
	provider := options{provider: func(c *oauthprovider.Config) {
		c.Scopes = []string{"openid", "profile", "email", "service:read"}
		c.PairwiseSecret = "metadata-refresh-pairwise-secret-0123456789"
	}}
	const signedOut = origin + "/signed-out"
	key := newSigner(t, "key")
	full := object{
		"client_name": "Full Client", "client_uri": origin + "/about", "logo_uri": origin + "/logo.png", "tos_uri": origin + "/tos", "policy_uri": origin + "/policy",
		"contacts": []string{"owner@client.example.com"}, "software_id": "full-client", "software_version": "1.0.0", "software_statement": "header.payload.signature",
		"redirect_uris": []string{origin + "/callback"}, "post_logout_redirect_uris": []string{signedOut}, "token_endpoint_auth_method": "private_key_jwt",
		"jwks": set(t, key), "dpop_bound_access_tokens": true, "require_pushed_authorization_requests": false, "subject_type": "pairwise", "application_type": nil, "grant_types": nil, "response_types": nil,
	}
	inTime(t, "the same", func(t *testing.T) {
		e := start(t, always, provider)
		e.web.set(clientID, document(full))
		e.want(t, clientID)
		before := e.stored(t, clientID)
		if *before.Name != "Full Client" || *before.URI != origin+"/about" || *before.Icon != origin+"/logo.png" || *before.Terms != origin+"/tos" || *before.Policy != origin+"/policy" ||
			!slices.Equal(before.Contacts, []string{"owner@client.example.com"}) || *before.SoftwareID != "full-client" || *before.SoftwareVersion != "1.0.0" ||
			*before.SoftwareStatement != "header.payload.signature" || !slices.Equal(before.PostLogoutRedirectURIs, []string{signedOut}) || before.Keys == nil || !*before.DPoPBound || *before.SubjectType != "pairwise" {
			t.Errorf("stored %+v", before)
		}
		time.Sleep(10 * time.Second)
		e.want(t, clientID)
		e.fetched(t, clientID, 2)
		after := e.stored(t, clientID)
		if d := after.UpdatedAt.Sub(*before.UpdatedAt); d != 10*time.Second {
			t.Errorf("updated after %s", d)
		}
		after.UpdatedAt = before.UpdatedAt
		if a, b := encoded(t, before), encoded(t, after); a != b {
			t.Errorf("before %s\nafter %s", a, b)
		}
	})
	t.Run("nothing but the necessary", func(t *testing.T) {
		t.Parallel()
		e := start(t, always, provider)
		e.web.set(clientID, document(full))
		e.want(t, clientID)
		e.web.set(clientID, document(object{"client_name": nil, "redirect_uris": []string{origin + "/callback"}, "application_type": nil, "grant_types": nil, "response_types": nil}))
		e.want(t, clientID)
		c := e.stored(t, clientID)
		for name, v := range map[string]*string{
			"name": c.Name, "uri": c.URI, "icon": c.Icon, "tos": c.Terms, "policy": c.Policy, "softwareId": c.SoftwareID, "softwareVersion": c.SoftwareVersion,
			"softwareStatement": c.SoftwareStatement, "jwks": c.Keys, "jwksUri": c.KeysURI,
		} {
			if v != nil {
				t.Errorf("%s is still %q", name, *v)
			}
		}
		if c.DPoPBound != nil || c.Contacts == nil || len(c.Contacts) != 0 || c.PostLogoutRedirectURIs == nil || len(c.PostLogoutRedirectURIs) != 0 {
			t.Errorf("stored %+v", c)
		}
		// The identifiers of the users depend on it.
		if *c.SubjectType != "pairwise" {
			t.Errorf("the subject type is %s", *c.SubjectType)
		}
	})
	t.Run("grant types", func(t *testing.T) {
		t.Parallel()
		e := start(t, always, provider)
		const code, refresh = "authorization_code", "refresh_token"
		for _, tc := range []struct {
			given any
			want  []string
		}{{[]string{code, refresh}, []string{code, refresh}}, {nil, []string{code}}, {[]string{code, refresh}, []string{code, refresh}}} {
			e.web.set(clientID, document(object{"grant_types": tc.given, "scope": "openid"}))
			e.want(t, clientID)
			if c := e.stored(t, clientID); !slices.Equal(c.GrantTypes, tc.want) || len(c.Scopes) != 4 {
				t.Errorf("stored %v with the scopes %v, want %v", c.GrantTypes, c.Scopes, tc.want)
			}
		}
	})
	t.Run("logout", func(t *testing.T) {
		t.Parallel()
		e := start(t, always, provider)
		logout := func() string {
			b := e.Client()
			b.Open(t, "/oauth2/end-session?"+url.Values{"client_id": {clientID}, "post_logout_redirect_uri": {signedOut}}.Encode()).Want(t, 200)
			return b.Post(t, "/oauth2/end-session/confirm", url.Values{"action": {"confirm"}}, func(r *http.Request) {
				r.Header.Set("Accept", "text/html")
				r.Header.Set("Sec-Fetch-Mode", "navigate")
			}).Location()
		}
		e.web.set(clientID, document(object{"post_logout_redirect_uris": []string{signedOut}}))
		e.want(t, clientID)
		e.patch(t, clientID, db.Patch{"enableEndSession": true})
		if to := logout(); to != signedOut {
			t.Errorf("sent to %q", to)
		}
		e.web.set(clientID, document(nil))
		if to := logout(); to != "" {
			t.Errorf("sent to %q", to)
		}
		if c := e.stored(t, clientID); c.PostLogoutRedirectURIs == nil || len(c.PostLogoutRedirectURIs) != 0 {
			t.Errorf("stored %+v", c)
		}
	})
	t.Run("keys", func(t *testing.T) {
		t.Parallel()
		e := start(t, always, provider)
		removed, current := newSigner(t, "removed"), newSigner(t, "current")
		machine := func(change object) page {
			maps.Copy(change, object{"token_endpoint_auth_method": "private_key_jwt", "grant_types": []string{"authorization_code", "client_credentials"}})
			return document(change)
		}
		token := func(s signer) reply {
			form := s.authenticate(t, e, clientID)
			form["grant_type"], form["client_id"] = "client_credentials", clientID
			return e.post(t, "/oauth2/token", form)
		}
		e.web.set(clientID, machine(object{"jwks": set(t, removed)}))
		e.web.set(keysURL, jsonPage(set(t, current)))
		e.want(t, clientID)
		e.patch(t, clientID, db.Patch{"clientCredentialsScopes": []string{"service:read"}})
		token(removed).Want(t, 200)
		e.web.set(clientID, machine(object{"jwks_uri": keysURL}))
		wantAnswer(t, token(removed), 401, "invalid_client", "")
		token(current).Want(t, 200)
		if c := e.stored(t, clientID); c.Keys != nil || *c.KeysURI != keysURL {
			t.Errorf("stored %+v", c)
		}
	})
}

func encoded(t *testing.T, c *client) string {
	t.Helper()
	b, err := json.Marshal(c, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestDatabases clears lists on every database. Each stores them in its own way.
func TestDatabases(t *testing.T) {
	t.Parallel()
	const refreshedID, freshID = "https://refreshed.example.com/client.json", "https://fresh.example.com/client.json"
	for _, database := range []string{"sqlite", "memory", "postgres", "mysql", "mssql", "mongodb"} {
		t.Run(database, func(t *testing.T) {
			t.Parallel()
			e := start(t, always, options{database: database})
			public := func(id string) object {
				r := e.user.Get(t, "/oauth2/public-client?client_id="+url.QueryEscape(id)).Want(t, 200).Decode[object](t)
				r["client_id"] = ""
				return r
			}
			t.Run("lists", func(t *testing.T) {
				e.web.set(refreshedID, document(object{"contacts": []string{"owner@example.com"}, "post_logout_redirect_uris": []string{"https://refreshed.example.com/bye"}}))
				if c := public(refreshedID); len(c["contacts"].([]any)) != 1 {
					t.Errorf("client is %v", c)
				}
				e.web.set(refreshedID, document(nil))
				e.web.set(freshID, document(nil))
				refreshed, fresh := public(refreshedID), public(freshID)
				// A list that was cleared is empty, one that was never there is absent.
				if contacts, _ := refreshed["contacts"].([]any); len(contacts) != 0 {
					t.Errorf("contacts are %v", contacts)
				}
				delete(refreshed, "contacts")
				if !reflect.DeepEqual(refreshed, fresh) {
					t.Errorf("refreshed %v\nnew %v", refreshed, fresh)
				}
				if c := e.stored(t, refreshedID); len(c.Contacts) != 0 || len(c.PostLogoutRedirectURIs) != 0 {
					t.Errorf("stored %+v", c)
				}
			})
			t.Run("ids that differ in case", func(t *testing.T) {
				const lower, upper = "https://hosting.example.com/alice/client.json", "https://hosting.example.com/ALICE/client.json"
				e.web.set(lower, named("Alice"))
				e.web.set(upper, named("Mallory"))
				e.want(t, lower)
				// A database that ignores case has no place for the second client, also
				// if both come at the same time.
				c, err := e.find(t.Context(), upper)
				if err != nil || c != nil && (c.ClientID != upper || *c.Name != "Mallory") {
					t.Errorf("client is %+v, %v", c, err)
				}
				if c == nil {
					doc := &oauthprovider.ClientDocument{ClientID: upper}
					doc.Name, doc.RedirectURIs = ptr("Mallory"), []string{callback}
					_, _, err := e.provider.RegisterDiscovered(t.Context(), oauthprovider.DiscoveredClient{Discovery: &oauthprovider.ClientDiscovery{ID: "cimd"}, Document: doc})
					wantRefused(t, err, 400, "invalid_client", "client_id differs from that of another client only in case")
				}
				if c := e.stored(t, lower); c.ClientID != lower || *c.Name != "Alice" {
					t.Errorf("stored %+v", c)
				}
				e.wantName(t, lower, "Alice")
			})
			t.Run("response types", func(t *testing.T) {
				keys := set(t, newSigner(t, "key"))
				e.web.set(clientID, document(object{"token_endpoint_auth_method": "private_key_jwt", "jwks": keys, "grant_types": []string{"authorization_code", "client_credentials"}, "response_types": nil}))
				public(clientID)
				if c := e.stored(t, clientID); !slices.Equal(c.ResponseTypes, []string{"code"}) {
					t.Errorf("stored %+v", c)
				}
				e.web.set(clientID, document(object{"token_endpoint_auth_method": "private_key_jwt", "jwks": keys, "grant_types": []string{"client_credentials"}, "response_types": nil, "redirect_uris": nil}))
				if u := location(t, e.authorize(t, clientID, nil)); u.Query().Get("error") != "unauthorized_client" {
					t.Errorf("sent to %s", u)
				}
				if c := e.stored(t, clientID); !slices.Equal(c.GrantTypes, []string{"client_credentials"}) || len(c.ResponseTypes) != 0 {
					t.Errorf("stored %+v", c)
				}
			})
		})
	}
}

// TestExtensionMembers has an extension of the provider that defines a member of
// documents. An administrator can add others to the stored client.
func TestExtensionMembers(t *testing.T) {
	t.Parallel()
	refuse := func(description string) error {
		return oauthprovider.Error(400, "invalid_client_metadata", description)
	}
	provider := options{provider: func(c *oauthprovider.Config) {
		c.Extensions = []*oauthprovider.Extension{{ClientMetadata: &oauthprovider.ClientMetadataExtension{
			Fields: []string{"example_mode"},
			Check: func(_ context.Context, in oauthprovider.ClientMetadataInput) error {
				mode, given := in.Metadata["example_mode"]
				if given && mode != "ok" && mode != "alt" {
					return refuse("example_mode must be ok or alt")
				}
				if allowed, _ := in.Metadata["allowed_modes"].([]any); given && allowed != nil && !slices.Contains(allowed, mode) {
					return refuse("example_mode is not allowed")
				}
				return nil
			},
		}}}
	}}
	begin := func(t *testing.T, stored object) *env {
		t.Helper()
		e := start(t, always, provider)
		e.web.set(clientID, document(object{"example_mode": "ok", "unknown_member": "ignored"}))
		if c := e.want(t, clientID); len(c.Metadata) != 1 || c.Metadata["example_mode"] != "ok" {
			t.Errorf("stored %v", c.Metadata)
		}
		if stored != nil {
			e.patch(t, clientID, db.Patch{"metadata": stored})
		}
		return e
	}
	// during answers with a document while an administrator changes the client.
	during := func(t *testing.T, e *env, change db.Patch, p page) {
		e.web.set(clientID, func(req *http.Request) (*http.Response, error) {
			e.patch(t, clientID, change)
			return p(req)
		})
	}
	wantStored := func(t *testing.T, e *env, want object) {
		t.Helper()
		if got := e.stored(t, clientID).Metadata; !reflect.DeepEqual(object(got), want) {
			t.Errorf("stored %v, want %v", got, want)
		}
	}
	t.Run("replaced", func(t *testing.T) {
		t.Parallel()
		e := begin(t, object{"example_mode": "ok", "note": "admin"})
		e.web.set(clientID, document(nil))
		e.want(t, clientID)
		wantStored(t, e, object{"note": "admin"})
	})
	t.Run("changed during the request", func(t *testing.T) {
		t.Parallel()
		e := begin(t, nil)
		during(t, e, db.Patch{"metadata": object{"example_mode": "ok", "note": "during"}}, document(nil))
		e.want(t, clientID)
		wantStored(t, e, object{"note": "during"})
	})
	t.Run("allowed during the request", func(t *testing.T) {
		t.Parallel()
		e := begin(t, object{"example_mode": "ok", "allowed_modes": []any{"ok"}})
		during(t, e, db.Patch{"metadata": object{"example_mode": "ok", "allowed_modes": []any{"ok", "alt"}}}, document(object{"example_mode": "alt"}))
		e.want(t, clientID)
		wantStored(t, e, object{"example_mode": "alt", "allowed_modes": []any{"ok", "alt"}})
	})
	t.Run("forbidden during the request", func(t *testing.T) {
		t.Parallel()
		e := begin(t, nil)
		during(t, e, db.Patch{"metadata": object{"example_mode": "ok", "allowed_modes": []any{"ok"}}}, document(object{"example_mode": "alt"}))
		_, err := e.find(t.Context(), clientID)
		wantRefused(t, err, 400, "invalid_client_metadata", "example_mode is not allowed")
		wantStored(t, e, object{"example_mode": "ok", "allowed_modes": []any{"ok"}})
	})
	t.Run("wrong value", func(t *testing.T) {
		t.Parallel()
		e := start(t, always, provider)
		e.web.set(clientID, document(object{"example_mode": "bad"}))
		wantAnswer(t, e.authorize(t, clientID, nil), 400, "invalid_client_metadata", "example_mode must be ok or alt")
		if e.stored(t, clientID) != nil {
			t.Error("stored")
		}
	})
}

// TestLogoutPermission is about clients that may end the sessions of users.
func TestLogoutPermission(t *testing.T) {
	t.Parallel()
	allowed, asked := true, []oauthprovider.NewClient(nil)
	e := start(t, func(c *cimd.Config) {
		always(c)
		c.OriginBound = []string{} // so that the rule of the provider is what counts
	}, options{provider: func(c *oauthprovider.Config) {
		c.Registration.AllowEndSession = func(_ context.Context, c oauthprovider.NewClient) (bool, error) {
			asked = append(asked, c)
			return allowed, nil
		}
	}})
	logout := func(id, uri string, change object) page {
		doc := object{"post_logout_redirect_uris": []string{uri}}
		maps.Copy(doc, change)
		p := document(doc)
		e.web.set(id, p)
		return p
	}
	may := func(id string) bool { c := e.stored(t, id); return c.EnableEndSession != nil && *c.EnableEndSession }
	const own, foreign, refused = "https://client.example.com/bye", "https://attacker.example/landing", "invalid_client_metadata"

	logout(clientID, own, nil)
	e.want(t, clientID)
	if !may(clientID) || len(asked) != 1 || asked[0].Source != oauthprovider.SourceDocument || asked[0].Document.ClientID != clientID {
		t.Errorf("may end sessions: %v, asked about %+v", may(clientID), asked)
	}
	logout(clientID, foreign, nil)
	if _, err := e.find(t.Context(), clientID); oauthprovider.ErrorCode(err) != refused {
		t.Errorf("error %v", err)
	}
	if c := e.stored(t, clientID); !slices.Equal(c.PostLogoutRedirectURIs, []string{own}) {
		t.Errorf("stored %v", c.PostLogoutRedirectURIs)
	}

	// A new version of the document does not get what the first one did not.
	const second = "https://client.example.com/second.json"
	allowed = false
	logout(second, own, object{"application_type": nil, "redirect_uris": []string{"http://localhost:5199/callback"}})
	e.want(t, second)
	allowed, asked = true, nil
	logout(second, own, object{"client_name": "Refreshed", "application_type": nil, "redirect_uris": []string{"http://localhost:5199/callback"}})
	e.wantName(t, second, "Refreshed")
	if may(second) || len(asked) != 0 {
		t.Errorf("may end sessions: %v, asked about %+v", may(second), asked)
	}
	// An administrator may, and that changes nothing else.
	grant := func(id string, allow bool) error {
		in := oauthprovider.AdminUpdateClientInput{ClientID: id}
		in.Update.EnableEndSession = &allow
		_, err := e.provider.API.AdminUpdateClient.Call(t.Context(), in, betterauth.WithHeader(e.user.Header()))
		return err
	}
	before := e.stored(t, second)
	for _, allow := range []bool{true, false} {
		if err := grant(second, allow); err != nil || may(second) != allow {
			t.Errorf("%v: may end sessions: %v, %v", allow, may(second), err)
		}
		after := e.stored(t, second)
		after.UpdatedAt, after.EnableEndSession = before.UpdatedAt, before.EnableEndSession
		if a, b := encoded(t, before), encoded(t, after); a != b {
			t.Errorf("before %s\nafter %s", a, b)
		}
	}
	// Not with URIs elsewhere, also if both happens at the same time.
	const third = "https://client.example.com/third.json"
	allowed = false
	elsewhere := logout(third, foreign, nil)
	e.want(t, third)
	if err := grant(third, true); oauthprovider.ErrorCode(err) != refused || may(third) {
		t.Errorf("error %v", err)
	}
	logout(third, own, nil)
	e.want(t, third)
	e.web.set(third, func(req *http.Request) (*http.Response, error) {
		e.patch(t, third, db.Patch{"enableEndSession": true})
		return elsewhere(req)
	})
	if _, err := e.find(t.Context(), third); oauthprovider.ErrorCode(err) != refused {
		t.Errorf("error %v", err)
	}
	if c := e.stored(t, third); !may(third) || !slices.Equal(c.PostLogoutRedirectURIs, []string{own}) {
		t.Errorf("stored %+v", c)
	}
}

// TestSector keeps what the pairwise subjects of a client are derived from.
func TestSector(t *testing.T) {
	t.Parallel()
	e := start(t, always)
	e.web.set(clientID, document(nil))
	sector := func() string {
		t.Helper()
		if c := e.want(t, clientID); c.Sector != nil {
			return *c.Sector
		}
		return ""
	}
	for range 2 {
		if got := sector(); got != "client/"+clientID {
			t.Errorf("sector %q", got)
		}
	}
	// A client of an older version has none.
	e.patch(t, clientID, db.Patch{"sectorIdentifier": nil})
	if got := sector(); got != "" || e.stored(t, clientID).Sector != nil {
		t.Errorf("sector %q", got)
	}
}
