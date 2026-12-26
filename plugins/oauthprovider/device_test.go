package oauthprovider_test

import (
	"context"
	"encoding/json/v2"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/deviceauthorization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/openapi"
)

const deviceGrant = deviceauthorization.GrantType

// tv is a server with devices.
type tv struct {
	*env
	d        *oauthprovider.DeviceAuthorization
	requests betterauthtest.Recorder[[2]string]
}

func devices(tb testing.TB, configure func(c *config), change func(c *deviceauthorization.Config), opts ...options) *tv {
	tb.Helper()
	x := &tv{}
	c := deviceauthorization.Config{
		ExpiresIn: 5 * time.Minute, Interval: 2 * time.Second,
		OnRequest: func(ctx context.Context, req deviceauthorization.CodeRequest) error {
			return x.requests.Record(ctx, [2]string{req.ClientID, req.Scope})
		},
	}
	if change != nil {
		change(&c)
	}
	x.d = oauthprovider.NewDeviceAuthorization(c)
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	o.plugins = append(o.plugins, x.d)
	x.env = start(tb, func(c *config) {
		boundResource(c)
		if configure != nil {
			configure(c)
		}
	}, o)
	return x
}

func forDevices(in *clientInput) {
	in.GrantTypes, in.RedirectURIs, in.Scope, in.ApplicationType = []string{deviceGrant}, nil, ptr("openid profile email"), ptr(oauthprovider.ApplicationNative)
}

type codes = deviceauthorization.CodeResult

func (x *tv) codes(tb testing.TB, c *oauthprovider.ClientInfo, f form) *codes {
	tb.Helper()
	return ptr(x.post(tb, "/device/code", c, f).Want(tb, 200).Decode[codes](tb))
}

// look opens the page of a code as the user.
func (x *tv) look(tb testing.TB, c *codes) object {
	tb.Helper()
	return x.user.Get(tb, "/device?user_code="+url.QueryEscape(c.UserCode)).Want(tb, 200).Decode[object](tb)
}

func (x *tv) approve(tb testing.TB, c *codes) {
	tb.Helper()
	x.look(tb, c)
	x.user.Post(tb, "/device/approve", object{"userCode": c.UserCode}).Want(tb, 200)
}

// approved returns a code that waits to be exchanged.
func (x *tv) approved(tb testing.TB, c *oauthprovider.ClientInfo, f form) string {
	tb.Helper()
	got := x.codes(tb, c, f)
	x.approve(tb, got)
	return got.DeviceCode
}

func poll(code string, change ...form) form {
	f := form{"grant_type": deviceGrant, "device_code": code}
	for _, c := range change {
		for k, v := range c {
			f[k] = v
		}
	}
	return f
}

func TestDevice(t *testing.T) {
	t.Parallel()
	const second = "https://b.example.com"
	x := devices(t, nil, nil)
	c := x.client(t, public, forDevices)
	userID := x.userID(t)

	t.Run("metadata", func(t *testing.T) {
		t.Parallel()
		openID, server := x.documents(t)
		for _, doc := range []object{openID, server} {
			if doc["device_authorization_endpoint"] != x.BaseURL+"/device/code" || !slices.Contains(texts(doc["grant_types_supported"]), deviceGrant) {
				t.Errorf("document is %v", doc)
			}
		}
	})
	t.Run("tokens", func(t *testing.T) {
		t.Parallel()
		got := x.codes(t, c, form{"scope": "  openid\tprofile  email ", "resource": api})
		if got.Interval != 2 || got.ExpiresIn != 300 {
			t.Errorf("codes are %+v", got)
		}
		if seen := x.look(t, got); seen["client_id"] != c.ClientID || seen["scope"] != "openid profile email" || seen["resource"] != api {
			t.Errorf("the user sees %v", seen)
		}
		x.user.Post(t, "/device/approve", object{"userCode": got.UserCode}).Want(t, 200)
		tokens := decodeTokens(t, x.token(t, c, poll(got.DeviceCode, form{"resource": api})))
		access, id := claimsOf(t, tokens.AccessToken), claimsOf(t, tokens.IDToken)
		if tokens.TokenType != "Bearer" || tokens.Scope != "openid profile email" || access["sub"] != userID || access["client_id"] != c.ClientID || access["scope"] != "openid profile email" ||
			!slices.Contains(audience(access), api) || access["sid"] != nil || id["sub"] != userID || id["aud"] != c.ClientID {
			t.Errorf("got %+v with %v and %v", tokens, access, id)
		}
		wantError(t, x.token(t, c, poll(got.DeviceCode)), 400, "invalid_grant", "Invalid device code")
	})
	t.Run("one of concurrent polls", func(t *testing.T) {
		t.Parallel()
		code := x.approved(t, c, form{"scope": "openid"})
		won := 0
		for _, r := range parallel(6, func(int) reply { return x.token(t, c, poll(code)) }) {
			if r.Status == 200 {
				won++
			}
		}
		if won != 1 {
			t.Errorf("%d polls got tokens", won)
		}
	})
	t.Run("resources", func(t *testing.T) {
		t.Parallel()
		c := x.client(t, public, forDevices, func(in *clientInput) {
			in.GrantTypes, in.Scope = []string{deviceGrant, "refresh_token"}, ptr("openid profile offline_access")
		})
		got := x.codes(t, c, form{"scope": "openid profile offline_access", "resource": api + "|" + second})
		if seen := x.look(t, got); !reflect.DeepEqual(seen["resource"], any(list(api, second))) {
			t.Errorf("the user sees %v", seen["resource"])
		}
		x.approve(t, got)
		r := wantError(t, x.token(t, c, poll(got.DeviceCode, form{"resource": files})), 400, "invalid_target", "Requested resource was not authorized by the user")
		if r.Status != 400 || count[deviceauthorization.DeviceCode](t, x.env, db.Eq("deviceCode", got.DeviceCode)) != 1 {
			t.Error("the code is gone")
		}
		patch[deviceauthorization.DeviceCode](t, x.env, db.Patch{"lastPolledAt": nil}, db.Eq("deviceCode", got.DeviceCode))
		tokens := decodeTokens(t, x.token(t, c, poll(got.DeviceCode, form{"resource": api})))
		if aud := audience(claimsOf(t, tokens.AccessToken)); slices.Contains(aud, second) || !slices.Contains(aud, api) {
			t.Errorf("aud is %v", aud)
		}
		// The refresh token is good for all that the user has approved, and does
		// not depend on a session.
		tokens = decodeTokens(t, x.token(t, c, refresh(tokens.RefreshToken, form{"resource": second, "scope": "openid profile"})))
		if aud := audience(claimsOf(t, tokens.AccessToken)); !slices.Contains(aud, second) {
			t.Errorf("aud is %v", aud)
		}
		decodeTokens(t, x.token(t, c, refresh(tokens.RefreshToken)))
	})
	t.Run("no resource", func(t *testing.T) {
		t.Parallel()
		got := x.codes(t, c, form{"scope": "openid", "resource": ""})
		if seen := x.look(t, got); seen["resource"] != nil {
			t.Errorf("the user sees %v", seen)
		}
		x.approve(t, got)
		// Databases without NULL for lists have an empty one here.
		patch[deviceauthorization.DeviceCode](t, x.env, db.Patch{"resources": []string{}}, db.Eq("deviceCode", got.DeviceCode))
		wantError(t, x.token(t, c, poll(got.DeviceCode, form{"resource": api})), 400, "invalid_target", "Requested resource was not authorized by the user")
		patch[deviceauthorization.DeviceCode](t, x.env, db.Patch{"lastPolledAt": nil}, db.Eq("deviceCode", got.DeviceCode))
		if tokens := decodeTokens(t, x.token(t, c, poll(got.DeviceCode))); strings.Contains(tokens.AccessToken, ".") {
			t.Errorf("access token is %s", tokens.AccessToken)
		}
	})
	t.Run("states", func(t *testing.T) {
		t.Parallel()
		got := x.codes(t, c, form{"scope": "openid"})
		wantError(t, x.token(t, c, poll(got.DeviceCode)), 400, "authorization_pending", "Authorization pending")
		wantError(t, x.token(t, c, poll(got.DeviceCode)), 400, "slow_down", "Polling too frequently")
		got = x.codes(t, c, form{"scope": "openid"})
		x.look(t, got)
		x.user.Post(t, "/device/deny", object{"userCode": got.UserCode}).Want(t, 200)
		wantError(t, x.token(t, c, poll(got.DeviceCode)), 400, "access_denied", "Access denied")
	})
	t.Run("client of a poll", func(t *testing.T) {
		t.Parallel()
		code := x.approved(t, c, form{"scope": "openid profile"})
		narrow := x.client(t, public, forDevices, func(in *clientInput) { in.Scope = ptr("openid") })
		header := x.client(t, forDevices, func(in *clientInput) { in.Scope = ptr("email") })
		// None of them learns which scopes the code has.
		for name, other := range map[string]*oauthprovider.ClientInfo{"other": x.client(t, public, forDevices), "fewer scopes": narrow, "confidential": header} {
			wantError(t, x.token(t, other, poll(code)), 400, "invalid_grant", "Client ID mismatch")
			if t.Failed() {
				t.Log(name)
			}
		}
		wantError(t, x.token(t, c, poll("unknown")), 400, "invalid_grant", "Invalid device code")
		wantError(t, x.token(t, &oauthprovider.ClientInfo{ClientID: "nobody"}, poll("unknown")), 400, "invalid_client", "client not found")
		wantError(t, x.token(t, nil, poll(code)), 400, "invalid_request", "Missing required client_id")
		wantError(t, x.token(t, c, form{"grant_type": deviceGrant}), 400, "invalid_request", "device_code is required")
		r := wantError(t, x.token(t, &oauthprovider.ClientInfo{ClientID: header.ClientID, Secret: "wrong"}, poll(code)), 401, "invalid_client", "")
		if r.Header.Get("WWW-Authenticate") != challenge {
			t.Errorf("headers are %v", r.Header)
		}
		wantError(t, x.token(t, x.client(t), poll(code)), 400, "unauthorized_client", "")
		// An empty client_id does not count, wherever it is.
		decodeTokens(t, x.token(t, nil, poll(code, form{"client_id": "|" + c.ClientID})))
		code = x.approved(t, c, form{"scope": "openid"})
		decodeTokens(t, x.token(t, nil, poll(code, form{"client_id": c.ClientID + "|"})))
	})
	t.Run("not a session", func(t *testing.T) {
		t.Parallel()
		c := x.client(t, public, forDevices)
		code := x.approved(t, c, form{"scope": "openid"})
		redeem := func() reply {
			return x.app.Post(t, "/device/token", object{"grant_type": deviceGrant, "device_code": code, "client_id": c.ClientID}, backend)
		}
		if r := wantError(t, redeem(), 400, "invalid_grant", ""); !strings.Contains(string(r.Body), "/oauth2/token") {
			t.Errorf("answered with %s", r.Body)
		}
		if _, err := x.p.API.DeleteClient.Call(t.Context(), oauthprovider.ClientIDInput{ClientID: c.ClientID}, as(x.user)); err != nil {
			t.Fatal(err)
		}
		wantError(t, redeem(), 400, "invalid_grant", "")
		if count[deviceauthorization.DeviceCode](t, x.env, db.Eq("deviceCode", code)) != 1 {
			t.Error("the code is gone")
		}
	})
	t.Run("DPoP", func(t *testing.T) {
		t.Parallel()
		key := newProofKey(t)
		code := x.approved(t, c, form{"scope": "openid"})
		wantError(t, x.token(t, c, poll(code), withProof(key.proof(t, "POST", x.BaseURL+"/other", ""))), 400, "invalid_dpop_proof", "")
		patch[deviceauthorization.DeviceCode](t, x.env, db.Patch{"lastPolledAt": nil}, db.Eq("deviceCode", code))
		proof := key.forToken(t, x.env)
		won := 0
		for _, r := range parallel(2, func(int) reply { return x.token(t, c, poll(code), proof) }) {
			if r.Status == 200 {
				if won++; decodeTokens(t, r).TokenType != "DPoP" {
					t.Errorf("got %s", r.Body)
				}
			}
		}
		if won != 1 {
			t.Errorf("%d polls got tokens", won)
		}
		code = x.approved(t, c, form{"scope": "openid", "resource": bound})
		wantError(t, x.token(t, c, poll(code)), 400, "invalid_dpop_proof", "DPoP proof header is required")
		patch[deviceauthorization.DeviceCode](t, x.env, db.Patch{"lastPolledAt": nil}, db.Eq("deviceCode", code))
		confirmed(t, decodeTokens(t, x.token(t, c, poll(code), key.forToken(t, x.env))), key)
	})
}

func TestDeviceClients(t *testing.T) {
	t.Parallel()
	x := devices(t, nil, nil)
	key := newSigner(t, "k")
	header := x.client(t, forDevices)
	inForm := x.client(t, forDevices, func(in *clientInput) { in.AuthMethod = ptr("client_secret_post") })
	keys := x.client(t, forDevices, withKeys(t, key))
	pub := x.client(t, public, forDevices)
	assertion := func() form {
		return asserted(key.assertion(t, keys.ClientID, x.BaseURL+"/device/code", nil), form{"scope": "openid"})
	}
	secret := form{"client_id": inForm.ClientID, "client_secret": inForm.Secret, "scope": "openid"}
	for name, tc := range map[string]struct {
		client *oauthprovider.ClientInfo
		form   form
		want   string // the client
	}{
		"header":                        {header, form{"scope": "openid"}, header.ClientID},
		"header and empty client_id":    {header, form{"scope": "openid", "client_id": "|"}, header.ClientID},
		"header and empty secrets":      {header, form{"scope": "openid", "client_secret": "|", "client_assertion": ""}, header.ClientID},
		"header and the same client_id": {header, form{"scope": "openid", "client_id": header.ClientID}, header.ClientID},
		"form":                          {nil, secret, inForm.ClientID},
		"form with empty ones":          {nil, form{"client_id": "|" + inForm.ClientID, "client_secret": "|" + inForm.Secret, "scope": "openid"}, inForm.ClientID},
		"assertion":                     {nil, assertion(), keys.ClientID},
		"public":                        {pub, form{"scope": "openid"}, pub.ClientID},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got *codes
			if strings.HasPrefix(name, "header") {
				got = ptr(x.post(t, "/device/code", nil, tc.form, basic(tc.client)).Want(t, 200).Decode[codes](t))
			} else {
				got = x.codes(t, tc.client, tc.form)
			}
			if seen := x.look(t, got); seen["client_id"] != tc.want {
				t.Errorf("the user sees %v", seen)
			}
		})
	}
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		got, err := x.d.API.RequestCode.Call(t.Context(), oauthprovider.DeviceCodeInput{ClientID: inForm.ClientID, ClientSecret: &inForm.Secret, Scope: "openid", Resources: []string{api}})
		if err != nil {
			t.Fatal(err)
		}
		if seen := x.look(t, &got); seen["client_id"] != inForm.ClientID || seen["resource"] != api {
			t.Errorf("the user sees %v", seen)
		}
	})
	for name, tc := range map[string]struct {
		client *oauthprovider.ClientInfo
		form   form
		header string
		status int
		code   string
	}{
		"two methods":            {header, form{"client_secret": header.Secret, "client_id": header.ClientID}, "HEADER", 400, "invalid_request"},
		"secret and assertion":   {nil, form{"client_id": keys.ClientID, "client_secret": "x", "client_assertion": "x", "client_assertion_type": oauth.ClientAssertionType}, "", 400, "invalid_request"},
		"two client ids":         {nil, form{"client_id": pub.ClientID + "|other"}, "", 400, "invalid_request"},
		"two secrets":            {nil, form{"client_id": inForm.ClientID, "client_secret": inForm.Secret + "|other"}, "", 400, "invalid_request"},
		"two assertions":         {nil, form{"client_assertion": "a|b", "client_assertion_type": "x"}, "", 400, "invalid_request"},
		"two scopes":             {nil, form{"client_id": pub.ClientID, "scope": "openid|email"}, "", 400, "invalid_request"},
		"other scheme":           {nil, form{"client_id": pub.ClientID}, "Bearer token", 401, "invalid_client"},
		"other scheme, secret":   {nil, form{"client_id": inForm.ClientID, "client_secret": inForm.Secret}, "Bearer token", 400, "invalid_request"},
		"no client":              {nil, form{"scope": "openid"}, "", 400, "invalid_request"},
		"unknown client":         {nil, form{"client_id": "nobody"}, "", 400, "invalid_client"},
		"unknown, with a header": {header, form{"client_id": "nobody"}, "", 400, "invalid_client"},
		"header of another":      {header, form{"client_id": pub.ClientID}, "", 400, "invalid_client"},
		"confidential, no proof": {nil, form{"client_id": header.ClientID}, "", 400, "invalid_client"},
		"without the grant":      {x.client(t, public), form{}, "", 400, "unauthorized_client"},
		"scope":                  {pub, form{"scope": "offline_access"}, "", 400, "invalid_scope"},
	} {
		t.Run("refuses/"+name, func(t *testing.T) {
			t.Parallel()
			opts := []betterauthtest.RequestOption{}
			switch tc.header {
			case "":
			case "HEADER":
				opts = append(opts, basic(tc.client))
			default:
				opts = append(opts, betterauthtest.WithHeader("Authorization", tc.header))
			}
			r := wantError(t, x.post(t, "/device/code", tc.client, tc.form, opts...), tc.status, tc.code, "")
			if name == "other scheme" && r.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("headers are %v", r.Header)
			}
		})
	}
	t.Run("malformed JSON", func(t *testing.T) {
		t.Parallel()
		for name, in := range map[string]object{"client_id": {"client_id": []string{"x"}, "scope": "openid"}, "resource, too": {"client_id": 42, "resource": "/api"}} {
			if r := wantError(t, x.app.Post(t, "/device/code", in, backend), 400, "invalid_request", ""); !strings.Contains(string(r.Body), "client_id") {
				t.Errorf("%s: answered with %s", name, r.Body)
			}
		}
	})
}

func TestDeviceResources(t *testing.T) {
	t.Parallel()
	x := devices(t, nil, nil)
	c := x.client(t, public, forDevices)
	for name, resource := range map[string]any{
		"relative": "/api", "with a fragment": api + "#fragment", "script": "javascript:alert(1)", "no list": []string{}, "part of a list": []string{api, "/api"}, "number": 5,
	} {
		wantError(t, x.app.Post(t, "/device/code", object{"client_id": c.ClientID, "resource": resource}, backend), 400, "invalid_target", "Invalid resource indicator")
		if t.Failed() {
			t.Fatal(name)
		}
	}
	wantError(t, x.post(t, "/device/code", c, form{"resource": "/relative|" + api}), 400, "invalid_target", "Invalid resource indicator")
	wantError(t, x.post(t, "/device/code", c, form{"resource": "https://unregistered.example.com", "scope": "openid"}), 400, "invalid_target", "requested resource https://unregistered.example.com is not configured")
	if x.requests.Len() != 0 {
		t.Errorf("the application was asked about %v", x.requests.All())
	}
	x.app.Post(t, "/device/code", object{"client_id": c.ClientID, "resource": ""}, backend).Want(t, 200)
	x.app.Post(t, "/device/code", object{"client_id": c.ClientID, "resource": []string{api}, "scope": "openid"}, backend).Want(t, 200)
	if got := x.requests.Last(t); got != [2]string{c.ClientID, "openid"} {
		t.Errorf("the application was asked about %v", got)
	}
}

// TestDeviceUserFailure cannot read the user of an approved code.
func TestDeviceUserFailure(t *testing.T) {
	t.Parallel()
	var database tap
	x := devices(t, nil, nil, options{server: database.use})
	c := x.client(t, public, forDevices)
	code := x.approved(t, c, form{"scope": "openid"})
	database.on(func(_ context.Context, statement string) error {
		if statement == "select user" {
			return errStore
		}
		return nil
	})
	if r := x.token(t, c, poll(code)).Want(t, 500); strings.Contains(string(r.Body), errStore.Error()) {
		t.Errorf("the cause is in the answer: %s", r.Body)
	}
	database.on(nil)
	if row := only[deviceauthorization.DeviceCode](t, x.env); row.DeviceCode != code {
		t.Error("the code is gone")
	}
	// The user was deleted.
	remove[betterauth.User](t, x.env)
	patch[deviceauthorization.DeviceCode](t, x.env, db.Patch{"lastPolledAt": nil})
	wantError(t, x.token(t, c, poll(code)), 500, "server_error", "User not found")
}

func TestDeviceCodeExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		x := devices(t, nil, nil)
		c := x.client(t, public, forDevices)
		code := x.approved(t, c, form{"scope": "openid"})
		time.Sleep(5*time.Minute + time.Second)
		wantError(t, x.token(t, c, poll(code)), 400, "expired_token", "Device code has expired")
	})
}

// TestStandaloneDevices has clients the provider does not know.
func TestStandaloneDevices(t *testing.T) {
	t.Parallel()
	id := "generated"
	var asked betterauthtest.Recorder[string]
	x := devices(t, func(c *config) {
		c.GenerateClientID = func(context.Context) (string, error) { return id, nil }
	}, func(c *deviceauthorization.Config) {
		c.ValidateClient = func(ctx context.Context, clientID string) (bool, error) {
			return clientID == "first-party", asked.Record(ctx, clientID)
		}
	})
	session := func(code string) reply {
		return x.app.Post(t, "/device/token", object{"grant_type": deviceGrant, "device_code": code, "client_id": "first-party"}, backend)
	}
	info := &oauthprovider.ClientInfo{ClientID: "first-party"}
	code := x.approved(t, info, form{"scope": "anything goes"})
	if got := session(code).Want(t, 200).Decode[object](t); got["access_token"] == nil || got["token_type"] != "Bearer" {
		t.Errorf("got %v", got)
	}
	// The client is registered after the code was issued.
	code = x.approved(t, info, form{"scope": "openid"})
	id = "first-party"
	x.client(t, public, forDevices)
	wantError(t, x.token(t, info, poll(code)), 400, "invalid_grant", "invalid device code")
	patch[deviceauthorization.DeviceCode](t, x.env, db.Patch{"lastPolledAt": nil})
	session(code).Want(t, 200)

	wantError(t, x.post(t, "/device/code", nil, form{"client_id": "nobody"}), 400, "invalid_client", "Invalid client ID")
	asked.Reset()
	id = "confidential"
	header := x.client(t, forDevices)
	x.codes(t, header, form{"client_id": "", "scope": "openid"})
	wantError(t, x.post(t, "/device/code", header, form{"client_id": "nobody"}), 400, "invalid_client", "")
	if asked.Len() != 0 {
		t.Errorf("the application was asked about %v", asked.All())
	}
}

func TestDeviceAfterSignOut(t *testing.T) {
	t.Parallel()
	x := devices(t, func(c *config) { c.RequireOpenID = true }, nil, options{server: func(c *betterauth.Config) {
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, ExpiresIn: time.Minute}
	}})
	c := x.client(t, public, forDevices)
	// Without openid: RequireOpenID is about authorization requests.
	got := x.codes(t, c, form{"scope": "profile"})
	x.look(t, got)
	x.user.Get(t, "/get-session").Want(t, 200) // fills the cache
	if err := x.Sessions.DeleteByUser(t.Context(), x.userID(t)); err != nil {
		t.Fatal(err)
	}
	x.user.Post(t, "/device/approve", object{"userCode": got.UserCode}).Want(t, 401)
	wantError(t, x.token(t, c, poll(got.DeviceCode)), 400, "authorization_pending", "")
}

func TestDevicePluginRules(t *testing.T) {
	t.Parallel()
	c := deviceauthorization.Config{}
	wantStartError(t, func(bc *betterauth.Config) {
		bc.Plugins = []betterauth.Plugin{oauthprovider.NewDeviceAuthorization(c)}
	}, nil, "the oauth-provider plugin is required")
	wantStartError(t, func(bc *betterauth.Config) {
		bc.Plugins = append(bc.Plugins, deviceauthorization.New(c), oauthprovider.NewDeviceAuthorization(c))
	}, nil, "device-authorization")
	t.Run("order", func(t *testing.T) {
		t.Parallel()
		for _, first := range []bool{true, false} {
			wantStartError(t, func(bc *betterauth.Config) {
				d := oauthprovider.NewDeviceAuthorization(c)
				if bc.Plugins = append(bc.Plugins, d); first {
					bc.Plugins = append([]betterauth.Plugin{d}, bc.Plugins[:len(bc.Plugins)-1]...)
				}
			}, nil, "")
		}
	})
	t.Run("two servers", func(t *testing.T) {
		t.Parallel()
		a, b := devices(t, nil, nil), devices(t, nil, nil)
		ofA, ofB := a.client(t, public, forDevices), b.client(t, public, forDevices)
		code := a.approved(t, ofA, form{"scope": "openid"})
		wantError(t, b.token(t, ofA, poll(code)), 400, "invalid_client", "")
		wantError(t, b.token(t, ofB, poll(code)), 400, "invalid_grant", "")
		decodeTokens(t, a.token(t, ofA, poll(code)))
	})
	t.Run("columns", func(t *testing.T) {
		t.Parallel()
		for with, plugins := range map[bool][]betterauth.Plugin{
			false: {deviceauthorization.New(c)}, true: {oauthprovider.New(config{LoginPage: "/l", ConsentPage: "/c", OpaqueTokens: true}), oauthprovider.NewDeviceAuthorization(c)},
		} {
			e := betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, plugins...) })
			for _, table := range e.DB().Schema() {
				if table.Key == "deviceCode" && ((table.Column("resources") != nil) != with || (table.Column("oauthClientId") != nil) != with) {
					t.Errorf("with the provider: %t, but the columns do not fit", with)
				}
			}
		}
	})
	t.Run("documentation", func(t *testing.T) {
		t.Parallel()
		operation := func(plugins ...betterauth.Plugin) object {
			docs := openapi.New(openapi.Config{})
			e := betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) { c.Plugins = append(append(c.Plugins, plugins...), docs) })
			doc, err := docs.Document(e.BaseURL)
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			var out struct {
				Paths map[string]map[string]object `json:"paths"`
			}
			if err := json.Unmarshal(b, &out); err != nil {
				t.Fatal(err)
			}
			return out.Paths["/device/code"]["post"]
		}
		alone := operation(deviceauthorization.New(c))
		with := operation(oauthprovider.New(config{LoginPage: "/l", ConsentPage: "/c", OpaqueTokens: true}), oauthprovider.NewDeviceAuthorization(c))
		for name, o := range map[string]object{"alone": alone, "with": with} {
			b, _ := json.Marshal(o)
			for _, part := range []string{`"resource":`, `"client_secret":`, `"client_assertion":`, `"client_assertion_type":`} {
				if strings.Contains(string(b), part) != (name == "with") {
					t.Errorf("%s: %s in %s", name, part, b)
				}
			}
			if !strings.Contains(string(b), `"client_id":`) {
				t.Errorf("%s: no client_id in %s", name, b)
			}
		}
	})
}
