package social

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

var (
	otherKey = sync.OnceValue(func() *jose.Key {
		key, err := jose.GenerateRSAKey(jose.RS256, 2048)
		if err != nil {
			panic(err)
		}
		return key.WithID("key-1")
	})()
	ecKey = sync.OnceValue(func() *jose.Key {
		key, err := jose.GenerateKey(jose.ES256)
		if err != nil {
			panic(err)
		}
		return key.WithID("key-1")
	})()
)

// keysResponse answers every request with the key set of a provider that, like
// Microsoft, leaves out alg.
func keysResponse(t *testing.T, keys ...*jose.Key) *transport {
	t.Helper()
	set := jose.KeySet{}
	for _, key := range keys {
		jwk, err := key.PublicJWK()
		if err != nil {
			t.Fatal(err)
		}
		jwk.Algorithm = ""
		set.Keys = append(set.Keys, jwk)
	}
	return &transport{responses: []recordedResponse{{Body: set}}}
}

func withTransport(tr *transport) Config {
	return Config{ClientID: "client", ClientSecret: "secret", HTTPClient: &http.Client{Transport: tr}}
}

func TestVerifyIDToken(t *testing.T) {
	t.Parallel()
	const tenant, consumers = "11111111-2222-3333-4444-555555555555", microsoftConsumers
	sum := sha256.Sum256([]byte("nonce"))
	google := func(domain string) func(Config) oauth.Provider {
		return func(c Config) oauth.Provider { return Google(GoogleConfig{Config: c, HostedDomain: domain}) }
	}
	microsoft := func(tenant, authority string) func(Config) oauth.Provider {
		return func(c Config) oauth.Provider {
			return Microsoft(MicrosoftConfig{Config: c, TenantID: tenant, Authority: authority})
		}
	}
	entra := func(tid, issuer string) map[string]any {
		return map[string]any{"tid": tid, "iss": "https://login.microsoftonline.com/" + issuer + "/v2.0"}
	}
	apple := func(c Config) oauth.Provider { return Apple(AppleConfig{Config: c, BundleID: "com.example.app"}) }
	appleClaims := func(nonce string) map[string]any {
		return map[string]any{"iss": "https://appleid.apple.com", "aud": "com.example.app", "nonce": nonce}
	}
	kakao := func(c Config) oauth.Provider {
		c.ClientID, c.AdditionalClientIDs = "rest-api-key", []string{"native-app-key"}
		return Kakao(c)
	}
	kakaoClaims := func(audience, issuer string) map[string]any {
		return map[string]any{"iss": issuer, "aud": audience}
	}

	for name, tt := range map[string]struct {
		provider func(Config) oauth.Provider
		key      *jose.Key
		claims   map[string]any
		nonce    string
		ok       bool
	}{
		"apple nonce":        {provider: apple, claims: appleClaims("nonce"), nonce: "nonce", ok: true},
		"apple hashed nonce": {provider: apple, claims: appleClaims(hex.EncodeToString(sum[:])), nonce: "nonce", ok: true},
		"apple other nonce":  {provider: apple, claims: appleClaims(hex.EncodeToString(sum[:])), nonce: "different"},
		"apple web audience": {provider: apple, claims: map[string]any{"iss": "https://appleid.apple.com"}},

		"google":                        {provider: google(""), claims: map[string]any{}, ok: true},
		"google short issuer":           {provider: google(""), claims: map[string]any{"iss": "accounts.google.com"}, ok: true},
		"google any domain":             {provider: google(""), claims: map[string]any{"hd": "example.com"}, ok: true},
		"google domain":                 {provider: google("example.com"), claims: map[string]any{"hd": "example.com"}, ok: true},
		"google other domain":           {provider: google("example.com"), claims: map[string]any{"hd": "other.example"}},
		"google no domain":              {provider: google("example.com"), claims: map[string]any{}},
		"google any workspace":          {provider: google("*"), claims: map[string]any{"hd": "example.com"}, ok: true},
		"google wildcard and no domain": {provider: google("*"), claims: map[string]any{}},
		"google clock skew":             {provider: google(""), claims: map[string]any{"nbf": time.Now().Add(5 * time.Second).Unix()}, ok: true},
		"google forgery":                {provider: google(""), key: otherKey, claims: map[string]any{}},
		"google old token":              {provider: google(""), claims: map[string]any{"iat": time.Now().Add(-2 * time.Hour).Unix()}},

		"microsoft work account in organizations":     {provider: microsoft("organizations", ""), claims: entra(tenant, tenant), ok: true},
		"microsoft personal account in organizations": {provider: microsoft("organizations", ""), claims: entra(consumers, consumers)},
		"microsoft personal account in consumers":     {provider: microsoft("consumers", ""), claims: entra(consumers, consumers), ok: true},
		"microsoft work account in consumers":         {provider: microsoft("consumers", ""), claims: entra(tenant, tenant)},
		"microsoft work account in common":            {provider: microsoft("common", ""), claims: entra(tenant, tenant), ok: true},
		"microsoft personal account in common":        {provider: microsoft("", ""), claims: entra(consumers, consumers), ok: true},
		"microsoft issuer of another tenant":          {provider: microsoft("common", ""), claims: entra(tenant, consumers)},
		"microsoft authority with a slash":            {provider: microsoft("common", "https://login.microsoftonline.com/"), claims: entra(tenant, tenant), ok: true},
		"microsoft no tid":                            {provider: microsoft("common", ""), claims: map[string]any{"iss": entra("", tenant)["iss"]}},
		"microsoft one tenant":                        {provider: microsoft(tenant, ""), claims: entra(tenant, tenant), ok: true},
		"microsoft not that tenant":                   {provider: microsoft(tenant, ""), claims: entra(consumers, consumers)},
		"microsoft other algorithm":                   {provider: microsoft("common", ""), key: ecKey, claims: entra(tenant, tenant)},

		"kakao native app":   {provider: kakao, claims: kakaoClaims("native-app-key", "https://kauth.kakao.com"), ok: true},
		"kakao other app":    {provider: kakao, claims: kakaoClaims("other-app-key", "https://kauth.kakao.com")},
		"kakao other issuer": {provider: kakao, claims: kakaoClaims("rest-api-key", "https://attacker.example")},

		"facebook limited login": {provider: testProviders["facebook"], claims: map[string]any{"iss": "https://www.facebook.com"}, ok: true},
		"facebook forgery":       {provider: testProviders["facebook"], key: otherKey, claims: map[string]any{"iss": "https://www.facebook.com"}},
		"cognito": {
			provider: testProviders["cognito"], ok: true,
			claims: map[string]any{"iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_pool"},
		},
		"cognito other pool": {
			provider: testProviders["cognito"],
			claims:   map[string]any{"iss": "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_other"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			now := time.Now().Unix()
			claims := map[string]any{
				"iss": "https://accounts.google.com", "sub": "user-1", "aud": "client", "iat": now, "exp": now + 3600,
			}
			maps.Copy(claims, tt.claims)
			published, signer := []*jose.Key{testKey}, tt.key
			if signer == nil {
				signer = testKey
			} else if signer == ecKey {
				published = append(published, ecKey)
			}
			p := tt.provider(withTransport(keysResponse(t, published...)))
			err := oauth.VerifyIDToken(t.Context(), p, testToken(t, signer, claims), tt.nonce)
			if (err == nil) != tt.ok {
				t.Errorf("error = %v, want success: %t", err, tt.ok)
			}
		})
	}

	t.Run("Cognito issuers", func(t *testing.T) {
		// Both keys have the same id, so only the issuer tells them apart.
		const first, second, replaced = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_pool", "https://issuer-cognito-idp.us-east-1.amazonaws.com/us-east-1_pool", "https://emulator.test/jwks"
		const path = "/.well-known/jwks.json"
		keys := []recordedResponse{
			{URL: first + path, Body: keysResponse(t, testKey).responses[0].Body},
			{URL: second + path, Body: keysResponse(t, otherKey).responses[0].Body},
			{URL: replaced, Body: keysResponse(t, testKey).responses[0].Body},
		}
		for _, tt := range []struct {
			issuer, keysURL string
			key             *jose.Key
			ok              bool
			asked           string
		}{
			{first, "", testKey, true, first + path},
			{second, "", otherKey, true, second + path},
			{first, "", otherKey, false, first + path},
			{second, "", testKey, false, second + path},
			{second, replaced, testKey, true, replaced},
			{"https://issuer-cognito-idp.us-east-1.amazonaws.com/us-east-1_other", "", testKey, false, first + path},
		} {
			tr := &transport{responses: keys}
			c := withTransport(tr)
			c.KeysURL = tt.keysURL
			now := time.Now().Unix()
			token := testToken(t, tt.key, map[string]any{"iss": tt.issuer, "sub": "user-1", "aud": "client", "iat": now, "exp": now + 60})
			err := oauth.VerifyIDToken(t.Context(), Cognito(testPool(c)), token, "")
			if (err == nil) != tt.ok || len(tr.requests) != 1 || tr.requests[0].URL != tt.asked {
				t.Errorf("%s with the keys at %q: error %v after the requests %v", tt.issuer, tt.keysURL, err, tr.requests)
			}
		}
	})
	t.Run("keys from another endpoint", func(t *testing.T) {
		// They do not make another issuer acceptable.
		const emulator, tenant = "https://emulator.test", "11111111-2222-3333-4444-555555555555"
		microsoft := func(authority string) func(Config) oauth.Provider {
			return func(c Config) oauth.Provider {
				return Microsoft(MicrosoftConfig{Config: c, TenantID: tenant, Authority: authority})
			}
		}
		for name, tt := range map[string]struct {
			provider func(Config) oauth.Provider
			issuer   string
			foreign  string
		}{
			"google":              {testProviders["google"], "https://accounts.google.com", emulator + "/issuer"},
			"apple":               {testProviders["apple"], "https://appleid.apple.com", emulator + "/issuer"},
			"facebook":            {testProviders["facebook"], "https://www.facebook.com", emulator + "/issuer"},
			"cognito":             {testProviders["cognito"], "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_pool", emulator + "/issuer"},
			"microsoft":           {microsoft(""), "https://login.microsoftonline.com/" + tenant + "/v2.0", emulator + "/" + tenant + "/v2.0"},
			"microsoft authority": {microsoft(emulator), emulator + "/" + tenant + "/v2.0", "https://login.microsoftonline.com/" + tenant + "/v2.0"},
		} {
			tr := keysResponse(t, testKey)
			c := withTransport(tr)
			c.KeysURL = emulator + "/jwks"
			p := tt.provider(c)
			for issuer, ok := range map[string]bool{tt.issuer: true, tt.foreign: false} {
				now := time.Now().Unix()
				token := testToken(t, testKey, map[string]any{"iss": issuer, "sub": "user-1", "aud": "client", "tid": tenant, "iat": now, "exp": now + 60})
				if err := oauth.VerifyIDToken(t.Context(), p, token, ""); (err == nil) != ok {
					t.Errorf("%s with the issuer %s: %v", name, issuer, err)
				}
			}
			if len(tr.requests) != 1 || tr.requests[0].URL != emulator+"/jwks" {
				t.Errorf("%s: requests %v", name, tr.requests)
			}
		}
	})
	t.Run("symmetric algorithm", func(t *testing.T) {
		tr := keysResponse(t, testKey)
		key, err := jose.NewHMACKey(jose.HS256, []byte("secret"))
		if err != nil {
			t.Fatal(err)
		}
		rules := GoogleIDTokenRules(withTransport(tr).HTTPClient, "client")
		if _, err := rules.Verify(t.Context(), testToken(t, key, map[string]any{"sub": "u"}), ""); err == nil || len(tr.requests) > 0 {
			t.Errorf("error = %v after %d requests", err, len(tr.requests))
		}
	})
	t.Run("Google rules for other features", func(t *testing.T) {
		tr := keysResponse(t, testKey)
		rules := GoogleIDTokenRules(withTransport(tr).HTTPClient, "web", "ios")
		now := time.Now().Unix()
		claims := map[string]any{"iss": "accounts.google.com", "sub": "user-1", "aud": "ios", "iat": now, "exp": now + 60, "nonce": "n"}
		for range 2 {
			got, err := rules.Verify(t.Context(), testToken(t, testKey.WithID(""), claims), "n")
			if err != nil || got["sub"] != "user-1" {
				t.Errorf("claims = %v, error = %v", got, err)
			}
		}
		if len(tr.requests) != 1 {
			t.Errorf("keys were fetched %d times", len(tr.requests))
		}
	})
	t.Run("keys are cached", func(t *testing.T) {
		tr := keysResponse(t, testKey)
		p := Kakao(withTransport(tr))
		now := time.Now().Unix()
		token := testToken(t, testKey, map[string]any{
			"iss": "https://kauth.kakao.com", "sub": "1", "aud": "client", "iat": now, "exp": now + 60})
		for range 2 {
			if err := oauth.VerifyIDToken(t.Context(), p, token, ""); err != nil {
				t.Error(err)
			}
		}
		if len(tr.requests) != 1 {
			t.Errorf("keys were fetched %d times", len(tr.requests))
		}
	})
	t.Run("custom check", func(t *testing.T) {
		type contextKey struct{}
		c := testCredentials
		c.VerifyIDToken = func(ctx context.Context, token, nonce string) error {
			if ctx.Value(contextKey{}) != "ios" || token != "token" || nonce != "nonce" {
				return errors.New("unexpected call")
			}
			return nil
		}
		ctx := context.WithValue(t.Context(), contextKey{}, "ios")
		for _, p := range []oauth.Provider{Apple(AppleConfig{Config: c}), Spotify(c), Vercel(VercelConfig{Config: c})} {
			if err := oauth.VerifyIDToken(ctx, p, "token", "nonce"); err != nil {
				t.Errorf("%s: %v", p.ID(), err)
			}
			if err := oauth.VerifyIDToken(ctx, p, "token", "other"); err == nil {
				t.Errorf("%s: the custom check was ignored", p.ID())
			}
		}
		c.DisableIDTokenSignIn = true
		if err := oauth.VerifyIDToken(ctx, Spotify(c), "token", "nonce"); !errors.Is(err, oauth.ErrIDTokenNotSupported) {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("not supported", func(t *testing.T) {
		if err := oauth.VerifyIDToken(t.Context(), PayPal(PayPalConfig{Config: testCredentials}), "token", ""); !errors.Is(err, oauth.ErrIDTokenNotSupported) {
			t.Error("PayPal must not accept posted ID tokens")
		}
	})
	t.Run("Facebook access token", func(t *testing.T) {
		tr := new(transport)
		if err := oauth.VerifyIDToken(t.Context(), Facebook(FacebookConfig{Config: withTransport(tr)}), "opaque-graph-token", ""); err != nil {
			t.Error(err)
		}
	})
	t.Run("LINE", func(t *testing.T) {
		for name, tt := range map[string]struct {
			status int
			body   map[string]any
			nonce  string
			ok     bool
		}{
			"valid":            {body: map[string]any{"aud": "client", "nonce": "n"}, nonce: "n", ok: true},
			"no nonce":         {body: map[string]any{"aud": "client"}, nonce: "n", ok: true},
			"other nonce":      {body: map[string]any{"aud": "client", "nonce": "x"}, nonce: "n"},
			"unexpected nonce": {body: map[string]any{"aud": "client", "nonce": "x"}},
			"other channel":    {body: map[string]any{"aud": "other"}},
			"rejected":         {status: 400, body: map[string]any{"error": "invalid_request"}},
		} {
			tr := &transport{responses: []recordedResponse{{Status: tt.status, Body: tt.body}}}
			err := oauth.VerifyIDToken(t.Context(), LINE(withTransport(tr)), "token", tt.nonce)
			if (err == nil) != tt.ok {
				t.Errorf("%s: error = %v", name, err)
			}
		}
	})
	t.Run("nonce of the redirect flow", func(t *testing.T) {
		now := time.Now().Unix()
		token := testToken(t, testKey, map[string]any{
			"iss": "https://accounts.google.com", "sub": "user-1", "aud": "client", "iat": now, "exp": now + 60, "nonce": "n",
		})
		p := Google(GoogleConfig{Config: withTransport(keysResponse(t, testKey))})
		if _, err := p.Profile(t.Context(), &oauth.Tokens{IDToken: token}, oauth.ProfileHint{Nonce: "n"}); err != nil {
			t.Error(err)
		}
		_, err := p.Profile(t.Context(), &oauth.Tokens{IDToken: token}, oauth.ProfileHint{Nonce: "other"})
		if !errors.Is(err, oauth.ErrNoProfile) {
			t.Errorf("error = %v", err)
		}
	})
}

func TestMapProfile(t *testing.T) {
	t.Parallel()
	load := func(t *testing.T, id string, raw any, change func(*Config)) (*oauth.Profile, error) {
		c := withTransport(&transport{responses: []recordedResponse{{Body: raw}}})
		change(&c)
		return testProviders[id](c).Profile(t.Context(), &oauth.Tokens{AccessToken: "a", Raw: map[string]any{"openid": "open-1"}}, oauth.ProfileHint{})
	}
	setEmail := func(c *Config) {
		c.MapProfile = func(_ context.Context, p *oauth.Profile) error {
			p.Email, p.Name, p.Image = "real@example.com", "Real Name", "https://example.com/real.png"
			return nil
		}
	}
	for id, raw := range map[string]map[string]any{
		"reddit": {"id": "reddit-user-2", "name": "mapped"},
		"wechat": {"openid": "open-1", "unionid": "union-1", "nickname": "Mapped User"},
		"vk":     {"user": map[string]any{"user_id": "vk-1"}},
		"roblox": {"sub": "1"},
		"tiktok": {"data": map[string]any{"user": map[string]any{"open_id": "open-1"}}},

		"cognito": {"sub": "co-1"},
		"discord": {"id": "80351110224678912"},
		"linear":  {"data": map[string]any{"viewer": map[string]any{"id": "lin-1", "avatarUrl": nil}}},
		"notion":  {"bot": map[string]any{"owner": map[string]any{"user": map[string]any{"id": "no-1", "avatar_url": nil}}}},
		"paybin":  {"sub": "pb-1"},
		"polar":   {"sub": "po-1", "name": nil, "email": nil},
		"slack":   {"ok": true, "https://slack.com/user_id": "U1"},
		"spotify": {"id": "sp-1", "display_name": nil},
		"twitch":  {"data": []any{map[string]any{"id": "tw-1", "display_name": "Twitcher"}}},
	} {
		t.Run("email of "+id, func(t *testing.T) {
			p, err := load(t, id, raw, setEmail)
			if err != nil || p.Email != "real@example.com" || p.Name != "Real Name" || p.Image != "https://example.com/real.png" || p.Subject == "" {
				t.Errorf("profile = %+v, error = %v", p, err)
			}
		})
	}
	spotify := map[string]any{"id": "sp-1", "display_name": "Spot", "country": "DE"}
	t.Run("all fields", func(t *testing.T) {
		p, err := load(t, "spotify", spotify, func(c *Config) {
			c.MapProfile = func(_ context.Context, p *oauth.Profile) error {
				p.Subject = "someone-else"
				p.Name, p.EmailVerified = "Mapped", true
				p.Extra["country"] = p.Raw["country"]
				return nil
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if p.Subject != "sp-1" || p.Name != "Mapped" || !p.EmailVerified || p.Extra["country"] != "DE" {
			t.Errorf("profile = %+v", p)
		}
	})
	t.Run("Microsoft without a photo", func(t *testing.T) {
		token := testToken(t, testKey, map[string]any{"oid": "oid-1", "name": "Microsoft User"})
		tr := new(transport)
		c := withTransport(tr)
		c.MapProfile = func(_ context.Context, p *oauth.Profile) error { p.Name = "Mapped User"; return nil }
		for name, tokens := range map[string]*oauth.Tokens{
			"no access token": {IDToken: token},
			"disabled":        {IDToken: token, AccessToken: "a"},
		} {
			p := Microsoft(MicrosoftConfig{Config: c, DisablePhoto: name == "disabled"})
			profile, err := p.Profile(t.Context(), tokens, oauth.ProfileHint{})
			if err != nil || profile.Name != "Mapped User" || len(tr.requests) > 0 {
				t.Errorf("%s: profile = %+v, error = %v, requests = %v", name, profile, err, tr.requests)
			}
		}
	})
	t.Run("error", func(t *testing.T) {
		rejected := errors.New("not on the guest list")
		_, err := load(t, "spotify", spotify, func(c *Config) {
			c.MapProfile = func(context.Context, *oauth.Profile) error { return rejected }
		})
		if !errors.Is(err, rejected) || errors.Is(err, oauth.ErrNoProfile) {
			t.Errorf("error = %v", err)
		}
	})
}

func TestAccountSubject(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		id   any
		want string
	}{
		"string":         {"abc", "abc"},
		"number":         {583231, "583231"},
		"large number":   {4503599627370497, "4503599627370497"},
		"missing":        {nil, ""},
		"blank":          {"  ", ""},
		"undefined word": {"undefined", ""},
		"null word":      {"null", ""},
		"object":         {map[string]any{}, ""},
		"boolean":        {true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			tr := &transport{responses: []recordedResponse{{Body: map[string]any{"id": tt.id, "email": "u@example.com"}}}}
			p, err := Spotify(withTransport(tr)).Profile(t.Context(), &oauth.Tokens{AccessToken: "a"}, oauth.ProfileHint{})
			if tt.want == "" {
				if !errors.Is(err, oauth.ErrNoProfile) {
					t.Errorf("profile = %+v, error = %v", p, err)
				}
			} else if err != nil || p.Subject != tt.want {
				t.Errorf("profile = %+v, error = %v", p, err)
			}
		})
	}
}

func TestLoadProfile(t *testing.T) {
	t.Parallel()
	t.Run("without an access token", func(t *testing.T) {
		t.Parallel()
		for _, id := range []string{"paybin", "twitch"} {
			tr := new(transport)
			c := withTransport(tr)
			c.LoadProfile = func(_ context.Context, tokens *oauth.Tokens) (*oauth.Profile, error) {
				return &oauth.Profile{Email: "custom@example.com", Raw: map[string]any{"sub": tokens.IDToken}}, nil
			}
			p, err := testProviders[id](c).Profile(t.Context(), &oauth.Tokens{IDToken: "custom-1"}, oauth.ProfileHint{})
			if err != nil || p.Subject != "custom-1" || p.Email != "custom@example.com" || len(tr.requests) != 0 {
				t.Errorf("%s: profile %+v, error %v, requests %v", id, p, err, tr.requests)
			}
		}
	})
	t.Run("replaces the request", func(t *testing.T) {
		tr := new(transport)
		c := withTransport(tr)
		var got []oauth.Tokens
		c.LoadProfile = func(_ context.Context, t *oauth.Tokens) (*oauth.Profile, error) {
			got = append(got, *t)
			return &oauth.Profile{Email: "u@example.com", Raw: map[string]any{"id": 1234567890.0}}, nil
		}
		p := Kakao(c)
		profile, err := p.Profile(t.Context(), &oauth.Tokens{AccessToken: "a"}, oauth.ProfileHint{})
		if err != nil || profile.Subject != "1234567890" {
			t.Errorf("profile = %+v, error = %v", profile, err)
		}
		if _, err := p.(oauth.IDTokenProfiler).ProfileFromIDToken(t.Context(), "id-token"); err != nil {
			t.Error(err)
		}
		if len(tr.requests) > 0 || len(got) != 2 || got[0].AccessToken != "a" || got[1].IDToken != "id-token" || got[1].AccessToken != "" {
			t.Errorf("tokens = %+v, requests = %v", got, tr.requests)
		}
		c.LoadProfile = func(context.Context, *oauth.Tokens) (*oauth.Profile, error) { return nil, nil }
		if _, err := Kakao(c).Profile(t.Context(), &oauth.Tokens{}, oauth.ProfileHint{}); !errors.Is(err, oauth.ErrNoProfile) {
			t.Errorf("error = %v", err)
		}
	})

	// The access token, or an opaque ID token, comes from the client. It must be
	// bound to this app before application code trusts it.
	const jwt = "header.payload.signature"
	for name, tt := range map[string]struct {
		tokens  oauth.Tokens
		appID   string
		checked string
		called  bool
	}{
		"token of another app":       {tokens: oauth.Tokens{IDToken: "placeholder", AccessToken: "foreign"}, appID: "other", checked: "foreign"},
		"opaque ID token":            {tokens: oauth.Tokens{IDToken: "foreign"}, appID: "other", checked: "foreign"},
		"next to a signed ID token":  {tokens: oauth.Tokens{IDToken: jwt, AccessToken: "foreign"}, appID: "other", checked: "foreign"},
		"signed ID token alone":      {tokens: oauth.Tokens{IDToken: jwt}, called: true},
		"token of this app":          {tokens: oauth.Tokens{IDToken: "placeholder", AccessToken: "own"}, appID: "client", checked: "own", called: true},
		"token of an additional app": {tokens: oauth.Tokens{AccessToken: "own"}, appID: "client-2", checked: "own", called: true},
	} {
		t.Run("Facebook "+name, func(t *testing.T) {
			tr := &transport{responses: []recordedResponse{{Body: map[string]any{
				"data": map[string]any{"is_valid": true, "app_id": tt.appID, "user_id": "u1"}}}}}
			c := withTransport(tr)
			c.AdditionalClientIDs = []string{"client-2"}
			called := false
			c.LoadProfile = func(context.Context, *oauth.Tokens) (*oauth.Profile, error) {
				called = true
				return &oauth.Profile{Subject: "u1", Email: "u1@example.com"}, nil
			}
			_, err := Facebook(FacebookConfig{Config: c}).Profile(t.Context(), &tt.tokens, oauth.ProfileHint{})
			if called != tt.called || (err == nil) != tt.called {
				t.Errorf("LoadProfile called: %t, error: %v", called, err)
			}
			checked := ""
			for _, r := range tr.requests {
				u, _ := url.Parse(r.URL)
				checked = u.Query().Get("input_token")
			}
			if checked != tt.checked {
				t.Errorf("checked token %q, want %q", checked, tt.checked)
			}
		})
	}
}

func TestExchangeFailures(t *testing.T) {
	t.Parallel()
	for id, body := range map[string]map[string]any{
		"github": {"error": "bad_verification_code", "error_description": "The code is incorrect or expired."},
		"wechat": {"errcode": 40029, "errmsg": "invalid code"},
	} {
		tr := &transport{responses: []recordedResponse{{Body: body}}}
		if tokens, err := testProviders[id](withTransport(tr)).Exchange(t.Context(), oauth.CodeExchange{Code: "x"}); err == nil {
			t.Errorf("%s: tokens = %+v", id, tokens)
		}
	}
	tr := &transport{responses: []recordedResponse{{Body: map[string]any{"errcode": 40030, "errmsg": "invalid refresh_token"}}}}
	if _, err := WeChat(WeChatConfig{Config: withTransport(tr)}).(oauth.Refresher).Refresh(t.Context(), "x"); err == nil {
		t.Error("wechat: a failed refresh was accepted")
	}
}

// TestEveryTokenRequest checks for all providers that redirects are refused and
// that errors do not contain credentials.
func TestEveryTokenRequest(t *testing.T) {
	t.Parallel()
	for id, build := range testProviders {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			for _, status := range []int{http.StatusFound, http.StatusInternalServerError} {
				tr := &transport{responses: []recordedResponse{{Status: status, Body: map[string]any{}}}}
				c := withTransport(tr)
				c.ClientSecret = "hunter2"
				p := build(c)
				_, err := p.Exchange(t.Context(), oauth.CodeExchange{Code: "secret-code", RedirectURI: testCallback})
				failures := []error{err}
				if _, err := p.(oauth.Refresher).Refresh(t.Context(), "secret-refresh"); !errors.Is(err, errors.ErrUnsupported) {
					failures = append(failures, err)
				}
				for _, err := range failures {
					if err == nil || errors.Is(err, oauth.ErrRedirect) != (status == http.StatusFound) {
						t.Errorf("status %d: error = %v", status, err)
					} else if text := err.Error(); strings.Contains(text, "hunter2") || strings.Contains(text, "secret-") {
						t.Errorf("status %d: the error contains credentials: %v", status, err)
					}
				}
				if len(tr.requests) != len(failures) {
					t.Errorf("status %d: %d requests for %d calls", status, len(tr.requests), len(failures))
				}
			}
		})
	}
}

func TestVercelClientAuth(t *testing.T) {
	t.Parallel()
	const assertionType = "urn:vercel:params:oauth:client-assertion-type:oidc-bearer"
	tr := &transport{responses: []recordedResponse{{Body: map[string]any{"access_token": "access"}}}}
	config := func(auth oauth.ClientAuthFunc) VercelConfig {
		c := withTransport(tr)
		c.ClientSecret = ""
		return VercelConfig{Config: c, ClientAuth: auth}
	}
	calls := 0
	p := Vercel(config(func(_ context.Context, r *oauth.TokenRequest) error {
		if r.URL != "https://api.vercel.com/login/oauth/token" || r.GrantType != oauth.GrantAuthorizationCode {
			t.Errorf("request = %+v", r)
		}
		calls++
		r.Body.Set("client_id", r.ClientID)
		r.Body.Set("client_assertion", "oidc-token-"+string(rune('0'+calls)))
		r.Body.Set("client_assertion_type", assertionType)
		return nil
	}))
	if _, err := p.AuthorizationURL(t.Context(), testInputs["basic"]); err != nil || calls != 0 {
		t.Errorf("AuthorizationURL: %v after %d assertions", err, calls)
	}
	for _, assertion := range []string{"oidc-token-1", "oidc-token-2"} {
		if _, err := p.Exchange(t.Context(), oauth.CodeExchange{Code: "code", CodeVerifier: testVerifier, RedirectURI: testCallback}); err != nil {
			t.Fatal(err)
		}
		request := tr.requests[len(tr.requests)-1]
		form, err := url.ParseQuery(request.Body)
		if err != nil {
			t.Fatal(err)
		}
		want := url.Values{
			"grant_type": {"authorization_code"}, "code": {"code"}, "code_verifier": {testVerifier}, "redirect_uri": {testCallback},
			"client_id": {"client"}, "client_assertion": {assertion}, "client_assertion_type": {assertionType},
		}
		if !maps.EqualFunc(form, want, slices.Equal) || request.Headers["authorization"] != "" {
			t.Errorf("request = %+v", request)
		}
	}

	sent := len(tr.requests)
	unavailable := errors.New("OIDC token is unavailable")
	_, err := Vercel(config(func(context.Context, *oauth.TokenRequest) error { return unavailable })).
		Exchange(t.Context(), oauth.CodeExchange{Code: "code"})
	if !errors.Is(err, unavailable) {
		t.Errorf("error = %v", err)
	}
	_, err = Vercel(config(func(_ context.Context, r *oauth.TokenRequest) error {
		r.Body.Set("client_assertion", "oidc-token")
		return nil
	})).Exchange(t.Context(), oauth.CodeExchange{Code: "code"})
	if err == nil || !strings.Contains(err.Error(), "must both be provided") {
		t.Errorf("error = %v", err)
	}
	if len(tr.requests) != sent {
		t.Error("a request was sent although authentication failed")
	}
}

func TestPolicy(t *testing.T) {
	t.Parallel()
	c := testCredentials
	c.DisableSignUp, c.DisableImplicitSignUp, c.DisableIDTokenSignIn = true, true, true
	c.RequireEmailVerification, c.UpdateUserInfo = true, true
	c.AccountFields = func(context.Context, *oauth.Tokens, *oauth.Profile) (map[string]any, error) {
		return map[string]any{"plan": "pro"}, nil
	}
	for id, build := range testProviders {
		got := build(c).Policy()
		fields, err := got.AccountFields(t.Context(), nil, nil)
		if err != nil || fields["plan"] != "pro" {
			t.Errorf("%s: AccountFields = %v, %v", id, fields, err)
		}
		got.AccountFields = nil
		want := oauth.Policy{
			DisableSignUp: true, DisableImplicitSignUp: true, DisableIDTokenSignIn: true,
			RequireEmailVerification: true, UpdateUserInfo: true,
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: policy = %+v", id, got)
		}
	}
}

func TestRefreshOverride(t *testing.T) {
	t.Parallel()
	c := testCredentials
	c.RefreshTokens = func(_ context.Context, token string) (*oauth.Tokens, error) {
		return &oauth.Tokens{AccessToken: "for " + token}, nil
	}
	for _, p := range []oauth.Provider{GitHub(c), Microsoft(MicrosoftConfig{Config: c}), WeChat(WeChatConfig{Config: c})} {
		tokens, err := p.(oauth.Refresher).Refresh(t.Context(), "refresh")
		if err != nil || tokens.AccessToken != "for refresh" {
			t.Errorf("%s: tokens = %+v, error = %v", p.ID(), tokens, err)
		}
	}
	if _, err := Vercel(VercelConfig{Config: c}).(oauth.Refresher).Refresh(t.Context(), "x"); !errors.Is(err, errors.ErrUnsupported) {
		t.Error("Vercel has no refresh tokens")
	}
}

func TestGoogleHostedDomain(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		domain, claim string
		want          bool
	}{
		{"", "", true}, {"", "any.example", true},
		{"example.com", "example.com", true}, {"example.com", "other.example", false}, {"example.com", "", false},
		{"*", "example.com", true}, {"*", "", false},
	} {
		if got := hostedDomainAllowed(tt.domain, tt.claim); got != tt.want {
			t.Errorf("hostedDomainAllowed(%q, %q) = %t", tt.domain, tt.claim, got)
		}
		claims := map[string]any{"sub": "user-1"}
		if tt.claim != "" {
			claims["hd"] = tt.claim
		}
		p := Google(GoogleConfig{Config: testCredentials, HostedDomain: tt.domain})
		_, err := p.Profile(t.Context(), &oauth.Tokens{IDToken: testToken(t, testKey, claims)}, oauth.ProfileHint{})
		if (err == nil) != tt.want {
			t.Errorf("profile with domain %q and claim %q: %v", tt.domain, tt.claim, err)
		}
	}
}

// TestNoObject answers every request for a profile, and the claims of the ID token,
// with JSON that is no object with a user.
func TestNoObject(t *testing.T) {
	t.Parallel()
	bodies := []string{`null`, `[]`, `[null]`, `"text"`, `1`, `true`, `{}`, `{"data":null}`, `{"data":[]}`, `{"data":[null]}`, `{"user":"text"}`}
	for name, build := range testProviders {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, body := range bodies {
				tr := &transport{responses: []recordedResponse{
					{URL: "https://api.github.com/user/emails", Body: []any{map[string]any{"email": "a@example.com", "primary": true, "verified": true}}},
					{URL: "https://graph.facebook.com/debug_token", Body: map[string]any{"data": map[string]any{"is_valid": true, "user_id": "1", "app_id": "client"}}},
					{Body: jsontext.Value(body)},
				}}
				p := build(withTransport(tr))
				payload := base64.RawURLEncoding.EncodeToString([]byte(body))
				for _, tokens := range []*oauth.Tokens{
					{AccessToken: "token", Raw: map[string]any{"openid": "1"}},
					{AccessToken: "token", IDToken: "eyJhbGciOiJSUzI1NiJ9." + payload + ".c2ln", Raw: map[string]any{"openid": "1"}},
				} {
					if profile, err := p.Profile(t.Context(), tokens, oauth.ProfileHint{}); !errors.Is(err, oauth.ErrNoProfile) {
						t.Errorf("%s: %+v, %v", body, profile, err)
					}
				}
			}
		})
	}
}
