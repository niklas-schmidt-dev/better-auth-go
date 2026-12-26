package social

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// recording is what testdata/upstream.mjs wrote.
type recording struct {
	Providers map[string]struct {
		Info struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			Refreshes bool   `json:"refreshes"`
		} `json:"info"`
		Variants map[string]struct {
			Error         string `json:"error"`
			Authorization map[string]struct {
				URL   string `json:"url"`
				Error string `json:"error"`
			} `json:"authorization"`
			Exchange recordedCall  `json:"exchange"`
			Refresh  *recordedCall `json:"refresh"`
			IDToken  *struct {
				Rules struct {
					Issuer           any      `json:"issuer"`
					Audience         any      `json:"audience"`
					Algorithms       []string `json:"algorithms"`
					MaxTokenAge      string   `json:"maxTokenAge"`
					NonceComparison  string   `json:"nonceComparison"`
					AllowOpaqueToken bool     `json:"allowOpaqueToken"`
				} `json:"rules"`
				Request recordedRequest `json:"request"`
			} `json:"idToken"`
		} `json:"variants"`
		Profiles map[string]struct {
			Variant     string `json:"variant"`
			FromIDToken bool   `json:"fromIDToken"`
			Tokens      struct {
				AccessToken string `json:"accessToken"`
				IDToken     string `json:"idToken"`
				OpenID      string `json:"openid"`
				User        struct {
					Name struct {
						FirstName string `json:"firstName"`
						LastName  string `json:"lastName"`
					} `json:"name"`
				} `json:"user"`
			} `json:"tokens"`
			Responses []recordedResponse `json:"responses"`
			Requests  []recordedRequest  `json:"requests"`
			User      map[string]any     `json:"user"`
			Raw       map[string]any     `json:"raw"`
			Subject   string             `json:"subject"`
			Error     string             `json:"error"`
		} `json:"profiles"`
	} `json:"providers"`
}

type recordedCall struct {
	Value    map[string]any    `json:"value"`
	Error    string            `json:"error"`
	Requests []recordedRequest `json:"requests"`
}

type recordedRequest struct {
	Method           string            `json:"method"`
	URL              string            `json:"url"`
	Headers          map[string]string `json:"headers"`
	Body             string            `json:"body"`
	RefusesRedirects bool              `json:"refusesRedirects"`
}

type recordedResponse struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Body   any    `json:"body"`
	Base64 string `json:"base64"`
}

// transport answers from a list and keeps the requests.
type transport struct {
	responses []recordedResponse
	mu        sync.Mutex
	requests  []recordedRequest
}

func (t *transport) RoundTrip(r *http.Request) (*http.Response, error) {
	request := recordedRequest{Method: r.Method, URL: r.URL.String(), Headers: map[string]string{}}
	for name, values := range r.Header {
		request.Headers[strings.ToLower(name)] = strings.Join(values, ", ")
	}
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		request.Body = string(body)
	}
	t.mu.Lock()
	t.requests = append(t.requests, request)
	t.mu.Unlock()

	status, body := http.StatusInternalServerError, []byte("{}")
	for _, response := range t.responses {
		if strings.HasPrefix(request.URL, response.URL) {
			status = max(response.Status, http.StatusOK)
			body, _ = json.Marshal(response.Body)
			if response.Base64 != "" {
				body, _ = base64.StdEncoding.DecodeString(response.Base64)
			}
			break
		}
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

func loadRecording(t *testing.T) *recording {
	t.Helper()
	data, err := os.ReadFile("testdata/upstream.json")
	if err != nil {
		t.Fatal(err)
	}
	rec := new(recording)
	if err := json.Unmarshal(data, rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

var testCredentials = Config{ClientID: "client id/1", ClientSecret: "s3cret &+"}

func testAssertion(_ context.Context, r oauth.AssertionRequest) (string, error) {
	return r.ClientID + "|" + r.TokenURL + "|" + r.GrantType, nil
}

// testProviders builds every provider from the shared settings alone. Variants
// with settings of their own are in testVariants.
var testProviders = map[string]func(Config) oauth.Provider{
	"apple":       func(c Config) oauth.Provider { return Apple(AppleConfig{Config: c}) },
	"atlassian":   Atlassian,
	"cloudflare":  func(c Config) oauth.Provider { return Cloudflare(CloudflareConfig{Config: c}) },
	"cognito":     func(c Config) oauth.Provider { return Cognito(testPool(c)) },
	"discord":     func(c Config) oauth.Provider { return Discord(DiscordConfig{Config: c}) },
	"dropbox":     func(c Config) oauth.Provider { return Dropbox(DropboxConfig{Config: c}) },
	"facebook":    func(c Config) oauth.Provider { return Facebook(FacebookConfig{Config: c}) },
	"figma":       Figma,
	"github":      GitHub,
	"gitlab":      func(c Config) oauth.Provider { return GitLab(GitLabConfig{Config: c}) },
	"google":      func(c Config) oauth.Provider { return Google(GoogleConfig{Config: c}) },
	"huggingface": HuggingFace,
	"kakao":       Kakao,
	"kick":        Kick,
	"line":        LINE,
	"linear":      Linear,
	"linkedin":    LinkedIn,
	"microsoft":   func(c Config) oauth.Provider { return Microsoft(MicrosoftConfig{Config: c}) },
	"naver":       Naver,
	"notion":      Notion,
	"paybin":      func(c Config) oauth.Provider { return Paybin(PaybinConfig{Config: c}) },
	"paypal":      func(c Config) oauth.Provider { return PayPal(PayPalConfig{Config: c}) },
	"polar":       Polar,
	"railway":     Railway,
	"reddit":      func(c Config) oauth.Provider { return Reddit(RedditConfig{Config: c}) },
	"roblox":      Roblox,
	"salesforce":  func(c Config) oauth.Provider { return Salesforce(SalesforceConfig{Config: c}) },
	"slack":       Slack,
	"spotify":     Spotify,
	"tiktok":      func(c Config) oauth.Provider { return TikTok(TikTokConfig{Config: c}) },
	"twitch":      func(c Config) oauth.Provider { return Twitch(TwitchConfig{Config: c}) },
	"twitter":     Twitter,
	"vercel":      func(c Config) oauth.Provider { return Vercel(VercelConfig{Config: c}) },
	"vk":          VK,
	"wechat":      func(c Config) oauth.Provider { return WeChat(WeChatConfig{Config: c}) },
	"zoom":        func(c Config) oauth.Provider { return Zoom(ZoomConfig{Config: c}) },
}

func testPool(c Config) CognitoConfig {
	return CognitoConfig{
		Config:     c,
		Domain:     "https://pool.auth.us-east-1.amazoncognito.com",
		Region:     "us-east-1",
		UserPoolID: "us-east-1_pool",
	}
}

// testVariants mirrors the variants of testdata/upstream.mjs. c has the
// credentials and the HTTP client.
var testVariants = map[string]func(c Config) oauth.Provider{
	"apple/bundle": func(c Config) oauth.Provider {
		return Apple(AppleConfig{Config: c, BundleID: "com.example.app"})
	},
	"apple/audience": func(c Config) oauth.Provider {
		return Apple(AppleConfig{Config: c, BundleID: "com.example.app", Audiences: []string{"one", "two"}})
	},
	"cloudflare/public": func(c Config) oauth.Provider { return Cloudflare(CloudflareConfig{Config: public(c)}) },
	"cloudflare/post": func(c Config) oauth.Provider {
		return Cloudflare(CloudflareConfig{Config: c, ClientAuth: oauth.AuthPost})
	},
	"cognito/idp": func(c Config) oauth.Provider {
		pool := testPool(c)
		pool.IdentityProvider = "Google"
		return Cognito(pool)
	},
	"cognito/secret": func(c Config) oauth.Provider {
		pool := testPool(public(c))
		pool.RequireClientSecret = true
		return Cognito(pool)
	},
	"cognito/public":     func(c Config) oauth.Provider { return Cognito(testPool(public(c))) },
	"cognito/incomplete": func(c Config) oauth.Provider { return Cognito(CognitoConfig{Config: c, Domain: "pool.example"}) },
	"discord/bot": func(c Config) oauth.Provider {
		c.Scopes = []string{"bot"}
		return Discord(DiscordConfig{Config: c, Permissions: "8"})
	},
	"discord/noBot":   func(c Config) oauth.Provider { return Discord(DiscordConfig{Config: c, Permissions: "8"}) },
	"dropbox/offline": func(c Config) oauth.Provider { return Dropbox(DropboxConfig{Config: c, AccessType: "offline"}) },
	"facebook/slash": func(c Config) oauth.Provider {
		c.UserInfoURL = "https://proxy.example/v24.0/me/"
		return Facebook(FacebookConfig{Config: c})
	},
	"facebook/business": func(c Config) oauth.Provider {
		return Facebook(FacebookConfig{Config: c, ConfigID: "config-1", Fields: []string{"birthday", "gender"}})
	},
	"figma/public":  func(c Config) oauth.Provider { return Figma(public(c)) },
	"github/public": func(c Config) oauth.Provider { return GitHub(public(c)) },
	"github/slash": func(c Config) oauth.Provider {
		c.UserInfoURL = "https://proxy.example/api/v3/user/"
		return GitHub(c)
	},
	"github/other": func(c Config) oauth.Provider {
		c.UserInfoURL = "https://proxy.example/me"
		return GitHub(c)
	},
	"gitlab/selfManaged": func(c Config) oauth.Provider {
		return GitLab(GitLabConfig{Config: c, Issuer: "https://git.example.com//base/"})
	},
	"gitlab/replaced": func(c Config) oauth.Provider {
		c.AuthorizationURL, c.TokenURL, c.UserInfoURL = "https://proxy.example/authorize", "https://proxy.example/token", "https://proxy.example/me"
		return GitLab(GitLabConfig{Config: c, Issuer: "https://git.example.com"})
	},
	"google/workspace": func(c Config) oauth.Provider {
		return Google(GoogleConfig{Config: c, HostedDomain: "example.com", AccessType: "offline", Display: "touch"})
	},
	"google/separate": func(c Config) oauth.Provider {
		return Google(GoogleConfig{Config: c, ExcludeGrantedScopes: true})
	},
	"google/clients": func(c Config) oauth.Provider {
		c.ClientID, c.AdditionalClientIDs, c.ClientSecret = "web", []string{"ios"}, "secret"
		return Google(GoogleConfig{Config: c})
	},
	"kakao/clients": func(c Config) oauth.Provider {
		c.ClientID, c.AdditionalClientIDs, c.ClientSecret = "rest", []string{"native"}, "secret"
		return Kakao(c)
	},
	"microsoft/tenant": func(c Config) oauth.Provider {
		c.Scopes = []string{"Mail.Read"}
		return Microsoft(MicrosoftConfig{Config: c, TenantID: "tenant-1", Authority: "https://login.example.com//"})
	},
	"microsoft/organizations": func(c Config) oauth.Provider {
		return Microsoft(MicrosoftConfig{Config: public(c), TenantID: "organizations"})
	},
	"microsoft/assertion": func(c Config) oauth.Provider {
		c.ClientID, c.ClientSecret = "client", ""
		return Microsoft(MicrosoftConfig{Config: c, ClientAssertion: testAssertion})
	},
	"microsoft/assertionEndpoint": func(c Config) oauth.Provider {
		c.ClientID, c.ClientSecret, c.TokenURL = "client", "", "https://proxy.example/token"
		return Microsoft(MicrosoftConfig{Config: c, ClientAssertion: testAssertion})
	},
	"microsoft/conflict": func(c Config) oauth.Provider {
		return Microsoft(MicrosoftConfig{Config: c, ClientAssertion: testAssertion})
	},
	"microsoft/noPhoto": func(c Config) oauth.Provider {
		return Microsoft(MicrosoftConfig{Config: c, DisablePhoto: true})
	},
	"microsoft/largePhoto": func(c Config) oauth.Provider {
		return Microsoft(MicrosoftConfig{Config: c, PhotoSize: 648})
	},
	"paybin/issuer": func(c Config) oauth.Provider {
		return Paybin(PaybinConfig{Config: c, Issuer: "https://idp.example.com"})
	},
	"paybin/slash": func(c Config) oauth.Provider {
		return Paybin(PaybinConfig{Config: c, Issuer: "https://idp.example.com/"})
	},
	"paybin/path": func(c Config) oauth.Provider {
		return Paybin(PaybinConfig{Config: c, Issuer: "https://idp.example.com/tenant"})
	},
	"paybin/pathSlash": func(c Config) oauth.Provider {
		return Paybin(PaybinConfig{Config: c, Issuer: "https://idp.example.com/tenant/"})
	},
	"paypal/live":        func(c Config) oauth.Provider { return PayPal(PayPalConfig{Config: c, Live: true}) },
	"reddit/permanent":   func(c Config) oauth.Provider { return Reddit(RedditConfig{Config: c, Duration: "permanent"}) },
	"salesforce/sandbox": func(c Config) oauth.Provider { return Salesforce(SalesforceConfig{Config: c, Sandbox: true}) },
	"salesforce/domain": func(c Config) oauth.Provider {
		return Salesforce(SalesforceConfig{Config: c, Sandbox: true, LoginHost: "acme.my.salesforce.com"})
	},
	"twitch/claims": func(c Config) oauth.Provider {
		return Twitch(TwitchConfig{Config: c, Claims: []string{"email", "updated_at"}})
	},
	"vercel/public": func(c Config) oauth.Provider { return Vercel(VercelConfig{Config: public(c)}) },
	"vercel/assertion": func(c Config) oauth.Provider {
		c.ClientID, c.ClientSecret = "client", ""
		return Vercel(VercelConfig{Config: c, ClientAuth: oauth.PrivateKeyJWT(testAssertion)})
	},
	"vercel/basic":    func(c Config) oauth.Provider { return Vercel(VercelConfig{Config: c, ClientAuth: oauth.AuthBasic}) },
	"vercel/conflict": func(c Config) oauth.Provider { return Vercel(VercelConfig{Config: c, ClientAuth: oauth.AuthNone}) },
	"vercel/noSecret": func(c Config) oauth.Provider {
		return Vercel(VercelConfig{Config: public(c), ClientAuth: oauth.AuthPost})
	},
	"wechat/english": func(c Config) oauth.Provider { return WeChat(WeChatConfig{Config: c, Language: "en"}) },
	"zoom/noPKCE":    func(c Config) oauth.Provider { return Zoom(ZoomConfig{Config: c, DisablePKCE: true}) },
}

func public(c Config) Config {
	c.ClientID, c.ClientSecret = "public", ""
	return c
}

func buildVariant(t *testing.T, id, variant string, tr *transport) oauth.Provider {
	t.Helper()
	c := testCredentials
	c.HTTPClient = &http.Client{Transport: tr}
	switch variant {
	case "base":
	case "configured":
		c.Scopes = []string{"configured.scope"}
		c.RedirectURI = "https://proxy.example/callback"
		c.Prompt = "consent"
	case "bare":
		c.DisableDefaultScopes = true
	case "endpoint":
		c.Endpoints = oauth.Endpoints{
			AuthorizationURL: "https://Proxy.example:443/authorize?tenant=a%20b&&prompt=login&state=old",
			TokenURL:         "https://proxy.example/token?tenant=a%20b",
			UserInfoURL:      "https://proxy.example/api/user?tenant=a%20b&flag",
			KeysURL:          "https://proxy.example/keys?tenant=a%20b",
		}
		if id == "wechat" {
			return WeChat(WeChatConfig{Config: c, RefreshURL: "https://proxy.example/refresh?tenant=a%20b"})
		}
	default:
		build := testVariants[id+"/"+variant]
		if build == nil {
			t.Fatalf("no Go equivalent of variant %s/%s", id, variant)
		}
		return build(c)
	}
	return testProviders[id](c)
}

const testCallback = "https://app.example/api/auth/callback/provider"

var testVerifier = strings.Repeat("v", 64)

var testInputs = map[string]oauth.AuthorizationRequest{
	"basic": {State: "state-1", CodeVerifier: testVerifier, RedirectURI: testCallback},
	"full": {
		State:        "state-2",
		CodeVerifier: testVerifier,
		RedirectURI:  testCallback,
		Scopes:       []string{"extra.one", "https://scopes.example/two"},
		LoginHint:    "user+tag@example.com",
		Display:      "popup",
		Extra: netx.Params("access_type", "caller", "appid", "caller", "client_key", "caller", "custom", "a b~*'é",
			"identity_provider", "caller", "state", "attacker"),
	},
	"noVerifier": {State: "state-3", RedirectURI: testCallback},
}

// TestUpstream compares every provider with recordings of the TypeScript
// implementation: authorization URLs byte for byte, token and profile requests,
// parsed tokens, mapped profiles and ID token rules.
func TestUpstream(t *testing.T) {
	t.Parallel()
	rec := loadRecording(t)
	if got, want := slices.Sorted(slices.Values(IDs())), slices.Sorted(maps.Keys(rec.Providers)); !slices.Equal(got, want) {
		t.Errorf("IDs() = %v, want %v", got, want)
	}
	for id, want := range rec.Providers {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			base := buildVariant(t, id, "base", new(transport))
			if base.ID() != want.Info.ID || base.Name() != want.Info.Name {
				t.Errorf("provider is %q %q, want %q %q", base.ID(), base.Name(), want.Info.ID, want.Info.Name)
			}
			if _, err := base.(oauth.Refresher).Refresh(t.Context(), ""); err == nil || errors.Is(err, errors.ErrUnsupported) == want.Info.Refreshes {
				t.Errorf("Refresh without a token: %v, supported: %t", err, want.Info.Refreshes)
			}
			for variant, want := range want.Variants {
				t.Run(variant, func(t *testing.T) {
					if want.Error != "" {
						p := buildVariant(t, id, variant, new(transport))
						if p.(oauth.Validator).Validate() == nil {
							t.Errorf("Validate accepts what upstream rejects: %s", want.Error)
						}
						if _, err := p.AuthorizationURL(t.Context(), testInputs["basic"]); err == nil {
							t.Error("a misconfigured provider returned an authorization URL")
						}
						return
					}
					for input, want := range want.Authorization {
						u, err := buildVariant(t, id, variant, new(transport)).AuthorizationURL(t.Context(), testInputs[input])
						if want.Error != "" {
							if err == nil {
								t.Errorf("%s authorization URL: no error, want %s", input, want.Error)
							}
						} else if err != nil {
							t.Errorf("%s authorization URL: %v", input, err)
						} else if id == "cognito" && variant == "endpoint" {
							// Upstream rewrites the endpoint's own query here only.
							// Its text is kept, its values have to agree.
							if wanted, _ := url.Parse(want.URL); !reflect.DeepEqual(u.Query(), wanted.Query()) {
								t.Errorf("%s authorization query\n got %v\nwant %v", input, u.Query(), wanted.Query())
							}
						} else if u.String() != want.URL {
							t.Errorf("%s authorization URL\n got %s\nwant %s", input, u, want.URL)
						}
					}
					answer := map[string]any{
						"access_token": "access-1", "refresh_token": "refresh-1", "id_token": "header.payload.signature",
						"token_type": "bearer", "expires_in": 3600, "refresh_token_expires_in": "86400",
						"scope": "one  two", "extra": map[string]any{"nested": true},
					}
					if id == "wechat" {
						answer = map[string]any{
							"access_token": "access-1", "refresh_token": "refresh-1", "expires_in": 7200,
							"openid": "open-1", "unionid": "union-1", "scope": "snsapi_login,snsapi_base",
						}
					}
					compareCall(t, "exchange", want.Exchange, answer, func(ctx context.Context, tr *transport) (*oauth.Tokens, error) {
						return buildVariant(t, id, variant, tr).Exchange(ctx, oauth.CodeExchange{
							Code: "code+1/2", CodeVerifier: testVerifier, RedirectURI: testCallback, DeviceID: "device-1",
						})
					})
					if want.Refresh != nil {
						compareCall(t, "refresh", *want.Refresh, answer, func(ctx context.Context, tr *transport) (*oauth.Tokens, error) {
							return buildVariant(t, id, variant, tr).(oauth.Refresher).Refresh(ctx, "refresh+0")
						})
					}

					tr := new(transport)
					p := buildVariant(t, id, variant, tr)
					if err := buildVariant(t, id, variant, new(transport)).(oauth.IDTokenVerifier).VerifyIDToken(t.Context(), "x", ""); errors.Is(err, errors.ErrUnsupported) != (want.IDToken == nil) {
						t.Errorf("VerifyIDToken: %v, supported: %t", err, want.IDToken != nil)
					}
					if want.IDToken == nil {
						return
					}
					compareRules(t, p, want.IDToken.Rules.Issuer, want.IDToken.Rules.Audience, want.IDToken.Rules.Algorithms,
						want.IDToken.Rules.MaxTokenAge, want.IDToken.Rules.NonceComparison == "exact-or-sha256")
					// A token with an unknown key makes the provider ask for keys.
					token := testToken(t, testKey, map[string]any{})
					if p.(oauth.IDTokenVerifier).VerifyIDToken(t.Context(), token, "nonce-1") == nil {
						t.Error("an ID token without claims was accepted")
					}
					if len(tr.requests) != 1 {
						t.Fatalf("VerifyIDToken sent %d requests, want 1", len(tr.requests))
					}
					got, wanted := tr.requests[0], want.IDToken.Request
					got.Body = strings.Replace(got.Body, token, "the.id.token", 1)
					if got.Method != wanted.Method || got.URL != wanted.URL || got.Body != wanted.Body {
						t.Errorf("ID token request\n got %+v\nwant %+v", got, wanted)
					}
				})
			}
			for name, want := range want.Profiles {
				t.Run("profile "+name, func(t *testing.T) {
					tr := &transport{responses: want.Responses}
					p := buildVariant(t, id, want.Variant, tr)
					tokens := &oauth.Tokens{AccessToken: want.Tokens.AccessToken, IDToken: want.Tokens.IDToken}
					if want.Tokens.OpenID != "" {
						tokens.Raw = map[string]any{"openid": want.Tokens.OpenID}
					}
					var got *oauth.Profile
					var err error
					if want.FromIDToken {
						got, err = p.(oauth.IDTokenProfiler).ProfileFromIDToken(t.Context(), tokens.IDToken)
					} else {
						user := want.Tokens.User.Name
						got, err = p.Profile(t.Context(), tokens, oauth.ProfileHint{FirstName: user.FirstName, LastName: user.LastName})
					}
					if want.User == nil {
						if !errors.Is(err, oauth.ErrNoProfile) {
							t.Fatalf("got profile %+v and error %v, want ErrNoProfile", got, err)
						}
						return
					}
					compareRequests(t, tr.requests, want.Requests)
					if err != nil {
						t.Fatal(err)
					}
					if got.Subject != want.Subject {
						t.Errorf("Subject = %q, want %q", got.Subject, want.Subject)
					}
					if user := profileFields(got); !maps.EqualFunc(user, dropEmpty(want.User), reflect.DeepEqual) {
						t.Errorf("user\n got %v\nwant %v", user, dropEmpty(want.User))
					}
					if !reflect.DeepEqual(got.Raw, want.Raw) {
						t.Errorf("raw profile\n got %v\nwant %v", got.Raw, want.Raw)
					}
				})
			}
		})
	}
}

// profileFields writes a profile the way upstream returns users.
func profileFields(p *oauth.Profile) map[string]any {
	user := maps.Clone(p.Extra)
	if user == nil {
		user = map[string]any{}
	}
	user["name"], user["email"], user["image"], user["emailVerified"] = p.Name, p.Email, p.Image, p.EmailVerified
	return dropEmpty(user)
}

// dropEmpty removes absent values, which a Go string cannot tell apart, and
// reads flags that upstream passes on as strings.
func dropEmpty(user map[string]any) map[string]any {
	user = maps.Clone(user)
	maps.DeleteFunc(user, func(_ string, v any) bool { return v == nil || v == "" })
	verified, _ := oauth.ParseBool(user["emailVerified"])
	user["emailVerified"] = verified
	return user
}

func compareCall(t *testing.T, name string, want recordedCall, answer any, call func(context.Context, *transport) (*oauth.Tokens, error)) {
	t.Helper()
	tr := &transport{responses: []recordedResponse{{Body: answer}}}
	var got *oauth.Tokens
	var err error
	// The bubble's clock equals the one of the recording.
	synctest.Test(t, func(t *testing.T) { got, err = call(t.Context(), tr) })
	compareRequests(t, tr.requests, want.Requests)
	for _, request := range want.Requests {
		if !request.RefusesRedirects {
			t.Errorf("%s: upstream follows redirects, this package does not", name)
		}
	}
	if want.Error != "" {
		if err == nil {
			t.Errorf("%s: no error, want %s", name, want.Error)
		}
		return
	}
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	if want.Value == nil {
		return
	}
	scopes := []string{}
	for _, scope := range want.Value["scopes"].([]any) {
		scopes = append(scopes, scope.(string))
	}
	wantText := fmt.Sprint(want.Value["tokenType"], want.Value["accessToken"], want.Value["refreshToken"],
		want.Value["idToken"], want.Value["accessTokenExpiresAt"], want.Value["refreshTokenExpiresAt"], scopes)
	gotText := fmt.Sprint(got.TokenType, got.AccessToken, got.RefreshToken,
		orNil(got.IDToken), isoTime(got.AccessTokenExpiresAt), isoTime(got.RefreshTokenExpiresAt), got.Scopes)
	if gotText != wantText {
		t.Errorf("%s tokens\n got %s\nwant %s", name, gotText, wantText)
	}
	if raw, ok := want.Value["raw"]; ok && !reflect.DeepEqual(got.Raw, raw) {
		t.Errorf("%s raw response\n got %v\nwant %v", name, got.Raw, raw)
	}
}

func orNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func isoTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func compareRequests(t *testing.T, got, want []recordedRequest) {
	t.Helper()
	// Some providers send two independent requests at once.
	normalize := func(requests []recordedRequest) []string {
		t.Helper()
		var out []string
		for _, r := range requests {
			u, err := url.Parse(r.URL)
			if err != nil {
				t.Fatal(err)
			}
			if r.Headers["content-type"] == "application/json" {
				r.Body = compactQuery(t, r.Body)
			}
			// The query is compared by value: the libraries escape differently.
			query, err := url.ParseQuery(u.RawQuery)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("%s %s://%s%s ?%v %v %s", r.Method, u.Scheme, u.Host, u.Path, query, r.Headers, r.Body))
		}
		slices.Sort(out)
		return out
	}
	if got, want := normalize(got), normalize(want); !slices.Equal(got, want) {
		t.Errorf("requests\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// compactQuery removes insignificant whitespace from a GraphQL request.
func compactQuery(t *testing.T, body string) string {
	t.Helper()
	var request map[string]string
	if err := json.Unmarshal([]byte(body), &request); err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(request["query"]), " ")
}

func compareRules(t *testing.T, p oauth.Provider, issuer, audience any, algorithms []string, maxAge string, hashed bool) {
	t.Helper()
	list := func(v any) (out []string) {
		switch v := v.(type) {
		case string:
			return []string{v}
		case []any:
			for _, s := range v {
				out = append(out, s.(string))
			}
		}
		return out
	}
	rules := p.(*provider).idToken
	if rules == nil {
		if issuer != nil || audience != nil {
			t.Error("provider has no ID token rules")
		}
		return
	}
	want := fmt.Sprint(list(issuer), list(audience), algorithms, maxAge == "1h", hashed)
	got := fmt.Sprint(rules.Issuers, rules.Audiences, rules.Algorithms, rules.MaxAge == time.Hour, rules.HashedNonce)
	if got != want {
		t.Errorf("ID token rules\n got %s\nwant %s", got, want)
	}
}

var testKey = sync.OnceValue(func() *jose.Key {
	key, err := jose.GenerateRSAKey(jose.RS256, 2048)
	if err != nil {
		panic(err)
	}
	return key.WithID("key-1")
})()

func testToken(t *testing.T, key *jose.Key, claims map[string]any) string {
	t.Helper()
	token, err := jose.Sign(key, jose.Header{}, claims)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
