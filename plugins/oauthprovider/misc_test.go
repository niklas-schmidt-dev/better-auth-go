package oauthprovider_test

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

func TestFieldCodes(t *testing.T) {
	t.Parallel()
	type input struct {
		GrantType    string   `json:"grant_type" check:"string,oneof=authorization_code client_credentials"`
		ResponseType *string  `json:"response_type" check:"string,oneof=code"`
		Resource     *string  `json:"resource"`
		URIs         []string `json:"redirect_uris" check:"min=1,optional"`
	}
	plan := bind.MustFor[input]()
	codes := map[string][3]string{
		"grant_type": {"invalid_request", "unsupported_grant_type", ""}, "response_type": {"", "unsupported_response_type", ""}, "redirect_uris": {"", "", "invalid_redirect_uri"},
	}
	for name, tc := range map[string]struct {
		in          object
		other       string
		code        string
		description string
	}{
		"missing":             {object{}, "", "invalid_request", "grant_type is required"},
		"missing, other code": {object{}, "invalid_client_metadata", "invalid_request", "grant_type is required"},
		"unsupported":         {object{"grant_type": "password"}, "", "unsupported_grant_type", "grant_type must be one of: authorization_code, client_credentials"},
		"only unsupported":    {object{"grant_type": "client_credentials", "response_type": "token"}, "", "unsupported_response_type", "response_type must be one of: code"},
		"twice":               {object{"grant_type": "client_credentials", "response_type": list("code", "token")}, "", "invalid_request", "response_type must not appear more than once"},
		"no code":             {object{"grant_type": "client_credentials", "resource": list("one", "two")}, "", "invalid_request", "resource must not appear more than once"},
		"no code, other":      {object{"grant_type": "client_credentials", "resource": 1}, "invalid_client_metadata", "invalid_client_metadata", "resource must be a string"},
		"any, wrong type":     {object{"grant_type": "client_credentials", "redirect_uris": "nope"}, "", "invalid_redirect_uri", "redirect_uris must be a array"},
		"any, too few":        {object{"grant_type": "client_credentials", "redirect_uris": list()}, "", "invalid_redirect_uri", ""},
	} {
		_, err := plan.DecodeValue(map[string]any(tc.in))
		invalid, ok := errors.AsType[*bind.Error](err)
		if !ok {
			t.Errorf("%s: %v", name, err)
			continue
		}
		code, description := oauthprovider.FieldCodes(tc.other, codes, invalid)
		if code != tc.code || tc.description != "" && description != tc.description {
			t.Errorf("%s: %s, %s", name, code, description)
		}
	}
	if code, description := oauthprovider.FieldCodes("", nil, &bind.Error{}); code != "invalid_request" || description != "Invalid request." {
		t.Errorf("no issue: %s, %s", code, description)
	}
}

func TestSignInAge(t *testing.T) {
	t.Parallel()
	signed := time.UnixMilli(1774295570569)
	for query, want := range map[string]time.Time{
		"ba_iat=1774295570569": signed, "client_id=x": {}, "ba_iat=0": {}, "ba_iat=-5": {}, "ba_iat=abc": {}, "ba_iat=": {}, "ba_iat=Infinity": {}, "ba_iat=9e15": {},
	} {
		if got := oauthprovider.ParseFlow(netx.ParseQuery(query)).IssuedAt(); !got.Equal(want) {
			t.Errorf("%s: %s", query, got)
		}
	}
	page := oauthprovider.ParseFlow(netx.ParseQuery("client_id=abc&exp=1777026604&sig=x&ba_iat=1774295570569&ba_pl=session-1&ba_param=client_id&ba_param=exp"))
	if page.Query() != "client_id=abc" || page.PostLogin() != "session-1" || !page.IssuedAt().Equal(signed) {
		t.Errorf("request is %s for %q", page.Query(), page.PostLogin())
	}
	f := oauthprovider.ParseFlow(netx.ParseQuery("ba_iat=" + strconv.FormatInt(signed.UnixMilli(), 10)))
	for created, want := range map[time.Time]bool{signed: true, signed.Add(time.Second): true, signed.Add(-time.Millisecond): false, {}: false} {
		// When the session was updated does not matter.
		if got := f.SignedInSince(&betterauth.Session{CreatedAt: created, UpdatedAt: signed.Add(time.Hour)}); got != want {
			t.Errorf("signed in at %s: %t", created, got)
		}
	}
	if oauthprovider.ParseFlow(nil).SignedInSince(&betterauth.Session{CreatedAt: signed}) {
		t.Error("a sign-in counts although nobody knows when it was asked for")
	}
}

func TestSafeURLs(t *testing.T) {
	t.Parallel()
	type input struct {
		URL string `json:"url" check:"safeurl"`
	}
	plan := bind.MustFor[input]()
	for raw, valid := range map[string]bool{
		"https://example.com/callback": true, "https://example.com:8443/callback": true,
		"http://localhost:3000/callback": true, "http://localhost/callback": true, "http://127.0.0.1:3000/callback": true, "http://[::1]:3000/callback": true,
		"myapp://callback": true, "com.example.app://oauth/callback": true, "cursor://anysphere.cursor-mcp/oauth/callback": true,
		"http://example.com/callback": false, "http://192.168.1.1/callback": false, "http://10.0.0.1/callback": false,
		"http://localhost.evil.com/callback": false, "http://127.0.0.1.evil.com/callback": false,
		"javascript:alert(1)": false, "JavaScript:alert(1)": false, "data:text/html,<script>alert(1)</script>": false, "vbscript:msgbox(1)": false,
		"https://example.com/callback#fragment": false, "https://example.com/callback#": false, "not-a-url": false, "": false,
	} {
		if _, err := plan.DecodeValue(map[string]any{"url": raw}); (err == nil) != valid {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

// TestTokenKinds covers which kind of access token a request gets.
func TestTokenKinds(t *testing.T) {
	t.Parallel()
	for _, opaque := range []bool{false, true} {
		e := start(t, func(c *config) { anyResource(c); c.OpaqueTokens = opaque })
		for name, c := range map[string]*oauthprovider.ClientInfo{"confidential": e.client(t), "public": e.client(t, public)} {
			for _, resource := range []string{"-", api} {
				t.Run(name+"/opaque "+strconv.FormatBool(opaque)+"/"+strings.TrimPrefix(resource, "https://"), func(t *testing.T) {
					t.Parallel()
					got := e.grant(t, c, params{"resource": resource, "scope": "openid offline_access"})
					if isJWT := strings.Count(got.AccessToken, ".") == 2; isJWT != (resource != "-" && !opaque) {
						t.Errorf("access token is %s", got.AccessToken)
					}
					// Without the jwt plugin only a client with a secret could
					// verify an ID token.
					if (got.IDToken != "") != (!opaque || name == "confidential") || got.RefreshToken == "" {
						t.Errorf("got %+v", got)
					}
					if got.IDToken != "" && opaque && headerOf(t, got.IDToken).Algorithm != "HS256" {
						t.Errorf("header is %+v", headerOf(t, got.IDToken))
					}
					e.userInfo(t, got.AccessToken).Want(t, 200)
				})
			}
		}
	}
}

// TestSessionInClaims checks what extensions learn about an access token.
func TestSessionInClaims(t *testing.T) {
	t.Parallel()
	var input betterauthtest.Recorder[oauthprovider.ClaimsInput]
	e := start(t, func(c *config) {
		anyResource(c)
		c.PostLogin.Reference = func(context.Context, oauthprovider.Interaction) (string, error) { return "ref-1", nil }
		c.Extensions = append(c.Extensions, &oauthprovider.Extension{AccessTokenClaims: func(ctx context.Context, in oauthprovider.ClaimsInput) (map[string]any, error) {
			return nil, input.Record(ctx, in)
		}})
	})
	c := e.client(t, func(in *clientInput) { in.Metadata = map[string]any{"plan": "pro"} })
	e.grant(t, c, params{"resource": api, "scope": "openid email"})
	in := input.Last(t)
	if in.SessionID != e.sessionID(t) || in.GrantType != "authorization_code" || in.ReferenceID != "ref-1" || in.Client.Metadata["plan"] != "pro" ||
		len(in.Resources) != 1 || in.Resources[0] != api || strings.Join(in.Scopes, " ") != "openid email" || in.User.ID != e.userID(t) {
		t.Errorf("got %+v", in)
	}
}

// TestResumeAfterSSO signs in with an identity provider of a company on the way
// to a client.
func TestResumeAfterSSO(t *testing.T) {
	t.Parallel()
	const issuer = "https://idp.example.com"
	idp := betterauthtest.NewIdentityProvider(issuer)
	idp.SetUser(map[string]any{"sub": "sso-resume", "email": "resume@sso-resume.com", "email_verified": true, "name": "Resume User"})
	e := start(t, nil, options{plugins: []betterauth.Plugin{sso.New(sso.Config{})}, server: func(c *betterauth.Config) { c.TrustedOrigins = []string{issuer} }})
	e.Network.Add(idp)
	e.user.Post(t, "/sso/register", object{"providerId": "resume", "issuer": issuer, "domain": "sso-resume.com", "oidcConfig": object{"clientId": "resume", "clientSecret": "resume"}}).Want(t, 200)
	for name, tc := range map[string]struct {
		client *oauthprovider.ClientInfo
		page   string
	}{"code": {e.client(t), callback}, "consent": {e.client(t, needsConsent), "/consent"}} {
		t.Run(name, func(t *testing.T) {
			b := e.Client()
			page := wantPage(t, e.open(t, b, tc.client, nil), "/login")
			at := b.Post(t, "/sign-in/sso", object{"email": "resume@sso-resume.com", "callbackURL": "/dashboard", "oauth_query": page.RawQuery}).Want(t, 200).Decode[object](t)["url"].(string)
			to, err := url.Parse(b.Follow(t, at).Location())
			if err != nil {
				t.Fatal(err)
			}
			wantPage(t, to, tc.page)
			wantQuery(t, to, params{"state": "state-1"})
			if name == "code" {
				decodeTokens(t, e.token(t, tc.client, exchange(to.Query().Get("code"))))
			} else if wantQuery(t, to, params{"client_id": tc.client.ClientID}); to.Query().Get("sig") == "" {
				t.Errorf("sent to %s", to)
			}
		})
	}
}
