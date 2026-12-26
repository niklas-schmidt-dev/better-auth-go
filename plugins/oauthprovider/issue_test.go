package oauthprovider_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const ownGrant = "urn:example:grant:own"

// granting is a server whose extension issues what a test wants, for the user that is
// signed in at the beginning.
type granting struct {
	*env
	c     *oauthprovider.ClientInfo
	x     *oauthprovider.Extension
	issue oauthprovider.Issue
}

func grants(t *testing.T, change func(c *config), opts ...options) *granting {
	t.Helper()
	g := &granting{x: &oauthprovider.Extension{}}
	g.x.Grants = map[string]oauthprovider.GrantHandler{
		ownGrant: func(ctx context.Context, in *oauthprovider.Grant) (oauthprovider.TokenResponse, error) {
			c, err := in.AuthenticateClient(ctx, oauthprovider.ClientAuthOptions{})
			if err != nil {
				return oauthprovider.TokenResponse{}, err
			}
			issue := g.issue
			issue.Client = c.Client
			return in.Issue(ctx, issue)
		},
	}
	var o options
	if len(opts) > 0 {
		o = opts[0]
	}
	o.plugins = append(o.plugins, &extending{"granting", g.x})
	g.env = start(t, func(c *config) {
		withScopes("read")(c)
		anyResource(c)
		if change != nil {
			change(c)
		}
	}, o)
	g.c = g.client(t, func(in *clientInput) {
		in.GrantTypes = []string{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken, oauth.GrantClientCredentials, ownGrant}
		in.MachineScopes = []string{"read"}
	})
	g.issue.User = ptr(g.user.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User)
	g.issue.Scopes = []string{"openid"}
	return g
}

func (g *granting) own(t *testing.T) reply {
	t.Helper()
	return g.token(t, g.c, form{"grant_type": ownGrant})
}

func (g *granting) machine(t *testing.T) reply {
	t.Helper()
	return g.token(t, g.c, form{"grant_type": oauth.GrantClientCredentials})
}

// rows counts all stored tokens.
func (g *granting) rows(t *testing.T) int {
	t.Helper()
	return count[oauthprovider.AccessToken](t, g.env) + count[oauthprovider.RefreshToken](t, g.env)
}

func TestLifetimeForGrant(t *testing.T) {
	t.Parallel()
	type answer struct {
		ttl time.Duration
		err error
	}
	begin := func(t *testing.T, maximum time.Duration) (*granting, *answer, *[]oauthprovider.LifetimeInput, *logs) {
		var a answer
		var inputs []oauthprovider.LifetimeInput
		var log logs
		g := grants(t, func(c *config) {
			c.Lifetimes.MaxAccessToken, c.Lifetimes.MachineToken = maximum, 7*time.Minute
			c.Lifetimes.ForGrant = func(_ context.Context, in oauthprovider.LifetimeInput) (time.Duration, error) {
				inputs = append(inputs, in)
				in.Scopes[0], in.User.Name, in.Client.ClientID = "changed", "changed", "changed"
				return a.ttl, a.err
			}
		}, options{server: log.use})
		return g, &a, &inputs, &log
	}
	t.Run("input", func(t *testing.T) {
		t.Parallel()
		g, a, inputs, _ := begin(t, 0)
		a.ttl = 2 * time.Minute
		tokens := g.grant(t, g.c, params{"scope": offline, "resource": api})
		claims := claimsOf(t, tokens.AccessToken)
		if tokens.ExpiresIn != 120 || tokens.Scope != offline || claims["azp"] != g.c.ClientID || claims["exp"].(float64)-claims["iat"].(float64) != 120 {
			t.Errorf("got %+v with %v", tokens, claims)
		}
		a.ttl = 3 * time.Minute
		if tokens = decodeTokens(t, g.token(t, g.c, refresh(tokens.RefreshToken, form{"scope": "openid offline_access"}))); tokens.ExpiresIn != 180 {
			t.Errorf("a refreshed token lives for %d s", tokens.ExpiresIn)
		}
		if got := decodeTokens(t, g.own(t)); got.ExpiresIn != 180 {
			t.Errorf("a token of an extension lives for %d s", got.ExpiresIn)
		}
		if got := decodeTokens(t, g.machine(t)); got.ExpiresIn != 420 {
			t.Errorf("a token without a user lives for %d s", got.ExpiresIn)
		}
		var types []string
		for _, in := range *inputs {
			types = append(types, in.GrantType)
			if in.User.ID != g.issue.User.ID || in.Scopes[1:] != nil && !slices.Equal(in.Scopes[1:], []string{"offline_access"}) && len(in.Scopes) != 1 {
				t.Errorf("input %+v", in)
			}
		}
		if !slices.Equal(types, []string{oauth.GrantAuthorizationCode, oauth.GrantRefreshToken, ownGrant}) {
			t.Errorf("asked for %q", types)
		}
	})
	t.Run("error", func(t *testing.T) {
		t.Parallel()
		g, a, _, _ := begin(t, 0)
		a.err = oauthprovider.Error(400, "access_denied", "no token now")
		wantError(t, g.token(t, g.c, exchange(g.code(t, g.c, nil))), 400, "access_denied", "no token now")
		if n := g.rows(t); n != 0 {
			t.Errorf("%d tokens are stored", n)
		}
	})
	for name, tc := range map[string]struct {
		maximum, ttl time.Duration
		want         int64
		log          string
	}{
		"zero":                             {0, 0, 3600, "has returned no usable lifetime"},
		"negative":                         {0, -time.Minute, 3600, "has returned no usable lifetime"},
		"below a second":                   {0, 900 * time.Millisecond, 3600, "has returned no usable lifetime"},
		"fraction of a second":             {0, 90*time.Second + 900*time.Millisecond, 90, ""},
		"above the default maximum":        {0, 2 * time.Hour, 3600, "more than Lifetimes.MaxAccessToken"},
		"up to a higher maximum":           {3 * time.Hour, 3 * time.Hour, 3 * 3600, ""},
		"unusable, maximum below the hour": {5 * time.Minute, 0, 300, "has returned no usable lifetime"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g, a, _, log := begin(t, tc.maximum)
			a.ttl = tc.ttl
			if got := g.grant(t, g.c, nil); got.ExpiresIn != tc.want {
				t.Errorf("the token lives for %d s, want %d", got.ExpiresIn, tc.want)
			}
			if tc.log != "" {
				log.want(t, tc.log)
			} else if strings.Contains(log.String(), "ForGrant") {
				t.Errorf("log: %s", log)
			}
		})
	}
	t.Run("maximum alone changes nothing", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.Lifetimes.AccessToken, c.Lifetimes.MaxAccessToken = 2*time.Hour, time.Minute })
		if got := e.grant(t, e.client(t), nil); got.ExpiresIn != 7200 {
			t.Errorf("the token lives for %d s", got.ExpiresIn)
		}
	})
	for _, maximum := range []time.Duration{-time.Second, time.Millisecond, 11 * 365 * 24 * time.Hour} {
		wantStartError(t, nil, func(c *config) { c.Lifetimes.MaxAccessToken = maximum }, "Lifetimes.MaxAccessToken")
	}
}

// TestNotAfter has tokens that end with another one.
func TestNotAfter(t *testing.T) {
	t.Parallel()
	g := grants(t, nil)
	g.issue.NotAfter = time.Now().Add(5 * time.Minute)
	if got := decodeTokens(t, g.own(t)); got.ExpiresAt != g.issue.NotAfter.Unix() {
		t.Errorf("the token ends at %d, want %d", got.ExpiresAt, g.issue.NotAfter.Unix())
	}
	g.issue.NotAfter = time.Now().Add(5 * time.Hour)
	if got := decodeTokens(t, g.own(t)); got.ExpiresIn != 3600 {
		t.Errorf("the token lives for %d s", got.ExpiresIn)
	}
	g.issue.NotAfter = time.Now()
	wantError(t, g.own(t), 400, "invalid_request", "the token this grant derives from has expired")
	// The same without another token.
	e := start(t, func(c *config) { c.Lifetimes.AccessToken = -1 })
	c := e.client(t)
	wantError(t, e.token(t, c, exchange(e.code(t, c, nil))), 400, "invalid_request", "")
}

// policing is a server with callbacks everywhere, which write down that they ran.
type policing struct {
	*granting
	events          []string
	inputs          []oauthprovider.Issuance
	refuse, consume error
	extensionRefuse error
	change          bool
	scopes          string // what the option got, before it changed them
}

func police(t *testing.T) *policing {
	t.Helper()
	p := &policing{}
	p.granting = grants(t, func(c *config) {
		c.BeforeIssue = func(_ context.Context, in oauthprovider.Issuance) error {
			p.events, p.inputs, p.scopes = append(p.events, "option"), append(p.inputs, in), strings.Join(in.Scopes, " ")
			if p.change {
				in.Scopes[0], in.User.ID, in.Client.ClientID = "changed", "changed", "changed"
			}
			return p.refuse
		}
		c.ResponseFields = func(context.Context, oauthprovider.Issuance) (map[string]any, error) {
			p.events = append(p.events, "fields")
			return nil, nil
		}
	})
	p.x.BeforeIssue = func(_ context.Context, in oauthprovider.Issuance) error {
		p.events = append(p.events, "extension")
		if p.change {
			in.Scopes[0] = "changed"
		}
		return p.extensionRefuse
	}
	p.issue = oauthprovider.Issue{
		User: p.issue.User, Scopes: []string{"openid", "offline_access"}, AuthContext: oauthprovider.AuthContext{ACR: "urn:example:loa:2", AMR: []string{"hwk"}},
		Request: map[string]any{"device": "kiosk"},
		Consume: func(context.Context) error { p.events = append(p.events, "consume"); return p.consume },
	}
	return p
}

// want compares the events since the last call.
func (p *policing) want(t *testing.T, events ...string) {
	t.Helper()
	if !slices.Equal(p.events, events) {
		t.Errorf("events %q, want %q", p.events, events)
	}
	p.events = nil
}

func TestBeforeIssue(t *testing.T) {
	t.Parallel()
	denied := oauthprovider.Error(403, "access_denied", "issuance refused")
	t.Run("code", func(t *testing.T) {
		t.Parallel()
		p := police(t)
		tokens := p.grant(t, p.c, params{"scope": offline, "nonce": "n"})
		p.want(t, "extension", "option", "fields")
		in := p.inputs[0]
		if in.GrantType != oauth.GrantAuthorizationCode || in.Client.ClientID != p.c.ClientID || in.User.ID != p.issue.User.ID || in.SessionID != p.sessionID(t) ||
			in.GrantID == "" || in.AuthTime.IsZero() || strings.Join(in.Scopes, " ") != offline || in.Code == nil || *in.Code.Request.Nonce != "n" || in.Confirmation != nil {
			t.Errorf("input %+v", in)
		}
		p.refuse = denied
		before := p.rows(t)
		code := p.code(t, p.c, nil)
		wantNoStore(t, wantError(t, p.token(t, p.c, exchange(code)), 403, "access_denied", "issuance refused"))
		p.want(t, "extension", "option")
		if p.rows(t) != before {
			t.Error("tokens are stored")
		}
		p.refuse = nil
		wantError(t, p.token(t, p.c, exchange(code)), 400, "invalid_grant", "invalid code") // it was used up before

		p.refuse = denied
		wantError(t, p.token(t, p.c, refresh(tokens.RefreshToken)), 403, "access_denied", "")
		p.refuse = nil
		decodeTokens(t, p.token(t, p.c, refresh(tokens.RefreshToken)))
	})
	t.Run("copies", func(t *testing.T) {
		t.Parallel()
		p := police(t)
		p.change = true
		if got := p.grant(t, p.c, nil); got.Scope != "openid" || claimsOf(t, got.IDToken)["aud"] != p.c.ClientID || p.userInfo(t, got.AccessToken).Status != 200 {
			t.Errorf("got %+v", got)
		}
		if p.scopes != "openid" {
			t.Errorf("after the extension the option got the scopes %q", p.scopes)
		}
	})
	t.Run("without a user", func(t *testing.T) {
		t.Parallel()
		p := police(t)
		decodeTokens(t, p.machine(t))
		if in := p.inputs[0]; in.User != nil || in.GrantType != oauth.GrantClientCredentials || in.GrantID != "" || !slices.Equal(in.Scopes, []string{"read"}) {
			t.Errorf("input %+v", in)
		}
		p.refuse = denied
		wantError(t, p.machine(t), 403, "access_denied", "")
	})
	t.Run("proof", func(t *testing.T) {
		t.Parallel()
		p, key := police(t), newProofKey(t)
		code := p.code(t, p.c, nil)
		wantError(t, p.token(t, p.c, exchange(code), withProof("no proof")), 400, "invalid_dpop_proof", "")
		p.want(t)
		decodeTokens(t, p.token(t, p.c, exchange(code), key.forToken(t, p.env)))
		if c := p.inputs[0].Confirmation; c == nil || c.Thumbprint != key.thumbprint(t) {
			t.Errorf("confirmation %+v", c)
		}
	})
	t.Run("extension", func(t *testing.T) {
		t.Parallel()
		p := police(t)
		tokens := decodeTokens(t, p.own(t))
		p.want(t, "extension", "option", "consume", "fields")
		in := p.inputs[0]
		if request, _ := in.Request.(map[string]any); in.GrantType != ownGrant || request["device"] != "kiosk" || in.AuthContext.ACR != "urn:example:loa:2" || !slices.Equal(in.AuthContext.AMR, []string{"hwk"}) {
			t.Errorf("input %+v", in)
		}
		// The next tokens know how the user has signed in.
		for range 2 {
			if id := claimsOf(t, tokens.IDToken); id["acr"] != "urn:example:loa:2" || fmt.Sprint(id["amr"]) != "[hwk]" {
				t.Errorf("ID token has %v", id)
			}
			tokens = decodeTokens(t, p.token(t, p.c, refresh(tokens.RefreshToken)))
		}
		p.events = nil

		before := p.rows(t)
		p.consume = oauthprovider.Error(400, "invalid_grant", "used up")
		wantError(t, p.own(t), 400, "invalid_grant", "used up")
		p.want(t, "extension", "option", "consume")
		p.refuse = denied
		wantError(t, p.own(t), 403, "access_denied", "")
		p.want(t, "extension", "option")
		p.extensionRefuse = oauthprovider.Error(400, "invalid_grant", "not by this extension")
		wantError(t, p.own(t), 400, "invalid_grant", "not by this extension")
		p.want(t, "extension")
		if p.rows(t) != before {
			t.Error("tokens are stored")
		}
	})
}

// TestRecheck has a grant whose approval is withdrawn while its tokens are being stored.
func TestRecheck(t *testing.T) {
	t.Parallel()
	g := grants(t, nil)
	g.issue.Scopes = []string{"openid", "offline_access"}
	calls := 0
	g.issue.Recheck = func(context.Context) error {
		if calls++; g.rows(t) != 2 {
			t.Error("the tokens are not stored yet")
		}
		return nil
	}
	decodeTokens(t, g.own(t))
	if calls != 1 {
		t.Errorf("%d calls", calls)
	}
	remove[oauthprovider.AccessToken](t, g.env)
	remove[oauthprovider.RefreshToken](t, g.env)
	for _, err := range []error{oauthprovider.Error(400, "invalid_grant", "consent revoked"), errStore} {
		g.issue.Recheck = func(context.Context) error { return err }
		r := g.own(t)
		if errors.Is(err, errStore) {
			r.Want(t, 500)
		} else {
			wantError(t, r, 400, "invalid_grant", "consent revoked")
		}
		if n := g.rows(t); n != 0 {
			t.Errorf("%d tokens are left", n)
		}
	}
}

func TestExtensionResponseFields(t *testing.T) {
	t.Parallel()
	forged := map[string]any{}
	for _, name := range []string{"access_token", "token_type", "expires_in", "expires_at", "refresh_token", "scope", "id_token", "issued_token_type", "authorization_details"} {
		forged[name] = "forged"
	}
	var log logs
	var seen []oauthprovider.Issuance
	field := func(name string) *oauthprovider.Extension {
		return &oauthprovider.Extension{Name: name, ResponseFields: func(_ context.Context, in oauthprovider.Issuance) (map[string]any, error) {
			seen = append(seen, in)
			return map[string]any{name: in.GrantType, "shared": name, "option": name}, nil
		}}
	}
	first, second := field("first"), field("second")
	refuse := false
	g := grants(t, func(c *config) {
		c.Extensions = []*oauthprovider.Extension{first, second, {ResponseFields: func(context.Context, oauthprovider.Issuance) (map[string]any, error) { return forged, nil }}}
		c.ResponseFields = func(context.Context, oauthprovider.Issuance) (map[string]any, error) {
			return map[string]any{"option": "option", "access_token": "forged", "refresh_token": "forged", "id_token": "forged", "expires_in": 1}, nil
		}
		c.BeforeIssue = func(context.Context, oauthprovider.Issuance) error {
			if refuse {
				return oauthprovider.Error(400, "access_denied", "")
			}
			return nil
		}
	}, options{server: log.use})
	for _, f := range []func(*testing.T) reply{g.own, g.machine} {
		got := decodeTokens(t, f(t))
		if got.Extra["first"] == nil || got.Extra["second"] != got.Extra["first"] || got.Extra["shared"] != "first" || got.Extra["option"] != "option" || len(got.Extra) != 4 {
			t.Errorf("further members are %v", got.Extra)
		}
		if got.AccessToken == "forged" || got.TokenType != "Bearer" || got.ExpiresIn != 3600 || got.RefreshToken != "" || got.IDToken == "forged" || got.Scope == "forged" {
			t.Errorf("got %+v", got)
		}
	}
	log.want(t, `token="token response"`)
	if in := seen[0]; in.GrantType != ownGrant || in.User.ID != g.issue.User.ID || in.Client.ClientID != g.c.ClientID {
		t.Errorf("input %+v", in)
	}
	seen, refuse = nil, true
	wantError(t, g.own(t), 400, "access_denied", "")
	if len(seen) != 0 {
		t.Error("the fields were computed for a grant that is refused")
	}
}

func TestIssueWithoutIDToken(t *testing.T) {
	t.Parallel()
	calls := 0
	g := grants(t, func(c *config) {
		c.IDTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) { calls++; return nil, nil }
	})
	g.issue.Scopes = []string{"openid", "offline_access"}
	if got := decodeTokens(t, g.own(t)); got.IDToken == "" || got.RefreshToken == "" || calls != 1 {
		t.Errorf("got %+v after %d calls", got, calls)
	}
	g.issue.DisableIDToken = true
	if got := decodeTokens(t, g.own(t)); got.IDToken != "" || got.RefreshToken != "" || calls != 1 || got.Scope != offline {
		t.Errorf("got %+v after %d calls", got, calls)
	}
	g.issue.IDTokenClaims = map[string]any{}
	wantError(t, g.own(t), 500, "server_error", "")
}

func TestActor(t *testing.T) {
	t.Parallel()
	g := grants(t, nil)
	g.issue.Scopes = []string{"openid", "offline_access"}
	g.issue.Actor = &oauthprovider.Actor{Subject: "agent", Kind: oauthprovider.ActorService, Actor: &oauthprovider.Actor{Subject: "human", Kind: oauthprovider.ActorUser}}
	const want = "map[act:map[sub:human sub_profile:user] sub:agent sub_profile:service]"
	for _, resources := range [][]string{nil, {api}} {
		g.issue.Resources = resources
		got := decodeTokens(t, g.own(t))
		if got.RefreshToken != "" {
			t.Error("a refresh token, whose tokens would not have the actor")
		}
		if resources != nil {
			if act := fmt.Sprint(claimsOf(t, got.AccessToken)["act"]); act != want {
				t.Errorf("the token has %s", act)
			}
		}
		if act := fmt.Sprint(g.introspect(t, g.c, got.AccessToken)["act"]); act != want {
			t.Errorf("introspection has %s", act)
		}
	}
	// Also a client can act for another one.
	g.issue.User, g.issue.Scopes = nil, []string{"read"}
	if claims := claimsOf(t, decodeTokens(t, g.own(t)).AccessToken); fmt.Sprint(claims["act"]) != want || claims["sub"] != g.c.ClientID {
		t.Errorf("the token has %v", claims)
	}
}

func TestIssuedDetails(t *testing.T) {
	t.Parallel()
	const second = "https://b.example.com"
	g := grants(t, func(c *config) {
		c.AccessTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
			return map[string]any{"authorization_details": "forged"}, nil
		}
	})
	detail := func(kind string, locations ...string) oauthprovider.Detail {
		return oauthprovider.Detail{Type: kind, Locations: locations, Extra: map[string]any{"amount": 5}}
	}
	g.issue.Scopes = []string{"openid", "offline_access"}
	kinds := func(v any) (out []string) {
		list, _ := v.([]any)
		for _, d := range list {
			m, _ := d.(map[string]any)
			if m["amount"] != 5.0 {
				t.Errorf("detail %v", m)
			}
			out = append(out, fmt.Sprint(m["type"]))
		}
		return out
	}
	g.issue.Resources = []string{api}
	decodeTokens(t, g.own(t)) // creates the resources
	for _, format := range []oauthprovider.TokenFormat{oauthprovider.FormatJWT, oauthprovider.FormatOpaque} {
		patch[oauthprovider.Resource](t, g.env, db.Patch{"accessTokenFormat": string(format)})
		for name, tc := range map[string]struct {
			details   []oauthprovider.Detail
			resources []string
			want      []string
		}{
			"for this resource": {[]oauthprovider.Detail{detail("everywhere"), detail("here", api, "https://c.example.com"), detail("there", second)}, []string{api}, []string{"everywhere", "here"}},
			"none applies":      {[]oauthprovider.Detail{detail("there", second)}, []string{api}, nil},
		} {
			g.issue.Details, g.issue.Resources = tc.details, tc.resources
			got := decodeTokens(t, g.own(t))
			if got.RefreshToken != "" {
				t.Errorf("%s: a refresh token, whose tokens would not have the details", name)
			}
			if response := got.Extra["authorization_details"]; !slices.Equal(kinds(response), tc.want) || tc.want == nil && response != nil {
				t.Errorf("%s: the response has %v", name, response)
			}
			if format == oauthprovider.FormatJWT {
				if claim := claimsOf(t, got.AccessToken)["authorization_details"]; !slices.Equal(kinds(claim), tc.want) || tc.want == nil && claim != nil {
					t.Errorf("%s: the token has %v", name, claim)
				}
			}
			if claim := g.introspect(t, g.c, got.AccessToken)["authorization_details"]; !slices.Equal(kinds(claim), tc.want) || tc.want == nil && claim != nil {
				t.Errorf("%s: introspection has %v", name, claim)
			}
		}
	}
	g.issue.Details = nil
	if got := decodeTokens(t, g.own(t)); got.RefreshToken == "" {
		t.Error("no refresh token without details")
	}
}

// TestStoredClaims has claims of a grant on an opaque token.
func TestStoredClaims(t *testing.T) {
	t.Parallel()
	g := grants(t, func(c *config) {
		c.AccessTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
			return map[string]any{"level": "option"}, nil
		}
	})
	g.x.AccessTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
		return map[string]any{"level": "extension", "only": "extension", "from": "extension"}, nil
	}
	g.issue.AccessTokenClaims = map[string]any{"level": "grant", "from": "grant", "when": time.Unix(0, 0).UTC(), "nested": map[string]any{"a": []int{1}}, "sub": "forged", "cnf": "forged"}
	for _, resources := range [][]string{nil, {api}} {
		g.issue.Resources = resources
		in := g.introspect(t, g.c, decodeTokens(t, g.own(t)).AccessToken)
		if in["level"] != "option" || in["only"] != "extension" || in["from"] != "grant" || in["when"] != "1970-01-01T00:00:00.000Z" ||
			fmt.Sprint(in["nested"]) != "map[a:[1]]" || in["sub"] != g.issue.User.ID || in["cnf"] != nil {
			t.Errorf("introspection is %v", in)
		}
	}
	row := only[oauthprovider.AccessToken](t, g.env)
	if _, ok := row.Claims["sub"]; ok || len(row.Claims) != 4 {
		t.Errorf("stored %v", row.Claims)
	}
	remove[oauthprovider.AccessToken](t, g.env)
	g.issue.AccessTokenClaims, g.issue.Resources = nil, nil
	decodeTokens(t, g.own(t))
	if row := only[oauthprovider.AccessToken](t, g.env); row.Claims != nil {
		t.Errorf("stored %v", row.Claims)
	}
}

// TestStrategyConfirmation has a client that proves a key when it authenticates.
func TestStrategyConfirmation(t *testing.T) {
	t.Parallel()
	const method = "example_mtls"
	var proven *oauthprovider.Confirmation
	g := grants(t, boundResource)
	e := start(t, func(c *config) {
		withScopes("read")(c)
		boundResource(c)
		c.Extensions = []*oauthprovider.Extension{{ClientAuth: map[string]oauthprovider.ClientAuthenticator{method: {
			AssertionTypes: []string{"urn:example:mtls"},
			Authenticate: func(_ context.Context, a oauthprovider.Assertion) (*oauthprovider.AssertedClient, error) {
				return &oauthprovider.AssertedClient{ClientID: a.ClientID, Confirmation: proven}, nil
			},
		}}}}
	})
	c := e.client(t, machine("read"), func(in *clientInput) { in.AuthMethod = ptr(method) })
	strict := e.client(t, machine("read"), func(in *clientInput) { in.AuthMethod, in.DPoPBound = ptr(method), ptr(true) })
	request := func(c *oauthprovider.ClientInfo, change ...form) reply {
		f := form{"grant_type": oauth.GrantClientCredentials, "client_id": c.ClientID, "client_assertion": "x", "client_assertion_type": "urn:example:mtls"}
		for _, more := range change {
			for k, v := range more {
				f[k] = v
			}
		}
		return e.token(t, nil, f)
	}
	proven = &oauthprovider.Confirmation{Certificate: "certificate"}
	got := decodeTokens(t, request(c))
	if row := only[oauthprovider.AccessToken](t, e); got.TokenType != "Bearer" || row.Confirmation == nil || *row.Confirmation != *proven {
		t.Errorf("got %+v, stored %+v", got, row.Confirmation)
	}
	const unmet = "A DPoP-bound access token is required"
	// A grant with a code or something like it finds that out before it uses that up.
	consumed := false
	g.issue.Confirmation, g.issue.Resources = proven, []string{bound}
	g.issue.Consume = func(context.Context) error { consumed = true; return nil }
	wantError(t, g.own(t), 400, "invalid_dpop_proof", unmet)
	if consumed {
		t.Error("the credential is used up")
	}
	g.issue.Resources = nil
	wantError(t, request(strict), 400, "invalid_dpop_proof", unmet)
	wantError(t, request(c, form{"resource": bound}), 400, "invalid_dpop_proof", unmet)
	proven = &oauthprovider.Confirmation{Thumbprint: "key"}
	if got := decodeTokens(t, request(strict, form{"resource": bound})); got.TokenType != "DPoP" {
		t.Errorf("got %+v", got)
	}
	for _, proven = range []*oauthprovider.Confirmation{{}, {Thumbprint: "a", Certificate: "b"}} {
		wantError(t, request(c), 500, "server_error", "invalid confirmation in ClientAuth."+method+": it must have exactly one of jkt or x5t#S256")
		// The same from a grant.
		g.issue.Confirmation = proven
		wantError(t, g.own(t), 500, "server_error", "invalid confirmation in Issue: it must have exactly one of jkt or x5t#S256")
	}
}
