package oauthprovider_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	htmltext "html"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const frontchannel = "https://rp.example.com/logout/frontchannel"

func hears(uri string) func(in *clientInput) {
	return func(in *clientInput) { in.FrontchannelLogoutURI = &uri }
}

var frameSource = regexp.MustCompile(`<iframe hidden src="([^"]*)"></iframe>`)

// frames returns the URIs that a logout page loads.
func frames(tb testing.TB, r reply) []*url.URL {
	tb.Helper()
	var out []*url.URL
	for _, m := range frameSource.FindAllStringSubmatch(string(r.Want(tb, 200).Body), -1) {
		u, err := url.Parse(htmltext.UnescapeString(m[1]))
		if err != nil {
			tb.Fatal(err)
		}
		out = append(out, u)
	}
	return out
}

func paths(uris []*url.URL) []string {
	var out []string
	for _, u := range uris {
		out = append(out, u.Path)
	}
	slices.Sort(out)
	return out
}

// also signs the user of b in to another client.
func (e *env) also(tb testing.TB, b browser, c *oauthprovider.ClientInfo) *tokens {
	tb.Helper()
	return decodeTokens(tb, e.token(tb, c, exchange(e.open(tb, b, c, nil).Query().Get("code"))))
}

func TestFrontchannelLogout(t *testing.T) {
	t.Parallel()
	setup := map[string]func(c *config){"with jwt": nil, "opaque tokens": func(c *config) { c.OpaqueTokens = true }}
	for name, change := range setup {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := start(t, change)
			first := e.client(t, mayEnd, hears("https://rp.example.com/first"), func(in *clientInput) { in.FrontchannelLogoutSessionRequired = ptr(true) })
			second := e.client(t, hears("https://rp.example.com/second?a=1&b=2&sid=stale"))
			b, tokens := e.session(t, first)
			also := e.also(t, b, second)
			e.also(t, b, e.client(t))
			sid := claimsOf(t, tokens.IDToken)["sid"]
			if sid == nil || claimsOf(t, also.IDToken)["sid"] != sid {
				t.Errorf("sid is %v and %v", sid, claimsOf(t, also.IDToken)["sid"])
			}
			r := b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {afterLogout}, "state": {`"><b>`}}))
			got := frames(t, r)
			if !slices.Equal(paths(got), []string{"/first", "/second"}) || alive(t, b) {
				t.Errorf("frames are %v", got)
			}
			for _, u := range got {
				q := u.Query()
				if !slices.Equal(q["iss"], []string{e.BaseURL}) || !slices.Equal(q["sid"], []string{sid.(string)}) || u.Path == "/second" && (q.Get("a") != "1" || q.Get("b") != "2") {
					t.Errorf("frame is %s", u)
				}
			}
			page := string(r.Body)
			redirect := htmltext.EscapeString(afterLogout + "?state=" + url.QueryEscape(`"><b>`))
			for _, part := range []string{
				`data-post-logout-redirect-uri="` + redirect + `"`, `<meta http-equiv="refresh" content="3;url=` + redirect + `">`,
				`data-logged-out-message="Logged out."`, `src="https://rp.example.com/second?a=1&amp;b=2&amp;sid=`,
			} {
				if !strings.Contains(page, part) {
					t.Errorf("%s is not in %s", part, page)
				}
			}
			_, script, _ := strings.Cut(page, "<script>")
			script, _, _ = strings.Cut(script, "</script>")
			sum := sha256.Sum256([]byte(script))
			for name, want := range map[string]string{
				"Content-Security-Policy": "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; frame-src https://rp.example.com; script-src 'sha256-" +
					base64.StdEncoding.EncodeToString(sum[:]) + "'",
				"Referrer-Policy": "no-referrer", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Content-Type": "text/html; charset=utf-8", "Location": "",
			} {
				if r.Header.Get(name) != want {
					t.Errorf("%s is %q, want %q", name, r.Header.Get(name), want)
				}
			}
			openID, server := e.documents(t)
			for _, doc := range []object{openID, server} {
				contains(t, doc, object{"frontchannel_logout_supported": true, "frontchannel_logout_session_supported": true})
			}
		})
	}
	e := start(t, nil)
	t.Run("unregistered redirect", func(t *testing.T) {
		t.Parallel()
		b, tokens := e.session(t, e.client(t, mayEnd, hears(frontchannel)))
		r := b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {"https://rp.example.com/evil"}}))
		if len(frames(t, r)) != 1 || strings.Contains(string(r.Body), "/evil") || strings.Contains(string(r.Body), "data-post-logout-redirect-uri=") ||
			!strings.Contains(string(r.Body), `data-logged-out-message="Logged out. The requested post-logout redirect was not registered."`) {
			t.Errorf("answered with %s", r.Body)
		}
	})
	t.Run("nobody to tell", func(t *testing.T) {
		t.Parallel()
		c := e.client(t, mayEnd, hears(frontchannel))
		b, tokens := e.session(t, c)
		if _, err := e.update(t, e.user, c.ClientID, oauthprovider.AdminClientUpdate{ClientChanges: oauthprovider.ClientChanges{FrontchannelLogoutURI: opt.Null[string]()}}); err != nil {
			t.Fatal(err)
		}
		if to := b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {afterLogout}})).Location(); to != afterLogout {
			t.Errorf("sent to %q", to)
		}
	})
	t.Run("broken and disabled clients", func(t *testing.T) {
		t.Parallel()
		c, broken, disabled := e.client(t, mayEnd, hears(frontchannel)), e.client(t, hears("https://rp.example.com/broken")), e.client(t, hears("https://rp.example.com/disabled"))
		b, tokens := e.session(t, c)
		e.also(t, b, broken)
		e.also(t, b, disabled)
		patch[oauthprovider.Client](t, e, db.Patch{"frontchannelLogoutUri": "not a url"}, db.Eq("clientId", broken.ClientID))
		patch[oauthprovider.Client](t, e, db.Patch{"disabled": true}, db.Eq("clientId", disabled.ClientID))
		if got := paths(frames(t, b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}})))); !slices.Equal(got, []string{"/logout/frontchannel"}) {
			t.Errorf("frames are %v", got)
		}
	})
	// The policy of the page names the hosts, which must not add rules to it.
	t.Run("host that is part of the policy", func(t *testing.T) {
		t.Parallel()
		for _, origin := range []string{"https://a;script-src", "https://a,b.example.com", "https://*"} {
			c := e.client(t, mayEnd, hears(frontchannel))
			odd := e.client(t, hears(origin+"/logout"), func(in *clientInput) { in.RedirectURIs = []string{origin + "/callback"} })
			b, tokens := e.session(t, c)
			code := e.open(t, b, odd, params{"redirect_uri": origin + "/callback"}).Query().Get("code")
			decodeTokens(t, e.token(t, odd, exchange(code, form{"redirect_uri": origin + "/callback"})))
			r := b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}}))
			if got, policy := paths(frames(t, r)), r.Header.Get("Content-Security-Policy"); !slices.Equal(got, []string{"/logout/frontchannel"}) || !strings.Contains(policy, "; frame-src https://rp.example.com; script-src 'sha256-") {
				t.Errorf("%s: frames are %v, the policy is %s", origin, got, policy)
			}
		}
	})
	t.Run("after a confirmation", func(t *testing.T) {
		t.Parallel()
		b, _ := e.session(t, e.client(t, hears(frontchannel)))
		wantHTML(t, b.Open(t, endPath(nil)), 200, asksUser)
		if got := paths(frames(t, confirm(t, b))); !slices.Equal(got, []string{"/logout/frontchannel"}) || alive(t, b) {
			t.Errorf("frames are %v", got)
		}
	})
	t.Run("script", func(t *testing.T) {
		t.Parallel()
		b, tokens := e.session(t, e.client(t, mayEnd, hears(frontchannel)))
		r := b.Get(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}, "post_logout_redirect_uri": {afterLogout}}))
		if u := result(t, r); u.String() != afterLogout {
			t.Errorf("sent to %s", u)
		}
	})
	t.Run("session goes on", func(t *testing.T) {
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
		b, tokens := e.session(t, e.client(t, mayEnd, hears(frontchannel)))
		veto = true
		other := b.Clone()
		if got := frames(t, b.Open(t, endPath(url.Values{"id_token_hint": {tokens.IDToken}}))); len(got) != 0 || !alive(t, other) {
			t.Errorf("frames are %v", got)
		}
	})
}

// TestBackchannelTargets checks where logout tokens go.
func TestBackchannelTargets(t *testing.T) {
	t.Parallel()
	public := netip.MustParseAddr("93.184.215.14")
	addrs := func(list ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range list {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	// tell signs a user out of a client whose URI has been changed in the database.
	tell := func(t *testing.T, stored string, lookup func(host string) ([]netip.Addr, error), server func(c *betterauth.Config), sessionless bool) (int, *logs) {
		t.Helper()
		var log logs
		e := start(t, nil, options{server: func(c *betterauth.Config) {
			log.use(c)
			c.LookupHost = func(_ context.Context, host string) ([]netip.Addr, error) { return lookup(host) }
			if server != nil {
				server(c)
			}
		}})
		received := receiver(e, nil)
		c := e.client(t, tellsClient)
		b, _ := e.session(t, c)
		if stored != "" {
			patch[oauthprovider.Client](t, e, db.Patch{"backchannelLogoutUri": stored}, db.Eq("clientId", c.ClientID))
		}
		if sessionless {
			token := b.Get(t, "/get-session").Decode[betterauth.SessionUser](t).Session.Token
			if err := e.Sessions.Delete(t.Context(), token); err != nil {
				t.Fatal(err)
			}
		} else {
			b.Post(t, "/sign-out", nil).Want(t, 200)
		}
		if n := count[oauthprovider.AccessToken](t, e, db.Eq("revoked", nil)); n != 0 {
			t.Errorf("%d tokens are still good", n)
		}
		if strings.Contains(log.String(), "eyJ") {
			t.Error("a token is in the log")
		}
		return len(received()), &log
	}
	resolves := func(list ...string) func(string) ([]netip.Addr, error) {
		return func(string) ([]netip.Addr, error) { return addrs(list...), nil }
	}
	trusting := func(origins ...string) func(c *betterauth.Config) {
		return func(c *betterauth.Config) { c.TrustedOrigins = append(c.TrustedOrigins, origins...) }
	}
	for name, tc := range map[string]struct {
		uri    string
		lookup func(string) ([]netip.Addr, error)
		server func(c *betterauth.Config)
		sent   int
	}{
		"public":                    {"", resolves(public.String()), nil, 1},
		"loopback":                  {"", resolves("127.0.0.1"), nil, 0},
		"private":                   {"", resolves("10.0.0.5"), nil, 0},
		"link-local":                {"", resolves("169.254.169.254"), nil, 0},
		"IPv6":                      {"", resolves("fd00::1"), nil, 0},
		"one of several":            {"", resolves(public.String(), "10.0.0.5"), nil, 0},
		"embedded in IPv6":          {"", resolves("64:ff9b::a00:5"), nil, 0},
		"no address":                {"", resolves(), nil, 0},
		"stored private address":    {"https://10.0.0.5/logout", resolves(public.String()), nil, 0},
		"stored nonsense":           {"not a url", resolves(public.String()), nil, 0},
		"stored localhost":          {"https://localhost/logout", resolves(public.String()), nil, 0},
		"trusted, internal address": {"", resolves("10.0.0.5"), trusting("https://rp.example.com"), 1},
		"trusted by a pattern":      {"", resolves("10.0.0.5"), trusting("https://*.example.com"), 1},
		"trusted by part of a name": {"", resolves("10.0.0.5"), trusting("https://r*.example.com"), 1},
		"trusted by a host pattern": {"", resolves("10.0.0.5"), trusting("*.example.com"), 1},
		"trusted, no address":       {"", resolves(), trusting("https://rp.example.com"), 1},
		"other origin is trusted":   {"", resolves("10.0.0.5"), trusting("https://other.example.com", "http://rp.example.com", "https://rp.example.com:8443"), 0},
		"no pattern matches":        {"", resolves("10.0.0.5"), trusting("https://*.example.org", "http://*.example.com", "https://example.com"), 0},
		"trusted private address":   {"https://10.0.0.5/logout", resolves(), trusting("https://10.0.0.5"), 0},
		"trusted localhost":         {"https://localhost/logout", resolves(public.String()), trusting("https://localhost"), 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sent, log := tell(t, tc.uri, tc.lookup, tc.server, false)
			if sent != tc.sent {
				t.Errorf("%d requests\n%s", sent, log)
			}
			if tc.sent == 0 {
				log.want(t, "back-channel logout skipped")
			}
		})
	}
	t.Run("public address", func(t *testing.T) {
		t.Parallel()
		var log logs
		e := start(t, nil, options{server: func(c *betterauth.Config) {
			log.use(c)
			c.LookupHost = func(context.Context, string) ([]netip.Addr, error) {
				t.Error("an address was looked up")
				return nil, nil
			}
		}})
		e.Network.Handle(public.String(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		b, _ := e.session(t, e.client(t, func(in *clientInput) { in.BackchannelLogoutURI = ptr("https://" + public.String() + "/logout") }))
		b.Post(t, "/sign-out", nil).Want(t, 200)
		if n := len(e.Network.Requests(public.String())); n != 1 {
			t.Errorf("%d requests\n%s", n, &log)
		}
	})
	t.Run("without a request", func(t *testing.T) {
		t.Parallel()
		if sent, _ := tell(t, "", resolves("10.0.0.5"), trusting("https://rp.example.com"), true); sent != 1 {
			t.Errorf("%d requests", sent)
		}
	})
	// The browser that signs out must not choose what is trusted.
	t.Run("trusted by the request", func(t *testing.T) {
		t.Parallel()
		sent, _ := tell(t, "", resolves("10.0.0.5"), func(c *betterauth.Config) {
			c.TrustedOriginsFunc = func(context.Context) ([]string, error) { return []string{"https://rp.example.com"}, nil }
		}, false)
		if sent != 0 {
			t.Errorf("%d requests", sent)
		}
	})
	t.Run("many clients", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil, options{server: func(c *betterauth.Config) {
			c.LookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
				if strings.HasPrefix(host, "internal") {
					return addrs("10.0.0.5"), nil
				}
				return addrs(public.String()), nil
			}
		}})
		b := e.SignIn(t)
		for _, host := range []string{"a.example.com", "internal.example.com", "b.example.com", "internal2.example.com"} {
			e.Network.Handle(host, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			e.also(t, b, e.client(t, func(in *clientInput) { in.BackchannelLogoutURI = ptr("https://" + host + "/logout") }))
		}
		b.Post(t, "/sign-out", nil).Want(t, 200)
		var hosts []string
		for _, r := range e.Network.Requests("") {
			hosts = append(hosts, r.URL.Host)
		}
		if !same(hosts, []string{"a.example.com", "b.example.com"}) {
			t.Errorf("requests to %v", hosts)
		}
	})
	t.Run("registration", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil, options{server: trusting("https://10.0.0.5")})
		in := oauthprovider.AdminCreateClientInput{ClientMetadata: oauthprovider.ClientMetadata{RedirectURIs: []string{callback}}}
		in.BackchannelLogoutURI = ptr("https://10.0.0.5/logout")
		_, err := e.p.API.AdminCreateClient.Call(t.Context(), in, as(e.user))
		wantCallError(t, err, 400, "invalid_client_metadata")
	})
}

// TestLogoutTokenAlgorithm signs logout tokens like the ID tokens of the client.
func TestLogoutTokenAlgorithm(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{jwt: jwt.Config{Keys: jwt.Keys{Additional: []jwt.KeyPair{{Algorithm: jose.ES256}}}}})
	received := receiver(e, nil)
	b := e.SignIn(t)
	for _, algorithm := range []jose.Algorithm{"", jose.ES256} {
		e.also(t, b, e.client(t, tellsClient, func(in *clientInput) {
			if algorithm != "" {
				in.IDTokenAlgorithm = &algorithm
			}
		}))
	}
	b.Post(t, "/sign-out", nil).Want(t, 200)
	var got []string
	j, _ := e.Auth.Plugin[*jwt.Plugin]()
	for _, r := range received() {
		token := r.Form().Get("logout_token")
		if _, err := jose.Verify[map[string]any](t.Context(), token, j.PublishedKeys(), jose.Expect{Issuers: []string{e.BaseURL}, Type: "logout+jwt"}); err != nil {
			t.Error(err)
		}
		got = append(got, string(headerOf(t, token).Algorithm))
	}
	if !same(got, []string{"EdDSA", "ES256"}) {
		t.Errorf("algorithms are %v", got)
	}
}
