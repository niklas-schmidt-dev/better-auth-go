package netx

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOrigins(t *testing.T) {
	t.Parallel()
	type check struct {
		target string
		want   bool
	}
	for _, c := range []struct {
		name    string
		origins []string
		checks  []check
	}{
		{"exact origin", []string{"https://trusted.com"}, []check{
			{"https://trusted.com", true}, {"https://trusted.com/some/path", true}, {"https://TRUSTED.com:443/", true},
			{"https://trusted.com.malicious.com", false}, {"http://sub-domain.trusted.com", false}, {"http://trusted.com", false},
			{"https://trusted.com@evil.com", false}, {`https://evil.com\@trusted.com`, false},
		}},
		{"host wildcard", []string{"*.my-site.com"}, []check{
			{"https://sub-domain.my-site.com", true}, {"https://sub-domain.my-site.com/callback", true}, {"http://another-sub.my-site.com/callback", true},
			{"https://my-site.com", false}, {"malicious.com?.my-site.com", false}, {"https://malicious.com?.my-site.com", false}, {"https://malicious.com/.my-site.com", false},
		}},
		{"host wildcard with other schemes", []string{"*.my-site.com", "**"}, []check{
			{"myapp://app.my-site.com/cb", true}, {"javascript://app.my-site.com/%0aalert(1)", false}, {"JavaScript://app.my-site.com/", false},
			{"data://app.my-site.com/x", false}, {"vbscript://app.my-site.com/x", false},
		}},
		{"origin wildcard", []string{"https://*.protocol-site.com"}, []check{{"https://api.protocol-site.com", true}, {"https://a.b.protocol-site.com", true}, {"http://api.protocol-site.com", false}, {"nonsense", false}}},
		{"custom scheme wildcard", []string{"exp://10.0.0.*:*/*", "exp://192.168.*.*:*/*", "exp://172.*.*.*:*/*"}, []check{
			{"exp://10.0.0.29:8081/--/", true}, {"exp://192.168.1.100:8081/--/", true}, {"exp://172.16.0.1:8081/--/", true}, {"exp://203.0.113.0:8081/--/", false},
		}},
		{"question mark in a host", []string{"myapp://h?st/cb"}, []check{
			{"myapp://h/other", false}, {"myapp://h/cb", false}, {"myapp://host/cb", true}, {"myapp://host/cb?next=/other", true}, {"myapp://host/cb/../other", false}, {"myapp://host@other/cb", false},
		}},
		{"question mark in a path", []string{"myapp://host/c?b"}, []check{{"myapp://host/c", false}, {"myapp://host/cab", true}, {"myapp://host/c/b", false}}},
		{"address wildcard, custom scheme", []string{"exp://192.168.*.*:*/**"}, []check{
			{"exp://192.168.attacker.com:80/--/", false}, {"exp://192.168.1.attacker.com:80/--/", false}, {"exp://10.0.0.29:8081/path", false},
			{"exp://192.168.1.100:8081/path", true}, {"exp://192.168.50.200:19000/auth/callback", true}, {"exp://192.168.999.999:8081/--/", false},
			{"exp://192.168.1.256:8081/--/", false}, {"exp://192.168.010.1:8081/--/", false}, {"exp://192.168.255.0:8081/--/", true},
		}},
		{"short address wildcard, custom scheme", []string{"exp://192.168.*:*/**"}, []check{{"exp://192.168.attacker.com:80/--/", false}, {"exp://192.168.1.20:8081/--/", true}}},
		{"address wildcard, origin", []string{"http://192.168.*.*:*"}, []check{{"http://192.168.attacker.com:8080", false}, {"http://192.168.1.20:8080", true}, {"http://192.168.999.999:8080", false}}},
		{"address wildcard, host", []string{"192.168.*.*:*"}, []check{{"https://192.168.attacker.com:8080", false}, {"https://192.168.1.20:8080", true}}},
		{"short address wildcard, host", []string{"10.*"}, []check{{"https://10.attacker.com", false}, {"https://10.0.0.5", true}, {"https://0xa.5", true}}},
		{"deep subdomains", []string{"http://*.example.com", "https://**.example.com"}, []check{{"http://api.app.example.com", true}, {"https://api.app.example.com", true}}},
		{"custom scheme with a host", []string{"myapp://callback"}, []check{
			{"myapp://callback", true}, {"myapp://callback/", true}, {"myapp://callback/path", true}, {"myapp://callback?token=x", true}, {"myapp://callback#frag", true},
			{"myapp://callback.attacker.tld", false}, {"myapp://callback.attacker.tld/path", false}, {"otherapp://callback", false},
			{"myapp://CALLBACK", true}, {"MyApp://Callback", true}, {"myapp://callback?" + strings.Repeat("#", 10000) + "\n\n", false},
		}},
		{"custom scheme without a host", []string{"exp://", "myapp:/"}, []check{
			{"exp://192.168.1.5:8081/--/", true}, {"exp://localhost:8081/--/", true}, {"myapp:/", true}, {"myapp://", true}, {"myapp:/auth/callback", true}, {"myapp://other-host/path", true}, {"evil://anything", false},
		}},
		{"custom scheme with a path", []string{"myapp://host/cb"}, []check{
			{"myapp://host/cb", true}, {"myapp://host/cb/extra", true}, {"myapp://host/cbx", false}, {"myapp://host/other", false},
			{"myapp://host/cb/../evil", false}, {"myapp://host/cb/%2e%2e/evil", false}, {"myapp://host/cb%2f..%2fevil", false}, {"myapp://host/../../cb", true},
		}},
		{"broken escapes do not hide dot segments", []string{"myapp://host/cb"}, []check{
			{"myapp://host/cb/%2e%2e/evil%zz", false}, {"myapp://host/cb/%2e%2e/evil%", false}, {"myapp://host/cb/%2E%2e/evil%c0", false}, {"myapp://host/cb/x%zz%2f..%2f%2e%2e/evil", false},
			{"myapp://host/cb/100%", true}, {"myapp://host/cb/%zz/x", true}, {"myapp://host/cb/%ff", true}, {"myapp://host/%c0/../cb", true},
		}},
		{"path with a broken escape", []string{"myapp://host/a%20b%zz"}, []check{{"myapp://host/a%20b%zz", true}, {"myapp://host/a%20b%zz/x", true}, {"myapp://host/a%20b", false}}},
		{"everything below an origin", []string{"https://example.com/**"}, []check{
			{"https://example.com", true}, {"https://example.com/", true}, {"https://example.com/a/b?c", true},
			{"https://example.com.evil.com", false}, {"https://example.community/", false}, {"https://example.com:8443", false}, {"https://www.example.com", false}, {"http://example.com", false},
		}},
		{"everything below a wildcard origin", []string{"https://*.example.com/**"}, []check{{"https://a.example.com/x", true}, {"https://a.example.com.evil.com/x", false}, {"https://example.com", false}}},
		{"everything below a path", []string{"myapp://host/cb/**"}, []check{
			{"myapp://host/cb", true}, {"myapp://host/cb/", true}, {"myapp://host/cb/a/b?c", true}, {"myapp://host/cb-evil", false}, {"myapp://host/cbx/a", false}, {"myapp://host/cb/%2e%2e/evil%zz", false},
			{"myapp://host.evil.com/cb", false}, {"myapp://host", false},
		}},
		{"everything below a custom scheme with a host", []string{"myapp://host/**"}, []check{{"myapp://host", true}, {"myapp://host/a/b", true}, {"myapp://host.evil.com", false}, {"myapp://hosts/a", false}}},
		{"all web origins", []string{"https://**"}, []check{{"https://a.example.com/x", true}, {"http://a.example.com", false}}},
		{"paths need TrustsRedirect", []string{"https://trusted.com"}, []check{{"/", false}, {"/some-absolute-url", false}, {"/my-team/~settings/account", false}}},
		{"no origins", []string{""}, []check{{"https://trusted.com", false}, {"", false}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			origins := ParseOrigins(c.origins...)
			for _, check := range c.checks {
				if got := origins.Trusts(check.target); got != check.want {
					t.Errorf("%q trusts %.80q = %v", c.origins, check.target, got)
				}
				if !strings.HasPrefix(check.target, "/") && origins.TrustsRedirect(check.target) != check.want {
					t.Errorf("%q trusts redirect %.80q = %v", c.origins, check.target, !check.want)
				}
			}
		})
	}
}

func TestIsSafePath(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		want  bool
		paths []string
	}{
		{"plain", true, []string{"/", "/dashboard"}},
		{"query", true, []string{"/dashboard?email=123@email.com", "/dashboard+page?test=123+456"}},
		{"tilde", true, []string{"/my-team/~settings/account", "/~settings?next=/~account"}},
		{"any legal character", true, []string{"/docs/!$&'()*+,;=:@~", "/café#profile", "/search?next=/settings?tab=security", "/callback?next=%2Fdashboard", "/profile#section?tab=security", "/#%2f%2fevil.com"}},
		{"other host", false, []string{"//evil.com", "///evil.com", `/\evil.com`, `/\/\/evil.com`}},
		{"encoded separator", false, []string{"/%2f/evil.com", "/%2F/evil.com", "/%5c/evil.com", "/%5C/evil.com", "/safe/%2f/evil.com", "/safe/%5C/evil.com", "/%2f/evil.com#section", "/..%2F..%2Fevil.com"}},
		{"two slashes after dot segments", false, []string{"/.//app.example.org", "/a/..//app.example.org", "/./.././/app.example.org/x", "/%2e//app.example.org", "/a/%2E%2e//app.example.org?x=1#y"}},
		{"slashes inside", true, []string{"/a//b", "/docs/./x", "/docs/../x//y"}},
		{"control character", false, []string{"/\x00evil.com", "/\x7fevil.com", "/\u0085evil.com", "/\t/evil.com", "/\n/evil.com", "/\r/evil.com"}},
		{"not a path", false, []string{"", "x", "javascript:alert('xss')", "data:text/html,<script>alert('xss')</script>"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			origins := ParseOrigins("https://app.example.com")
			for _, path := range c.paths {
				if got := IsSafePath(path); got != c.want {
					t.Errorf("IsSafePath(%q) = %v", path, got)
				}
				if got := origins.TrustsRedirect(path); got != c.want {
					t.Errorf("TrustsRedirect(%q) = %v", path, got)
				}
			}
		})
	}
}

// Redirect targets are checked before anything else is known about a request, so
// a long one must not take more than linear time.
func TestLongURL(t *testing.T) {
	t.Parallel()
	target := "https://" + strings.Repeat("@", 200_000) + "evil.example"
	start := time.Now()
	if ParseOrigins("https://app.example").TrustsRedirect(target) {
		t.Error("trusted")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("a URL of %d bytes took %v", len(target), took)
	}
	u, err := ParseURL("https://a@b:c@d:e@host/")
	if err != nil || u.Username != "a%40b" || u.Password != "c%40d%3Ae" || u.Host() != "host" {
		t.Errorf("%+v, %v", u, err)
	}
}

func TestCheckURL(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name           string
		uri            string
		redirect, safe error
	}{
		{"https", "https://example.com/cb", nil, nil},
		{"http", "http://example.com/cb", nil, ErrInsecureRedirect},
		{"http on a private network", "http://192.168.1.50/cb", nil, ErrInsecureRedirect},
		{"http on localhost", "http://localhost:3000/cb", nil, nil},
		{"http on a loopback address", "http://127.0.0.1/cb", nil, nil},
		{"http on an odd loopback address", "http://0x7f.1/cb", nil, nil},
		{"app scheme", "myapp://callback", nil, nil},
		{"javascript", "javascript:alert(1)", ErrDangerousScheme, ErrDangerousScheme},
		{"hidden javascript", " java\nscript:alert(1)", ErrDangerousScheme, ErrDangerousScheme},
		{"data", "data:text/html,x", ErrDangerousScheme, ErrDangerousScheme},
		{"vbscript", "vbscript:x", ErrDangerousScheme, ErrDangerousScheme},
		{"fragment", "https://example.com/cb#token", ErrRedirectFragment, ErrRedirectFragment},
		{"empty fragment", "https://example.com/cb#", ErrRedirectFragment, ErrRedirectFragment},
		{"relative", "/cb", ErrUnparsableURL, ErrUnparsableURL},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if err := CheckRedirectURI(c.uri); !same(err, c.redirect) {
				t.Errorf("CheckRedirectURI = %v, want %v", err, c.redirect)
			}
			if err := CheckSafeURL(c.uri); !same(err, c.safe) {
				t.Errorf("CheckSafeURL = %v, want %v", err, c.safe)
			}
		})
	}
}

func same(got, want error) bool {
	return got == nil && want == nil || got != nil && want != nil && got.Error() == want.Error()
}

func TestDangerousScheme(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name    string
		want    bool
		targets []string
	}{
		{"code", true, []string{"javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "vbscript:msgbox(1)"}},
		{"mixed case", true, []string{"JavaScript:alert(1)", "JAVASCRIPT:alert(1)"}},
		{"harmless", false, []string{"https://example.com/callback", "http://localhost:3000/callback", "/dashboard", "myapp://callback"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			for _, target := range c.targets {
				u, err := ParseURL(target)
				if got := err == nil && isDangerous(u.Scheme); got != c.want {
					t.Errorf("isDangerous(%q) = %v", target, got)
				}
			}
		})
	}
}

func TestNativeAppURI(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		uri                   string
		reverseDomain, native bool
	}{
		{"com.example.app:/callback", true, true},
		{"com.example.app:callback", false, false},
		{"com.example.app:///callback", false, false},
		{"com.example.app://host/callback", false, true},
		{"cursor://anysphere.cursor-mcp/oauth/callback", false, true},
		{"cursor://anysphere.cursor-mcp", false, false},
		{"cursor://anysphere.cursor-mcp?x=1", false, false},
		{"myapp:/callback", false, false},
		{"https://example.com/cb", false, false},
		{"file://host/callback", false, false},
		{"ws://host/callback", false, false},
		{"wss://host/callback", false, false},
		{"blob://host/callback", false, false},
		{"about://host/callback", false, false},
		{"view-source://host/callback", false, false},
	} {
		t.Run(c.uri, func(t *testing.T) {
			t.Parallel()
			u, err := ParseURL(c.uri)
			if err != nil {
				t.Fatal(err)
			}
			if got := IsReverseDomainURI(u); got != c.reverseDomain {
				t.Errorf("IsReverseDomainURI = %v", got)
			}
			if got := IsNativeAppURI(u); got != c.native {
				t.Errorf("IsNativeAppURI = %v", got)
			}
		})
	}
}

func TestAppendQuery(t *testing.T) {
	t.Parallel()
	denied := Params("error", "access denied")
	for _, c := range []struct {
		name, target string
		params       Query
		want         string
	}{
		{"path with fragment", "/login#step2", denied, "/login?error=access+denied#step2"},
		{"URL with query and fragment", "https://example.com/login?lang=ko#step2", denied, "https://example.com/login?lang=ko&error=access+denied#step2"},
		{"custom scheme", "myapp://callback#step2", denied, "myapp://callback?error=access+denied#step2"},
		{"existing encoding", "/search?q=hello%20world&next=~#results", denied, "/search?q=hello%20world&next=~&error=access+denied#results"},
		{"trailing separator", "/login?source=oauth&#retry", denied, "/login?source=oauth&error=access+denied#retry"},
		{"empty fragment", "/login#", denied, "/login?error=access+denied#"},
		{"empty fragment of a URL", "https://example.com/login#", denied, "https://example.com/login?error=access+denied#"},
		{"backslashes", `/callback?next=\foo#\bar`, denied, `/callback?next=\foo&error=access+denied#\bar`},
		{"no parameters", "/login?#step2", nil, "/login?#step2"},
		{"order", "/x", Params("z", "1", "a", "2", "z", "3"), "/x?z=1&a=2&z=3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if got, err := AppendQuery(c.target, c.params); err != nil || got != c.want {
				t.Errorf("AppendQuery = %q, %v; want %q", got, err, c.want)
			}
		})
	}
	t.Run("ambiguous", func(t *testing.T) {
		t.Parallel()
		for _, target := range []string{"//evil.example.com", "//better-auth.invalid/path", `/\better-auth.invalid/path`, "relative", "", "/.//app.example.org", "/a/..//app.example.org"} {
			for _, params := range []Query{denied, nil} {
				if got, err := AppendQuery(target, params); err == nil {
					t.Errorf("AppendQuery(%q) = %q", target, got)
				}
			}
		}
	})
}

func TestQuery(t *testing.T) {
	t.Parallel()
	q := ParseQuery("a=1&b=2&a=3&c;d=%zz")
	if v, ok := q.Get("a"); !ok || v != "1" {
		t.Errorf("Get(a) = %q, %v", v, ok)
	}
	if _, ok := q.Get("missing"); ok {
		t.Error("Get(missing) succeeded")
	}
	if v := q.Values(); len(v["a"]) != 2 || v.Get("c;d") != "%zz" {
		t.Errorf("Values = %v", v)
	}
	q.Set("a", "x")
	q.Set("new", "y")
	q.Del("b")
	if got, want := q.String(), "a=x&c%3Bd=%25zz&new=y"; got != want {
		t.Errorf("String = %q, want %q", got, want)
	}
}

func TestFormEncoding(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{"a b": "a+b", "~*": "%7E*", "+&=": "%2B%26%3D", "é": "%C3%A9", "a\xffb": "a%EF%BF%BDb"} {
		if got := EscapeForm(text); got != want {
			t.Errorf("EscapeForm(%q) = %q, want %q", text, got, want)
		}
		if got := UnescapeForm(want); got != strings.ToValidUTF8(text, "\uFFFD") {
			t.Errorf("UnescapeForm(%q) = %q", want, got)
		}
	}
	if q := Params("a", "1"); !q.Has("a") || q.Has("b") {
		t.Errorf("Has is wrong for %v", q)
	}
	defer func() {
		if recover() == nil {
			t.Error("Params accepted a name without a value")
		}
	}()
	//lint:ignore SA5012 this is the mistake under test
	Params("a", "1", "b")
}

func TestIsBrowserFetch(t *testing.T) {
	t.Parallel()
	for mode, want := range map[string]bool{"cors": true, "navigate": false, "": false} {
		if got := IsBrowserFetch(http.Header{"Sec-Fetch-Mode": {mode}}); got != want {
			t.Errorf("mode %q: %v", mode, got)
		}
	}
	if IsBrowserFetch(nil) {
		t.Error("no headers: true")
	}
}

func TestPlaceholderEmail(t *testing.T) {
	t.Parallel()
	if got, err := PlaceholderEmail("account-id", "namespace"); err != nil || got != "account-id@namespace.placeholder.invalid" {
		t.Errorf("PlaceholderEmail = %q, %v", got, err)
	}
	if other, err := PlaceholderEmail("account-id", "second"); err != nil || other != "account-id@second.placeholder.invalid" {
		t.Errorf("PlaceholderEmail = %q, %v", other, err)
	}
	if got, err := PlaceholderEmail("account-id", ""); err == nil {
		t.Errorf("an empty namespace gives %q", got)
	}
}

func FuzzURL(f *testing.F) {
	for _, seed := range []string{"https://a.com", "x:/.//b", "file:C|/x/..", "http://0x7f.1:80", "http://[::1]", "javascript:a", "http://é.com/%2e%2e?'#`", "blob:https://a"} {
		f.Add(seed, "https://b.example/p?q")
	}
	f.Fuzz(func(t *testing.T, raw, base string) {
		u, err := ParseURL(raw)
		if err == nil {
			again, err := ParseURL(u.String())
			if err != nil || again.String() != u.String() || again.Host() != u.Host() {
				t.Fatalf("%q parses to %q, which parses to %q, %v", raw, u, again, err)
			}
			if origin := u.Origin(); origin != "" && u.Scheme != "blob" && !ParseOrigins(origin).Trusts(raw) && !strings.HasPrefix(raw, "/") && u.Scheme != "ws" && u.Scheme != "wss" && u.Scheme != "ftp" && !hasWildcard(origin) {
				t.Fatalf("%q is not trusted by its own origin %q", raw, origin)
			}
		}
		if b, err := ParseURL(base); err == nil {
			_, _ = b.Resolve(raw)
		}
		if IsSafePath(raw) {
			if u, err := ownURL.Resolve(raw); err != nil || u.Host() != "better-auth.invalid" {
				t.Fatalf("safe path %q leads to %v, %v", raw, u, err)
			}
		}
		ParseOrigins(base).TrustsRedirect(raw)
		ParseGlob(base).Match(raw)
		classifyHost(raw)
		ParseQuery(raw)
		_, _ = AppendQuery(raw, Params("a", base))
	})
}

func BenchmarkTrusts(b *testing.B) {
	origins := ParseOrigins("https://app.example.com", "*.example.com", "myapp://")
	for b.Loop() {
		if !origins.Trusts("https://www.example.com/path?query") {
			b.Fatal("not trusted")
		}
	}
}

func TestOriginsLists(t *testing.T) {
	t.Parallel()
	origins := ParseOrigins("https://app.example.com", "https://*.example.com", "myapp://")
	for origin, want := range map[string]bool{
		"https://app.example.com": true, "https://other.example.com": false, "https://*.example.com": false, "http://app.example.com": false, "myapp://": true, "": false,
	} {
		if got := origins.Lists(origin); got != want {
			t.Errorf("Lists(%q) = %t", origin, got)
		}
	}
}
