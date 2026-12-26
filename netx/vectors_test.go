package netx

import (
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// vectors.json holds results of Node's URL implementation and of the published
// upstream packages. See testdata/gen.mjs.
func vector(t *testing.T, name string) []any {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	if err := jsonx.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	list, _ := all[name].([]any)
	if len(list) == 0 {
		t.Fatalf("no vectors named %q", name)
	}
	return list
}

func texts(v any) []string {
	list, _ := v.([]any)
	out := make([]string, len(list))
	for i, e := range list {
		out[i], _ = e.(string)
	}
	return out
}

func TestURLVectors(t *testing.T) {
	t.Parallel()
	for _, v := range vector(t, "urls") {
		v := v.([]any)
		input, base := v[0].(string), v[1].(string)
		u, err := ParseURL(input)
		if base != "" {
			b, baseErr := ParseURL(base)
			if baseErr != nil {
				t.Fatalf("base %q: %v", base, baseErr)
			}
			u, err = b.Resolve(input)
		}
		if v[2] == nil {
			if err == nil {
				t.Errorf("%q (base %q) = %q, want an error", input, base, u)
			}
			continue
		}
		want := texts(v[2])
		if err != nil {
			t.Errorf("%q (base %q): %v, want %q", input, base, err, want[0])
			continue
		}
		hash := ""
		if u.Fragment != "" {
			hash = "#" + u.Fragment
		}
		origin := u.Origin()
		if origin == "" {
			origin = "null"
		}
		got := []string{u.String(), u.Username, u.Password, u.Host(), u.Port, u.Path, u.Search(), hash, origin}
		if !slices.Equal(got, want) {
			t.Errorf("%q (base %q)\n got %q\nwant %q", input, base, got, want)
		}
	}
}

func TestIPVectors(t *testing.T) {
	t.Parallel()
	for _, v := range vector(t, "ips") {
		v := v.([]any)
		text := v[0].(string)
		addr, ok := ParseIP(text)
		if ok != (v[1] != nil) {
			t.Errorf("ParseIP(%q) = %v, %v", text, addr, ok)
			continue
		}
		if !ok {
			continue
		}
		want := texts(v[1])
		for i, subnet := range []int{0, 128, 48, 57, -1} {
			if got := NormalizeIP(addr, subnet); got != want[i] {
				t.Errorf("NormalizeIP(%q, %d) = %s, want %s", text, subnet, got, want[i])
			}
		}
	}
	for _, v := range vector(t, "cidrs") {
		v := v.([]any)
		if prefixes, err := ParseProxies(v[0].(string)); (err == nil) != v[1].(bool) {
			t.Errorf("ParseProxies(%q) = %v, %v", v[0], prefixes, err)
		}
	}
}

func TestForwardedChainVectors(t *testing.T) {
	t.Parallel()
	for _, v := range vector(t, "chains") {
		v := v.([]any)
		proxies, err := ParseProxies(texts(v[1])...)
		if err != nil {
			t.Fatal(err)
		}
		c := ClientIP{TrustedProxies: proxies, IPv6Subnet: 128}
		got, ok := c.FromHeader(http.Header{"X-Forwarded-For": {v[0].(string)}})
		if want, wantOK := v[2].(string); got != want || ok != wantOK {
			t.Errorf("%q behind %v = %q, %v; want %v", v[0], v[1], got, ok, v[2])
		}
	}
}

func TestHostVectors(t *testing.T) {
	t.Parallel()
	for _, v := range vector(t, "hosts") {
		v := texts(v)
		h := ParseHost(v[0])
		literal := "fqdn"
		if h.Addr.Is4() {
			literal = "ipv4"
		} else if h.Addr.Is6() {
			literal = "ipv6"
		}
		if got := []string{v[0], h.Kind.String(), literal, h.Canonical}; !slices.Equal(got, v) {
			t.Errorf("ParseHost = %q, want %q", got, v)
		}
	}
}

func TestGlobVectors(t *testing.T) {
	t.Parallel()
	samples := texts(any(vector(t, "globSamples")))
	for _, v := range vector(t, "globs") {
		v := v.([]any)
		g, want := ParseGlob(v[0].(string)), texts(v[1])
		for _, s := range samples {
			if got := g.Match(s); got != slices.Contains(want, s) {
				t.Errorf("glob %q matches %q = %v", v[0], s, got)
			}
		}
	}
	samples = texts(any(vector(t, "hostSamples")))
	for _, v := range vector(t, "hostPatterns") {
		v := v.([]any)
		want := texts(v[1])
		for _, s := range samples {
			if got := MatchHost(s, v[0].(string)); got != slices.Contains(want, s) {
				t.Errorf("MatchHost(%q, %q) = %v", s, v[0], got)
			}
		}
	}
}

func TestOriginVectors(t *testing.T) {
	t.Parallel()
	targets := texts(any(vector(t, "originTargets")))
	for _, v := range vector(t, "origins") {
		v := v.([]any)
		origins := ParseOrigins(v[0].(string))
		want, wantPaths := texts(v[1]), texts(v[2])
		for _, target := range targets {
			trusted := slices.Contains(want, target)
			if got := origins.Trusts(target); got != trusted {
				t.Errorf("%q trusts %q = %v", v[0], target, got)
			}
			trusted = trusted || slices.Contains(wantPaths, target)
			if got := origins.TrustsRedirect(target); got != trusted {
				t.Errorf("%q trusts redirect %q = %v", v[0], target, got)
			}
		}
	}
}

func TestQueryVectors(t *testing.T) {
	t.Parallel()
	for _, v := range vector(t, "append") {
		v := v.([]any)
		got, err := AppendQuery(v[0].(string), query(v[1]))
		if want, ok := v[2].(string); got != want || (err == nil) != ok {
			t.Errorf("AppendQuery(%q, %v) = %q, %v; want %v", v[0], v[1], got, err, v[2])
		}
	}
	for _, v := range vector(t, "queries") {
		v := v.([]any)
		got := ParseQuery(v[0].(string))
		if want := query(v[1]); !slices.Equal(got, want) {
			t.Errorf("ParseQuery(%q) = %q, want %q", v[0], got, want)
		}
		if got.String() != v[2] {
			t.Errorf("ParseQuery(%q).String() = %q, want %q", v[0], got, v[2])
		}
	}
}

func query(v any) Query {
	var q Query
	for _, pair := range v.([]any) {
		pair := texts(pair)
		q.Add(pair[0], pair[1])
	}
	return q
}

func TestPathVectors(t *testing.T) {
	t.Parallel()
	for _, v := range vector(t, "routes") {
		v := texts(v)
		if got := RoutePath(v[0], v[1]); got != v[2] {
			t.Errorf("RoutePath(%q, %q) = %q, want %q", v[0], v[1], got, v[2])
		}
	}
	for _, v := range vector(t, "withPath") {
		v := v.([]any)
		base := BaseURL{URL: v[0].(string), Path: v[1].(string)}
		got, err := base.Static()
		if want, ok := v[2].(string); got != want || (err == nil) != ok {
			t.Errorf("%+v = %q, %v; want %v", base, got, err, v[2])
		}
	}
	for _, v := range vector(t, "forwarded") {
		v := texts(v)
		r := &http.Request{Host: "localhost:3000", Header: http.Header{"X-Forwarded-Host": {v[0]}, "X-Forwarded-Proto": {v[1]}}}
		base := BaseURL{Path: "/auth", TrustProxyHeaders: true}
		if got, err := base.Resolve(r); err != nil || got != v[2] {
			t.Errorf("forwarded %q %q = %q, %v; want %q", v[1], v[0], got, err, v[2])
		}
	}
}

func TestRedirectVectors(t *testing.T) {
	t.Parallel()
	lines := func(err error) []string {
		if err == nil {
			return []string{}
		}
		return strings.Split(err.Error(), "\n")
	}
	for _, v := range vector(t, "redirects") {
		v := v.([]any)
		uri := v[0].(string)
		// z.url() reports a URL it cannot parse on its own; the rule adds to it.
		syntax, safe := slices.DeleteFunc(texts(v[1]), isURLMessage), slices.DeleteFunc(texts(v[2]), isURLMessage)
		if got := lines(CheckRedirectURI(uri)); !slices.Equal(got, syntax) {
			t.Errorf("CheckRedirectURI(%q) = %q, want %q", uri, got, syntax)
		}
		if got := lines(CheckSafeURL(uri)); !slices.Equal(got, safe) {
			t.Errorf("CheckSafeURL(%q) = %q, want %q", uri, got, safe)
		}
		if got := IsSafeScheme(uri); got != v[3] {
			t.Errorf("IsSafeScheme(%q) = %v", uri, got)
		}
		if u, err := ParseURL(uri); err == nil {
			if got := IsReverseDomainURI(u); got != v[4] {
				t.Errorf("IsReverseDomainURI(%q) = %v", uri, got)
			}
			if got := IsNativeAppURI(u); got != v[5] {
				t.Errorf("IsNativeAppURI(%q) = %v", uri, got)
			}
		}
	}
}

func isURLMessage(s string) bool { return s == "Invalid URL" }

func TestEmailVectors(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{"emails": true, "notEmails": false} {
		for _, address := range texts(any(vector(t, name))) {
			if got := IsEmail(address); got != want {
				t.Errorf("IsEmail(%q) = %v", address, got)
			}
		}
	}
}

func TestEscapeComponent(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                           "",
		"/a b?x=1&y=2#z":             "%2Fa%20b%3Fx%3D1%26y%3D2%23z",
		"-_.!~*'()":                  "-_.!~*'()",
		"\"<>\\^`{|}[]@:;,$+%":       "%22%3C%3E%5C%5E%60%7B%7C%7D%5B%5D%40%3A%3B%2C%24%2B%25",
		"\x00\x1f\x7f":               "%00%1F%7F",
		"ü€😀":                        "%C3%BC%E2%82%AC%F0%9F%98%80",
		"https://example.com/a?b=c/": "https%3A%2F%2Fexample.com%2Fa%3Fb%3Dc%2F",
	} {
		if got := EscapeComponent(in); got != want {
			t.Errorf("EscapeComponent(%q) = %s, want %s", in, got, want)
		}
	}
}
