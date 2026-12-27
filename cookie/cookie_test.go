package cookie

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// vectors come from the published npm packages, see testdata/vectors.mjs.
type vectors struct {
	Secret    string `json:"secret"`
	Serialize []struct {
		Name    string  `json:"name"`
		Value   string  `json:"value"`
		Options options `json:"options"`
		Header  string  `json:"header"`
		Error   bool    `json:"error"`
	} `json:"serialize"`
	Signed []struct {
		Value  string `json:"value"`
		Header string `json:"header"`
	} `json:"signed"`
	Request []struct {
		Header  string      `json:"header"`
		Lenient [][2]string `json:"lenient"`
		Strict  [][2]string `json:"strict"`
	} `json:"request"`
	SetCookie []struct {
		Header string   `json:"header"`
		Split  []string `json:"split"`
		Parsed []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
			options
		} `json:"parsed"`
	} `json:"setCookie"`
	Chunks []struct {
		Name     string  `json:"name"`
		Length   int     `json:"length"`
		Request  string  `json:"request"`
		Options  options `json:"options"`
		TooLarge bool    `json:"tooLarge"`
		Set      []struct {
			Name   string `json:"name"`
			Length int    `json:"length"`
			options
		} `json:"set"`
	} `json:"chunks"`
	Joined []struct {
		Request string `json:"request"`
		Value   string `json:"value"`
	} `json:"joined"`
	OnRequest []struct {
		Request    string   `json:"request"`
		Name       string   `json:"name"`
		Value      string   `json:"value"`
		SetCookies []string `json:"setCookies"`
		Result     string   `json:"result"`
	} `json:"onRequest"`
	Sessions []struct {
		Request string `json:"request"`
		Prefix  string `json:"prefix"`
		Name    string `json:"name"`
		Value   string `json:"value"`
	} `json:"sessions"`
	Compact []struct {
		Payload   jsontext.Value `json:"payload"`
		ExpiresAt int64          `json:"expiresAt"`
		Value     string         `json:"value"`
	} `json:"compact"`
	SignUps []struct {
		Strategy  string   `json:"strategy"`
		Token     string   `json:"token"`
		SetCookie []string `json:"setCookie"`
	} `json:"signUps"`
}

// options are attributes in JavaScript spelling.
type options struct {
	MaxAge      *int64    `json:"maxAge"`
	Expires     time.Time `json:"expires"`
	Domain      string    `json:"domain"`
	Path        string    `json:"path"`
	Secure      bool      `json:"secure"`
	HTTPOnly    bool      `json:"httpOnly"`
	Partitioned bool      `json:"partitioned"`
	SameSite    string    `json:"sameSite"`
}

func (o options) attributes() Attributes {
	a := Attributes{
		Domain: o.Domain, Path: o.Path, Expires: o.Expires,
		Secure: o.Secure, HTTPOnly: o.HTTPOnly, Partitioned: o.Partitioned,
		SameSite: map[string]http.SameSite{"": 0, "lax": http.SameSiteLaxMode, "strict": http.SameSiteStrictMode, "none": http.SameSiteNoneMode}[o.SameSite],
	}
	if o.MaxAge != nil {
		a.MaxAge = time.Duration(*o.MaxAge) * time.Second
		if *o.MaxAge == 0 {
			a.MaxAge = -1
		}
	}
	return a
}

func readVectors(t testing.TB) vectors {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func keyring(t testing.TB, s string) *secret.Keyring {
	t.Helper()
	keys, err := secret.New(s)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func encode(t testing.TB, c Cookie) string {
	t.Helper()
	line, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func TestEncode(t *testing.T) {
	t.Parallel()
	for _, v := range readVectors(t).Serialize {
		got, err := Cookie{v.Name, v.Value, v.Options.attributes()}.Encode()
		if (err != nil) != v.Error || got != v.Header {
			t.Errorf("%s %+v:\n got %s, %v\nwant %s", v.Name, v.Options, got, err, v.Header)
		}
		if err != nil && !errors.Is(err, ErrInvalid) {
			t.Errorf("error %v is not ErrInvalid", err)
		}
	}
}

func TestEncodeRejects(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]Cookie{
		"empty name":           {},
		"space in name":        {Name: "a b"},
		"separator in name":    {Name: "a=b"},
		"newline in name":      {Name: "a\nb"},
		"newline in path":      {Name: "a", Attributes: Attributes{Path: "/\r\nX: y"}},
		"attribute in path":    {Name: "a", Attributes: Attributes{Path: "/; Domain=evil"}},
		"attribute in domain":  {Name: "a", Attributes: Attributes{Domain: "x; Path=/"}},
		"more than 400 days":   {Name: "a", Attributes: Attributes{MaxAge: 401 * 24 * time.Hour}},
		"expires in 401 years": {Name: "a", Attributes: Attributes{Expires: time.Now().AddDate(401, 0, 0)}},
	} {
		if got, err := c.Encode(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Encode = %q, %v", name, got, err)
		}
	}
}

func TestBaseName(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"__Secure-session_token":             "session_token",
		"__Host-session_token":               "session_token",
		"session_token":                      "session_token",
		"my__Secure-cookie":                  "my__Secure-cookie",
		"":                                   "",
		"__Secure-":                          "",
		"__Host-":                            "",
		"__Secure-__Host-test":               "__Host-test",
		"__Secure-better-auth.session_token": "better-auth.session_token",
	} {
		if got := BaseName(name); got != want {
			t.Errorf("BaseName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestSign(t *testing.T) {
	t.Parallel()
	v := readVectors(t)
	keys := keyring(t, v.Secret)
	for _, c := range v.Signed {
		signed := Cookie{Name: "x", Value: Sign(keys, c.Value), Attributes: Attributes{Path: "/"}}
		if got := encode(t, signed); got != c.Header {
			t.Errorf("signed %q = %s, want %s", c.Value, got, c.Header)
		}
		header, _, _ := strings.Cut(c.Header, ";")
		got, ok := Parse(header).GetSigned(keys, "x")
		if want := c.Value != ""; ok != want || got != c.Value {
			t.Errorf("GetSigned of %q = %q, %t", c.Value, got, ok)
		}
	}
}

func TestVerifyRejects(t *testing.T) {
	t.Parallel()
	keys, signed := keyring(t, "secret"), Sign(keyring(t, "secret"), "token")
	flipped := []byte(signed)
	flipped[8] ^= 1
	// The last character before "=" carries two unused bits.
	respelled := strings.TrimSuffix(signed, "=")
	respelled = respelled[:len(respelled)-1] + string(respelled[len(respelled)-1]+1) + "="
	for name, value := range map[string]string{
		"empty":            "",
		"no signature":     "token",
		"empty signature":  "token.",
		"empty value":      signed[len("token"):],
		"other value":      "tokem" + signed[len("token"):],
		"flipped bit":      string(flipped),
		"other spelling":   respelled,
		"no padding":       strings.TrimSuffix(signed, "="),
		"other secret":     Sign(keyring(t, "other"), "token"),
		"trailing newline": signed + "\n",
		"newline inside":   signed[:20] + "\n" + signed[21:],
	} {
		if got, ok := Verify(keys, value); ok || got != "" {
			t.Errorf("%s: Verify(%q) = %q, %t", name, value, got, ok)
		}
	}
	if got, ok := Verify(keys, Sign(keys, "a.b.c")); !ok || got != "a.b.c" {
		t.Errorf("Verify of a value with dots = %q, %t", got, ok)
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	v := readVectors(t)
	t.Run("lenient", func(t *testing.T) {
		for _, c := range v.Request {
			want := map[string]string{}
			for _, p := range c.Lenient {
				want[p[0]] = p[1]
			}
			for name, value := range want {
				if got := Parse(c.Header).Get(name); got != value {
					t.Errorf("%q in %q = %q, want %q", name, c.Header, got, value)
				}
			}
			for part := range strings.SplitSeq(c.Header, ";") {
				name, _, _ := strings.Cut(part, "=")
				for _, name := range []string{name, trimSpace(name), "x" + trimSpace(name)} {
					if got := Parse(c.Header).Get(name); got != want[name] {
						t.Errorf("%q in %q = %q, want %q", name, c.Header, got, want[name])
					}
				}
			}
		}
	})
	t.Run("strict", func(t *testing.T) {
		for _, c := range v.Request {
			var got [][2]string
			for name, value := range Parse(c.Header).All() {
				got = append(got, [2]string{name, value})
			}
			if !slices.Equal(got, c.Strict) {
				t.Errorf("All of %q = %q, want %q", c.Header, got, c.Strict)
			}
		}
	})
	t.Run("several headers", func(t *testing.T) {
		jar := FromHeader(http.Header{"Cookie": {"a=1", "b=2; c=3"}})
		if jar.Get("a") != "1" || jar.Get("c") != "3" || jar.Get("d") != "" {
			t.Errorf("FromHeader = %v", jar)
		}
	})
	t.Run("zero value", func(t *testing.T) {
		var jar Jar
		if jar.Get("a") != "" || jar.GetChunked("a") != "" {
			t.Error("the zero Jar is not empty")
		}
	})
}

func TestSetCookieHeader(t *testing.T) {
	t.Parallel()
	for _, v := range readVectors(t).SetCookie {
		if got := SplitSetCookie(v.Header); !slices.Equal(got, v.Split) {
			t.Errorf("SplitSetCookie(%q) = %q, want %q", v.Header, got, v.Split)
		}
		var want []Cookie
		for _, p := range v.Parsed {
			want = append(want, Cookie{p.Name, p.Value, p.attributes()})
		}
		if got := ParseSetCookie(v.Header); !slices.Equal(got, want) {
			t.Errorf("ParseSetCookie(%q)\n got %+v\nwant %+v", v.Header, got, want)
		}
	}
}

func TestParseSetCookieExpires(t *testing.T) {
	t.Parallel()
	for header, want := range map[string]time.Time{
		"a=1; Expires=Sunday, 06-Nov-94 08:49:37 GMT": time.Date(1994, 11, 6, 8, 49, 37, 0, time.UTC),
		"a=1; Expires=Sun Nov  6 08:49:37 1994":       time.Date(1994, 11, 6, 8, 49, 37, 0, time.UTC),
		"a=1; Expires=Sun Nov 6 08:49:37 1994, b=2":   time.Date(1994, 11, 6, 8, 49, 37, 0, time.UTC),
		"a=1; Expires=0, b=2":                         {},
	} {
		got := ParseSetCookie(header)
		if len(got) == 0 || got[0].Value != "1" || !got[0].Expires.Equal(want) {
			t.Errorf("ParseSetCookie(%q) = %+v, want expiry %v", header, got, want)
		}
		if strings.Contains(header, "b=2") && (len(got) != 2 || got[1].Value != "2") {
			t.Errorf("ParseSetCookie(%q) = %+v, want two cookies", header, got)
		}
	}
	if got := ParseSetCookie("a=1; Max-Age=99999999999999999999")[0].MaxAge; got < 200*365*24*time.Hour {
		t.Errorf("huge Max-Age = %v", got)
	}
}

func TestSplit(t *testing.T) {
	t.Parallel()
	for _, v := range readVectors(t).Chunks {
		c := Cookie{"x", strings.Repeat("0123456789", v.Length/10+1)[:v.Length], v.Options.attributes()}
		if v.Name != "" {
			c.Name = v.Name
		}
		got, err := c.Split(Parse(v.Request))
		if errors.Is(err, ErrTooLarge) != v.TooLarge || err != nil && !v.TooLarge {
			t.Errorf("%d bytes: error %v, want too large %t", v.Length, err, v.TooLarge)
		}
		if len(got) != len(v.Set) {
			t.Errorf("%d bytes: %d cookies, want %d", v.Length, len(got), len(v.Set))
			continue
		}
		for i, want := range v.Set {
			if got[i].Name != want.Name || len(got[i].Value) != want.Length || got[i].Attributes != want.attributes() {
				t.Errorf("%d bytes, cookie %d: %s with %d bytes %+v, want %s with %d", v.Length, i, got[i].Name, len(got[i].Value), got[i].Attributes, want.Name, want.Length)
			}
		}
	}
}

func TestSplitFitsAndJoins(t *testing.T) {
	t.Parallel()
	attributes := Attributes{Path: "/", HTTPOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 5 * time.Minute, Domain: "example.com"}
	for _, prefix := range []string{"better-auth", strings.Repeat("x", 100)} {
		c := Cookie{prefix + ".session_data", secret.RandomString(50_000), attributes}
		cookies, err := c.Split(Jar{})
		if err != nil || len(cookies) < 12 {
			t.Fatalf("Split = %d cookies, %v", len(cookies), err)
		}
		h := http.Header{}
		for _, chunk := range cookies {
			line := encode(t, chunk)
			if len(line) > maxSize {
				t.Errorf("chunk %s takes %d bytes", chunk.Name, len(line))
			}
			ApplyToRequest(h, line)
		}
		if FromHeader(h).GetChunked(c.Name) != c.Value {
			t.Error("the chunks do not join to the value")
		}
	}
	if _, err := (Cookie{Name: "a b"}).Split(Jar{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Split of an invalid cookie = %v", err)
	}
}

func TestExpireChunks(t *testing.T) {
	t.Parallel()
	c := Cookie{Name: "x", Attributes: Attributes{Path: "/"}}
	var got []string
	for _, expired := range c.ExpireChunks(Parse("x.1=b; other=1; x.0=a; x.junk=1; x.01=1; x=v")) {
		got = append(got, encode(t, expired))
	}
	want := []string{"x.1=; Max-Age=0; Path=/", "x.0=; Max-Age=0; Path=/", "x=; Max-Age=0; Path=/"}
	if !slices.Equal(got, want) {
		t.Errorf("ExpireChunks = %q, want %q", got, want)
	}
}

func TestValues(t *testing.T) {
	t.Parallel()
	j := Parse(`a=1; b="2"; a=3; c=%20x; =4; d; e=; b=5; ,f=%zz; g=ü`)
	got := j.Values(func(name string) bool { return name != "c" })
	for _, name := range []string{"a", "b", "c", "", "d", "e", ",f", "g"} {
		value, ok := got[name]
		if want := j.Get(name); name != "c" && value != want {
			t.Errorf("%q = %q, Get returns %q", name, value, want)
		}
		if ok != (name != "c" && name != "d") {
			t.Errorf("%q is there: %t", name, ok)
		}
	}
}

func TestGetChunked(t *testing.T) {
	t.Parallel()
	for _, v := range readVectors(t).Joined {
		t.Run(v.Request, func(t *testing.T) {
			if got := Parse(v.Request).GetChunked("x"); got != v.Value {
				t.Errorf("GetChunked = %q, want %q", got, v.Value)
			}
		})
	}
}

// A header may be a megabyte long, and anybody can send one.
func TestManyCookies(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for i := range 120_000 {
		fmt.Fprintf(&b, "%x=;", 1<<16+i)
	}
	b.WriteString("data.0=x")
	start := time.Now()
	if got := Parse(b.String()).GetChunked("data"); got != "x" {
		t.Errorf("GetChunked returned %q", got)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("reading %d bytes took %v", b.Len(), took)
	}
}

func TestOnRequest(t *testing.T) {
	t.Parallel()
	for _, v := range readVectors(t).OnRequest {
		h := http.Header{}
		if v.Request != "" {
			h.Set("Cookie", v.Request)
		}
		if v.SetCookies != nil {
			ApplyToRequest(h, v.SetCookies...)
		} else {
			SetOnRequest(h, v.Name, v.Value)
		}
		if got := h.Get("Cookie"); got != v.Result {
			t.Errorf("%+v: got %q", v, got)
		}
	}
}

func TestFindSession(t *testing.T) {
	t.Parallel()
	for _, v := range readVectors(t).Sessions {
		t.Run(v.Request, func(t *testing.T) {
			if got := FindSession(Parse(v.Request), v.Prefix, v.Name); got != v.Value {
				t.Errorf("FindSession = %q, want %q", got, v.Value)
			}
		})
	}
	for _, secure := range []string{"", SecurePrefix} {
		for _, separator := range []string{".", "-"} {
			for _, prefix := range []string{"", "myprefix"} {
				for _, name := range []string{"", "my_token"} {
					header := secure + map[bool]string{true: "better-auth", false: prefix}[prefix == ""] + separator + map[bool]string{true: "session_token", false: name}[name == ""] + "=token-123"
					if got := FindSession(Parse(header), prefix, name); got != "token-123" {
						t.Errorf("FindSession(%q, %q, %q) = %q", header, prefix, name, got)
					}
				}
			}
		}
	}
}

func TestExpire(t *testing.T) {
	t.Parallel()
	h := http.Header{"Set-Cookie": {"keep=1; Path=/", "target=valid; Path=/", "target.0=chunk; Path=/", "target.12=chunk", "target2=1", "target.other=1", "target.01=1", "target.a.0=1"}}
	for name, want := range map[string]bool{"target": true, "target.a": true, "tar": false, "target.a.0": true, "keep.1": false, "target2.0": false} {
		if Pending(h, name) != want {
			t.Errorf("Pending(%q) = %t", name, !want)
		}
	}
	if Pending(http.Header{"Set-Cookie": {"target.other=1", "target."}}, "target") {
		t.Error("Pending takes another cookie for a chunk")
	}
	if err := Expire(h, Cookie{Name: "target", Value: "x", Attributes: Attributes{Path: "/custom", HTTPOnly: true, MaxAge: time.Hour}}); err != nil {
		t.Fatal(err)
	}
	want := []string{"keep=1; Path=/", "target2=1", "target.other=1", "target.01=1", "target.a.0=1", "target=; Max-Age=0; Path=/custom; HttpOnly"}
	if got := h.Values("Set-Cookie"); !slices.Equal(got, want) {
		t.Errorf("Set-Cookie = %q, want %q", got, want)
	}
	if err := Add(h, Cookie{Name: "a b"}); !errors.Is(err, ErrInvalid) || len(h.Values("Set-Cookie")) != len(want) {
		t.Errorf("Add of an invalid cookie = %v", err)
	}
}

func TestScheme(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		scheme Scheme
		maxAge time.Duration
		want   string
	}{
		{"defaults", Scheme{}, 7 * 24 * time.Hour, "better-auth.session_token=; Max-Age=604800; Path=/; HttpOnly; SameSite=Lax"},
		{"browser session", Scheme{}, 0, "better-auth.session_token=; Path=/; HttpOnly; SameSite=Lax"},
		{"secure with prefix and domain", Scheme{Prefix: "test-prefix", Secure: true, Domain: "example.com"}, 0, "__Secure-test-prefix.session_token=; Domain=example.com; Path=/; HttpOnly; Secure; SameSite=Lax"},
		{"customized", Scheme{Secure: true, Customize: func(key string, c *Cookie) {
			if key == "session_token" {
				c.Name, c.SameSite = "sid", http.SameSiteStrictMode
			}
		}}, 0, "__Secure-sid=; Path=/; HttpOnly; Secure; SameSite=Strict"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := encode(t, tt.scheme.New("session_token", tt.maxAge)); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	for _, v := range readVectors(f).Request {
		f.Add(v.Header, "value")
	}
	f.Add("a=%C3%A9; a=2", "é;=,\" \x00%41")
	f.Fuzz(func(t *testing.T, header, value string) {
		jar := Parse(header)
		jar.GetChunked("a")
		for name, value := range jar.All() {
			if !isToken(name) {
				t.Errorf("All yields the malformed name %q", name)
			}
			_ = value
		}
		for _, c := range ParseSetCookie(header) {
			if c.Name == "" {
				t.Error("ParseSetCookie yields an empty name")
			}
		}
		// Writing back what was read must be stable.
		h := http.Header{"Cookie": {header}}
		SetOnRequest(h, "x", "y")
		first := h.Get("Cookie")
		SetOnRequest(h, "x", "y")
		if second := h.Get("Cookie"); first != second {
			t.Errorf("rewriting %q is not stable: %q, then %q", header, first, second)
		}

		if strings.ToValidUTF8(value, "") != value {
			return
		}
		line, err := Cookie{Name: "x", Value: value, Attributes: Attributes{Path: "/"}}.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if got := ParseSetCookie(line); len(got) != 1 || got[0].Value != value {
			t.Errorf("%q does not survive Set-Cookie: %+v", value, got)
		}
		if got := Parse(strings.TrimSuffix(line, "; Path=/")).Get("x"); got != value {
			t.Errorf("%q does not survive Cookie: %q", value, got)
		}
	})
}

func BenchmarkGetSigned(b *testing.B) {
	keys := keyring(b, "secret-a-at-least-32-chars-long!!")
	line := encode(b, Cookie{Name: "better-auth.session_token", Value: Sign(keys, secret.RandomString(32))})
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := Parse(line).GetSigned(keys, "better-auth.session_token"); !ok {
			b.Fatal("invalid")
		}
	}
}
