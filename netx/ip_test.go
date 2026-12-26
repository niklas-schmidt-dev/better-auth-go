package netx

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

func TestParseIP(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"192.168.1.1": "192.168.1.1", "0.0.0.0": "0.0.0.0", "255.255.255.255": "255.255.255.255",
		"2001:db8::1": "2001:db8::1", "::1": "::1", "::": "::", "2001:0db8:0000:0000:0000:0000:0000:0001": "2001:db8::1",
		"::FFFF:10.0.0.1": "10.0.0.1", "::ffff:7f00:0001": "127.0.0.1",
		"not-an-ip": "", "999.999.999.999": "", "gggg::1": "", `::@1\`: "", "::1\n": "", "010.0.0.1": "", "fe80::1%eth0": "", "": "",
	} {
		addr, ok := ParseIP(text)
		if ok != (want != "") || ok && addr != netip.MustParseAddr(want) {
			t.Errorf("ParseIP(%q) = %v, %v; want %q", text, addr, ok, want)
		}
	}
}

func TestNormalizeIP(t *testing.T) {
	t.Parallel()
	const zero = "0000:0000:0000:0000:0000:0000:0000:0000"
	groups := map[string][]struct {
		ip     string
		subnet int
		want   string
	}{
		"IPv4 stays as it is": {{"192.168.1.1", 0, "192.168.1.1"}, {"192.168.1.1", 64, "192.168.1.1"}, {"127.0.0.1", 128, "127.0.0.1"}, {"0.0.0.0", 0, "0.0.0.0"}, {"169.254.0.1", 0, "169.254.0.1"}},
		"IPv6 is written out": {
			{"2001:db8::1", 128, doc1}, {"2001:DB8::1", 128, doc1}, {"2001:0db8:0:0:0:0:0:1", 128, doc1}, {"2001:db8:0::1", 128, doc1}, {"2001:0db8::0:0:0:1", 128, doc1}, {"2001:db8::0:1", 128, doc1},
			{"::1", 128, "0000:0000:0000:0000:0000:0000:0000:0001"}, {"::", 128, zero}, {"fe80::1", 128, "fe80:0000:0000:0000:0000:0000:0000:0001"},
			{"2001:0DB8:ABCD:EF00::1", 128, "2001:0db8:abcd:ef00:0000:0000:0000:0001"}, {"2001:db8:85a3::8a2e:370:7334", 128, "2001:0db8:85a3:0000:0000:8a2e:0370:7334"},
		},
		"IPv4-mapped is IPv4": {{"::ffff:192.0.2.1", 0, "192.0.2.1"}, {"::FFFF:10.0.0.1", 0, "10.0.0.1"}, {"::ffff:c000:0201", 0, "192.0.2.1"}, {"::ffff:7f00:0001", 0, "127.0.0.1"}, {"0:0:0:0:0:ffff:192.0.2.1", 0, "192.0.2.1"}},
		"dotted tail":         {{"::ffff:808:127.0.0.1", 128, "0000:0000:0000:0000:ffff:0808:7f00:0001"}, {"::ffff:808:7f00:1", 128, "0000:0000:0000:0000:ffff:0808:7f00:0001"}, {"64:ff9b::192.0.2.33", 128, "0064:ff9b:0000:0000:0000:0000:c000:0221"}},
		"subnet": {
			{"2001:db8:0:0:1234:5678:90ab:cdef", 64, "2001:0db8:0000:0000:0000:0000:0000:0000"}, {"2001:db8:0:0:ffff:ffff:ffff:ffff", 64, "2001:0db8:0000:0000:0000:0000:0000:0000"},
			{"2001:db8:1234:5678:90ab:cdef:1234:5678", 48, "2001:0db8:1234:0000:0000:0000:0000:0000"}, {"2001:db8:1234:ffff:ffff:ffff:ffff:ffff", 48, "2001:0db8:1234:0000:0000:0000:0000:0000"},
			{"2001:db8:1234:5678:90ab:cdef:1234:5678", 32, "2001:0db8:0000:0000:0000:0000:0000:0000"},
			{"2001:db8:abcd:ef00:1111:2222:3333:4444", 56, "2001:0db8:abcd:ef00:0000:0000:0000:0000"}, {"2001:db8:ab00:1234:5678:9abc:def0:1234", 40, "2001:0db8:ab00:0000:0000:0000:0000:0000"},
		},
		"64 is the default":    {{"2001:db8:abcd:1234:1111:2222:3333:4444", 0, "2001:0db8:abcd:1234:0000:0000:0000:0000"}},
		"negative masks all":   {{"2001:db8::1", -1, zero}},
		"too long keeps all":   {{"2001:db8::1", 999, doc1}},
		"zones are not a part": {{"fe80::1%eth0", 128, "fe80:0000:0000:0000:0000:0000:0000:0001"}},
	}
	for name, cases := range groups {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, c := range cases {
				if got := normalizeIP(netip.MustParseAddr(c.ip), c.subnet); got != c.want {
					t.Errorf("normalizeIP(%s, %d) = %s, want %s", c.ip, c.subnet, got, c.want)
				}
			}
		})
	}
}

func TestClientIP(t *testing.T) {
	t.Parallel()
	proxies := func(entries ...string) []netip.Prefix {
		p, err := ParseProxies(entries...)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, c := range []struct {
		name   string
		config ClientIP
		header string
		want   string
	}{
		{"single address", ClientIP{}, " 198.51.100.10 ", "198.51.100.10"},
		{"chain without trusted proxies", ClientIP{}, "198.51.100.10, 10.0.0.5", ""},
		{"empty", ClientIP{}, "", ""},
		{"not an address", ClientIP{}, "not-an-ip", ""},
		{"IPv6", ClientIP{IPv6Subnet: 128}, "2001:db8::1", doc1},
		{"rightmost untrusted hop", ClientIP{TrustedProxies: proxies("10.0.0.0/8")}, "1.2.3.4, 198.51.100.10, 10.0.0.5", "198.51.100.10"},
		{"spoofed left hop changes nothing", ClientIP{TrustedProxies: proxies("10.0.0.0/8")}, "203.0.113.8, 198.51.100.10, 10.0.0.5", "198.51.100.10"},
		{"only trusted hops", ClientIP{TrustedProxies: proxies("10.0.0.0/8")}, "10.0.0.9, 10.0.0.5", ""},
		{"malformed last hop", ClientIP{TrustedProxies: proxies("10.0.0.0/8")}, "198.51.100.10, not-an-ip", ""},
		{"trusted address without range", ClientIP{TrustedProxies: proxies("192.0.2.1")}, "198.51.100.10, 192.0.2.1", "198.51.100.10"},
		{"trusted IPv6 range", ClientIP{TrustedProxies: proxies("fc00::/7"), IPv6Subnet: 128}, "2001:db8::1, fc00::1", doc1},
		{"mapped hop in an IPv4 range", ClientIP{TrustedProxies: proxies("10.0.0.0/8")}, "198.51.100.10, ::ffff:10.0.0.1", "198.51.100.10"},
		{"range written as mapped", ClientIP{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/104")}}, "198.51.100.10, 10.9.9.9", "198.51.100.10"},
		{"disabled", ClientIP{Disabled: true}, "198.51.100.10", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, ok := c.config.FromHeader(http.Header{"X-Forwarded-For": {c.header}})
			if got != c.want || ok != (c.want != "") {
				t.Errorf("FromHeader = %q, %v; want %q", got, ok, c.want)
			}
		})
	}
	t.Run("several header lines form one chain", func(t *testing.T) {
		t.Parallel()
		h := http.Header{"X-Forwarded-For": {"1.2.3.4", "5.6.7.8"}}
		if got, ok := new(ClientIP{}).FromHeader(h); ok {
			t.Errorf("FromHeader = %q", got)
		}
	})
	t.Run("headers in order", func(t *testing.T) {
		t.Parallel()
		c := ClientIP{Headers: []string{"cf-connecting-ip", "x-real-ip"}}
		h := http.Header{"X-Forwarded-For": {"1.1.1.1"}, "Cf-Connecting-Ip": {"junk"}, "X-Real-Ip": {"2.2.2.2"}}
		if got, _ := c.FromHeader(h); got != "2.2.2.2" {
			t.Errorf("FromHeader = %q", got)
		}
	})
	t.Run("connection", func(t *testing.T) {
		t.Parallel()
		for remote, want := range map[string]string{"203.0.113.9:1234": "203.0.113.9", "[2001:db8::1]:9": "2001:0db8:0000:0000:0000:0000:0000:0000", "[fe80::1%eth0]:1": "fe80:0000:0000:0000:0000:0000:0000:0000", "@": "", "": ""} {
			r := &http.Request{RemoteAddr: remote, Header: http.Header{"X-Forwarded-For": {"1.2.3.4, junk"}}}
			if got, ok := new(ClientIP{}).FromRequest(r); got != want || ok != (want != "") {
				t.Errorf("FromRequest(%q) = %q, %v; want %q", remote, got, ok, want)
			}
			if got, ok := new(ClientIP{Disabled: true}).FromRequest(r); ok {
				t.Errorf("disabled, but FromRequest = %q", got)
			}
		}
	})
	t.Run("connection that may name the client", func(t *testing.T) {
		t.Parallel()
		const client, other = "198.51.100.1", "203.0.113.7"
		type peer int
		const (
			nearby  peer = iota // a loopback or private address, or a Unix socket
			listed              // in TrustedProxies
			foreign             // anybody else
		)
		trusted := proxies("192.0.2.0/24", "2001:db8:1::/48")
		for remote, kind := range map[string]peer{
			"127.0.0.1:80": nearby, "[::1]:80": nearby, "10.1.2.3:80": nearby, "172.20.0.4:80": nearby, "192.168.1.1:80": nearby, "[fd00::1]:80": nearby,
			"[::ffff:10.0.0.1]:80": nearby, "169.254.1.1:80": nearby, "100.64.0.2:80": nearby, "@": nearby, "": nearby,
			"192.0.2.8:80": listed, "[::ffff:192.0.2.8]:80": listed, "[2001:db8:1::8]:80": listed, "[2001:db8:1::8%eth0]:80": listed,
			"203.0.113.9:80": foreign, "8.8.8.8:80": foreign, "[2606:4700::1]:80": foreign, "[::ffff:203.0.113.9]:80": foreign,
		} {
			for _, c := range []struct {
				name   string
				config ClientIP
				header http.Header
				counts bool
			}{
				{"default", ClientIP{}, http.Header{"X-Forwarded-For": {client}}, kind == nearby},
				{"Headers", ClientIP{Headers: []string{"X-Real-Ip"}}, http.Header{"X-Real-Ip": {client}}, true},
				{"TrustedProxies", ClientIP{TrustedProxies: trusted}, http.Header{"X-Forwarded-For": {other + ", " + client + ", 192.0.2.9"}}, kind != foreign},
				{"both", ClientIP{Headers: []string{"X-Real-Ip"}, TrustedProxies: trusted}, http.Header{"X-Real-Ip": {client}}, kind != foreign},
			} {
				got, _ := c.config.FromRequest(&http.Request{RemoteAddr: remote, Header: c.header})
				if (got == client) != c.counts || got == other {
					t.Errorf("%s, connection from %q: the client is %q", c.name, remote, got)
				}
			}
		}
	})
}

func TestParseProxies(t *testing.T) {
	t.Parallel()
	valid := []string{"10.0.0.5", "10.0.0.0/8", "::1", "fc00::/7", "0.0.0.0/0"}
	if got, err := ParseProxies(valid...); err != nil || len(got) != len(valid) {
		t.Errorf("ParseProxies(%q) = %v, %v", valid, got, err)
	}
	invalid := []string{"10.0.0./8", "10.0.0.0/8x", "10.0.0.0/33", "10.0.0.0/3.5", "10.0.0.0/", "not-an-ip", ""}
	got, err := ParseProxies(append([]string{"10.0.0.0/8"}, invalid...)...)
	if err == nil || len(got) != 1 {
		t.Fatalf("ParseProxies = %v, %v", got, err)
	}
	for _, entry := range invalid {
		if !strings.Contains(err.Error(), `"`+entry+`"`) {
			t.Errorf("error does not name %q: %v", entry, err)
		}
	}
	if strings.Contains(err.Error(), `"10.0.0.0/8"`) {
		t.Errorf("error names a valid entry: %v", err)
	}
}

func TestRateLimitKey(t *testing.T) {
	t.Parallel()
	a, b := RateLimitKey("192.0.2.1", "/sign-in"), RateLimitKey("192.0.2", ".1/sign-in")
	if a != "192.0.2.1|/sign-in" || a == b {
		t.Errorf("keys are %q and %q", a, b)
	}
}
