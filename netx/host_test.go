package netx

import (
	"net/netip"
	"testing"
)

func TestParseHost(t *testing.T) {
	t.Parallel()
	groups := map[string]map[string]HostKind{
		"brackets, port and zone": {
			"[::1]": HostLoopback, "127.0.0.1:3000": HostLoopback, "[::1]:8080": HostLoopback, "[fe80::1]:443": HostLinkLocal,
			"localhost:3000": HostLocalhost, "example.com:443": HostPublic, "::1": HostLoopback, "fe80::1": HostLinkLocal,
			"fe80::1%eth0": HostLinkLocal, "[fe80::1%en0]:443": HostLinkLocal, "fe80::1%evil.com": HostLinkLocal,
		},
		"trailing dot, case and space": {
			"localhost.": HostLocalhost, "tenant.localhost.": HostLocalhost, "metadata.google.internal.": HostCloudMetadata,
			"instance-data.ec2.internal.": HostCloudMetadata, "127.0.0.1.": HostLoopback, "LOCALHOST": HostLocalhost,
			"2001:DB8::1": HostDocumentation, "  127.0.0.1  ": HostLoopback,
		},
		"empty": {"": HostReserved, "   ": HostReserved},
		"IPv4 loopback": {
			"127.0.0.1": HostLoopback, "127.0.0.0": HostLoopback, "127.255.255.255": HostLoopback, "127.42.42.42": HostLoopback,
			"0.0.0.0": HostUnspecified, "255.255.255.255": HostBroadcast,
		},
		"IPv4 private": {
			"10.0.0.1": HostPrivate, "10.255.255.255": HostPrivate, "172.16.0.1": HostPrivate, "172.31.255.255": HostPrivate,
			"192.168.0.1": HostPrivate, "192.168.255.255": HostPrivate,
			"9.255.255.255": HostPublic, "11.0.0.0": HostPublic, "172.15.255.255": HostPublic, "172.32.0.0": HostPublic,
			"192.167.255.255": HostPublic, "192.169.0.0": HostPublic,
		},
		"IPv4 special ranges": {
			"169.254.0.1": HostLinkLocal, "169.254.169.254": HostLinkLocal, "169.254.255.255": HostLinkLocal,
			"100.64.0.1": HostShared, "100.127.255.255": HostShared, "100.63.255.255": HostPublic, "100.128.0.0": HostPublic,
			"192.0.2.1": HostDocumentation, "198.51.100.42": HostDocumentation, "203.0.113.99": HostDocumentation,
			"198.18.0.1": HostBenchmarking, "198.19.255.255": HostBenchmarking, "224.0.0.1": HostMulticast, "239.255.255.255": HostMulticast,
			"0.0.0.1": HostReserved, "240.0.0.1": HostReserved, "254.255.255.254": HostReserved, "192.88.99.1": HostReserved, "192.88.99.255": HostReserved,
		},
		"public": {
			"8.8.8.8": HostPublic, "1.1.1.1": HostPublic, "142.250.80.46": HostPublic, "2606:4700:4700::1111": HostPublic, "2a00:1450:4001:828::200e": HostPublic,
			"example.com": HostPublic, "api.example.com": HostPublic, "2000::1": HostPublic, "3ffe::1": HostPublic, "3fff:1000::1": HostPublic,
			"2001:20::1": HostPublic, "2001:2:1::": HostPublic,
		},
		"IPv6 loopback": {
			"0:0:0:0:0:0:0:1": HostLoopback, "0000:0000:0000:0000:0000:0000:0000:0001": HostLoopback, "::": HostUnspecified, "0:0:0:0:0:0:0:0": HostUnspecified,
		},
		"IPv6 special ranges": {
			"febf::1": HostLinkLocal, "fec0::1": HostReserved, "fef0::1": HostReserved, "fc00::1": HostPrivate, "fd00::1": HostPrivate, "fdff::1": HostPrivate,
			"ff00::1": HostMulticast, "ff02::1": HostMulticast, "2001:db8::1": HostDocumentation, "2001:0db8:abcd::1": HostDocumentation,
			"64:ff9b:1::": HostReserved, "64:ff9b:1::a9fe:a9fe": HostReserved, "2001:2::": HostBenchmarking, "2001:2::1": HostBenchmarking,
			"3fff::": HostDocumentation, "3fff:0fff::1": HostDocumentation, "5f00::": HostReserved, "5f00:abcd::1": HostReserved,
		},
		"tunnels to IPv4": {
			"2002:7f00:0001::": HostReserved, "2002:a9fe:a9fe::": HostReserved, "2002:0a00:0001::": HostReserved, "2002:2606:4700::": HostPublic,
			"64:ff9b::7f00:1": HostReserved, "64:ff9b::a9fe:a9fe": HostReserved, "64:ff9b::0a00:1": HostReserved, "64:ff9b::": HostReserved,
			"64:ff9b::808:808": HostPublic, "64:ff9b::5db8:d822": HostPublic, "2001:0:0:0:0:0:80ff:fffe": HostReserved, "2001:0:0:0:0:0:5601:5601": HostReserved,
			"::7f00:1": HostReserved, "::a9fe:a9fe": HostReserved, "::a00:1": HostReserved, "::808:808": HostReserved,
		},
		"IPv4-mapped": {
			"::ffff:127.0.0.1": HostLoopback, "::ffff:c000:0201": HostDocumentation, "0:0:0:0:0:ffff:192.0.2.1": HostDocumentation,
			"::ffff:169.254.169.254": HostLinkLocal, "::FFFF:169.254.169.254": HostLinkLocal, "0:0:0:0:0:ffff:169.254.169.254": HostLinkLocal, "::ffff:a9fe:a9fe": HostLinkLocal,
			"::ffff:8.8.8.8": HostPublic, "::ffff:808:808": HostPublic,
		},
		"IPv4-translated": {"::ffff:0:7f00:1": HostReserved, "::ffff:0:a9fe:a9fe": HostReserved, "::ffff:0:a00:5": HostReserved},
		"reserved low block": {
			"::200:5efe:7f00:1": HostReserved, "::5efe:7f00:1": HostReserved, "0:1::1": HostReserved, "0:0:0:1::7f00:1": HostReserved, "1::1": HostReserved,
			"::ffff:808:127.0.0.1": HostReserved, "::ffff:0:127.0.0.1": HostReserved, "64:ff9b:1::1": HostReserved, "ff::1": HostReserved,
		},
		"outside global unicast": {
			"100:0:0:1::1": HostReserved, "200::1": HostReserved, "400::1": HostReserved, "800::1": HostReserved, "1000::1": HostReserved, "4000::1": HostReserved,
			"6000::1": HostReserved, "8000::1": HostReserved, "a000::1": HostReserved, "c000::1": HostReserved, "e000::1": HostReserved, "f000::1": HostReserved,
			"f800::1": HostReserved, "fe00::1": HostReserved,
		},
		"localhost names": {
			"localhost": HostLocalhost, "tenant.localhost": HostLocalhost, "app.foo.localhost": HostLocalhost, "my-app.localhost": HostLocalhost,
			"localhostattacker.com": HostPublic, "notlocalhost": HostPublic, "localhost.evil.com": HostPublic, "evil-localhost.com": HostPublic,
		},
		"cloud metadata names": {
			"metadata.google.internal": HostCloudMetadata, "metadata.goog": HostCloudMetadata, "metadata": HostCloudMetadata,
			"instance-data": HostCloudMetadata, "instance-data.ec2.internal": HostCloudMetadata,
		},
	}
	for name, hosts := range groups {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for host, want := range hosts {
				h := ParseHost(host)
				if h.Kind != want {
					t.Errorf("ParseHost(%q).Kind = %v, want %v", host, h.Kind, want)
				}
				if got := IsPublicHost(host); got != (want == HostPublic) {
					t.Errorf("IsPublicHost(%q) = %v", host, got)
				}
				if got := IsLoopbackIP(host); got != (want == HostLoopback) {
					t.Errorf("IsLoopbackIP(%q) = %v", host, got)
				}
				if got := IsLoopbackHost(host); got != (want == HostLoopback || want == HostLocalhost) {
					t.Errorf("IsLoopbackHost(%q) = %v", host, got)
				}
				if h.Addr.IsValid() && ClassifyAddr(h.Addr) != want {
					t.Errorf("ClassifyAddr(%v) = %v, want %v", h.Addr, ClassifyAddr(h.Addr), want)
				}
			}
		})
	}
	if got := ClassifyAddr(netip.Addr{}); got != HostReserved {
		t.Errorf("the invalid address is %v", got)
	}
	if got := ClassifyAddr(netip.MustParseAddr("::ffff:10.0.0.1")); got != HostPrivate {
		t.Errorf("mapped private address is %v", got)
	}
	if (Host{}).Kind == HostPublic {
		t.Error("the zero Host is public")
	}
	if got := HostKind(200).String(); got != "unknown" {
		t.Errorf("String = %q", got)
	}
}

func TestCanonicalHost(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]string{
		"127.0.0.1:3000": "127.0.0.1", "localhost:3000": "localhost", "example.com:443": "example.com", "example.com.": "example.com",
		"Example.COM": "example.com", "::1": "0000:0000:0000:0000:0000:0000:0000:0001", "tenant-a.localhost:1": "tenant-a.localhost",
		"::ffff:127.0.0.1": "127.0.0.1", "::ffff:c000:0201": "192.0.2.1", "0:0:0:0:0:ffff:192.0.2.1": "192.0.2.1",
		"2001:db8::1": doc1, "2001:DB8::1": doc1, "2001:0db8::1": doc1, "2001:db8:0::1": doc1, "[2001:db8::1]": doc1, "[2001:db8::1]:443": doc1,
	} {
		if got := ParseHost(host).Canonical; got != want {
			t.Errorf("ParseHost(%q).Canonical = %q, want %q", host, got, want)
		}
	}
}

const doc1 = "2001:0db8:0000:0000:0000:0000:0000:0001"
