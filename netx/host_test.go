package netx

import (
	"net/netip"
	"testing"
)

func TestParseHost(t *testing.T) {
	t.Parallel()
	groups := map[string]map[string]hostKind{
		"brackets, port and zone": {
			"[::1]": hostLoopback, "127.0.0.1:3000": hostLoopback, "[::1]:8080": hostLoopback, "[fe80::1]:443": hostLinkLocal,
			"localhost:3000": hostLocalhost, "example.com:443": hostPublic, "::1": hostLoopback, "fe80::1": hostLinkLocal,
			"fe80::1%eth0": hostLinkLocal, "[fe80::1%en0]:443": hostLinkLocal, "fe80::1%evil.com": hostLinkLocal,
		},
		"trailing dot, case and space": {
			"localhost.": hostLocalhost, "tenant.localhost.": hostLocalhost, "metadata.google.internal.": hostCloudMetadata,
			"instance-data.ec2.internal.": hostCloudMetadata, "127.0.0.1.": hostLoopback, "LOCALHOST": hostLocalhost,
			"2001:DB8::1": hostDocumentation, "  127.0.0.1  ": hostLoopback,
		},
		"empty": {"": hostReserved, "   ": hostReserved},
		"IPv4 loopback": {
			"127.0.0.1": hostLoopback, "127.0.0.0": hostLoopback, "127.255.255.255": hostLoopback, "127.42.42.42": hostLoopback,
			"0.0.0.0": hostUnspecified, "255.255.255.255": hostBroadcast,
		},
		"IPv4 private": {
			"10.0.0.1": hostPrivate, "10.255.255.255": hostPrivate, "172.16.0.1": hostPrivate, "172.31.255.255": hostPrivate,
			"192.168.0.1": hostPrivate, "192.168.255.255": hostPrivate,
			"9.255.255.255": hostPublic, "11.0.0.0": hostPublic, "172.15.255.255": hostPublic, "172.32.0.0": hostPublic,
			"192.167.255.255": hostPublic, "192.169.0.0": hostPublic,
		},
		"IPv4 special ranges": {
			"169.254.0.1": hostLinkLocal, "169.254.169.254": hostLinkLocal, "169.254.255.255": hostLinkLocal,
			"100.64.0.1": hostShared, "100.127.255.255": hostShared, "100.63.255.255": hostPublic, "100.128.0.0": hostPublic,
			"192.0.2.1": hostDocumentation, "198.51.100.42": hostDocumentation, "203.0.113.99": hostDocumentation,
			"198.18.0.1": hostBenchmarking, "198.19.255.255": hostBenchmarking, "224.0.0.1": hostMulticast, "239.255.255.255": hostMulticast,
			"0.0.0.1": hostReserved, "240.0.0.1": hostReserved, "254.255.255.254": hostReserved, "192.88.99.1": hostReserved, "192.88.99.255": hostReserved,
		},
		"public": {
			"8.8.8.8": hostPublic, "1.1.1.1": hostPublic, "142.250.80.46": hostPublic, "2606:4700:4700::1111": hostPublic, "2a00:1450:4001:828::200e": hostPublic,
			"example.com": hostPublic, "api.example.com": hostPublic, "2000::1": hostPublic, "3ffe::1": hostPublic, "3fff:1000::1": hostPublic,
			"2001:20::1": hostPublic, "2001:2:1::": hostPublic,
		},
		"IPv6 loopback": {
			"0:0:0:0:0:0:0:1": hostLoopback, "0000:0000:0000:0000:0000:0000:0000:0001": hostLoopback, "::": hostUnspecified, "0:0:0:0:0:0:0:0": hostUnspecified,
		},
		"IPv6 special ranges": {
			"febf::1": hostLinkLocal, "fec0::1": hostReserved, "fef0::1": hostReserved, "fc00::1": hostPrivate, "fd00::1": hostPrivate, "fdff::1": hostPrivate,
			"ff00::1": hostMulticast, "ff02::1": hostMulticast, "2001:db8::1": hostDocumentation, "2001:0db8:abcd::1": hostDocumentation,
			"64:ff9b:1::": hostReserved, "64:ff9b:1::a9fe:a9fe": hostReserved, "2001:2::": hostBenchmarking, "2001:2::1": hostBenchmarking,
			"3fff::": hostDocumentation, "3fff:0fff::1": hostDocumentation, "5f00::": hostReserved, "5f00:abcd::1": hostReserved,
		},
		"tunnels to IPv4": {
			"2002:7f00:0001::": hostReserved, "2002:a9fe:a9fe::": hostReserved, "2002:0a00:0001::": hostReserved, "2002:2606:4700::": hostPublic,
			"64:ff9b::7f00:1": hostReserved, "64:ff9b::a9fe:a9fe": hostReserved, "64:ff9b::0a00:1": hostReserved, "64:ff9b::": hostReserved,
			"64:ff9b::808:808": hostPublic, "64:ff9b::5db8:d822": hostPublic, "2001:0:0:0:0:0:80ff:fffe": hostReserved, "2001:0:0:0:0:0:5601:5601": hostReserved,
			"::7f00:1": hostReserved, "::a9fe:a9fe": hostReserved, "::a00:1": hostReserved, "::808:808": hostReserved,
		},
		"IPv4-mapped": {
			"::ffff:127.0.0.1": hostLoopback, "::ffff:c000:0201": hostDocumentation, "0:0:0:0:0:ffff:192.0.2.1": hostDocumentation,
			"::ffff:169.254.169.254": hostLinkLocal, "::FFFF:169.254.169.254": hostLinkLocal, "0:0:0:0:0:ffff:169.254.169.254": hostLinkLocal, "::ffff:a9fe:a9fe": hostLinkLocal,
			"::ffff:8.8.8.8": hostPublic, "::ffff:808:808": hostPublic,
		},
		"IPv4-translated": {"::ffff:0:7f00:1": hostReserved, "::ffff:0:a9fe:a9fe": hostReserved, "::ffff:0:a00:5": hostReserved},
		"reserved low block": {
			"::200:5efe:7f00:1": hostReserved, "::5efe:7f00:1": hostReserved, "0:1::1": hostReserved, "0:0:0:1::7f00:1": hostReserved, "1::1": hostReserved,
			"::ffff:808:127.0.0.1": hostReserved, "::ffff:0:127.0.0.1": hostReserved, "64:ff9b:1::1": hostReserved, "ff::1": hostReserved,
		},
		"outside global unicast": {
			"100:0:0:1::1": hostReserved, "200::1": hostReserved, "400::1": hostReserved, "800::1": hostReserved, "1000::1": hostReserved, "4000::1": hostReserved,
			"6000::1": hostReserved, "8000::1": hostReserved, "a000::1": hostReserved, "c000::1": hostReserved, "e000::1": hostReserved, "f000::1": hostReserved,
			"f800::1": hostReserved, "fe00::1": hostReserved,
		},
		"localhost names": {
			"localhost": hostLocalhost, "tenant.localhost": hostLocalhost, "app.foo.localhost": hostLocalhost, "my-app.localhost": hostLocalhost,
			"localhostattacker.com": hostPublic, "notlocalhost": hostPublic, "localhost.evil.com": hostPublic, "evil-localhost.com": hostPublic,
		},
		"cloud metadata names": {
			"metadata.google.internal": hostCloudMetadata, "metadata.goog": hostCloudMetadata, "metadata": hostCloudMetadata,
			"instance-data": hostCloudMetadata, "instance-data.ec2.internal": hostCloudMetadata,
		},
	}
	for name, hosts := range groups {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for host, want := range hosts {
				h := classifyHost(host)
				if h.kind != want {
					t.Errorf("classifyHost(%q).kind = %v, want %v", host, h.kind, want)
				}
				if got := IsPublicHost(host); got != (want == hostPublic) {
					t.Errorf("IsPublicHost(%q) = %v", host, got)
				}
				if got := IsLoopbackIP(host); got != (want == hostLoopback) {
					t.Errorf("IsLoopbackIP(%q) = %v", host, got)
				}
				if got := IsLoopbackHost(host); got != (want == hostLoopback || want == hostLocalhost) {
					t.Errorf("IsLoopbackHost(%q) = %v", host, got)
				}
				if h.addr.IsValid() && classifyAddr(h.addr) != want {
					t.Errorf("classifyAddr(%v) = %v, want %v", h.addr, classifyAddr(h.addr), want)
				}
			}
		})
	}
	if got := classifyAddr(netip.Addr{}); got != hostReserved {
		t.Errorf("the invalid address is %v", got)
	}
	if got := classifyAddr(netip.MustParseAddr("::ffff:10.0.0.1")); got != hostPrivate {
		t.Errorf("mapped private address is %v", got)
	}
	if (hostInfo{}).kind == hostPublic {
		t.Error("the zero value is public")
	}
	if got := hostKind(200).String(); got != "unknown" {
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
		if got := classifyHost(host).canonical; got != want {
			t.Errorf("classifyHost(%q).canonical = %q, want %q", host, got, want)
		}
	}
}

const doc1 = "2001:0db8:0000:0000:0000:0000:0000:0001"
