package netx

import (
	"net/netip"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// HostKind says what a host is, following the IANA special-purpose address
// registries (RFC 6890) and special-use domain names (RFC 6761).
type HostKind uint8

const (
	// HostReserved is an address that is not globally reachable and none of the
	// others, and the empty host.
	HostReserved HostKind = iota
	// HostPublic is every host that is none of the others.
	HostPublic
	// HostLoopback is 127.0.0.0/8 or ::1.
	HostLoopback
	// HostLocalhost is the name localhost or a name below it.
	HostLocalhost
	// HostUnspecified is 0.0.0.0 or ::, which is not loopback.
	HostUnspecified
	// HostPrivate is RFC 1918 space or an IPv6 unique local address.
	HostPrivate
	// HostLinkLocal is 169.254.0.0/16, home of cloud metadata services, or
	// fe80::/10.
	HostLinkLocal
	// HostShared is carrier-grade NAT space, 100.64.0.0/10.
	HostShared
	// HostDocumentation is a range reserved for examples.
	HostDocumentation
	// HostBenchmarking is 198.18.0.0/15 or 2001:2::/48.
	HostBenchmarking
	// HostMulticast is 224.0.0.0/4 or ff00::/8.
	HostMulticast
	// HostBroadcast is 255.255.255.255.
	HostBroadcast
	// HostCloudMetadata is the name of a cloud metadata service.
	HostCloudMetadata
)

var hostKindNames = [...]string{
	"reserved", "public", "loopback", "localhost", "unspecified", "private", "linkLocal", "sharedAddressSpace",
	"documentation", "benchmarking", "multicast", "broadcast", "cloudMetadata",
}

func (k HostKind) String() string {
	if int(k) < len(hostKindNames) {
		return hostKindNames[k]
	}
	return "unknown"
}

// Host is a classified host.
type Host struct {
	Kind HostKind
	// Addr is the address of a host that is an IP literal. It is IPv4 for an
	// IPv4-mapped IPv6 literal, and invalid for a name.
	Addr netip.Addr
	// Canonical is the form to compare: lower case, without port, brackets,
	// zone and trailing dot, and with IPv6 addresses written out in full.
	Canonical string
}

// ParseHost classifies a host as it appears in a URL or a Host header, with or
// without a port. It never fails: text that is no valid host is a public name,
// so validate the surrounding URL first.
func ParseHost(host string) Host {
	host = js.TrimSpace(host)
	if strings.HasPrefix(host, "[") {
		if end := strings.IndexByte(host, ']'); end >= 0 {
			host = host[1:end]
		}
	} else if i := strings.IndexByte(host, ':'); i >= 0 && strings.IndexByte(host[i+1:], ':') < 0 {
		host = host[:i]
	}
	host, _, _ = strings.Cut(host, "%")
	host = js.ToLower(strings.TrimRight(host, "."))
	if addr, ok := ParseIP(host); ok {
		return Host{Kind: ClassifyAddr(addr), Addr: addr, Canonical: addr.StringExpanded()}
	}
	h := Host{Kind: HostPublic, Canonical: host}
	switch {
	case host == "":
		h.Kind = HostReserved
	case host == "localhost" || strings.HasSuffix(host, ".localhost"):
		h.Kind = HostLocalhost
	case isCloudMetadata(host):
		h.Kind = HostCloudMetadata
	}
	return h
}

func isCloudMetadata(host string) bool {
	switch host {
	case "metadata.google.internal", "metadata.goog", "metadata", "instance-data", "instance-data.ec2.internal":
		return true
	}
	return false
}

type addrRange struct {
	prefix netip.Prefix
	kind   HostKind
}

func ranges(kind HostKind, prefixes ...string) []addrRange {
	list := make([]addrRange, len(prefixes))
	for i, p := range prefixes {
		list[i] = addrRange{netip.MustParsePrefix(p), kind}
	}
	return list
}

func join(lists ...[]addrRange) (all []addrRange) {
	for _, l := range lists {
		all = append(all, l...)
	}
	return all
}

// The first matching range decides.
var (
	ipv4Ranges = join(
		ranges(HostUnspecified, "0.0.0.0/32"),
		ranges(HostBroadcast, "255.255.255.255/32"),
		ranges(HostLoopback, "127.0.0.0/8"),
		ranges(HostPrivate, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"),
		ranges(HostLinkLocal, "169.254.0.0/16"),
		ranges(HostShared, "100.64.0.0/10"),
		ranges(HostDocumentation, "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"),
		ranges(HostBenchmarking, "198.18.0.0/15"),
		ranges(HostMulticast, "224.0.0.0/4"),
		// 192.88.99.0/24 was the 6to4 relay anycast.
		ranges(HostReserved, "0.0.0.0/8", "192.0.0.0/24", "192.88.99.0/24", "240.0.0.0/4"),
	)
	ipv6Ranges = join(
		ranges(HostUnspecified, "::/128"),
		ranges(HostLoopback, "::1/128"),
		ranges(HostMulticast, "ff00::/8"),
		ranges(HostLinkLocal, "fe80::/10"),
		ranges(HostPrivate, "fc00::/7"),
		ranges(HostDocumentation, "2001:db8::/32", "3fff::/20"),
		ranges(HostBenchmarking, "2001:2::/48"),
		ranges(HostReserved, "2001::/32"), // Teredo, embeds a client address
	)
	globalUnicast = netip.MustParsePrefix("2000::/3")
	nat64         = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour     = netip.MustParsePrefix("2002::/16")
)

// ClassifyAddr classifies an address, for example one a name resolved to.
func ClassifyAddr(addr netip.Addr) HostKind {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return HostReserved
	}
	if addr.Is4() {
		return lookup(ipv4Ranges, addr)
	}
	b := addr.As16()
	// An address that carries an IPv4 destination is as public as that one.
	switch {
	case nat64.Contains(addr):
		return publicOrReserved([4]byte(b[12:16]))
	case sixToFour.Contains(addr):
		return publicOrReserved([4]byte(b[2:6]))
	}
	kind := lookup(ipv6Ranges, addr)
	if kind == HostPublic && !globalUnicast.Contains(addr) {
		return HostReserved
	}
	return kind
}

func lookup(list []addrRange, addr netip.Addr) HostKind {
	for _, r := range list {
		if r.prefix.Contains(addr) {
			return r.kind
		}
	}
	return HostPublic
}

func publicOrReserved(ipv4 [4]byte) HostKind {
	if lookup(ipv4Ranges, netip.AddrFrom4(ipv4)) == HostPublic {
		return HostPublic
	}
	return HostReserved
}

// IsLoopbackIP reports whether host is a loopback address literal. This is the
// rule for loopback redirect URIs (RFC 8252 §7.3), where the name localhost
// does not count.
func IsLoopbackIP(host string) bool { return ParseHost(host).Kind == HostLoopback }

// IsLoopbackHost reports whether host is a loopback address or a localhost
// name. Use it for development conveniences such as allowing plain HTTP.
func IsLoopbackHost(host string) bool {
	kind := ParseHost(host).Kind
	return kind == HostLoopback || kind == HostLocalhost
}

// IsPublicHost reports whether a server may be asked to connect to host. It
// looks only at the text: check the resolved address with [ClassifyAddr], and
// every redirect target again.
func IsPublicHost(host string) bool { return ParseHost(host).Kind == HostPublic }
