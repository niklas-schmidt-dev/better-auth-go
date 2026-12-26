package netx

import (
	"net/netip"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// hostKind says what a host is, following the IANA special-purpose address
// registries (RFC 6890) and special-use domain names (RFC 6761).
type hostKind uint8

const (
	// hostReserved is an address that is not globally reachable and none of the
	// others, and the empty host.
	hostReserved hostKind = iota
	// hostPublic is every host that is none of the others.
	hostPublic
	// hostLoopback is 127.0.0.0/8 or ::1.
	hostLoopback
	// hostLocalhost is the name localhost or a name below it.
	hostLocalhost
	// hostUnspecified is 0.0.0.0 or ::, which is not loopback.
	hostUnspecified
	// hostPrivate is RFC 1918 space or an IPv6 unique local address.
	hostPrivate
	// hostLinkLocal is 169.254.0.0/16, home of cloud metadata services, or
	// fe80::/10.
	hostLinkLocal
	// hostShared is carrier-grade NAT space, 100.64.0.0/10.
	hostShared
	// hostDocumentation is a range reserved for examples.
	hostDocumentation
	// hostBenchmarking is 198.18.0.0/15 or 2001:2::/48.
	hostBenchmarking
	// hostMulticast is 224.0.0.0/4 or ff00::/8.
	hostMulticast
	// hostBroadcast is 255.255.255.255.
	hostBroadcast
	// hostCloudMetadata is the name of a cloud metadata service.
	hostCloudMetadata
)

var hostKindNames = [...]string{
	"reserved", "public", "loopback", "localhost", "unspecified", "private", "linkLocal", "sharedAddressSpace",
	"documentation", "benchmarking", "multicast", "broadcast", "cloudMetadata",
}

func (k hostKind) String() string {
	if int(k) < len(hostKindNames) {
		return hostKindNames[k]
	}
	return "unknown"
}

// hostInfo is a classified host.
type hostInfo struct {
	kind hostKind
	// addr is the address of a host that is an IP literal. It is IPv4 for an
	// IPv4-mapped IPv6 literal, and invalid for a name.
	addr netip.Addr
	// canonical is the form to compare: lower case, without port, brackets,
	// zone and trailing dot, and with IPv6 addresses written out in full.
	canonical string
}

// classifyHost classifies a host as it appears in a URL or a Host header, with or
// without a port. It never fails: text that is no valid host is a public name,
// so validate the surrounding URL first.
func classifyHost(text string) hostInfo {
	text = js.TrimSpace(text)
	if strings.HasPrefix(text, "[") {
		if end := strings.IndexByte(text, ']'); end >= 0 {
			text = text[1:end]
		}
	} else if i := strings.IndexByte(text, ':'); i >= 0 && strings.IndexByte(text[i+1:], ':') < 0 {
		text = text[:i]
	}
	text, _, _ = strings.Cut(text, "%")
	text = js.ToLower(strings.TrimRight(text, "."))
	if addr, ok := ParseIP(text); ok {
		return hostInfo{kind: classifyAddr(addr), addr: addr, canonical: addr.StringExpanded()}
	}
	h := hostInfo{kind: hostPublic, canonical: text}
	switch {
	case text == "":
		h.kind = hostReserved
	case text == "localhost" || strings.HasSuffix(text, ".localhost"):
		h.kind = hostLocalhost
	case isCloudMetadata(text):
		h.kind = hostCloudMetadata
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
	kind   hostKind
}

func ranges(kind hostKind, prefixes ...string) []addrRange {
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
		ranges(hostUnspecified, "0.0.0.0/32"),
		ranges(hostBroadcast, "255.255.255.255/32"),
		ranges(hostLoopback, "127.0.0.0/8"),
		ranges(hostPrivate, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"),
		ranges(hostLinkLocal, "169.254.0.0/16"),
		ranges(hostShared, "100.64.0.0/10"),
		ranges(hostDocumentation, "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"),
		ranges(hostBenchmarking, "198.18.0.0/15"),
		ranges(hostMulticast, "224.0.0.0/4"),
		// 192.88.99.0/24 was the 6to4 relay anycast.
		ranges(hostReserved, "0.0.0.0/8", "192.0.0.0/24", "192.88.99.0/24", "240.0.0.0/4"),
	)
	ipv6Ranges = join(
		ranges(hostUnspecified, "::/128"),
		ranges(hostLoopback, "::1/128"),
		ranges(hostMulticast, "ff00::/8"),
		ranges(hostLinkLocal, "fe80::/10"),
		ranges(hostPrivate, "fc00::/7"),
		ranges(hostDocumentation, "2001:db8::/32", "3fff::/20"),
		ranges(hostBenchmarking, "2001:2::/48"),
		ranges(hostReserved, "2001::/32"), // Teredo, embeds a client address
	)
	globalUnicast = netip.MustParsePrefix("2000::/3")
	nat64         = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour     = netip.MustParsePrefix("2002::/16")
)

// IsPublicAddr reports whether a server may be asked to connect to addr, for
// example one that a name resolved to.
func IsPublicAddr(addr netip.Addr) bool { return classifyAddr(addr) == hostPublic }

// isLocalPeer reports whether a connection from addr comes from this machine or
// a network that is not reachable from the internet.
func isLocalPeer(addr netip.Addr) bool {
	switch classifyAddr(addr) {
	case hostLoopback, hostPrivate, hostLinkLocal, hostShared:
		return true
	}
	return false
}

func classifyAddr(addr netip.Addr) hostKind {
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return hostReserved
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
	if kind == hostPublic && !globalUnicast.Contains(addr) {
		return hostReserved
	}
	return kind
}

func lookup(list []addrRange, addr netip.Addr) hostKind {
	for _, r := range list {
		if r.prefix.Contains(addr) {
			return r.kind
		}
	}
	return hostPublic
}

func publicOrReserved(ipv4 [4]byte) hostKind {
	if lookup(ipv4Ranges, netip.AddrFrom4(ipv4)) == hostPublic {
		return hostPublic
	}
	return hostReserved
}

// IsLoopbackIP reports whether host is a loopback address literal. This is the
// rule for loopback redirect URIs (RFC 8252 §7.3), where the name localhost
// does not count.
func IsLoopbackIP(host string) bool { return classifyHost(host).kind == hostLoopback }

// IsLoopbackHost reports whether host is a loopback address or a localhost
// name. Use it for development conveniences such as allowing plain HTTP.
func IsLoopbackHost(host string) bool {
	kind := classifyHost(host).kind
	return kind == hostLoopback || kind == hostLocalhost
}

// IsPublicHost reports whether a server may be asked to connect to host. It
// looks only at the text: check the resolved address with [IsPublicAddr], and
// every redirect target again.
func IsPublicHost(host string) bool { return classifyHost(host).kind == hostPublic }
