package netx

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// ParseIP parses an IPv4 or IPv6 address without zone, brackets or white space.
// IPv4-mapped IPv6 addresses are returned as IPv4.
func ParseIP(s string) (netip.Addr, bool) {
	if strings.IndexByte(s, ':') < 0 {
		addr, err := netip.ParseAddr(s)
		return addr, err == nil
	}
	ip, ok := parseIPv6(s)
	if !ok {
		return netip.Addr{}, false
	}
	return ip.addr().Unmap(), true
}

// ipv6 holds the eight groups of an address.
type ipv6 [8]uint16

func (ip ipv6) addr() netip.Addr {
	var b [16]byte
	for i, group := range ip {
		binary.BigEndian.PutUint16(b[2*i:], group)
	}
	return netip.AddrFrom16(b)
}

// String is the serialization URLs use. Unlike netip it never shows a dotted
// IPv4 part.
func (ip ipv6) String() string {
	best, bestLen := -1, 1
	for i := 0; i < 8; i++ {
		n := 0
		for i+n < 8 && ip[i+n] == 0 {
			n++
		}
		if n > bestLen {
			best, bestLen = i, n
		}
		i += n
	}
	var b strings.Builder
	for i := 0; i < 8; i++ {
		if i == best {
			b.WriteString("::")
			i += bestLen - 1
			continue
		}
		if i > 0 && i != best+bestLen {
			b.WriteByte(':')
		}
		fmt.Fprintf(&b, "%x", ip[i])
	}
	return b.String()
}

// parseIPv6 is the IPv6 parser of the URL standard.
func parseIPv6(s string) (ip ipv6, ok bool) {
	piece, compress := 0, -1
	i := 0
	if strings.HasPrefix(s, ":") {
		if !strings.HasPrefix(s, "::") {
			return ip, false
		}
		i, piece, compress = 2, 1, 1
	}
	for i < len(s) {
		if piece == 8 {
			return ip, false
		}
		if s[i] == ':' {
			if compress >= 0 {
				return ip, false
			}
			i++
			piece++ // "::" stands for at least one group
			compress = piece
			continue
		}
		start, value := i, 0
		for i < len(s) && i-start < 4 && unhex(s[i]) >= 0 {
			value = value<<4 | unhex(s[i])
			i++
		}
		if i < len(s) && s[i] == '.' {
			v4, err := netip.ParseAddr(s[start:])
			if err != nil || !v4.Is4() || i == start || piece > 6 {
				return ip, false
			}
			b := v4.As4()
			ip[piece] = binary.BigEndian.Uint16(b[:])
			ip[piece+1] = binary.BigEndian.Uint16(b[2:])
			piece += 2
			break
		}
		if i < len(s) {
			if s[i] != ':' || i == start {
				return ip, false
			}
			i++
			if i == len(s) {
				return ip, false
			}
		}
		ip[piece] = uint16(value)
		piece++
	}
	if compress < 0 {
		return ip, piece == 8
	}
	tail := piece - compress
	copy(ip[8-tail:], ip[compress:piece])
	clear(ip[compress-1 : 8-tail])
	return ip, true
}

// normalizeIP returns the text that stands for a client: IPv4 as it is, IPv6
// masked to its first subnet bits and fully expanded. Networks hand out whole
// IPv6 prefixes, so single addresses do not identify a client. For subnet see
// [ClientIP.IPv6Subnet].
func normalizeIP(addr netip.Addr, subnet int) string {
	addr = addr.Unmap().WithZone("")
	if !addr.Is6() {
		return addr.String()
	}
	if subnet == 0 {
		subnet = 64
	}
	prefix, err := addr.Prefix(min(max(subnet, 0), 128))
	if err != nil {
		return addr.StringExpanded()
	}
	return prefix.Addr().StringExpanded()
}

// ParseProxies parses addresses and CIDR ranges for [ClientIP.TrustedProxies].
// The error names every invalid entry.
func ParseProxies(entries ...string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(entries))
	var invalid []string
	for _, entry := range entries {
		prefix, ok := parseCIDR(entry)
		if !ok {
			invalid = append(invalid, fmt.Sprintf("%q", entry))
			continue
		}
		prefixes = append(prefixes, prefix)
	}
	if len(invalid) > 0 {
		return prefixes, fmt.Errorf("netx: not an IP address or CIDR range: %s", strings.Join(invalid, ", "))
	}
	return prefixes, nil
}

func parseCIDR(s string) (netip.Prefix, bool) {
	host, length := s, ""
	slash := strings.LastIndexByte(s, '/')
	if slash >= 0 {
		host, length = s[:slash], s[slash+1:]
	}
	addr, ok := ParseIP(host)
	if !ok {
		return netip.Prefix{}, false
	}
	if slash < 0 {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	n := 0
	for i := range len(length) {
		if !isDigit(int(length[i])) {
			return netip.Prefix{}, false
		}
		if n = n*10 + int(length[i]-'0'); n > addr.BitLen() {
			return netip.Prefix{}, false
		}
	}
	return netip.PrefixFrom(addr, n), length != ""
}

// ClientIP says how to find the address of a client. The zero value takes it from
// an X-Forwarded-For header with a single address if the connection comes from a
// proxy nearby, which has a loopback or private address or uses a Unix socket.
// Anybody else is the client, whatever the header says.
type ClientIP struct {
	// Headers are tried in order. Without TrustedProxies they count whoever sends
	// them, so list only headers that your proxy sets, since clients can send any
	// header themselves. The default is X-Forwarded-For.
	Headers []string
	// TrustedProxies are your proxies. With them, headers count only on
	// connections from one of them or from a proxy nearby, and one with several
	// addresses is read from the right up to the first that is not trusted. Without
	// them such a header is ignored. See [ParseProxies].
	TrustedProxies []netip.Prefix
	// IPv6Subnet is the prefix length that identifies an IPv6 client, up to
	// 128. 0 means 64. A negative value puts all IPv6 clients together.
	IPv6Subnet int
	// Disabled turns IP tracking off.
	Disabled bool
}

// FromHeader resolves the client from the headers of a request whose connection
// is not known.
func (c *ClientIP) FromHeader(h http.Header) (string, bool) {
	if c.Disabled {
		return "", false
	}
	names := c.Headers
	if len(names) == 0 {
		names = []string{"X-Forwarded-For"}
	}
	for _, name := range names {
		if addr, ok := c.pick(strings.Join(h.Values(name), ",")); ok {
			return normalizeIP(addr, c.IPv6Subnet), true
		}
	}
	return "", false
}

// FromRequest resolves the client from the headers, or from the connection when
// they do not count or do not name one.
func (c *ClientIP) FromRequest(r *http.Request) (string, bool) {
	if c.Disabled {
		return "", false
	}
	peer, known := connectionAddr(r)
	if !known || isLocalPeer(peer) || c.believes(peer) {
		if ip, ok := c.FromHeader(r.Header); ok {
			return ip, true
		}
	}
	if !known {
		return "", false
	}
	return normalizeIP(peer, c.IPv6Subnet), true
}

// believes reports whether the configuration lets a peer that is not nearby name
// the client.
func (c *ClientIP) believes(peer netip.Addr) bool {
	if len(c.TrustedProxies) > 0 {
		return c.trusts(peer)
	}
	return len(c.Headers) > 0
}

// connectionAddr returns the address of the other side, IPv4-mapped ones as IPv4.
// It is unknown for a Unix socket.
func connectionAddr(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	return addr.Unmap().WithZone(""), err == nil
}

func (c *ClientIP) pick(value string) (netip.Addr, bool) {
	var hops []string
	for hop := range strings.SplitSeq(value, ",") {
		if hop = js.TrimSpace(hop); hop != "" {
			hops = append(hops, hop)
		}
	}
	if len(c.TrustedProxies) == 0 {
		if len(hops) != 1 {
			return netip.Addr{}, false
		}
		return ParseIP(hops[0])
	}
	for i := len(hops) - 1; i >= 0; i-- {
		addr, ok := ParseIP(hops[i])
		if !ok {
			return netip.Addr{}, false // a broken chain proves nothing
		}
		if !c.trusts(addr) {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

func (c *ClientIP) trusts(addr netip.Addr) bool {
	for _, p := range c.TrustedProxies {
		if p.Addr().Is4In6() { // written as ::ffff:10.0.0.0/104
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// RateLimitKey joins a normalized address and a path without ambiguity.
func RateLimitKey(ip, path string) string { return ip + "|" + path }
