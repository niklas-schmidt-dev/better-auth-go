// Package netx holds the rules for URLs, hosts, origins and addresses that
// security decisions depend on: which base URL a request belongs to, which
// redirect targets are trusted, which hosts a server may connect to and which
// address a client has.
//
// URLs are parsed like browsers parse them, see [URL].
package netx

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"golang.org/x/net/idna"
)

// ErrInvalidURL reports text the WHATWG URL parser rejects.
var ErrInvalidURL = errors.New("invalid URL")

// URL is a parsed URL in the sense of the WHATWG URL Standard, which browsers
// and the JavaScript implementation follow. Checks that decide whether a URL is
// trusted must use it: net/url keeps "https:\\evil.com", "http://0x7f.1" and
// "HTTPS://a.com:443" as they are, while a browser goes to evil.com, 127.0.0.1
// and https://a.com.
//
// All fields are normalized and percent-encoded. Treat a URL as read-only.
type URL struct {
	Scheme   string // lower case, without the colon
	Username string
	Password string
	Hostname string // punycode or canonical address, IPv6 in brackets
	Port     string // empty for the default port of the scheme
	Path     string
	Query    string // without the question mark
	Fragment string // without the number sign

	hasHost     bool
	hasQuery    bool
	hasFragment bool
	opaque      bool // Path is not a hierarchy, as in mailto:a@b.c
}

// ParseURL parses an absolute URL. The error is always [ErrInvalidURL].
func ParseURL(raw string) (*URL, error) { return parseURL(raw, nil) }

// Resolve parses ref relative to u.
func (u *URL) Resolve(ref string) (*URL, error) { return parseURL(ref, u) }

// Host returns the hostname and, if it is not the default one, the port.
func (u *URL) Host() string {
	if u.Port == "" {
		return u.Hostname
	}
	return u.Hostname + ":" + u.Port
}

// Protocol returns the scheme with its colon.
func (u *URL) Protocol() string { return u.Scheme + ":" }

// Search returns the query with its question mark, or nothing when the query is
// missing or empty.
func (u *URL) Search() string {
	if u.Query == "" {
		return ""
	}
	return "?" + u.Query
}

// Origin returns scheme, host and port. It is empty for schemes without an
// origin, which includes file: and every custom scheme.
func (u *URL) Origin() string {
	switch u.Scheme {
	case "http", "https", "ws", "wss", "ftp":
		return u.Scheme + "://" + u.Host()
	case "blob":
		if inner, err := ParseURL(u.Path); err == nil && (inner.Scheme == "http" || inner.Scheme == "https") {
			return inner.Origin()
		}
	}
	return ""
}

// WithQuery returns a copy of u with another query, given without its question
// mark.
func (u *URL) WithQuery(query string) *URL {
	c := *u
	set := querySet
	if isSpecial(u.Scheme) {
		set = specialQuerySet
	}
	c.Query = percentEncode(removeTabAndNewline(query), set)
	c.hasQuery = query != ""
	return &c
}

// String serializes the URL.
func (u *URL) String() string {
	var b strings.Builder
	b.WriteString(u.Scheme)
	b.WriteByte(':')
	if u.hasHost {
		b.WriteString("//")
		if u.Username != "" || u.Password != "" {
			b.WriteString(u.Username)
			if u.Password != "" {
				b.WriteByte(':')
				b.WriteString(u.Password)
			}
			b.WriteByte('@')
		}
		b.WriteString(u.Host())
	} else if !u.opaque && strings.HasPrefix(u.Path, "//") {
		b.WriteString("/.") // keeps the path from reading as a host
	}
	b.WriteString(u.Path)
	if u.hasQuery {
		b.WriteByte('?')
		b.WriteString(u.Query)
	}
	if u.hasFragment {
		b.WriteByte('#')
		b.WriteString(u.Fragment)
	}
	return b.String()
}

// defaultPort returns the port of a special scheme, "" for file.
func defaultPort(scheme string) (port string, special bool) {
	switch scheme {
	case "http", "ws":
		return "80", true
	case "https", "wss":
		return "443", true
	case "ftp":
		return "21", true
	case "file":
		return "", true
	}
	return "", false
}

func isSpecial(scheme string) bool {
	_, special := defaultPort(scheme)
	return special
}

// asciiSet is a set of ASCII characters.
type asciiSet [2]uint64

func newSet(base asciiSet, chars string) asciiSet {
	for i := range len(chars) {
		base[chars[i]>>6] |= 1 << (chars[i] & 63)
	}
	return base
}

func (s asciiSet) has(c byte) bool { return c < 0x80 && s[c>>6]&(1<<(c&63)) != 0 }

// The percent-encode sets of the standard. Bytes above ASCII are always
// encoded.
var (
	controlSet      = asciiSet{0xffffffff, 1 << 63}
	fragmentSet     = newSet(controlSet, " \"<>`")
	querySet        = newSet(controlSet, " \"#<>")
	specialQuerySet = newSet(querySet, "'")
	pathSet         = newSet(querySet, "?^`{}")
	userinfoSet     = newSet(pathSet, "/:;=@[\\]|")
	componentSet    = newSet(userinfoSet, "$%&+,")
	formSet         = newSet(componentSet, "!'()~")

	forbiddenHost   = newSet(asciiSet{}, "\x00\t\n\r #/:<>?@[\\]^|")
	forbiddenDomain = newSet(asciiSet{forbiddenHost[0] | controlSet[0], forbiddenHost[1] | controlSet[1]}, "%")
)

const upperHex = "0123456789ABCDEF"

func percentEncode(s string, set asciiSet) string {
	n := 0
	for i := range len(s) {
		if s[i] >= 0x80 || set.has(s[i]) {
			n++
		}
	}
	if n == 0 {
		return s
	}
	buf := make([]byte, 0, len(s)+2*n)
	for i := range len(s) {
		buf = appendEncoded(buf, s[i], set)
	}
	return string(buf)
}

func appendEncoded(buf []byte, c byte, set asciiSet) []byte {
	if c >= 0x80 || set.has(c) {
		return append(buf, '%', upperHex[c>>4], upperHex[c&15])
	}
	return append(buf, c)
}

// percentDecode decodes valid escapes and keeps the others.
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	buf := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, lo := unhex(s[i+1]), unhex(s[i+2])
			if hi >= 0 && lo >= 0 {
				buf = append(buf, byte(hi<<4|lo))
				i += 2
				continue
			}
		}
		buf = append(buf, s[i])
	}
	return string(buf)
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func isAlpha(c int) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }
func isDigit(c int) bool { return c >= '0' && c <= '9' }

func removeTabAndNewline(s string) string {
	if !strings.ContainsAny(s, "\t\n\r") {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
}

type urlState uint8

const (
	stateSchemeStart urlState = iota
	stateScheme
	stateNoScheme
	stateSpecialRelativeOrAuthority
	statePathOrAuthority
	stateRelative
	stateRelativeSlash
	stateSpecialAuthoritySlashes
	stateSpecialAuthorityIgnoreSlashes
	stateAuthority
	stateHost
	statePort
	stateFile
	stateFileSlash
	stateFileHost
	statePathStart
	statePath
	stateOpaquePath
	stateQuery
	stateFragment
)

const eof = -1

// parseURL is the basic URL parser. It walks the input byte by byte, which is
// equivalent to code points because every byte above ASCII is percent-encoded
// or part of a host.
func parseURL(input string, base *URL) (*URL, error) {
	if !utf8.ValidString(input) {
		input = strings.Map(func(r rune) rune { return r }, input)
	}
	input = strings.TrimFunc(input, func(r rune) bool { return r <= ' ' })
	input = removeTabAndNewline(input)

	u := &URL{}
	var path []string
	special := false
	basePath := func() []string {
		if base.Path == "" {
			return nil
		}
		return strings.Split(base.Path[1:], "/")
	}
	shorten := func() {
		if u.Scheme == "file" && len(path) == 1 && isNormalizedDrive(path[0]) {
			return
		}
		if len(path) > 0 {
			path = path[:len(path)-1]
		}
	}
	copyHost := func() {
		u.Hostname, u.Port, u.hasHost = base.Hostname, base.Port, base.hasHost
	}

	var buf []byte
	atSign, password, brackets := false, false, false
	state := stateSchemeStart
	for i := 0; ; i++ {
		c := eof
		if i < len(input) {
			c = int(input[i])
		}
		slash := c == '/' || special && c == '\\'
		next := byte(0)
		if i+1 < len(input) {
			next = input[i+1]
		}
		switch state {
		case stateSchemeStart:
			if isAlpha(c) {
				buf = append(buf, byte(c)|0x20)
				state = stateScheme
			} else {
				state = stateNoScheme
				i--
			}
			continue // must also see the end of the input

		case stateScheme:
			switch {
			case isAlpha(c):
				buf = append(buf, byte(c)|0x20)
			case isDigit(c) || c == '+' || c == '-' || c == '.':
				buf = append(buf, byte(c))
			case c == ':':
				u.Scheme = string(buf)
				buf = buf[:0]
				special = isSpecial(u.Scheme)
				switch {
				case u.Scheme == "file":
					state = stateFile
				case special && base != nil && base.Scheme == u.Scheme:
					state = stateSpecialRelativeOrAuthority
				case special:
					state = stateSpecialAuthoritySlashes
				case next == '/':
					state = statePathOrAuthority
					i++
				default:
					u.opaque = true
					state = stateOpaquePath
				}
			default:
				buf = buf[:0]
				state = stateNoScheme
				i = -1
			}
			continue

		case stateNoScheme:
			switch {
			case base == nil || base.opaque && c != '#':
				return nil, ErrInvalidURL
			case base.opaque:
				*u = *base
				u.Fragment, u.hasFragment = "", true
				state = stateFragment
			case base.Scheme != "file":
				state = stateRelative
				i--
			default:
				state = stateFile
				i--
			}
			continue

		case stateSpecialRelativeOrAuthority:
			if c == '/' && next == '/' {
				state = stateSpecialAuthorityIgnoreSlashes
				i++
			} else {
				state = stateRelative
				i--
			}
			continue

		case statePathOrAuthority:
			if c == '/' {
				state = stateAuthority
			} else {
				state = statePath
				i--
			}
			continue

		case stateRelative:
			u.Scheme = base.Scheme
			special = isSpecial(u.Scheme)
			if c == '/' || special && c == '\\' {
				state = stateRelativeSlash
				continue
			}
			u.Username, u.Password = base.Username, base.Password
			copyHost()
			path = basePath()
			u.Query, u.hasQuery = base.Query, base.hasQuery
			switch {
			case c == '?':
				u.Query, u.hasQuery = "", true
				state = stateQuery
			case c == '#':
				u.hasFragment = true
				state = stateFragment
			case c != eof:
				u.Query, u.hasQuery = "", false
				shorten()
				state = statePath
				i--
				continue
			}

		case stateRelativeSlash:
			switch {
			case special && (c == '/' || c == '\\'):
				state = stateSpecialAuthorityIgnoreSlashes
			case c == '/':
				state = stateAuthority
			default:
				u.Username, u.Password = base.Username, base.Password
				copyHost()
				state = statePath
				i--
			}
			continue

		case stateSpecialAuthoritySlashes:
			state = stateSpecialAuthorityIgnoreSlashes
			if c == '/' && next == '/' {
				i++
			} else {
				i--
			}
			continue

		case stateSpecialAuthorityIgnoreSlashes:
			if c != '/' && c != '\\' {
				state = stateAuthority
				i--
			}
			continue

		case stateAuthority:
			switch {
			case c == '@':
				if atSign {
					buf = append([]byte("%40"), buf...)
				}
				atSign = true
				user, pass := []byte(u.Username), []byte(u.Password)
				for _, b := range buf {
					switch {
					case b == ':' && !password:
						password = true
					case password:
						pass = appendEncoded(pass, b, userinfoSet)
					default:
						user = appendEncoded(user, b, userinfoSet)
					}
				}
				u.Username, u.Password = string(user), string(pass)
				buf = buf[:0]
			case c == eof || slash || c == '?' || c == '#':
				if atSign && len(buf) == 0 {
					return nil, ErrInvalidURL
				}
				i -= len(buf) + 1
				buf = buf[:0]
				state = stateHost
			default:
				buf = append(buf, byte(c))
			}
			continue

		case stateHost:
			end := c == eof || slash || c == '?' || c == '#'
			switch {
			case c == ':' && !brackets, end:
				if len(buf) == 0 && (!end || special) {
					return nil, ErrInvalidURL
				}
				host, ok := parseHost(string(buf), special)
				if !ok {
					return nil, ErrInvalidURL
				}
				u.Hostname, u.hasHost = host, true
				buf = buf[:0]
				state = statePort
				if end {
					state = statePathStart
					i--
				}
			default:
				switch c {
				case '[':
					brackets = true
				case ']':
					brackets = false
				}
				buf = append(buf, byte(c))
			}
			continue

		case statePort:
			switch {
			case isDigit(c):
				buf = append(buf, byte(c))
			case c == eof || slash || c == '?' || c == '#':
				if len(buf) > 0 {
					port := strings.TrimLeft(string(buf), "0")
					if port == "" {
						port = "0"
					}
					if n, err := strconv.Atoi(port); err != nil || n > 65535 {
						return nil, ErrInvalidURL
					}
					if standard, _ := defaultPort(u.Scheme); port != standard {
						u.Port = port
					}
					buf = buf[:0]
				}
				state = statePathStart
				i--
			default:
				return nil, ErrInvalidURL
			}
			continue

		case stateFile:
			u.Scheme, special = "file", true
			u.Hostname, u.hasHost = "", true
			fromFile := base != nil && base.Scheme == "file"
			switch {
			case c == '/' || c == '\\':
				state = stateFileSlash
				continue
			case fromFile:
				copyHost()
				path = basePath()
				u.Query, u.hasQuery = base.Query, base.hasQuery
				switch {
				case c == '?':
					u.Query, u.hasQuery = "", true
					state = stateQuery
				case c == '#':
					u.hasFragment = true
					state = stateFragment
				case c != eof:
					u.Query, u.hasQuery = "", false
					if startsWithDrive(input[i:]) {
						path = nil
					} else {
						shorten()
					}
					state = statePath
					i--
					continue
				}
			default:
				state = statePath
				i--
				continue
			}

		case stateFileSlash:
			if c == '/' || c == '\\' {
				state = stateFileHost
				continue
			}
			if base != nil && base.Scheme == "file" {
				u.Hostname = base.Hostname
				if p := basePath(); !startsWithDrive(input[min(i, len(input)):]) && len(p) > 0 && isNormalizedDrive(p[0]) {
					path = append(path, p[0])
				}
			}
			state = statePath
			i--
			continue

		case stateFileHost:
			if c != eof && c != '/' && c != '\\' && c != '?' && c != '#' {
				buf = append(buf, byte(c))
				continue
			}
			i--
			switch {
			case isDrive(string(buf)):
				state = statePath // the buffer is the first path segment
			case len(buf) == 0:
				u.Hostname = ""
				state = statePathStart
			default:
				host, ok := parseHost(string(buf), true)
				if !ok {
					return nil, ErrInvalidURL
				}
				if host == "localhost" {
					host = ""
				}
				u.Hostname = host
				buf = buf[:0]
				state = statePathStart
			}
			continue

		case statePathStart:
			switch {
			case special:
				state = statePath
				if c != '/' && c != '\\' {
					i--
				}
				continue
			case c == '?':
				u.hasQuery = true
				state = stateQuery
			case c == '#':
				u.hasFragment = true
				state = stateFragment
			case c != eof:
				state = statePath
				if c != '/' {
					i--
				}
				continue
			}

		case statePath:
			if c != eof && !slash && c != '?' && c != '#' {
				buf = appendEncoded(buf, byte(c), pathSet)
				continue
			}
			segment := string(buf)
			buf = buf[:0]
			switch {
			case isDoubleDot(segment):
				shorten()
				if !slash {
					path = append(path, "")
				}
			case isSingleDot(segment):
				if !slash {
					path = append(path, "")
				}
			default:
				if u.Scheme == "file" && len(path) == 0 && isDrive(segment) {
					segment = segment[:1] + ":"
				}
				path = append(path, segment)
			}
			switch c {
			case '?':
				u.hasQuery = true
				state = stateQuery
			case '#':
				u.hasFragment = true
				state = stateFragment
			}

		case stateOpaquePath:
			switch {
			case c == '?':
				u.hasQuery = true
				state = stateQuery
			case c == '#':
				u.hasFragment = true
				state = stateFragment
			case c == ' ' && (next == '?' || next == '#'):
				buf = append(buf, "%20"...)
			case c != eof:
				buf = appendEncoded(buf, byte(c), controlSet)
			}
			if c == eof || state != stateOpaquePath {
				u.Path = string(buf)
				buf = buf[:0]
			}

		case stateQuery:
			set := querySet
			if special {
				set = specialQuerySet
			}
			if c == eof || c == '#' {
				u.Query = string(buf)
				buf = buf[:0]
				if c == '#' {
					u.hasFragment = true
					state = stateFragment
				}
			} else {
				buf = appendEncoded(buf, byte(c), set)
			}

		case stateFragment:
			if c == eof {
				u.Fragment = string(buf)
			} else {
				buf = appendEncoded(buf, byte(c), fragmentSet)
			}
		}
		if c == eof {
			break
		}
	}
	if !u.opaque && len(path) > 0 {
		u.Path = "/" + strings.Join(path, "/")
	}
	return u, nil
}

func isSingleDot(s string) bool { return s == "." || strings.EqualFold(s, "%2e") }

func isDoubleDot(s string) bool {
	switch len(s) {
	case 2:
		return s == ".."
	case 4:
		return strings.EqualFold(s, ".%2e") || strings.EqualFold(s, "%2e.")
	case 6:
		return strings.EqualFold(s, "%2e%2e")
	}
	return false
}

// isDrive reports whether s is a Windows drive letter such as "C|".
func isDrive(s string) bool {
	return len(s) == 2 && isAlpha(int(s[0])) && (s[1] == ':' || s[1] == '|')
}

func isNormalizedDrive(s string) bool { return isDrive(s) && s[1] == ':' }

func startsWithDrive(s string) bool {
	return len(s) >= 2 && isDrive(s[:2]) && (len(s) == 2 || strings.IndexByte("/\\?#", s[2]) >= 0)
}

// domains is the domain-to-ASCII operation: UTS #46 without length limits.
var domains = idna.New(
	idna.MapForLookup(),
	idna.Transitional(false),
	idna.StrictDomainName(false),
	idna.CheckHyphens(false),
	idna.CheckJoiners(true),
	idna.VerifyDNSLength(false),
	idna.BidiRule(),
)

// parseHost parses a host. Only hosts of special schemes are domain names;
// others are opaque.
func parseHost(s string, special bool) (string, bool) {
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return "", false
		}
		addr, ok := parseIPv6(s[1 : len(s)-1])
		if !ok {
			return "", false
		}
		return "[" + addr.String() + "]", true
	}
	if !special {
		for i := range len(s) {
			if forbiddenHost.has(s[i]) {
				return "", false
			}
		}
		return percentEncode(s, controlSet), true
	}
	s = percentDecode(s)
	if !js.IsASCII(s) { // ASCII is not checked further, not even its punycode
		ascii, err := domains.ToASCII(s)
		if err != nil {
			return "", false
		}
		s = ascii
	}
	if s == "" {
		return "", false
	}
	for i := range len(s) {
		if forbiddenDomain.has(s[i]) {
			return "", false
		}
	}
	s = strings.ToLower(s)
	if endsInNumber(s) {
		return parseIPv4(s)
	}
	return s, true
}

func endsInNumber(s string) bool {
	s = strings.TrimSuffix(s, ".")
	last := s[strings.LastIndexByte(s, '.')+1:]
	if last == "" {
		return false
	}
	if !slices.ContainsFunc([]byte(last), func(c byte) bool { return !isDigit(int(c)) }) {
		return true
	}
	_, ok := parseIPv4Number(last)
	return ok
}

// parseIPv4Number accepts decimal, octal (010) and hexadecimal (0x8) parts.
func parseIPv4Number(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	base := 10
	if len(s) >= 2 && s[0] == '0' {
		if s[1]|0x20 == 'x' {
			s, base = s[2:], 16
		} else {
			s, base = s[1:], 8
		}
	}
	if s == "" {
		return 0, true
	}
	n, err := strconv.ParseUint(s, base, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, false
	}
	return n, true
}

func parseIPv4(s string) (string, bool) {
	parts := strings.Split(strings.TrimSuffix(s, "."), ".")
	if len(parts) > 4 {
		return "", false
	}
	var ip uint64
	for i, part := range parts {
		n, ok := parseIPv4Number(part)
		if !ok {
			return "", false
		}
		if i < len(parts)-1 {
			if n > 255 {
				return "", false
			}
			ip |= n << (8 * (3 - i))
			continue
		}
		if n >= 1<<(8*(5-len(parts))) {
			return "", false
		}
		ip |= n
	}
	buf := make([]byte, 0, 15)
	for shift := 24; shift >= 0; shift -= 8 {
		buf = strconv.AppendUint(buf, ip>>shift&255, 10)
		if shift > 0 {
			buf = append(buf, '.')
		}
	}
	return string(buf), true
}
