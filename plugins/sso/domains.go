package sso

import (
	"net/url"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// hostname returns the host in text that is a domain or a URL, or "". Providers
// that were registered with a URL as their domain keep working that way.
func hostname(s string) string {
	s = js.ToLower(js.TrimSpace(s))
	if validHostname(s) {
		return s
	}
	if scheme, rest, ok := strings.Cut(s, ":"); ok && slices.Contains([]string{"http", "https", "ftp", "ws", "wss"}, scheme) {
		s = strings.TrimLeft(rest, `/\`)
	} else if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	} else {
		s = strings.TrimPrefix(s, "//")
	}
	if i := strings.IndexAny(s, `/\?#`); i >= 0 {
		s = s[:i]
	}
	s = s[strings.LastIndex(s, "@")+1:]
	if host, port, ok := strings.Cut(s, ":"); ok {
		if strings.Trim(port, "0123456789") != "" {
			return ""
		}
		s = host
	}
	if decoded, err := url.PathUnescape(s); err == nil {
		s = js.ToLower(decoded)
	}
	if s = strings.TrimRight(s, "."); !validHostname(s) {
		return ""
	}
	return s
}

// maxHostname is the length up to which a name is the domain of a provider.
const maxHostname = 255

func validHostname(s string) bool {
	if s == "" || len(s) > maxHostname {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if strings.ContainsFunc(label, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r > 127)
		}) {
			return false
		}
	}
	return true
}

// domains returns the email domains of a provider. It is nil if there are none
// or one of them is not valid, since a partial list could be mistaken for all
// that has to be verified.
func domains(list string) []string {
	var out []string
	seen := map[string]bool{} // a request may hold a long list
	for entry := range strings.SplitSeq(list, ",") {
		if entry = js.TrimSpace(entry); entry == "" {
			continue
		}
		host := hostname(entry)
		if host == "" {
			return nil
		}
		if !seen[host] {
			seen[host] = true
			out = append(out, host)
		}
	}
	return out
}

// matchesDomain reports whether a domain is one of the list or below it.
func matchesDomain(domain, list string) bool {
	domain = js.ToLower(js.TrimSpace(domain))
	return domain != "" && slices.ContainsFunc(domains(list), func(d string) bool {
		return domain == d || strings.HasSuffix(domain, "."+d)
	})
}

// ownsAddress reports whether an email address is in the domain of a provider.
func ownsAddress(email, list string) bool {
	_, domain, _ := strings.Cut(email, "@")
	domain, _, _ = strings.Cut(domain, "@")
	return matchesDomain(domain, list)
}

// emailDomain returns the domain of an address, or "" if it is not certain which
// one that is.
func emailDomain(email string) string {
	local, domain, ok := strings.Cut(js.ToLower(js.TrimSpace(email)), "@")
	if !ok || local == "" || strings.ContainsAny(domain, `@/\:`) {
		return ""
	}
	if d := domains(domain); len(d) == 1 {
		return d[0]
	}
	return ""
}
