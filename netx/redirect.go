package netx

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Errors of [CheckRedirectURI] and [CheckSafeURL]. The texts are part of the
// API and reach clients.
var (
	ErrDangerousScheme  = errors.New("URL cannot use javascript:, data:, or vbscript: scheme")
	ErrRedirectFragment = errors.New("Redirect URI must not contain a fragment component")
	ErrInsecureRedirect = errors.New("Redirect URI must use HTTPS (HTTP allowed only for loopback hosts)")
	ErrUnparsableURL    = errors.New("URL must be parseable")
)

func isDangerous(scheme string) bool {
	return scheme == "javascript" || scheme == "data" || scheme == "vbscript"
}

// IsSafeScheme reports whether navigating to target cannot run code. Relative
// URLs and custom app schemes are safe; javascript:, data: and vbscript: are
// not.
func IsSafeScheme(target string) bool {
	u, err := ParseURL(target)
	return err != nil || !isDangerous(u.Scheme)
}

// CheckRedirectURI checks the shape of an OAuth redirect URI: an absolute URL
// without fragment (RFC 6749 §3.1.2) whose scheme cannot run code. It leaves the
// transport to the caller.
func CheckRedirectURI(uri string) error {
	u, err := ParseURL(uri)
	switch {
	case err != nil:
		return ErrUnparsableURL
	case isDangerous(u.Scheme):
		return ErrDangerousScheme
	case strings.Contains(uri, "#"):
		return ErrRedirectFragment
	}
	return nil
}

// CheckSafeURL is [CheckRedirectURI] that also requires HTTPS instead of HTTP,
// except for loopback hosts. Custom app schemes are allowed. Use it for every
// URL that is stored and later handed to a browser. Several problems are
// joined.
func CheckSafeURL(uri string) error {
	err := CheckRedirectURI(uri)
	if u, parseErr := ParseURL(uri); parseErr == nil && u.Scheme == "http" && !IsLoopbackHost(u.Host()) {
		return errors.Join(err, ErrInsecureRedirect)
	}
	return err
}

var reverseDomain = regexp.MustCompile(`(?i)^[a-z](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)

// IsReverseDomainURI reports whether u is a private-use URI in the form RFC 8252
// §7.1 recommends, such as com.example.app:/callback.
func IsReverseDomainURI(u *URL) bool {
	rest := strings.TrimPrefix(u.String(), u.Protocol())
	return u.Scheme != "http" && u.Scheme != "https" && u.Host() == "" &&
		strings.HasPrefix(rest, "/") && !strings.HasPrefix(rest, "//") && reverseDomain.MatchString(u.Scheme)
}

// IsNativeAppURI reports whether u is a redirect URI of a native app: the form
// of [IsReverseDomainURI], or a custom scheme with a host and a path such as
// cursor://anysphere.cursor-mcp/oauth/callback, which some apps register.
func IsNativeAppURI(u *URL) bool {
	if IsReverseDomainURI(u) {
		return true
	}
	switch u.Scheme {
	case "http", "https", "ws", "wss", "file", "ftp", "mailto", "javascript", "data", "vbscript", "blob", "about", "view-source":
		return false
	}
	return u.Host() != "" && strings.HasPrefix(u.Path, "/")
}

var email = regexp.MustCompile(`^(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$`)

// IsEmail reports whether s is an email address by the rule the API applies to
// input. It accepts ordinary ASCII addresses only, without surrounding space.
func IsEmail(s string) bool { return email.MatchString(s) }

// PlaceholderEmail returns the address for an account whose provider does not
// tell one. It is stable, unique within the namespace, and cannot receive mail
// (RFC 6761 §6.4).
func PlaceholderEmail(identifier, namespace string) (string, error) {
	address := identifier + "@" + namespace + ".placeholder.invalid"
	if !IsEmail(address) {
		return "", fmt.Errorf("netx: %q is not a valid placeholder email address", address)
	}
	return address, nil
}
