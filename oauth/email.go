package oauth

import (
	"fmt"
	"regexp"
	"sync"
)

var emailPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^(?:[A-Za-z0-9_'+-]+\.)*[A-Za-z0-9_'+-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9-]*\.)+[A-Za-z]{2,}$`)
})

// PlaceholderEmail returns a stable address that cannot receive mail, for an
// account whose provider reports none. The namespace, usually the provider id,
// keeps equal identifiers of different sources apart. An identifier that does
// not fit into an email address is an error.
func PlaceholderEmail(identifier, namespace string) (string, error) {
	email := identifier + "@" + namespace + ".placeholder.invalid"
	if !emailPattern().MatchString(email) {
		return "", fmt.Errorf("oauth: %q cannot be part of a placeholder email", identifier)
	}
	return email, nil
}
