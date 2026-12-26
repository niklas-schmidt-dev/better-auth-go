// Package haveibeenpwned refuses new passwords that are known from data breaches.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{haveibeenpwned.New(haveibeenpwned.Config{})},
//		...
//	})
//
// It asks the Pwned Passwords service of haveibeenpwned.com. The service learns
// the first five characters of the password's SHA-1 hash, not the password. If it
// cannot be reached, the password is refused as well.
package haveibeenpwned

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// Config configures the plugin.
type Config struct {
	// Message replaces the text of ErrCompromised.
	Message string
	// Paths are the endpoints whose passwords are checked. By default these are
	// all that set one: sign-up, change and reset of a password, also by code, and
	// those of the admin plugin.
	Paths []string
	// Disabled turns the check off, for example in development.
	Disabled bool
}

var defaultPaths = []string{
	"/sign-up/email", "/change-password", "/reset-password", "/email-otp/reset-password",
	"/phone-number/reset-password", "/admin/create-user", "/admin/set-user-password",
}

// ErrCompromised refuses a password that was found.
var ErrCompromised = betterauth.NewError("PASSWORD_COMPROMISED", "The password you entered has been compromised. Please choose a different password.")

// Plugin is the have-i-been-pwned plugin. Create it with [New].
type Plugin struct {
	betterauth.Base

	config Config
	guards betterauth.Matcher
}

// New returns the plugin.
func New(c Config) *Plugin {
	if len(c.Paths) == 0 {
		c.Paths = defaultPaths
	}
	return &Plugin{config: c, guards: betterauth.Paths(c.Paths...)}
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "have-i-been-pwned" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	reg.Errors(ErrCompromised)
	if !p.config.Disabled {
		client := reg.Auth().HTTPClient()
		reg.WrapHasher(func(next betterauth.PasswordHasher) betterauth.PasswordHasher { return &hasher{next, p, client} })
	}
	return nil
}

// hasher checks passwords before it hashes them. Every endpoint that sets one has
// to do that, so none can be forgotten.
type hasher struct {
	betterauth.PasswordHasher
	p      *Plugin
	client *http.Client
}

func (h *hasher) Hash(ctx context.Context, password string) (string, error) {
	if r, ok := betterauth.RequestFrom(ctx); ok && h.p.guards(r) {
		found, err := Compromised(ctx, h.client, password)
		if err != nil {
			return "", err
		}
		if found {
			refused := ErrCompromised.WithStatus(http.StatusBadRequest)
			if h.p.config.Message != "" {
				refused = refused.WithMessage(h.p.config.Message)
			}
			return "", refused
		}
	}
	return h.PasswordHasher.Hash(ctx, password)
}

const (
	service      = "https://api.pwnedpasswords.com/range/"
	prefixLength = 5
	maxResponse  = 4 << 20 // a range has about 40 KB
)

// Compromised reports whether a password appears in a known data breach. The
// error is a betterauth.Error with status 500 that says no more than that the
// check failed; the cause is wrapped. The client may be nil.
func Compromised(ctx context.Context, client *http.Client, password string) (bool, error) {
	sum := sha1.Sum([]byte(password))
	hash := strings.ToUpper(hex.EncodeToString(sum[:]))
	found, err := lookUp(ctx, client, hash)
	if err == nil {
		return found, nil
	}
	if status, ok := errors.AsType[statusError](err); ok {
		return false, betterauth.StatusError(http.StatusInternalServerError, "Failed to check password. "+status.Error())
	}
	return false, betterauth.StatusError(http.StatusInternalServerError, "Failed to check password. Please try again later.").Because(err)
}

type statusError int

func (s statusError) Error() string { return "Status: " + strconv.Itoa(int(s)) }

func lookUp(ctx context.Context, client *http.Client, hash string) (bool, error) {
	prefix, suffix := hash[:prefixLength], hash[prefixLength:]
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, service+prefix, nil)
	if err != nil {
		return false, err
	}
	// Padding hides how many entries the range has, and so which one it is.
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "BetterAuth Password Checker")
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		if e, ok := errors.AsType[*url.Error](err); ok {
			err = e.Err // without the URL, which holds a part of the hash
		}
		return false, fmt.Errorf("haveibeenpwned: the service cannot be reached: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return false, statusError(res.StatusCode)
	}
	lines := bufio.NewScanner(io.LimitReader(res.Body, maxResponse))
	for lines.Scan() {
		entry, count, ok := strings.Cut(lines.Text(), ":")
		if !ok || !strings.EqualFold(entry, suffix) {
			continue
		}
		n, err := strconv.ParseUint(count, 10, 53)
		if err != nil || strconv.FormatUint(n, 10) != count {
			return false, fmt.Errorf("haveibeenpwned: %q is no number of breaches", count)
		}
		return n > 0, nil // padding has the count 0
	}
	return false, lines.Err()
}
