package betterauthtest

import (
	"context"
	"strings"
	"sync"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// Codes is a plugin that remembers the one-time codes the server creates, in
// addition to sending them. It is for tests of a whole application, whose
// configuration sends codes itself; otherwise a [Recorder] is simpler.
//
//	codes := &betterauthtest.Codes{}
//	auth, err := app.NewAuth(ctx, codes) // appends it to Config.Plugins
//	...
//	browser.Post(t, "/sign-in/email-otp", map[string]any{"email": email, "otp": codes.For(t, email)})
//
// It sees what is stored, so it does not help if codes or identifiers are hashed.
// Never use it in production.
type Codes struct {
	mu    sync.Mutex
	codes map[string]string
}

// ID implements betterauth.Plugin.
func (*Codes) ID() string { return "test-utils" }

// Register implements betterauth.Plugin.
func (c *Codes) Register(reg *betterauth.Registry) error {
	reg.DatabaseHooks(betterauth.DatabaseHooks{Verification: betterauth.Hooks[betterauth.Verification]{AfterCreate: c.keep}})
	return nil
}

// codePrefixes begin the identifiers of codes. The address or number follows.
var codePrefixes = []string{
	"sign-in-otp-", "email-verification-otp-", "forget-password-otp-", "change-email-otp-", "phone-number-otp-", "phone-number-reset-",
}

func (c *Codes) keep(_ context.Context, v *betterauth.Verification) error {
	code, _, _ := strings.Cut(v.Value, ":") // the number of attempts follows
	if code == "" {
		return nil
	}
	subject := v.Identifier
	for _, prefix := range codePrefixes {
		if s, ok := strings.CutPrefix(subject, prefix); ok {
			subject = s
			break
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.codes == nil {
		c.codes = map[string]string{}
	}
	c.codes[subject] = code
	return nil
}

// For returns the newest code for an address, a phone number or another
// identifier. It fails the test if there is none.
func (c *Codes) For(tb testing.TB, subject string) string {
	tb.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	code, ok := c.codes[subject]
	if !ok {
		tb.Fatalf("no code for %q", subject)
	}
	return code
}

// Reset forgets all codes.
func (c *Codes) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.codes = nil
}
