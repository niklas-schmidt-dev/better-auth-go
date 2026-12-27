package jwt

import (
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
)

// TestSignaturesShareTheKeys holds the lock like one signature and makes another.
func TestSignaturesShareTheKeys(t *testing.T) {
	p := New(Config{})
	betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) })
	sign := func() error {
		_, err := p.Sign(t.Context(), map[string]any{"sub": "u1"}, SignOptions{})
		return err
	}
	if err := sign(); err != nil { // creates the key
		t.Fatal(err)
	}
	if err := sign(); err != nil { // loads it
		t.Fatal(err)
	}
	p.keys.mu.RLock()
	defer p.keys.mu.RUnlock()
	done := make(chan error, 1)
	go func() { done <- sign() }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("a signature waits for another one")
	}
}
