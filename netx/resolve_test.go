package netx_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

func addrs(list ...string) (all []netip.Addr) {
	for _, a := range list {
		all = append(all, netip.MustParseAddr(a))
	}
	return all
}

const (
	public4 = "93.184.216.34"
	public6 = "2606:2800:220:1:248:1893:25c8:1946"
)

func TestResolvePublic(t *testing.T) {
	t.Parallel()
	broken := errors.New("server failure")
	for name, tc := range map[string]struct {
		host    string
		answer  []netip.Addr
		fails   error
		want    []netip.Addr
		refused string // the address in the NotPublicError, "host" without one
		reason  error
		lookups int
	}{
		"resolver order":    {host: "idp.example.com", answer: addrs(public6, public4), want: addrs(public6, public4), lookups: 1},
		"loopback":          {host: "idp.example.com", answer: addrs("127.0.0.1"), refused: "127.0.0.1", lookups: 1},
		"private":           {host: "idp.example.com", answer: addrs("10.0.0.5"), refused: "10.0.0.5", lookups: 1},
		"link-local":        {host: "idp.example.com", answer: addrs("169.254.169.254"), refused: "169.254.169.254", lookups: 1},
		"IPv6 loopback":     {host: "idp.example.com", answer: addrs("::1"), refused: "::1", lookups: 1},
		"mapped loopback":   {host: "idp.example.com", answer: addrs("::ffff:127.0.0.1"), refused: "::ffff:127.0.0.1", lookups: 1},
		"mixed":             {host: "idp.example.com", answer: addrs(public4, "10.0.0.5", "127.0.0.1"), refused: "10.0.0.5", lookups: 1},
		"empty":             {host: "idp.example.com", reason: netx.ErrUnresolved, lookups: 1},
		"failed":            {host: "idp.example.com", fails: broken, reason: broken, lookups: 1},
		"localhost":         {host: "localhost", refused: "host"},
		"below localhost":   {host: "tenant.localhost", refused: "host"},
		"cloud metadata":    {host: "metadata.google.internal", refused: "host"},
		"no host":           {refused: "host"},
		"IPv4":              {host: public4, want: addrs(public4)},
		"bracketed IPv6":    {host: "[" + public6 + "]", want: addrs(public6)},
		"IPv6":              {host: public6, want: addrs(public6)},
		"IPv4 loopback":     {host: "127.0.0.1", refused: "host"},
		"IPv4 private":      {host: "192.168.1.10", refused: "host"},
		"bracketed ::1":     {host: "[::1]", refused: "host"},
		"mapped private":    {host: "::ffff:10.0.0.1", refused: "host"},
		"mapped public":     {host: "::ffff:" + public4, want: addrs(public4)},
		"dot at the end":    {host: public4 + ".", want: addrs(public4)},
		"port":              {host: public4 + ":8080", want: addrs(public4)},
		"IPv6 with a port":  {host: "[" + public6 + "]:443", want: addrs(public6)},
		"IPv6 with a zone":  {host: public6 + "%eth0", want: addrs(public6)},
		"zone in an answer": {host: "idp.example.com", answer: addrs("fe80::1%eth0"), refused: "fe80::1%eth0", lookups: 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			lookups := 0
			got, err := netx.ResolvePublic(t.Context(), func(_ context.Context, host string) ([]netip.Addr, error) {
				lookups++
				if host != tc.host {
					t.Errorf("lookup of %q", host)
				}
				return tc.answer, tc.fails
			}, tc.host)
			if !slices.Equal(got, tc.want) || lookups != tc.lookups {
				t.Errorf("addresses %v after %d lookups", got, lookups)
			}
			refused := ""
			if e, ok := errors.AsType[*netx.NotPublicError](err); ok {
				refused = "host"
				if e.Addr.IsValid() {
					refused = e.Addr.String()
				}
				if e.Host != tc.host {
					t.Errorf("host %q", e.Host)
				}
			}
			if refused != tc.refused || tc.reason != nil && !errors.Is(err, tc.reason) || errors.Is(err, netx.ErrUnresolved) != (tc.reason != nil) || (err == nil) != (tc.want != nil) {
				t.Errorf("error %v", err)
			}
		})
	}
}

func TestResolvePublicCanceled(t *testing.T) {
	t.Parallel()
	reason := errors.New("deadline")
	t.Run("before", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(reason)
		_, err := netx.ResolvePublic(ctx, func(context.Context, string) ([]netip.Addr, error) { t.Error("lookup"); return nil, nil }, "idp.example.com")
		if !errors.Is(err, reason) || !errors.Is(err, netx.ErrUnresolved) {
			t.Errorf("error %v", err)
		}
	})
	t.Run("during", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancelCause(t.Context())
			release, done := make(chan struct{}), make(chan error)
			go func() {
				_, err := netx.ResolvePublic(ctx, func(context.Context, string) ([]netip.Addr, error) { <-release; return addrs(public4), nil }, "idp.example.com")
				done <- err
			}()
			synctest.Wait()
			cancel(reason)
			if err := <-done; !errors.Is(err, reason) || !errors.Is(err, netx.ErrUnresolved) {
				t.Errorf("error %v", err)
			}
			close(release)
		})
	})
}
