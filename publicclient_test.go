package betterauth_test

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

func TestPublicClient(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.TrustedOrigins = []string{"https://*.corp.example.com"}
		c.TrustedOriginsFunc = func(context.Context) ([]string, error) { return []string{"https://inside.example.com"}, nil }
		known := c.LookupHost
		c.LookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
			if host == "client.example.com" {
				return known(ctx, host)
			}
			return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
		}
	})
	for _, host := range []string{"client.example.com", "wiki.corp.example.com", "inside.example.com"} {
		srv.Network.Handle(host, http.RedirectHandler("https://inside.example.com/", http.StatusFound))
	}
	client := srv.Auth.PublicClient()
	for url, sent := range map[string]bool{
		"https://client.example.com/": true, "https://wiki.corp.example.com/": true,
		"https://inside.example.com/": false, "http://localhost/": false, "http://169.254.169.254/": false,
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err == nil {
			res.Body.Close()
		}
		if sent {
			if err != nil || res.StatusCode != http.StatusFound {
				t.Errorf("%s: response %v, error %v", url, res, err)
			}
		} else if _, ok := errors.AsType[*netx.NotPublicError](err); !ok {
			t.Errorf("%s: error %v", url, err)
		}
	}
	if n := len(srv.Network.Requests("inside.example.com")); n != 0 {
		t.Errorf("%d requests to a host inside", n)
	}
}
