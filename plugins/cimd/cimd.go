// Package cimd lets OAuth clients introduce themselves: the client id is the
// HTTPS URL of a document in which the client describes itself (OAuth Client ID
// Metadata Document). Nobody has to register such a client first, which is how
// MCP clients come to servers they have never seen.
//
//	Plugins: []betterauth.Plugin{
//		jwt.New(jwt.Config{}),
//		oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"}), // or mcp.New
//		cimd.New(cimd.Config{}),
//	}
//
// The document is fetched when a client is first seen, checked, and stored as a
// client of the provider. It is fetched again when it is no longer fresh. A
// client whose document is gone or wrong cannot be used.
//
// Anybody can make the server send such a request by naming a URL. That is why
// [Transport] connects to public addresses only, [Limits] bound the number of
// requests, and a document has 5 seconds and 5 KB. Config.AllowDocument restricts
// the clients to those you know.
package cimd

import (
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// Profile adds the rules of a protocol to those for all documents.
type Profile string

// ProfileMCP is for MCP servers (specification of 2026-07-28), which require
// client_name and redirect_uris.
const ProfileMCP Profile = "mcp-2026-07-28"

// Config configures the plugin. The zero value is ready to use.
type Config struct {
	Profile Profile
	// Transport fetches documents and the keys at the jwks_uri of clients. The
	// default is a [Transport]. Another one has to take the same care: strangers
	// choose the URLs.
	Transport http.RoundTripper

	// AllowDocument decides whether a document may be fetched. Use it to accept
	// only certain origins. ctx leads to the request, see betterauth.RequestFrom.
	AllowDocument func(ctx context.Context, clientID string) (bool, error)
	// AllowKeysURI accepts keys (jwks_uri) on another origin than that of the
	// client id and those the server trusts, which are refused otherwise. Compare
	// both URLs, since the limits do not apply to keys. It is asked whenever the
	// client is stored or authenticates.
	AllowKeysURI func(ctx context.Context, clientID, keysURI string) (bool, error)
	// OriginBound are the members of a document whose URLs must have the origin
	// of the client id. The default is post_logout_redirect_uris. An empty list
	// turns the check off.
	OriginBound []string

	// RevalidateAfter is how long a document is used at most before it is asked
	// for again, one hour by default. The document's own caching headers can
	// shorten that. A negative value asks every time.
	RevalidateAfter time.Duration
	// StaleIfError keeps a client usable for this time after its document was last
	// valid, at most 24 hours, while the server of the document has temporary
	// problems. It does the same for the keys of the client. By default such a
	// client cannot be used until the server is back.
	StaleIfError time.Duration
	// Limits bound the requests that strangers can cause.
	Limits Limits
	// MaxEntries is how many documents are kept in memory, 1000 by default.
	MaxEntries int

	// OnCreated and OnRefreshed are called after a client was stored for the first
	// time or brought up to date. An error is only logged.
	OnCreated   func(ctx context.Context, e Event) error
	OnRefreshed func(ctx context.Context, e Event) error
}

// Limits bound the requests for documents. A request beyond them is not queued
// but refused with 429. They hold for one server process.
type Limits struct {
	// RetryInterval is the pause after a document could not be fetched, one second
	// by default. A negative value turns it off.
	RetryInterval time.Duration
	// Concurrent and ConcurrentPerOrigin are the numbers of requests at the same
	// time, 16 and 4 by default.
	Concurrent          int
	ConcurrentPerOrigin int
	// PerMinute and PerOriginPerMinute are 120 and 30 by default.
	PerMinute          int
	PerOriginPerMinute int
}

// Event tells about a client that was stored. Nothing in it may be changed.
type Event struct {
	Client *oauthprovider.Client
	// Previous is the client before it was refreshed.
	Previous *oauthprovider.Client
	Document *oauthprovider.ClientDocument
}

const maxStaleIfError = 24 * time.Hour

func (c *Config) complete() error {
	if c.Profile != "" && c.Profile != ProfileMCP {
		return errors.New("Profile " + string(c.Profile) + " does not exist")
	}
	if c.StaleIfError < 0 || c.StaleIfError > maxStaleIfError {
		return errors.New("StaleIfError must be between 0 and 24 hours")
	}
	l := &c.Limits
	for _, n := range []struct {
		value *int
		name  string
		def   int
	}{
		{&c.MaxEntries, "MaxEntries", 1000}, {&l.Concurrent, "Limits.Concurrent", 16}, {&l.ConcurrentPerOrigin, "Limits.ConcurrentPerOrigin", 4},
		{&l.PerMinute, "Limits.PerMinute", 120}, {&l.PerOriginPerMinute, "Limits.PerOriginPerMinute", 30},
	} {
		switch {
		case *n.value < 0:
			return errors.New(n.name + " must not be negative")
		case *n.value == 0:
			*n.value = n.def
		}
	}
	if l.RetryInterval == 0 {
		l.RetryInterval = time.Second
	}
	if c.RevalidateAfter == 0 {
		c.RevalidateAfter = time.Hour
	}
	if c.OriginBound == nil {
		c.OriginBound = defaultOriginBound
	}
	if c.Transport == nil {
		c.Transport = &Transport{}
	}
	return nil
}

// Plugin is the plugin. Create it with [New].
type Plugin struct {
	betterauth.Base

	config Config
}

// New returns the plugin. Mistakes in the configuration are reported by
// betterauth.New.
func New(c Config) *Plugin { return &Plugin{config: c} }

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return discoveryID }

// discoveryID is stored with the clients.
const discoveryID = "cimd"

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if err := p.config.complete(); err != nil {
		return err
	}
	auth := reg.Auth()
	reg.OnInit(func(context.Context) error {
		provider, ok := oauthprovider.Find(auth)
		if !ok {
			return errors.New("cimd: the oauthprovider or the mcp plugin is required")
		}
		s := newResolver(&p.config, provider, auth.Logger())
		return provider.Extend(&oauthprovider.Extension{Discoveries: []*oauthprovider.ClientDiscovery{s.discovery}})
	})
	return nil
}
