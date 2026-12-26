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
// requests, and a document has 5 seconds and 5 KB. AllowDocument restricts the
// clients to those you know.
package cimd

import (
	"cmp"
	"context"
	"errors"
	"math"
	"net/http"
	"reflect"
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
	ResolverConfig
	// Resolver is one that several servers share, such as one server for each tenant.
	// Then it has the ResolverConfig, which has to be empty here.
	Resolver *Resolver

	// AllowKeysURI accepts keys (jwks_uri) on another origin than that of the
	// client id and those the server trusts, which are refused otherwise. Compare
	// both URLs, since the limits do not apply to keys. It is asked whenever the
	// client is stored or authenticates.
	AllowKeysURI func(ctx context.Context, k oauthprovider.ClientKeysURI) (bool, error)

	// OnCreated and OnRefreshed are called after a client was stored for the first
	// time or brought up to date. An error is only logged.
	OnCreated   func(ctx context.Context, e Event) error
	OnRefreshed func(ctx context.Context, e Event) error
}

// ResolverConfig says which documents are fetched, how, and what they must look like. In
// a literal its fields belong to [Config] itself: Config{StaleIfError: time.Hour}.
type ResolverConfig struct {
	Profile Profile
	// Transport fetches documents and the keys at the jwks_uri of clients. The
	// default is a [Transport] with the server's LookupHost. Another one has to take the
	// same care: strangers choose the URLs.
	Transport http.RoundTripper

	// AllowDocument decides whether a document may be fetched. Use it to accept
	// only certain origins. It is asked by every request that needs the document, also if
	// another one is fetching it already, but not while the document is fresh. A refusal
	// does not count for Limits. ctx leads to the request, see betterauth.RequestFrom.
	AllowDocument func(ctx context.Context, clientID string) (bool, error)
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
	// MaxEntries is how many documents are kept in memory, 1000 by default. With a
	// negative value there is no limit.
	MaxEntries int
}

// Limits bound the requests for documents. A request beyond them is not queued
// but refused with 429. They hold for one [Resolver] in one process. A negative value
// turns one off.
type Limits struct {
	// RetryInterval is the pause after a document could not be fetched, one second
	// by default.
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

func (c *ResolverConfig) applyDefaults() {
	limit := func(n *int, def int) {
		if *n = cmp.Or(*n, def); *n < 0 {
			*n = math.MaxInt
		}
	}
	l := &c.Limits
	limit(&c.MaxEntries, 1000)
	limit(&l.Concurrent, 16)
	limit(&l.ConcurrentPerOrigin, 4)
	limit(&l.PerMinute, 120)
	limit(&l.PerOriginPerMinute, 30)
	l.RetryInterval = cmp.Or(l.RetryInterval, time.Second)
	c.RevalidateAfter = cmp.Or(c.RevalidateAfter, time.Hour)
	if c.OriginBound == nil {
		c.OriginBound = defaultOriginBound
	}
}

func (c *ResolverConfig) check() error {
	if c.Profile != "" && c.Profile != ProfileMCP {
		return errors.New("Profile " + string(c.Profile) + " does not exist")
	}
	if c.StaleIfError < 0 || c.StaleIfError > maxStaleIfError {
		return errors.New("StaleIfError must be between 0 and 24 hours")
	}
	return nil
}

// Plugin is the cimd plugin, which has no endpoints. Create it with [New].
type Plugin struct {
	betterauth.Base

	config   Config
	resolver *Resolver
	err      error
}

// New returns the plugin. Mistakes in the configuration are reported by
// betterauth.New.
func New(c Config) *Plugin {
	p := &Plugin{config: c, resolver: c.Resolver}
	switch {
	case p.resolver == nil:
		p.resolver = newResolver(c.ResolverConfig)
	case p.resolver.fetches == nil:
		p.err = errors.New("Resolver has to come from NewResolver")
	case !reflect.ValueOf(c.ResolverConfig).IsZero():
		p.err = errors.New("Resolver has settings of its own; give the ResolverConfig to NewResolver instead")
	}
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return discoveryID }

// discoveryID is stored with the clients.
const discoveryID = "cimd"

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if err := errors.Join(p.err, p.resolver.config.check()); err != nil {
		return err
	}
	if p.resolver.config.Transport == nil {
		p.resolver.config.Transport = &Transport{Lookup: reg.Config().LookupHost}
	}
	auth := reg.Auth()
	reg.OnInit(func(context.Context) error {
		provider, ok := auth.Plugin[*oauthprovider.Plugin]()
		if !ok {
			return errors.New("cimd: the oauthprovider or the mcp plugin is required")
		}
		s := newServer(p, provider)
		reg.OnClose(func(context.Context) error { p.resolver.forget(s); return nil })
		return provider.Extend(&oauthprovider.Extension{Name: discoveryID, Discoveries: []*oauthprovider.ClientDiscovery{s.discovery}})
	})
	return nil
}
