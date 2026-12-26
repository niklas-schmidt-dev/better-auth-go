package cimd

import (
	"context"
	"log/slog"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// server stores the clients that the documents describe with the provider of one server.
// Each request does that by itself: in its own transaction, and without waiting for the
// others.
type server struct {
	config    *Config
	resolver  *Resolver
	provider  *oauthprovider.Plugin
	discovery *oauthprovider.ClientDiscovery
	log       *slog.Logger
}

func newServer(p *Plugin, provider *oauthprovider.Plugin) *server {
	s := &server{config: &p.config, resolver: p.resolver, provider: provider, log: p.Auth().Logger()}
	c := &p.resolver.config
	s.discovery = &oauthprovider.ClientDiscovery{
		ID: discoveryID, Matches: IsClientID, Resolve: s.resolve, Transport: c.Transport, AllowKeysURI: p.config.AllowKeysURI,
		KeysStaleIfError: c.StaleIfError, Metadata: map[string]any{"client_id_metadata_document_supported": true},
	}
	return s
}

// resolve is a ClientDiscovery.Resolve.
func (s *server) resolve(ctx context.Context, id string, existing *oauthprovider.Client) (*oauthprovider.Client, error) {
	who := &visitor{server: s, existing: existing, log: s.log}
	found, err := s.resolver.lookup(ctx, id, who)
	switch {
	case err != nil:
		return nil, err
	case found.standIn != "":
		s.log.WarnContext(ctx, "using the stored OAuth client, since its metadata document could not be refreshed", "client", id, "reason", found.standIn)
		return existing, nil
	case found.cached && existing != nil && s.resolver.saved(s, found.version):
		return existing, nil
	}
	return s.save(ctx, id, who, found.version)
}

// save stores the client that a version describes.
func (s *server) save(ctx context.Context, id string, who *visitor, v *version) (*oauthprovider.Client, error) {
	c, created, err := s.provider.RegisterDiscovered(ctx, oauthprovider.DiscoveredClient{Discovery: s.discovery, Document: v.document, Existing: who.existing})
	if err != nil {
		// A request that was given up says nothing. The next one stores the client.
		if ctx.Err() == nil {
			s.resolver.rejected(id, who, v, err)
		}
		return nil, err
	}
	s.resolver.accepted(id, s, v)

	hook, name := s.config.OnCreated, "OnCreated"
	if !created {
		hook, name = s.config.OnRefreshed, "OnRefreshed"
	}
	if hook == nil || !created && who.existing == nil { // another request has created it
		return c, nil
	}
	e := Event{Client: c, Previous: who.existing, Document: v.document}
	return c, db.AfterCommitAlways(ctx, func(ctx context.Context) error {
		if err := hook(ctx, e); err != nil {
			s.log.ErrorContext(ctx, "a hook of the cimd plugin failed", "hook", name, "client", id, "error", err)
		}
		return nil
	})
}
