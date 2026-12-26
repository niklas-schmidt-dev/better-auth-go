package cimd

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	// While a stored client stands in, its document is asked for this often.
	refetchEvery = time.Minute
	// refusalWindow is how long after an outage a stored client also stands in when
	// a limit prevents the request that would show whether the outage is over.
	refusalWindow = 5 * time.Minute
)

// resolver finds clients by their documents. Requests that need the same one
// share the fetch, and then each stores the client by itself: in its own
// transaction, and without waiting for the others.
type resolver struct {
	config    *Config
	provider  *oauthprovider.Plugin
	discovery *oauthprovider.ClientDiscovery
	log       *slog.Logger

	mu       sync.Mutex
	versions map[string]*version // by client id, as the next three
	fetches  map[string]*fetch
	pauses   map[string]time.Time // no fetch before, see Limits.RetryInterval
	troubles map[string]*trouble
	origins  map[string]*budget
	total    budget
	uses     int
	// droppedAt is when the record of a refused document was last dropped to make
	// room. It may have been that of any client that was valid before.
	droppedAt time.Time
}

func newResolver(c *Config, provider *oauthprovider.Plugin, log *slog.Logger) *resolver {
	s := &resolver{
		config: c, provider: provider, log: log, versions: map[string]*version{}, fetches: map[string]*fetch{},
		pauses: map[string]time.Time{}, troubles: map[string]*trouble{}, origins: map[string]*budget{},
	}
	s.discovery = &oauthprovider.ClientDiscovery{
		ID: discoveryID, Matches: IsClientID, Resolve: s.resolve, Transport: c.Transport, AllowKeysURI: c.AllowKeysURI,
		KeysStaleIfError: c.StaleIfError, Metadata: map[string]any{"client_id_metadata_document_supported": true},
	}
	return s
}

// version is one answer with a valid document.
type version struct {
	document *oauthprovider.ClientDocument
	headers  cacheHeaders
	expires  time.Time
	keep     bool // in memory

	// saved is whether the stored client is that of the document. It is false
	// until the first request has stored it, and again if a slower one stores an
	// older document afterwards. Guarded by resolver.mu.
	saved bool
	used  int // the smallest is evicted first
}

// trouble is what went wrong with the document of a stored client. Others have no
// record, or strangers could fill the memory.
type trouble struct {
	at time.Time
	// refused means that the document is gone or wrong. The client must not be
	// used until there is a valid one again. Otherwise there is an outage, which
	// reason describes.
	refused bool
	reason  string
	// rejected is set if it was the provider that refused this version. The same
	// version may still be accepted for another request.
	rejected *version
}

// resolve is a ClientDiscovery.Resolve.
func (s *resolver) resolve(ctx context.Context, r *betterauth.Request, id string, existing *oauthprovider.Client) (*oauthprovider.Client, error) {
	// After a fetch that was given up, the version in memory can be newer than
	// existing.
	for again := false; ; again = true {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		s.mu.Lock()
		now := time.Now()
		cached := s.cached(id)
		if cached != nil && now.Before(cached.expires) {
			current := existing != nil && cached.saved && !again
			s.mu.Unlock()
			if current {
				return existing, nil
			}
			return s.save(ctx, r, id, existing, cached)
		}
		if t := s.troubles[id]; t != nil && now.Sub(t.at) < refetchEvery && s.usable(id, existing, now) {
			s.mu.Unlock()
			return s.standIn(ctx, existing, t.reason), nil
		}
		f := s.fetches[id]
		if f != nil && now.Sub(f.started) < fetchLease {
			s.mu.Unlock()
			if !f.wait(ctx) {
				continue
			}
		} else {
			var busy *failure
			f, busy = s.start(id, cached, now)
			s.mu.Unlock()
			if busy != nil {
				return s.fallBack(ctx, id, existing, busy)
			}
			s.run(ctx, f)
		}
		switch {
		case f.void:
		case f.failure != nil:
			return s.fallBack(ctx, id, existing, f.failure)
		default:
			return s.save(ctx, r, id, existing, f.version)
		}
	}
}

// cached returns the version in memory, which may have expired.
func (s *resolver) cached(id string) *version {
	v := s.versions[id]
	if v != nil {
		s.uses++
		v.used = s.uses
	}
	return v
}

func (s *resolver) cache(id string, v *version) {
	delete(s.versions, id)
	if !v.keep {
		return
	}
	if len(s.versions) >= s.config.MaxEntries {
		oldest := ""
		for id, v := range s.versions {
			if oldest == "" || v.used < s.versions[oldest].used {
				oldest = id
			}
		}
		delete(s.versions, oldest)
	}
	s.uses++
	v.used = s.uses
	s.versions[id] = v
}

// save stores the client that a version describes.
func (s *resolver) save(ctx context.Context, r *betterauth.Request, id string, existing *oauthprovider.Client, v *version) (*oauthprovider.Client, error) {
	c, created, err := s.provider.RegisterDiscovered(ctx, r, oauthprovider.DiscoveredClient{Discovery: s.discovery, Document: v.document, Existing: existing})
	s.mu.Lock()
	if err != nil {
		// A request that was given up says nothing. The next one stores the client.
		if ctx.Err() == nil {
			s.saveFailed(id, existing, v, err)
		}
		s.mu.Unlock()
		return nil, err
	}
	v.saved = true
	if current := s.versions[id]; current != nil && current != v {
		current.saved = false
	}
	if t := s.troubles[id]; t != nil && t.rejected == v {
		delete(s.troubles, id)
	}
	s.mu.Unlock()

	hook, name := s.config.OnCreated, "OnCreated"
	if !created {
		hook, name = s.config.OnRefreshed, "OnRefreshed"
	}
	if hook == nil || !created && existing == nil { // another request has created it
		return c, nil
	}
	e := Event{Client: c, Previous: existing, Document: v.document}
	return c, db.AfterCommitAlways(ctx, func(ctx context.Context) error {
		if err := hook(ctx, e); err != nil {
			s.log.ErrorContext(ctx, "a hook of the cimd plugin failed", "hook", name, "client", id, "error", err)
		}
		return nil
	})
}

func (s *resolver) saveFailed(id string, existing *oauthprovider.Client, v *version, err error) {
	if s.versions[id] == v {
		delete(s.versions, id)
	}
	now := time.Now()
	s.pause(id, now)
	// A failure of the database says nothing about the document.
	e, ok := errors.AsType[*betterauth.Error](err)
	if ok && e.Status == http.StatusBadRequest && (s.refused(id) || s.usable(id, existing, now)) {
		s.refuse(id, now, v)
	}
}

// fallBack decides whether the stored client is used although its document could
// not be fetched.
func (s *resolver) fallBack(ctx context.Context, id string, existing *oauthprovider.Client, f *failure) (*oauthprovider.Client, error) {
	s.mu.Lock()
	now := time.Now()
	usable, reason := s.usable(id, existing, now), ""
	switch t := s.troubles[id]; {
	case f.kind == failedForNow && usable:
		reason = f.reason
		s.remember(id, &trouble{at: now, reason: reason}, now)
	case f.kind == failedForGood && (usable || s.refused(id)):
		s.refuse(id, now, nil)
	case f.kind == failedAtHome && usable && t != nil && now.Sub(t.at) <= refusalWindow:
		reason = t.reason
	}
	s.mu.Unlock()
	if reason != "" {
		return s.standIn(ctx, existing, reason), nil
	}
	return nil, f.answer
}

func (s *resolver) standIn(ctx context.Context, c *oauthprovider.Client, reason string) *oauthprovider.Client {
	s.log.WarnContext(ctx, "using the stored OAuth client, since its metadata document could not be refreshed", "client", c.ClientID, "reason", reason)
	return c
}

func (s *resolver) refused(id string) bool {
	t := s.troubles[id]
	return t != nil && t.refused
}

// usable reports whether a stored client may stand in during an outage.
func (s *resolver) usable(id string, c *oauthprovider.Client, now time.Time) bool {
	if c == nil || c.UpdatedAt == nil || s.config.StaleIfError == 0 || s.refused(id) {
		return false
	}
	return c.UpdatedAt.After(s.droppedAt) && now.Sub(*c.UpdatedAt) <= s.config.StaleIfError
}

// refuse records that the document is gone or wrong, or with rejected that the
// provider does not want it.
func (s *resolver) refuse(id string, now time.Time, rejected *version) {
	if s.refused(id) {
		if t := s.troubles[id]; t.rejected != rejected {
			t.rejected = nil // refused for more than one reason
		}
		return
	}
	s.remember(id, &trouble{at: now, refused: true, rejected: rejected}, now)
}

func (s *resolver) remember(id string, t *trouble, now time.Time) {
	delete(s.troubles, id)
	if len(s.troubles) >= s.config.MaxEntries {
		// Without the record of an outage, the next request finds out again. One of
		// a refusal is not needed any more when the client is too old anyway.
		needed := func(t *trouble) bool { return t.refused && now.Sub(t.at) <= s.config.StaleIfError }
		victim := ""
		for id, t := range s.troubles {
			v := s.troubles[victim]
			if v == nil || needed(v) && !needed(t) || needed(v) == needed(t) && t.at.Before(v.at) {
				victim = id
			}
		}
		if needed(s.troubles[victim]) {
			s.droppedAt = now
		}
		delete(s.troubles, victim)
	}
	s.troubles[id] = t
}
