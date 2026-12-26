package cimd

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	// While a stored client stands in, its document is asked for this often.
	refetchEvery = time.Minute
	// refusalWindow is how long after an outage a stored client also stands in when
	// a limit prevents the request that would show whether the outage is over.
	refusalWindow = 5 * time.Minute
)

// Resolver fetches, checks and keeps the metadata documents of clients. Each plugin has
// one, unless Config.Resolver is given. Requests that need the same document share the
// fetch. It is safe for concurrent use.
type Resolver struct {
	config ResolverConfig
	// shared resolvers serve several databases, and one server does not know what the
	// others have stored.
	shared bool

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

// NewResolver returns a resolver for the Config.Resolver of several plugins. Their
// servers share the documents in memory and the [Limits], and each stores the clients in
// its own database.
//
// Its default Transport resolves host names like net.DefaultResolver, and not with the
// LookupHost of a server.
func NewResolver(c ResolverConfig) *Resolver {
	r := newResolver(c)
	r.shared = true
	if r.config.Transport == nil {
		r.config.Transport = &Transport{}
	}
	return r
}

func newResolver(c ResolverConfig) *Resolver {
	c.applyDefaults()
	return &Resolver{
		config: c, versions: map[string]*version{}, fetches: map[string]*fetch{}, pauses: map[string]time.Time{},
		troubles: map[string]*trouble{}, origins: map[string]*budget{},
	}
}

// Document returns the document of a client without storing anything. It is nil for an id
// that is not the URL of one, see [IsClientID]. cached reports whether no request was
// needed. The document is a copy.
func (r *Resolver) Document(ctx context.Context, clientID string) (doc *oauthprovider.ClientDocument, cached bool, err error) {
	if !IsClientID(clientID) {
		return nil, false, nil
	}
	who := &visitor{log: slog.Default()}
	if req, ok := betterauth.RequestFrom(ctx); ok {
		who.log = req.Auth().Logger()
	}
	found, err := r.lookup(ctx, clientID, who)
	if err != nil {
		return nil, false, err
	}
	b, err := jsonx.Marshal(found.version.document)
	if err != nil {
		return nil, false, err
	}
	tree, err := jsonx.Decode(b)
	if err != nil {
		return nil, false, err
	}
	doc, err = documentPlan.DecodeValue(tree)
	return doc, found.cached, err
}

// version is one answer with a valid document.
type version struct {
	document *oauthprovider.ClientDocument
	headers  cacheHeaders
	expires  time.Time
	keep     bool // in memory

	// saved holds the servers whose stored client is that of the document. One is
	// missing until its first request has stored it, and again if a slower one stores an
	// older document afterwards. Guarded by Resolver.mu.
	saved map[*server]bool
	used  int // the smallest is evicted first
}

// trouble is what went wrong with the document of a stored client. Others have no
// record, or strangers could fill the memory.
type trouble struct {
	at time.Time // the last time
	// outage is when its server last had a temporary problem, which reason describes.
	outage time.Time
	reason string
	// refused means that the document is gone or wrong. The client must not be
	// used until there is a valid one again.
	refused bool
	// rejected is set if it was a provider that refused this version. Servers that have
	// stored it may still use it.
	rejected *version
}

// visitor is a request for a document.
type visitor struct {
	server   *server // nil if it does not want a client
	existing *oauthprovider.Client
	log      *slog.Logger
}

// finding is a valid document, or the reason why the stored client stands in for it.
type finding struct {
	version *version
	cached  bool // it was there from the beginning
	standIn string
}

func (r *Resolver) lookup(ctx context.Context, id string, who *visitor) (*finding, error) {
	permitted := false
	for {
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		r.mu.Lock()
		now := time.Now()
		cached := r.cached(id)
		if cached != nil && now.Before(cached.expires) {
			r.mu.Unlock()
			// Otherwise it can be newer than the stored client this request came with.
			return &finding{version: cached, cached: !permitted}, nil
		}
		if !permitted {
			r.mu.Unlock()
			// First, since the answer can depend on the request, and must neither cost
			// anything nor give way to a stored client.
			if err := r.permit(ctx, id, who); err != nil {
				return nil, err
			}
			permitted = true
			continue
		}
		if t := r.troubles[id]; t != nil && now.Sub(t.outage) < refetchEvery && r.usable(id, who, now) {
			reason := t.reason
			r.mu.Unlock()
			return &finding{standIn: reason}, nil
		}
		f := r.fetches[id]
		if f != nil && now.Sub(f.started) < fetchLease {
			r.mu.Unlock()
			if !f.wait(ctx) {
				continue
			}
		} else {
			var busy *failure
			f, busy = r.start(id, cached, now)
			r.mu.Unlock()
			if busy != nil {
				return r.fallBack(id, who, busy)
			}
			r.run(ctx, f, who.log)
		}
		switch {
		case f.void:
		case f.failure != nil:
			return r.fallBack(id, who, f.failure)
		default:
			return &finding{version: f.version}, nil
		}
	}
}

// permit checks the URL and asks AllowDocument.
func (r *Resolver) permit(ctx context.Context, id string, who *visitor) error {
	var refusal error
	if err := CheckClientID(id); err != nil {
		refusal = newFailure(failedForGood, err.Error(), nil).answer
	} else if allow := r.config.AllowDocument; allow != nil {
		ok, err := allow(ctx, id)
		switch {
		case ctx.Err() != nil:
			return context.Cause(ctx)
		case err != nil:
			refusal = errorOf("AllowDocument", err)
		case !ok:
			refusal = newFailure(failedForGood, "client_id URL is not permitted by the server's fetch policy", nil).answer
		}
	}
	if refusal == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if r.shared || r.refused(id) || r.usable(id, who, now) {
		r.refuse(id, now, nil)
	}
	return refusal
}

// cached returns the version in memory, which may have expired.
func (r *Resolver) cached(id string) *version {
	v := r.versions[id]
	if v != nil {
		r.uses++
		v.used = r.uses
	}
	return v
}

func (r *Resolver) cache(id string, v *version) {
	delete(r.versions, id)
	if !v.keep {
		return
	}
	if len(r.versions) >= r.config.MaxEntries {
		oldest := ""
		for id, v := range r.versions {
			if oldest == "" || v.used < r.versions[oldest].used {
				oldest = id
			}
		}
		delete(r.versions, oldest)
	}
	r.uses++
	v.used = r.uses
	r.versions[id] = v
}

// fallBack decides whether the stored client is used although its document could
// not be fetched.
func (r *Resolver) fallBack(id string, who *visitor, f *failure) (*finding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	usable := r.usable(id, who, now)
	switch t := r.troubles[id]; {
	case f.kind == failedForNow && usable:
		t := r.record(id, now)
		t.outage, t.reason = now, f.reason
		return &finding{standIn: f.reason}, nil
	case f.kind == failedForGood && (r.shared || usable || r.refused(id)):
		r.refuse(id, now, nil)
	case f.kind == failedAtHome && usable && t != nil && now.Sub(t.outage) <= refusalWindow:
		return &finding{standIn: t.reason}, nil
	}
	return nil, f.answer
}

func (r *Resolver) refused(id string) bool {
	t := r.troubles[id]
	return t != nil && t.refused
}

// usable reports whether the stored client may stand in during an outage.
func (r *Resolver) usable(id string, who *visitor, now time.Time) bool {
	c := who.existing
	if c == nil || c.UpdatedAt == nil || r.config.StaleIfError == 0 {
		return false
	}
	if t := r.troubles[id]; t != nil && t.refused && (t.rejected == nil || !t.rejected.saved[who.server]) {
		return false
	}
	return c.UpdatedAt.After(r.droppedAt) && now.Sub(*c.UpdatedAt) <= r.config.StaleIfError
}

// refuse records that the document is gone or wrong, or with rejected that a provider
// does not want it.
func (r *Resolver) refuse(id string, now time.Time, rejected *version) {
	again := r.refused(id)
	t := r.record(id, now)
	t.outage, t.reason = time.Time{}, ""
	if again && t.rejected != rejected {
		rejected = nil // refused for more than one reason
	}
	t.refused, t.rejected = true, rejected
}

// record returns the record of a client, and makes room for a new one.
func (r *Resolver) record(id string, now time.Time) *trouble {
	if t := r.troubles[id]; t != nil {
		t.at = now
		return t
	}
	if len(r.troubles) >= r.config.MaxEntries {
		// Without the record of an outage, the next request finds out again. One of
		// a refusal is not needed any more when the client is too old anyway.
		needed := func(t *trouble) bool { return t.refused && now.Sub(t.at) <= r.config.StaleIfError }
		victim := ""
		for id, t := range r.troubles {
			v := r.troubles[victim]
			if v == nil || needed(v) && !needed(t) || needed(v) == needed(t) && t.at.Before(v.at) {
				victim = id
			}
		}
		if needed(r.troubles[victim]) {
			r.droppedAt = now
		}
		delete(r.troubles, victim)
	}
	t := &trouble{at: now}
	r.troubles[id] = t
	return t
}

// accepted records that a server has stored the client of a version.
func (r *Resolver) accepted(id string, by *server, v *version) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if current := r.versions[id]; current != nil {
		delete(current.saved, by)
	}
	if t := r.troubles[id]; t != nil && t.rejected != nil {
		if delete(t.rejected.saved, by); t.rejected == v && !r.shared {
			delete(r.troubles, id)
		}
	}
	if v.saved == nil {
		v.saved = map[*server]bool{}
	}
	v.saved[by] = true
}

// rejected records that a server could not store the client of a version.
func (r *Resolver) rejected(id string, who *visitor, v *version, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if !r.shared { // for the others there is nothing wrong with it
		if r.versions[id] == v {
			delete(r.versions, id)
		}
		r.pause(id, now)
	}
	// A failure of the database says nothing about the document.
	e, ok := errors.AsType[*betterauth.Error](err)
	if ok && e.Status == http.StatusBadRequest && (r.shared || r.refused(id) || r.usable(id, who, now)) {
		delete(v.saved, who.server)
		r.refuse(id, now, v)
	}
}

// forget removes a server that is closed.
func (r *Resolver) forget(s *server) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range r.versions {
		delete(v.saved, s)
	}
	for _, t := range r.troubles {
		if t.rejected != nil {
			delete(t.rejected.saved, s)
		}
	}
}

// saved reports whether the stored client of a server is that of a version.
func (r *Resolver) saved(s *server, v *version) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return v.saved[s]
}
