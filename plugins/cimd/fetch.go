package cimd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"sync/atomic"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	fetchTimeout = 5 * time.Second
	maxBytes     = 5 << 10
	// fetchLease is how long others wait for a fetch, and how long it counts for
	// the limits. It takes longer only if Config.AllowDocument does.
	fetchLease = 2 * fetchTimeout
	// budgetWindow is the minute of Limits.PerMinute.
	budgetWindow = time.Minute
)

type failureKind uint8

const (
	failedForGood failureKind = iota // the document is gone or wrong
	failedForNow                     // its server has a temporary problem
	failedUnclear                    // no answer, for a reason that may lie here
	failedAtHome                     // refused by a limit of this server
)

// failure is a document that could not be fetched.
type failure struct {
	kind   failureKind
	reason string
	answer error // for the client
}

func newFailure(kind failureKind, reason string, cause error) *failure {
	e := oauthprovider.Error(http.StatusBadRequest, "invalid_client", reason)
	if kind == failedAtHome {
		e = oauthprovider.Error(http.StatusTooManyRequests, "temporarily_unavailable", reason)
	}
	if cause != nil {
		e.Err = fmt.Errorf("%w (%w)", e.Err, cause)
	}
	return &failure{kind, reason, e}
}

// fetch is a document that is being fetched, by the request that needed it first.
type fetch struct {
	id       string
	started  time.Time
	cached   *version // to ask whether it is still current
	origin   *budget
	released bool // does not count for the limits any more

	done chan struct{}
	// The result is there once done is closed. A void fetch has none that may be
	// used: it was given up, or replaced by a later one.
	void    bool
	version *version
	failure *failure
}

// wait returns false if the fetch takes too long or the caller gives up.
func (f *fetch) wait(ctx context.Context) bool {
	t := time.NewTimer(time.Until(f.started.Add(fetchLease)))
	defer t.Stop()
	select {
	case <-f.done:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return false
}

// budget counts the fetches of an origin, or all.
type budget struct {
	active int
	starts []time.Time // in the last minute
}

func (b *budget) prune(now time.Time) {
	n := 0
	for n < len(b.starts) && now.Sub(b.starts[n]) >= budgetWindow {
		n++
	}
	b.starts = b.starts[n:]
}

// start registers a fetch if the limits allow it. It replaces one that has
// exceeded its lease.
func (s *resolver) start(id string, cached *version, now time.Time) (*fetch, *failure) {
	l := &s.config.Limits
	refuse := func(reason string) (*fetch, *failure) { return nil, newFailure(failedAtHome, reason, nil) }
	for _, f := range s.fetches {
		if now.Sub(f.started) >= fetchLease {
			s.release(f)
		}
	}
	if now.Before(s.pauses[id]) {
		return refuse("metadata document fetch is within the per-client minimum interval")
	}
	if !s.room(now) {
		return refuse("metadata fetch client state is at capacity")
	}
	u, err := netx.ParseURL(id)
	if err != nil {
		return nil, newFailure(failedForGood, "client_id is not a valid URL", err)
	}
	origin := s.origin(u.Origin(), now)
	if origin == nil {
		return refuse("metadata fetch origin state is at capacity")
	}
	s.total.prune(now)
	switch {
	case s.total.active >= l.Concurrent:
		return refuse("global metadata fetch concurrency limit exceeded")
	case origin.active >= l.ConcurrentPerOrigin:
		return refuse("metadata fetch concurrency limit exceeded for client origin")
	case len(s.total.starts) >= l.PerMinute:
		return refuse("global metadata fetch rate limit exceeded")
	case len(origin.starts) >= l.PerOriginPerMinute:
		return refuse("metadata fetch rate limit exceeded for client origin")
	}
	for _, b := range []*budget{&s.total, origin} {
		b.active++
		b.starts = append(b.starts, now)
	}
	delete(s.pauses, id)
	f := &fetch{id: id, started: now, cached: cached, origin: origin, done: make(chan struct{})}
	s.fetches[id] = f
	return f, nil
}

func (s *resolver) release(f *fetch) {
	if !f.released {
		f.released = true
		s.total.active--
		f.origin.active--
	}
}

// room reports whether there may be a record of another client that is fetched or
// paused. A pause that is not over is not forgotten to make room.
func (s *resolver) room(now time.Time) bool {
	limit := s.config.MaxEntries - s.total.active
	if len(s.pauses) >= limit {
		maps.DeleteFunc(s.pauses, func(_ string, until time.Time) bool { return !now.Before(until) })
	}
	return len(s.pauses) < limit
}

func (s *resolver) origin(name string, now time.Time) *budget {
	b := s.origins[name]
	if b == nil {
		if len(s.origins) >= s.config.MaxEntries {
			maps.DeleteFunc(s.origins, func(_ string, b *budget) bool {
				b.prune(now)
				return b.active == 0 && len(b.starts) == 0
			})
		}
		if len(s.origins) >= s.config.MaxEntries {
			return nil
		}
		b = &budget{}
		s.origins[name] = b
	}
	b.prune(now)
	return b
}

// pause keeps a client that fails from being fetched all the time.
func (s *resolver) pause(id string, now time.Time) {
	delete(s.pauses, id)
	if interval := s.config.Limits.RetryInterval; interval > 0 && s.room(now) {
		s.pauses[id] = now.Add(interval)
	}
}

// run fetches the document and publishes the result.
func (s *resolver) run(ctx context.Context, f *fetch) {
	f.void = true // if Config.AllowDocument or the transport panics
	defer s.finish(f)
	v, failed := s.load(ctx, f.id, f.cached)
	if failed == nil || ctx.Err() == nil {
		f.void, f.version, f.failure = false, v, failed
	}
}

func (s *resolver) finish(f *fetch) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer close(f.done)
	s.release(f)
	if s.fetches[f.id] != f {
		f.void = true // replaced by one that may have found a newer document
		return
	}
	delete(s.fetches, f.id)
	switch {
	case f.void:
	case f.failure == nil:
		s.cache(f.id, f.version)
		delete(s.pauses, f.id)
		delete(s.troubles, f.id)
	case f.failure.kind == failedAtHome: // the server of the document was not asked
	default:
		s.pause(f.id, time.Now())
		if f.failure.kind != failedForNow && !s.refused(f.id) {
			delete(s.troubles, f.id)
		}
	}
}

// load fetches and checks a document.
func (s *resolver) load(ctx context.Context, id string, cached *version) (*version, *failure) {
	refuse := func(reason string) (*version, *failure) { return nil, newFailure(failedForGood, reason, nil) }
	if err := CheckClientID(id); err != nil {
		return refuse(err.Error())
	}
	if allow := s.config.AllowDocument; allow != nil {
		switch ok, err := allow(ctx, id); {
		case err != nil:
			return nil, &failure{kind: failedForGood, answer: fmt.Errorf("cimd: AllowDocument: %w", err)}
		case !ok:
			return refuse("client_id URL is not permitted by the server's fetch policy")
		}
	}
	a, failed := s.request(ctx, id, cached)
	if failed != nil {
		return nil, failed
	}
	v := &version{headers: a.headers}
	if a.unchanged {
		v.document, v.headers = cached.document, a.headers.or(cached.headers)
	} else {
		var warnings []string
		var err error
		if v.document, warnings, err = s.config.ParseDocument(id, a.body); err != nil {
			return refuse(err.Error())
		}
		for _, w := range warnings {
			s.log.WarnContext(ctx, "an OAuth client metadata document is not as it should be", "client", id, "warning", w)
		}
	}
	now := time.Now()
	lifetime, keep := v.headers.lifetime(now, max(s.config.RevalidateAfter, 0))
	v.expires, v.keep = now.Add(lifetime), keep
	return v, nil
}

type answer struct {
	headers cacheHeaders
	// unchanged is true if the cached version is still current. Otherwise there is
	// a body.
	unchanged bool
	body      []byte
}

var jsonType = regexp.MustCompile(`(?i)^application/(?:[-\w.]+\+)?json\s*(?:;|$)`)

func (s *resolver) request(ctx context.Context, id string, cached *version) (*answer, *failure) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	// A timeout before that may have been caused by requests to other servers.
	var reached atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(string, string) { reached.Store(true) },
		GotConn:      func(httptrace.GotConnInfo) { reached.Store(true) },
	})
	noAnswer := func(err error) (*answer, *failure) {
		if errors.Is(err, oauthprovider.ErrFetchRefused) {
			return nil, newFailure(failedAtHome, "metadata DNS lookup capacity exceeded", err)
		}
		kind, reason := failedUnclear, "Failed to fetch metadata document (network error or redirect blocked)"
		if ctx.Err() != nil {
			reason = fmt.Sprintf("Metadata document fetch timed out after %dms", fetchTimeout.Milliseconds())
		}
		if oauthprovider.IsTransientFetchError(err) || ctx.Err() != nil && reached.Load() {
			kind = failedForNow
		}
		return nil, newFailure(kind, reason, err)
	}
	refuse := func(kind failureKind, reason string) (*answer, *failure) { return nil, newFailure(kind, reason, nil) }

	u, err := netx.ParseURL(id)
	if err != nil {
		return refuse(failedForGood, "client_id is not a valid URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return refuse(failedForGood, "client_id is not a valid URL")
	}
	req.Header.Set("Accept", "application/json")
	conditional := false
	if cached != nil {
		if tag := cached.headers.etag; tag != "" {
			req.Header.Set("If-None-Match", tag)
			conditional = true
		}
		if date := cached.headers.lastModified; date != "" {
			req.Header.Set("If-Modified-Since", date)
			conditional = true
		}
	}
	res, err := s.config.Transport.RoundTrip(req) // follows no redirects
	if err != nil {
		return noAnswer(err)
	}
	defer res.Body.Close()
	// For transports whose bodies do not end with the context.
	defer context.AfterFunc(ctx, func() { _ = res.Body.Close() })()
	reached.Store(true)

	a := &answer{headers: readCacheHeaders(res.Header)}
	switch {
	case res.StatusCode == http.StatusNotModified && conditional:
		a.unchanged = true
		return a, nil
	case res.StatusCode == http.StatusNotModified:
		return refuse(failedForGood, "Metadata document returned 304 without a conditional validator")
	case res.StatusCode != http.StatusOK:
		kind := failedForGood
		if oauthprovider.IsTransientStatus(res.StatusCode) {
			kind = failedForNow
		}
		return refuse(kind, fmt.Sprintf("Metadata document fetch returned HTTP %d", res.StatusCode))
	}
	if contentType := res.Header.Get("Content-Type"); !jsonType.MatchString(contentType) {
		if contentType == "" {
			contentType = "(none)"
		}
		return refuse(failedForGood, fmt.Sprintf(`Metadata document must be JSON (got Content-Type "%s")`, contentType))
	}
	const tooLarge = "Metadata document exceeds 5KB size limit"
	if res.ContentLength > maxBytes {
		return refuse(failedForGood, tooLarge)
	}
	a.body, err = io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	switch {
	case len(a.body) > maxBytes:
		return refuse(failedForGood, tooLarge)
	case err != nil:
		return noAnswer(err)
	}
	return a, nil
}
