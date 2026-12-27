package jose

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// RemoteOptions configure a [RemoteKeySet]. The zero value is ready to use.
type RemoteOptions struct {
	// Client sends the requests; http.DefaultClient if nil. Redirects are
	// refused regardless of the client's policy, because they would move trust
	// to another origin.
	Client *http.Client
	// Header is added to every request.
	Header http.Header
	// MaxAge is how long a fetched set is used. Default 10 minutes.
	MaxAge time.Duration
	// Cooldown is the minimum time between two fetches caused by tokens that
	// no cached key fits. Default 30 seconds.
	Cooldown time.Duration
	// Timeout bounds one fetch. Default 5 seconds.
	Timeout time.Duration
	// StaleIfError keeps an expired set usable for this long after MaxAge when
	// refreshing it fails. Default 0: fail closed. During this time a key that
	// the issuer has withdrawn is still accepted.
	StaleIfError time.Duration
	// MaxBytes limits the response body. Default 1 MiB.
	MaxBytes int64
}

// RemoteKeySet is a [KeySource] backed by a JWKS endpoint. It caches the set,
// refetches it when a token names an unknown key, and shares one request among
// concurrent verifications. It is safe for concurrent use and starts no
// goroutine while idle.
type RemoteKeySet struct {
	opts  RemoteOptions
	fetch func(context.Context) (*KeySet, error)
	group singleflight.Group

	mu       sync.Mutex
	current  *keySnapshot
	loading  bool
	missedAt time.Time // last fetch caused by an unknown key
	failedAt time.Time // last failed refresh of an expired set
}

// NewRemoteKeySet returns the key set published at url. Nothing is fetched
// before the first use.
func NewRemoteKeySet(url string, opts RemoteOptions) *RemoteKeySet {
	client := http.DefaultClient
	if opts.Client != nil {
		client = opts.Client
	}
	strict := *client
	strict.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 1 << 20
	}
	return NewKeySetFunc(func(ctx context.Context) (*KeySet, error) {
		return fetchKeySet(ctx, &strict, url, opts.Header, opts.MaxBytes)
	}, opts)
}

// NewKeySetFunc returns a cached key set loaded by fetch, for sets that do not
// come from a plain URL. Client, Header and MaxBytes are ignored.
func NewKeySetFunc(fetch func(context.Context) (*KeySet, error), opts RemoteOptions) *RemoteKeySet {
	if opts.MaxAge <= 0 {
		opts.MaxAge = 10 * time.Minute
	}
	if opts.Cooldown <= 0 {
		opts.Cooldown = 30 * time.Second
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	return &RemoteKeySet{opts: opts, fetch: fetch}
}

// VerificationKey implements [KeySource]. Errors matching [ErrKeySet] mean the
// set could not be loaded.
func (r *RemoteKeySet) VerificationKey(ctx context.Context, h Header) (*Key, error) {
	snapshot, final, err := r.snapshot(ctx, h)
	if err != nil {
		return nil, err
	}
	key, err := snapshot.key(h)
	if final || !errors.Is(err, ErrNoKey) {
		return key, err
	}
	newer, refreshErr := r.refresh(ctx, snapshot)
	if refreshErr != nil {
		return nil, refreshErr
	}
	if newer == nil {
		return nil, err
	}
	return newer.key(h)
}

// KeySet returns the current document, fetching it when necessary.
func (r *RemoteKeySet) KeySet(ctx context.Context) (*KeySet, error) {
	snapshot, _, err := r.snapshot(ctx, Header{})
	if err != nil {
		return nil, err
	}
	return snapshot.set, nil
}

// snapshot returns a set that is fresh, or stale within the allowed limits.
// final is true when the caller must not refetch it for an unknown key.
func (r *RemoteKeySet) snapshot(ctx context.Context, h Header) (s *keySnapshot, final bool, err error) {
	r.mu.Lock()
	cached, now := r.current, time.Now()
	age := time.Duration(0)
	if cached != nil {
		age = now.Sub(cached.fetchedAt)
	}
	if cached != nil && age < r.opts.MaxAge {
		r.mu.Unlock()
		return cached, false, nil
	}
	stale := cached != nil && age < r.opts.MaxAge+r.opts.StaleIfError
	// A token without kid may be signed with any key of the set. If none fits,
	// that is the token's fault.
	usable := stale && (h.KeyID == "" || cached.has(h))
	if stale && !r.loading && now.Sub(r.failedAt) < r.opts.Cooldown {
		r.mu.Unlock()
		if usable {
			return cached, true, nil // too early to try again, even for an unknown key
		}
		// Whether the issuer has the key is unknown, so this is an outage and
		// not a bad token.
		return nil, false, &kindError{kind: ErrKeySet, text: "JWKS fetch failed"}
	}
	result := r.load(ctx)
	r.mu.Unlock()

	s, err = wait(ctx, result)
	if err == nil {
		return s, true, nil
	}
	if stale && ctx.Err() == nil {
		failedAt := time.Now()
		r.mu.Lock()
		r.failedAt = failedAt
		r.mu.Unlock()
		// The set may have become too old while the fetch was running.
		if usable && failedAt.Sub(cached.fetchedAt) < r.opts.MaxAge+r.opts.StaleIfError {
			return cached, true, nil
		}
	}
	return nil, false, err
}

// refresh replaces a fresh set that lacks a token's key. It returns nil when
// the cooldown forbids another fetch.
func (r *RemoteKeySet) refresh(ctx context.Context, outdated *keySnapshot) (*keySnapshot, error) {
	r.mu.Lock()
	if r.current != outdated {
		defer r.mu.Unlock()
		return r.current, nil
	}
	if !r.loading {
		now := time.Now()
		if now.Sub(r.missedAt) < r.opts.Cooldown {
			r.mu.Unlock()
			return nil, nil
		}
		r.missedAt = now
	}
	result := r.load(ctx)
	r.mu.Unlock()
	return wait(ctx, result)
}

// replace reports whether a set newer than the one key belongs to is
// available, fetching it if the cooldown allows. An error means that a fresh set
// could not be compared with the issuer's, so nothing is known about the token.
func (r *RemoteKeySet) replace(ctx context.Context, key *Key) (bool, error) {
	r.mu.Lock()
	current := r.current
	r.mu.Unlock()
	if current == nil || !current.owns(key) {
		return current != nil, nil
	}
	fresh := time.Since(current.fetchedAt) < r.opts.MaxAge
	newer, err := r.refresh(ctx, current)
	if err != nil && fresh {
		return false, err
	}
	return err == nil && newer != nil, nil
}

// load starts a fetch or joins the running one. The caller holds r.mu, so the
// decision to fetch and the start of the fetch are one step.
func (r *RemoteKeySet) load(ctx context.Context) <-chan singleflight.Result {
	r.loading = true
	// The fetch serves every waiter, so it must survive the first caller.
	ctx = context.WithoutCancel(ctx)
	return r.group.DoChan("", func() (any, error) {
		ctx, cancel := context.WithTimeout(ctx, r.opts.Timeout)
		defer cancel()
		started := time.Now()
		set, err := r.fetch(ctx)
		if err == nil && set == nil {
			err = &kindError{kind: ErrKeySet, text: "No jwks found"}
		}

		r.mu.Lock()
		defer r.mu.Unlock()
		r.loading = false
		if err != nil {
			return nil, keySetError(ctx, err)
		}
		r.current = &keySnapshot{set: set, fetchedAt: started}
		r.failedAt = time.Time{}
		return r.current, nil
	})
}

func wait(ctx context.Context, result <-chan singleflight.Result) (*keySnapshot, error) {
	select {
	case <-ctx.Done():
		return nil, &kindError{kind: ErrKeySet, text: "request timed out", cause: ctx.Err()}
	case r := <-result:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*keySnapshot), nil
	}
}

func keySetError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return &kindError{kind: ErrKeySet, text: "request timed out", cause: err}
	}
	if errors.Is(err, ErrKeySet) {
		return err
	}
	return &kindError{kind: ErrKeySet, text: "JWKS fetch failed", cause: err}
}

func fetchKeySet(ctx context.Context, client *http.Client, url string, header http.Header, limit int64) (*KeySet, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json, application/jwk-set+json")
	for name, values := range header {
		request.Header[http.CanonicalHeaderKey(name)] = values
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, &kindError{
			kind:  ErrKeySet,
			text:  "Expected 200 OK from the JSON Web Key Set HTTP response",
			cause: fmt.Errorf("status %d", response.StatusCode),
		}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, &kindError{kind: ErrKeySet, text: "JSON Web Key Set is too large"}
	}
	set := new(KeySet)
	if err := json.Unmarshal(bytes.TrimPrefix(body, []byte("\ufeff")), set); err != nil {
		return nil, &kindError{kind: ErrKeySet, text: "Failed to parse the JSON Web Key Set HTTP response as JSON", cause: err}
	}
	return set, nil
}

// keySnapshot is one fetched set with its imported keys.
type keySnapshot struct {
	set       *KeySet
	fetchedAt time.Time

	mu   sync.Mutex
	keys map[snapshotKey]*Key
}

type snapshotKey struct {
	index int
	alg   Algorithm
}

func (s *keySnapshot) has(h Header) bool {
	_, err := s.set.match(h)
	return err == nil
}

func (s *keySnapshot) key(h Header) (*Key, error) {
	i, err := s.set.match(h)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := snapshotKey{i, h.Algorithm}
	if key := s.keys[id]; key != nil {
		return key, nil
	}
	key, err := s.set.verificationKey(i, h.Algorithm)
	if err != nil {
		return nil, err
	}
	if s.keys == nil {
		s.keys = make(map[snapshotKey]*Key)
	}
	s.keys[id] = key
	return key, nil
}

func (s *keySnapshot) owns(key *Key) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k == key {
			return true
		}
	}
	return false
}
