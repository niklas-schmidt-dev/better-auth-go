package oauthprovider

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
)

const (
	keysFreshFor     = 5 * time.Minute
	keysStaleFor     = 2 * keysFreshFor // while their server does not answer
	keysFetchTimeout = 5 * time.Second
	// keysAbandonAfter gives up on a transport that ignores its context.
	keysAbandonAfter = keysFetchTimeout + time.Second
	keysMaxEntries   = 500
	keysMaxBytes     = 64 << 10
	// With keysRetryEvery a server that is down is not asked for every assertion.
	keysRetryEvery = time.Minute
	// keysRefetchEvery is how often an unknown key id may cause a request, since anybody
	// can invent one.
	keysRefetchEvery = time.Minute
	// keysRefusalWindow is how long after a failure of their server keys are
	// used while this process cannot fetch at all.
	keysRefusalWindow = 5 * time.Minute
)

// ErrFetchRefused is returned by transports of a [ClientDiscovery] that did not
// send a request because of a limit of their own. It says nothing about the
// server at the other end.
var ErrFetchRefused = errors.New("oauthprovider: request refused by a local limit")

// keyCache keeps the key sets clients publish. One request is shared by
// concurrent callers, and a set outlives short outages of its server.
type keyCache struct {
	mu       sync.Mutex
	sets     map[string]*cachedKeys
	fetches  map[string]*keyFetch
	failures map[string]*keyFailure // since the last success
	sequence int                    // of the next fetch
	uses     int
}

type cachedKeys struct {
	set       *jose.KeySet
	fetchedAt time.Time
	sequence  int
	used      int // the smallest is evicted first
	// refetchedAt is when an unknown key has caused the last request.
	refetchedAt time.Time
}

type keyFetch struct {
	startedAt time.Time
	sequence  int
	done      chan struct{}
	set       *jose.KeySet
	err       *fetchError
}

type keyFailure struct {
	transient bool
	at        time.Time
	reason    string
	sequence  int
}

type failureKind uint8

const (
	failedForGood    failureKind = iota // the server has answered with something wrong
	failedInvalid                       // the same, for a document that is no key set
	failedForNow                        // the server had a temporary problem
	failedUnclear                       // no connection, for an unknown reason
	failedAtHome                        // see ErrFetchRefused
	failedByCanceled                    // the caller has given up
)

type fetchError struct {
	kind failureKind
	err  error
}

func (e *fetchError) Error() string { return e.err.Error() }
func (e *fetchError) Unwrap() error { return e.err }

type keyRequest struct {
	uri          string
	owner        string // the discovery, whose transport must not be mixed with others
	client       *http.Client
	staleIfError time.Duration
}

func (q *keyRequest) key() string { return q.owner + ":" + q.uri }

// next returns the number of the next fetch.
func (k *keyCache) next() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.sequence
}

func (k *keyCache) cached(key string) *cachedKeys {
	k.mu.Lock()
	defer k.mu.Unlock()
	c := k.sets[key]
	if c == nil {
		return nil
	}
	k.uses++
	c.used = k.uses
	snapshot := *c
	return &snapshot
}

func (k *keyCache) failure(key string) *keyFailure {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.failures[key]
}

// get returns the keys at a URL. If they could not be refreshed but are still
// usable, stale says why.
func (k *keyCache) get(ctx context.Context, q keyRequest) (set *jose.KeySet, stale string, err error) {
	key, now := q.key(), time.Now()
	c := k.cached(key)
	if c != nil && now.Sub(c.fetchedAt) < keysFreshFor {
		return c.set, "", nil
	}
	if f := k.failure(key); c != nil && f != nil && f.transient {
		age := now.Sub(c.fetchedAt)
		if age >= keysStaleFor && age <= q.staleIfError && now.Sub(f.at) < keysRetryEvery {
			return c.set, f.reason, nil
		}
	}
	set, failed := k.load(ctx, q, 0)
	if failed == nil {
		return set, "", nil
	}
	if failed.kind == failedInvalid || failed.kind == failedByCanceled {
		return nil, "", failed
	}
	// Another caller may have replaced or dropped the set in the meantime.
	if c = k.cached(key); c == nil {
		return nil, "", failed
	}
	now = time.Now()
	age := now.Sub(c.fetchedAt)
	if age < keysStaleFor {
		return c.set, "", nil
	}
	f := k.failure(key)
	if f != nil && !f.transient || age > q.staleIfError {
		return nil, "", failed
	}
	switch {
	case failed.kind == failedForNow:
		return c.set, failed.Error(), nil
	case failed.kind == failedAtHome && f != nil && now.Sub(f.at) <= keysRefusalWindow:
		return c.set, f.reason, nil
	}
	return nil, "", failed
}

// refresh fetches the keys for an assertion that names one which is not in known. Only a
// fetch that has started after the assertion arrived can answer for it. It returns nil
// if there is nothing newer, or if the last request for this reason was less than a
// minute ago.
func (k *keyCache) refresh(ctx context.Context, q keyRequest, arrived int, known *jose.KeySet) *jose.KeySet {
	set, f := k.refetch(ctx, q, arrived, known)
	if f == nil {
		return set
	}
	set, err := k.finish(ctx, q, f)
	if err != nil {
		return nil
	}
	return set
}

// refetch returns newer keys, or a fetch that may have some, or neither.
func (k *keyCache) refetch(ctx context.Context, q keyRequest, arrived int, known *jose.KeySet) (*jose.KeySet, *keyFetch) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if c := k.sets[q.key()]; c != nil {
		if c.set != known {
			return c.set, nil
		}
		if !k.fetches[q.key()].joinable(arrived) {
			now := time.Now()
			if now.Sub(c.refetchedAt) < keysRefetchEvery {
				return nil, nil
			}
			c.refetchedAt = now
		}
	}
	f, _ := k.startLocked(ctx, q, arrived, nil)
	return nil, f
}

// joinable reports whether the fetch can answer for a request that came before the
// fetch with the number from.
func (f *keyFetch) joinable(from int) bool {
	return f != nil && f.sequence >= from && time.Since(f.startedAt) < keysFetchTimeout
}

// load fetches a set or waits for a fetch that is under way, if its number is at
// least from. When such a shared fetch fails, the caller tries once by itself, so
// that nobody fails because of others.
func (k *keyCache) load(ctx context.Context, q keyRequest, from int) (*jose.KeySet, *fetchError) {
	f, joined := k.start(ctx, q, from, nil)
	if _, err := f.wait(ctx); joined && err != nil && err.kind != failedByCanceled {
		f, _ = k.start(ctx, q, from, f)
	}
	return k.finish(ctx, q, f)
}

// finish waits for a fetch and remembers how it has failed.
func (k *keyCache) finish(ctx context.Context, q keyRequest, f *keyFetch) (*jose.KeySet, *fetchError) {
	set, err := f.wait(ctx)
	if err != nil && q.staleIfError > 0 {
		k.record(q.key(), err, f.sequence)
	}
	return set, err
}

func (k *keyCache) start(ctx context.Context, q keyRequest, from int, not *keyFetch) (f *keyFetch, joined bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.startLocked(ctx, q, from, not)
}

func (k *keyCache) startLocked(ctx context.Context, q keyRequest, from int, not *keyFetch) (f *keyFetch, joined bool) {
	key, now := q.key(), time.Now()
	if f := k.fetches[key]; f != not && f.joinable(from) {
		return f, true
	}
	f = &keyFetch{startedAt: now, sequence: k.sequence, done: make(chan struct{})}
	k.sequence++
	if k.fetches == nil {
		k.fetches = map[string]*keyFetch{}
	}
	k.fetches[key] = f
	// Others may wait for it, so it goes on when this request ends.
	go k.run(context.WithoutCancel(ctx), q, f)
	return f, false
}

func (k *keyCache) run(ctx context.Context, q keyRequest, f *keyFetch) {
	set, err := fetchKeys(ctx, q.client, q.uri)
	k.mu.Lock()
	key := q.key()
	if k.fetches[key] == f {
		delete(k.fetches, key)
	}
	if err == nil {
		set = k.store(key, set, f)
	}
	f.set, f.err = set, err
	k.mu.Unlock()
	close(f.done)
}

// store keeps a set unless a newer fetch was faster, and returns the newest.
func (k *keyCache) store(key string, set *jose.KeySet, f *keyFetch) *jose.KeySet {
	if failure := k.failures[key]; failure != nil && f.sequence > failure.sequence {
		delete(k.failures, key)
	}
	if c := k.sets[key]; c != nil && c.sequence > f.sequence {
		return c.set
	}
	if k.sets == nil {
		k.sets = map[string]*cachedKeys{}
	}
	k.uses++
	var refetchedAt time.Time
	if c := k.sets[key]; c != nil {
		refetchedAt = c.refetchedAt
	}
	k.sets[key] = &cachedKeys{set: set, fetchedAt: f.startedAt, sequence: f.sequence, used: k.uses, refetchedAt: refetchedAt}
	if len(k.sets) > keysMaxEntries {
		oldest := ""
		for key, c := range k.sets {
			if oldest == "" || c.used < k.sets[oldest].used {
				oldest = key
			}
		}
		delete(k.sets, oldest)
	}
	return set
}

func (f *keyFetch) wait(ctx context.Context) (*jose.KeySet, *fetchError) {
	timeout := time.NewTimer(time.Until(f.startedAt.Add(keysAbandonAfter)))
	defer timeout.Stop()
	select {
	case <-f.done:
		return f.set, f.err
	case <-timeout.C:
		return nil, &fetchError{failedUnclear, errors.New("JWKS fetch timed out")}
	case <-ctx.Done():
		return nil, &fetchError{failedByCanceled, context.Cause(ctx)}
	}
}

// record remembers how a fetch failed. A definite failure is not overwritten by
// a temporary one: once the server has withdrawn the keys, an outage must not
// bring them back.
func (k *keyCache) record(key string, err *fetchError, sequence int) {
	if err.kind == failedAtHome || err.kind == failedByCanceled {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if c := k.sets[key]; c != nil && c.sequence > sequence {
		return
	}
	definite := err.kind == failedForGood || err.kind == failedInvalid
	if f := k.failures[key]; f != nil && !f.transient && !definite {
		return
	}
	delete(k.failures, key)
	if err.kind == failedUnclear {
		return
	}
	if k.failures == nil {
		k.failures = map[string]*keyFailure{}
	}
	k.failures[key] = &keyFailure{transient: !definite, at: time.Now(), reason: err.Error(), sequence: sequence}
	if len(k.failures) > keysMaxEntries {
		oldest := ""
		for key, f := range k.failures {
			if oldest == "" || f.sequence < k.failures[oldest].sequence {
				oldest = key
			}
		}
		if !k.failures[oldest].transient {
			delete(k.sets, oldest)
		}
		delete(k.failures, oldest)
	}
}

var jsonMediaType = regexp.MustCompile(`(?i)^application/(?:[-\w.]+\+)?json\s*(?:;|$)`)

func fetchKeys(ctx context.Context, client *http.Client, uri string) (*jose.KeySet, *fetchError) {
	ctx, cancel := context.WithTimeout(ctx, keysFetchTimeout)
	defer cancel()
	var reached atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart: func(string, string) { reached.Store(true) },
		GotConn:      func(httptrace.GotConnInfo) { reached.Store(true) },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, &fetchError{failedForGood, err}
	}
	req.Header.Set("Accept", "application/json")
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	fail := func(err error) *fetchError {
		kind := failedUnclear
		switch {
		case errors.Is(err, ErrFetchRefused):
			kind = failedAtHome
		case IsTransientFetchError(err) || ctx.Err() != nil && reached.Load():
			kind = failedForNow
		}
		return &fetchError{kind, fmt.Errorf("JWKS fetch failed: %w", err)}
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fail(err)
	}
	defer res.Body.Close()
	switch {
	case IsTransientStatus(res.StatusCode):
		return nil, &fetchError{failedForNow, fmt.Errorf("JWKS fetch returned %d", res.StatusCode)}
	case res.StatusCode != http.StatusOK:
		return nil, &fetchError{failedForGood, fmt.Errorf("JWKS fetch returned %d", res.StatusCode)}
	case !jsonMediaType.MatchString(res.Header.Get("Content-Type")):
		return nil, &fetchError{failedForGood, errors.New("JWKS response must use a JSON media type")}
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, keysMaxBytes+1))
	if err != nil {
		if ctx.Err() != nil { // the server has answered, but too slowly
			return nil, &fetchError{failedForNow, errors.New("JWKS fetch timed out")}
		}
		return nil, fail(err)
	}
	if len(body) > keysMaxBytes {
		return nil, &fetchError{failedForGood, errors.New("JWKS response exceeds 64 KiB")}
	}
	body = bytes.TrimPrefix(body, []byte("\ufeff"))
	tree, err := jsonx.Decode(body)
	if err == nil {
		err = CheckClientKeys(tree)
	}
	set := &jose.KeySet{}
	if err == nil {
		err = jsonx.Unmarshal(body, set)
	}
	if err != nil {
		return nil, &fetchError{failedInvalid, err}
	}
	return set, nil
}

// IsTransientFetchError reports whether a request to a client's server has
// failed in a way that is likely to pass: the connection was refused, reset or
// timed out. A name that does not resolve is not transient.
func IsTransientFetchError(err error) bool {
	if d, ok := errors.AsType[*net.DNSError](err); ok {
		return d.IsTemporary && !d.IsNotFound
	}
	if o, ok := errors.AsType[*net.OpError](err); ok && o.Timeout() {
		return true
	}
	return errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || slices.ContainsFunc([]error{
		syscall.ECONNRESET, syscall.ECONNREFUSED, syscall.ETIMEDOUT, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EPIPE,
	}, func(target error) bool { return errors.Is(err, target) })
}

// IsTransientStatus reports whether a status says that a later request may work.
func IsTransientStatus(status int) bool {
	return slices.Contains([]int{500, 502, 503, 504}, status)
}

var curveAlgorithms = map[string]string{"P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}

// CheckClientKeys checks the decoded JSON of a JWK set a client registers or
// publishes: only public keys that can verify its assertions are allowed. The
// text of the error is meant for the client.
func CheckClientKeys(v any) error {
	set, _ := v.(map[string]any)
	keys, _ := set["keys"].([]any)
	if len(keys) == 0 {
		return errors.New("jwks must be an RFC 7517 JWK Set object with a non-empty keys array")
	}
	unsupported := errors.New("jwks keys must be supported public JWKs with required key parameters")
	for _, entry := range keys {
		key, ok := entry.(map[string]any)
		if !ok {
			return unsupported
		}
		member := func(name string) string { s, _ := key[name].(string); return s }
		kind, curve := member("kty"), member("crv")
		for _, name := range []string{"k", "d", "p", "q", "dp", "dq", "qi", "oth", "priv"} {
			if _, private := key[name]; private || kind == "oct" {
				return errors.New("jwks must contain only public asymmetric keys")
			}
		}
		switch {
		case kind == "RSA" && member("n") != "" && member("e") != "":
		case kind == "EC" && curveAlgorithms[curve] != "" && member("x") != "" && member("y") != "":
		case kind == "OKP" && curve == "Ed25519" && member("x") != "":
		default:
			return unsupported
		}
		alg, given := key["alg"]
		if !given {
			continue
		}
		name, _ := alg.(string)
		fits := slices.Contains(assertionAlgorithms, jose.Algorithm(name))
		switch kind {
		case "RSA":
			fits = fits && (name[:2] == "RS" || name[:2] == "PS")
		case "EC":
			fits = fits && curveAlgorithms[curve] == name
		case "OKP":
			fits = fits && name == "EdDSA"
		}
		if !fits {
			return errors.New("jwks key alg must be supported for private_key_jwt and compatible with its key type and signing curve")
		}
	}
	return nil
}
