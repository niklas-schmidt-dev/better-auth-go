// Package stripeapi is a small client for Stripe's API with what the plugin
// stripe needs: requests, webhook signatures and the objects of subscriptions.
//
//	client := &stripeapi.Client{Key: os.Getenv("STRIPE_SECRET_KEY")}
//	sub, err := client.Get[stripeapi.Subscription](ctx, stripeapi.Path("subscriptions", id), nil)
//	for c, err := range client.List[stripeapi.Customer](ctx, stripeapi.Path("customers"), stripeapi.Params{"limit": 100}) {
//		...
//	}
//
// The type argument may be any type that encoding/json/v2 can fill, so the client
// also reaches the rest of the API. An application that uses stripe-go can keep
// it next to this package: the Raw member of an object decodes into its types.
package stripeapi

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"iter"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// APIVersion is the version of the API the types of this package follow. Every
// request names it, so that a change of the default in Stripe's dashboard does
// not change the answers.
const APIVersion = "2026-12-16.endive"

const (
	defaultURL      = "https://api.stripe.com"
	defaultRetries  = 2
	maxResponseSize = 32 << 20
	timeout         = 80 * time.Second // for one attempt, as in Stripe's libraries
	minRetryDelay   = 500 * time.Millisecond
	maxRetryDelay   = 2 * time.Second
)

// Client sends requests to Stripe. It is safe for concurrent use as long as its
// fields do not change.
type Client struct {
	// Key is the secret or restricted key of the account.
	Key string
	// Account makes the platform act for a connected account.
	Account string
	// Version replaces APIVersion. The plugin needs 2025-03-31.basil or later.
	Version string
	// MaxRetries is how often a request is repeated after a network error, a
	// conflict or a failure at Stripe. The default is 2; -1 turns it off. A repeated
	// POST has the same idempotency key, so it takes effect once.
	MaxRetries int
	// HTTPClient sends the requests. The plugin fills in that of the server, and
	// otherwise it is http.DefaultClient.
	HTTPClient *http.Client
	// URL is https://api.stripe.com unless a test sets another.
	URL string
}

// Options change a single request.
type Options struct {
	// IdempotencyKey replaces the random key of a POST request. Stripe answers a
	// second request with the same key like the first one.
	IdempotencyKey string
	Account        string
	Version        string
}

// Path returns the path of a resource from its escaped parts:
// Path("subscriptions", id) is "/v1/subscriptions/sub_123".
func Path(parts ...string) string {
	var b strings.Builder
	b.WriteString("/v1")
	for _, part := range parts {
		b.WriteByte('/')
		b.WriteString(url.PathEscape(part))
	}
	return b.String()
}

// checkPath refuses paths that lead to another resource than they seem to, such
// as the list of all objects for an empty id.
func checkPath(path string) error {
	rest, ok := strings.CutPrefix(path, "/")
	if !ok || strings.ContainsAny(path, "?#") {
		return fmt.Errorf("stripeapi: invalid path %q", path)
	}
	for part := range strings.SplitSeq(rest, "/") {
		if plain, err := url.PathUnescape(part); err != nil || plain == "" || plain == "." || plain == ".." {
			return fmt.Errorf("stripeapi: invalid path %q", path)
		}
	}
	return nil
}

// Get loads an object.
func (c *Client) Get[T any](ctx context.Context, path string, params Params, opts ...Options) (*T, error) {
	return c.do[T](ctx, http.MethodGet, path, params, opts)
}

// Post creates or changes an object.
func (c *Client) Post[T any](ctx context.Context, path string, params Params, opts ...Options) (*T, error) {
	return c.do[T](ctx, http.MethodPost, path, params, opts)
}

// Delete deletes an object.
func (c *Client) Delete[T any](ctx context.Context, path string, params Params, opts ...Options) (*T, error) {
	return c.do[T](ctx, http.MethodDelete, path, params, opts)
}

// List iterates over all objects of a list. It loads the next page once the
// loop gets there. An error ends the iteration.
func (c *Client) List[T Object](ctx context.Context, path string, params Params, opts ...Options) iter.Seq2[*T, error] {
	return func(yield func(*T, error) bool) {
		for {
			page, err := c.Get[Page[T]](ctx, path, params, opts...)
			if err != nil {
				yield(nil, err)
				return
			}
			for i := range page.Data {
				if !yield(&page.Data[i], nil) {
					return
				}
			}
			if !page.HasMore || len(page.Data) == 0 {
				return
			}
			next := make(Params, len(params)+1)
			for name, value := range params {
				next[name] = value
			}
			next["starting_after"] = page.Data[len(page.Data)-1].ObjectID()
			params = next
		}
	}
}

func (c *Client) do[T any](ctx context.Context, method, path string, params Params, opts []Options) (*T, error) {
	body, err := c.send(ctx, method, path, params, opts)
	if err != nil {
		return nil, err
	}
	v := new(T)
	if err := jsonx.Unmarshal(body, v); err != nil {
		return nil, &ConnectionError{fmt.Errorf("decode the answer to %s %s: %w", method, path, err)}
	}
	return v, nil
}

// send returns the body of a successful answer.
func (c *Client) send(ctx context.Context, method, path string, params Params, opts []Options) ([]byte, error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	form, err := params.Encode()
	if err != nil {
		return nil, err
	}
	var o Options
	for _, opt := range opts {
		o.IdempotencyKey = cmp.Or(opt.IdempotencyKey, o.IdempotencyKey)
		o.Account = cmp.Or(opt.Account, o.Account)
		o.Version = cmp.Or(opt.Version, o.Version)
	}
	header := http.Header{
		"Accept":         {"application/json"},
		"Authorization":  {"Bearer " + c.Key},
		"Content-Type":   {"application/x-www-form-urlencoded"},
		"Stripe-Version": {cmp.Or(o.Version, c.Version, APIVersion)},
		"User-Agent":     {"better-auth-go"},
	}
	if account := cmp.Or(o.Account, c.Account); account != "" {
		header.Set("Stripe-Account", account)
	}
	target := strings.TrimSuffix(cmp.Or(c.URL, defaultURL), "/") + path
	if method == http.MethodPost {
		header.Set("Idempotency-Key", cmp.Or(o.IdempotencyKey, "better-auth-go-"+uuid.NewV4().String()))
	} else if form != "" {
		target, form = target+"?"+form, ""
	}

	retries := max(cmp.Or(c.MaxRetries, defaultRetries), 0)
	for attempt := 0; ; attempt++ {
		body, retry, err := c.attempt(ctx, method, target, header, form)
		if err == nil || !retry || attempt == retries || !sleep(ctx, attempt) {
			return body, err
		}
	}
}

// attempt sends a request once and reports whether to repeat it.
func (c *Client) attempt(ctx context.Context, method, target string, header http.Header, form string) (_ []byte, retry bool, _ error) {
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var content io.Reader
	if method == http.MethodPost {
		content = strings.NewReader(form)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, content)
	if err != nil {
		return nil, false, fmt.Errorf("stripeapi: %w", err)
	}
	req.Header = header.Clone()
	res, err := cmp.Or(c.HTTPClient, http.DefaultClient).Do(req)
	if err != nil {
		return nil, caller.Err() == nil, &ConnectionError{err}
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseSize))
	if err != nil {
		return nil, caller.Err() == nil, &ConnectionError{err}
	}
	if res.StatusCode < 300 {
		return body, false, nil
	}
	retry = res.StatusCode == http.StatusConflict || res.StatusCode >= 500
	switch res.Header.Get("Stripe-Should-Retry") {
	case "true":
		retry = true
	case "false":
		retry = false
	}
	return nil, retry, parseError(res, body)
}

// sleep waits before another attempt and reports false if ctx ended.
func sleep(ctx context.Context, attempt int) bool {
	delay := min(minRetryDelay<<attempt, maxRetryDelay)
	delay = max(delay/2+rand.N(delay/2), minRetryDelay)
	select {
	case <-time.After(delay):
		return true
	case <-ctx.Done():
		return false
	}
}

// Error is Stripe's answer to a request it refuses.
type Error struct {
	Status int
	// Type is the class of the error, such as "invalid_request_error", and Code the
	// reason, such as "resource_missing". Code may be empty.
	Type, Code  string
	DeclineCode string
	// Message is meant for people. For cards it may be shown to customers.
	Message string
	// Param is the parameter the error is about.
	Param     string
	RequestID string
}

// Error implements error. The text begins with the id of the request, with which
// it can be found in Stripe's dashboard.
func (e *Error) Error() string {
	if e.RequestID != "" {
		return "[" + e.RequestID + "] " + e.Message
	}
	return e.Message
}

func parseError(res *http.Response, body []byte) error {
	var answer struct {
		Error *struct {
			Type        string `json:"type"`
			Code        string `json:"code"`
			DeclineCode string `json:"decline_code"`
			Message     string `json:"message"`
			Param       string `json:"param"`
		} `json:"error"`
	}
	if err := jsonx.Unmarshal(bytes.TrimSpace(body), &answer); err != nil || answer.Error == nil {
		return &ConnectionError{fmt.Errorf("unexpected answer with status %s", res.Status)}
	}
	e := answer.Error
	return &Error{
		Status: res.StatusCode, Type: e.Type, Code: e.Code, DeclineCode: e.DeclineCode, Message: e.Message, Param: e.Param,
		RequestID: res.Header.Get("Request-Id"),
	}
}

// IsMissing reports whether err says that an object does not exist.
func IsMissing(err error) bool {
	e, ok := errors.AsType[*Error](err)
	return ok && e.Code == "resource_missing"
}

// ConnectionError is a request that got no usable answer. A POST may have taken
// effect nevertheless.
type ConnectionError struct{ Err error }

func (e *ConnectionError) Error() string { return "no answer from Stripe: " + e.Err.Error() }

// Unwrap returns the cause.
func (e *ConnectionError) Unwrap() error { return e.Err }
