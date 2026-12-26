package main

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "modernc.org/sqlite"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Environment is what a configuration gets from the runner.
type Environment struct {
	BaseURL string
	Secret  string
	// Database is nil without --database.
	Database db.Opener
	// KV is nil without --redis.
	KV db.KV
	// HTTPClient sends every request to the runner.
	HTTPClient *http.Client

	egress string
	outbox outbox
}

// Message is what a callback received. Members that are absent in the
// TypeScript configuration have to be left out.
type Message = map[string]any

// Send puts a message into the outbox.
func (env *Environment) Send(kind string, m Message) {
	m = maps.Clone(m)
	if m == nil {
		m = Message{}
	}
	m["type"] = kind
	env.outbox.add(m)
}

// LookupTXT replaces net.LookupTXT.
func (env *Environment) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return env.lookup(ctx, "txt", name)
}

// LookupIP replaces the lookup of addresses.
func (env *Environment) LookupIP(ctx context.Context, name string) ([]netip.Addr, error) {
	records, err := env.lookup(ctx, "ip", name)
	addresses := make([]netip.Addr, 0, len(records))
	for _, r := range records {
		addresses = append(addresses, netip.MustParseAddr(r))
	}
	return addresses, err
}

func (env *Environment) lookup(ctx context.Context, kind, name string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, env.egress+"/dns/"+kind+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	var records []string
	return records, json.UnmarshalRead(res.Body, &records)
}

func newEnvironment(ctx context.Context, o options) (*Environment, func(), error) {
	env := &Environment{
		BaseURL: o.baseURL, Secret: o.secret, egress: o.egress,
		HTTPClient: &http.Client{Transport: &egress{base: o.egress}, Timeout: 20 * time.Second},
	}
	var closers []func()
	done := func() {
		for _, f := range closers {
			f()
		}
	}
	switch file, isSQLite := strings.CutPrefix(o.database, "sqlite:"); {
	case o.database == "":
	case isSQLite:
		dsn := "file:" + (&url.URL{Path: file}).EscapedPath() + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
		pool, err := sql.Open("sqlite", dsn)
		if err != nil {
			return nil, done, err
		}
		pool.SetMaxOpenConns(5)
		closers = append(closers, func() { _ = pool.Close() })
		env.Database = sqlite.New(pool, sqlite.Options{})
	default:
		cfg, err := pgxpool.ParseConfig(o.database)
		if err != nil {
			return nil, done, err
		}
		cfg.MaxConns = 5
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			return nil, done, err
		}
		closers = append(closers, pool.Close)
		env.Database = postgres.New(pool, postgres.Options{})
	}
	if o.redis != "" {
		kv, closeKV, err := openRedis(o.redis)
		if err != nil {
			return nil, done, err
		}
		closers = append(closers, closeKV)
		env.KV = kv
	}
	return env, done, nil
}

// egress sends a request for https://host/path to <base>/https/host/path.
type egress struct{ base string }

func (t *egress) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.base == "" {
		return nil, fmt.Errorf("no egress for %s", req.URL.Redacted())
	}
	target, err := url.Parse(t.base + "/" + req.URL.Scheme + "/" + req.URL.Host + req.URL.RequestURI())
	if err != nil {
		return nil, err
	}
	out := req.Clone(req.Context())
	out.URL, out.Host = target, ""
	res, err := http.DefaultTransport.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	// Redirects are resolved against the URL the caller asked for.
	res.Request = req
	return res, nil
}

type outbox struct {
	mu       sync.Mutex
	messages []Message
}

func (o *outbox) add(m Message) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.messages = append(o.messages, m)
}

func (o *outbox) list() []Message {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]Message{}, o.messages...)
}

func (o *outbox) clear() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.messages = nil
}
