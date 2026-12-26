package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// server answers control requests and hands everything else to the auth server
// of one configuration.
type server struct {
	configure Configure
	env       *Environment
	auth      atomic.Pointer[betterauth.Auth]
}

// build replaces the auth server with a new one.
func (s *server) build(ctx context.Context) error {
	auth, err := betterauth.New(ctx, s.configure(s.env))
	if err != nil {
		return err
	}
	if old := s.auth.Swap(auth); old != nil {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return old.Close(ctx)
	}
	return nil
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, control := strings.CutPrefix(r.URL.Path, "/__test/")
	if !control {
		// The Go server falls back to the address of the connection, which the
		// TypeScript server never sees.
		r.RemoteAddr = ""
		s.auth.Load().ServeHTTP(w, r)
		return
	}
	switch name {
	case "health":
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	case "outbox":
		writeJSON(w, http.StatusOK, s.env.outbox.list())
	case "reset":
		s.reset(w, r)
	case "clock":
		var in struct {
			Offset int64 `json:"offset"`
		}
		if err := decodeJSON(r, &in); err != nil {
			testError(w, http.StatusBadRequest, err)
			return
		}
		if !setClock(time.Duration(in.Offset) * time.Millisecond) {
			testError(w, http.StatusNotImplemented, fmt.Errorf("built without the clock overlay"))
			return
		}
		writeJSON(w, http.StatusOK, struct{}{})
	case "call":
		s.call(w, r)
	default:
		testError(w, http.StatusNotFound, fmt.Errorf("unknown control path"))
	}
}

func (s *server) reset(w http.ResponseWriter, r *http.Request) {
	_ = setClock(0)
	if err := s.build(r.Context()); err != nil {
		testError(w, http.StatusInternalServerError, err)
		return
	}
	// Last, since closing the old server ends its background work.
	s.env.outbox.clear()
	writeJSON(w, http.StatusOK, struct{}{})
}

func (s *server) call(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name    string            `json:"name"`
		Body    any               `json:"body"`
		Query   map[string]any    `json:"query"`
		Params  map[string]string `json:"params"`
		Headers map[string]string `json:"headers"`
	}
	if err := decodeJSON(r, &in); err != nil {
		testError(w, http.StatusBadRequest, err)
		return
	}
	reviveTimes(in.Body)
	raw := betterauth.RawCall{Body: in.Body, Params: in.Params, Query: url.Values{}}
	for name, v := range in.Query {
		list, ok := v.([]any)
		if !ok {
			list = []any{v}
		}
		for _, v := range list {
			raw.Query.Add(name, fmt.Sprint(v))
		}
	}
	if in.Headers != nil {
		raw.Header = http.Header{}
		for name, value := range in.Headers {
			raw.Header.Set(name, value)
		}
	}
	res, err := s.auth.Load().CallByName(r.Context(), in.Name, raw)
	if err != nil {
		testError(w, http.StatusInternalServerError, err)
		return
	}
	for name, values := range res.Header {
		w.Header()[http.CanonicalHeaderKey(name)] = values
	}
	w.WriteHeader(res.Status)
	_, _ = w.Write(res.Body)
}

// reviveTimes turns the times in the body of a call into time.Time, as the
// reference server does. Only operations without a route take any.
func reviveTimes(v any) {
	switch v := v.(type) {
	case map[string]any:
		for key, member := range v {
			if text, ok := member.(string); ok && key == "expiresAt" {
				if t, err := time.Parse(time.RFC3339, text); err == nil {
					v[key] = t
				}
				continue
			}
			reviveTimes(member)
		}
	case []any:
		for _, item := range v {
			reviveTimes(item)
		}
	}
}
