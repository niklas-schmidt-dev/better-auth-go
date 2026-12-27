package cookie

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/alloctest"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// benchRequest is a request with a signed session token, a cached session and the
// cookies of other applications.
func benchRequest(tb testing.TB) (*secret.Keyring, http.Header) {
	tb.Helper()
	keys := keyring(tb, "a-secret-with-at-least-32-characters")
	var p sessionPayload
	p.Session.Token = strings.Repeat("t", 32)
	p.User.Name, p.User.Email = strings.Repeat("Ada ", 80), "ada@example.com"
	sealed, err := SealCompact(keys, p, time.Now().Add(time.Minute))
	if err != nil {
		tb.Fatal(err)
	}
	var cookies pairs
	cookies.set("_ga", "GA1.1.1234567890.1234567890")
	cookies.set("preferences", `{"theme":"dark","consent":{"ads":false}}`)
	cookies.set("better-auth.session_token", Sign(keys, p.Session.Token))
	cookies.set("better-auth.session_data", sealed)
	cookies.set("other", strings.Repeat("%", 200))
	return keys, http.Header{"Cookie": {cookies.String()}}
}

func readSession(tb testing.TB, keys *secret.Keyring, h http.Header) {
	jar := FromHeader(h)
	if token, ok := jar.GetSigned(keys, "better-auth.session_token"); !ok || len(token) != 32 {
		tb.Fatal("no session token")
	}
	if p, _, ok := OpenCompact[sessionPayload](keys, jar.GetChunked("better-auth.session_data")); !ok || p.User.Email == "" {
		tb.Fatal("no cached session")
	}
	if jar.Get("better-auth.dont_remember") != "" {
		tb.Fatal("unexpected cookie")
	}
}

// BenchmarkSession reads the cookies of a signed-in request.
func BenchmarkSession(b *testing.B) {
	keys, h := benchRequest(b)
	b.ReportAllocs()
	for b.Loop() {
		readSession(b, keys, h)
	}
}

func BenchmarkSealCompact(b *testing.B) {
	keys := keyring(b, "a-secret-with-at-least-32-characters")
	var p sessionPayload
	p.User.Name = strings.Repeat("Ada ", 80)
	expiresAt := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := SealCompact(keys, p, expiresAt); err != nil {
			b.Fatal(err)
		}
	}
}

func TestSessionAllocations(t *testing.T) {
	keys, h := benchRequest(t)
	alloctest.Max(t, 6, func() { readSession(t, keys, h) })
}

// benchChunks is a request with a value in four cookies.
func benchChunks(tb testing.TB) (Jar, Cookie) {
	tb.Helper()
	c := Cookie{Name: "better-auth.session_data", Value: strings.Repeat("ABcd", 3500)}
	parts, err := c.Split(Jar{})
	if err != nil || len(parts) != 4 {
		tb.Fatalf("%d cookies, %v", len(parts), err)
	}
	var cookies pairs
	for _, part := range parts {
		cookies.set(part.Name, part.Value)
	}
	return Parse(cookies.String()), c
}

func BenchmarkGetChunked(b *testing.B) {
	jar, c := benchChunks(b)
	b.ReportAllocs()
	for b.Loop() {
		if jar.GetChunked(c.Name) != c.Value {
			b.Fatal("another value")
		}
	}
}

// TestChunkAllocations has one allocation for the result. The others are for the
// list of cookies.
func TestChunkAllocations(t *testing.T) {
	jar, c := benchChunks(t)
	alloctest.Max(t, 6, func() {
		if jar.GetChunked(c.Name) != c.Value {
			t.Fatal("another value")
		}
	})
}
