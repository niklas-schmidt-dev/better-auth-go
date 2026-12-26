package cimd_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
)

// notModified answers 304 to conditional requests, with other headers than the
// first answer has.
func notModified(first page, headers ...string) page {
	return func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("If-None-Match") != "" || req.Header.Get("If-Modified-Since") != "" {
			return status(http.StatusNotModified, headers...)(req)
		}
		return first(req)
	}
}

func TestLifetime(t *testing.T) {
	t.Parallel()
	const date = "Date" // replaced by the time of the answer
	type visit struct {
		after time.Duration
		fetch bool
	}
	at := func(after time.Duration, fetch bool) visit { return visit{after, fetch} }
	for name, tc := range map[string]struct {
		headers []string
		later   []string // of a 304; without it every answer is the first
		visits  []visit  // after the first one
	}{
		"nothing said":                {visits: []visit{at(9*time.Second, false), at(2*time.Second, true)}},
		"longer than the limit":       {headers: []string{"Cache-Control", "max-age=3600"}, visits: []visit{at(9*time.Second, false), at(2*time.Second, true)}},
		"shorter than the limit":      {headers: []string{"Cache-Control", "max-age=3"}, visits: []visit{at(2*time.Second, false), at(time.Second, true)}},
		"huge":                        {headers: []string{"Cache-Control", "max-age=99999999999"}, visits: []visit{at(9*time.Second, false)}},
		"expires":                     {headers: []string{date, "0s", "Expires", "5s"}, visits: []visit{at(4*time.Second, false), at(2*time.Second, true)}},
		"expired":                     {headers: []string{date, "0s", "Expires", "-5s"}, visits: []visit{at(0, true)}},
		"expires without date":        {headers: []string{"Expires", "5s"}, visits: []visit{at(3*time.Second, false), at(3*time.Second, true)}},
		"expires that is no date":     {headers: []string{"Expires", "0"}, visits: []visit{at(0, true)}},
		"s-maxage before max-age":     {headers: []string{"Cache-Control", "s-maxage=2, max-age=60", date, "0s", "Expires", "120s"}, visits: []visit{at(time.Second, false), at(2*time.Second, true)}},
		"max-age before expires":      {headers: []string{"Cache-Control", "max-age=2", "Expires", "120s"}, visits: []visit{at(time.Second, false), at(2*time.Second, true)}},
		"age":                         {headers: []string{"Cache-Control", "max-age=8", "Age", "6"}, visits: []visit{at(time.Second, false), at(time.Second, true)}},
		"old date":                    {headers: []string{"Cache-Control", "max-age=8", date, "-6s"}, visits: []visit{at(time.Second, false), at(time.Second, true)}},
		"strange age and date":        {headers: []string{"Cache-Control", "max-age=8", "Age", "-3", date, "x"}, visits: []visit{at(7*time.Second, false)}},
		"s-maxage=0":                  {headers: []string{"Cache-Control", "s-maxage=0, max-age=60", "ETag", `"v1"`}, later: []string{"Cache-Control", "s-maxage=60"}, visits: []visit{at(0, true), at(0, false)}},
		"two s-maxage":                {headers: []string{"Cache-Control", "s-maxage=0, s-maxage=600", "ETag", `"v1"`}, later: []string{"Cache-Control", "s-maxage=60"}, visits: []visit{at(0, true), at(0, false)}},
		"two s-maxage, zero last":     {headers: []string{"Cache-Control", "s-maxage=600", "Cache-Control", "s-maxage=600", "ETag", `"v1"`}, later: []string{"Cache-Control", "s-maxage=60"}, visits: []visit{at(0, true), at(0, false)}},
		"invalid s-maxage":            {headers: []string{"Cache-Control", "s-maxage=invalid, max-age=600", "ETag", `"v1"`}, later: []string{"Cache-Control", "s-maxage=60"}, visits: []visit{at(0, true), at(0, false)}},
		"invalid max-age":             {headers: []string{"Cache-Control", "max-age=invalid", "ETag", `"v1"`}, later: []string{"Cache-Control", "s-maxage=60"}, visits: []visit{at(0, true), at(0, false)}},
		"no-cache with ETag":          {headers: []string{"Cache-Control", "no-cache", "ETag", `"v1"`}, later: []string{"Cache-Control", "max-age=60"}, visits: []visit{at(0, true), at(0, false), at(11*time.Second, true)}},
		"no-cache with date":          {headers: []string{"Cache-Control", "no-cache", "Last-Modified", "Wed, 29 Jul 2026 14:00:00 GMT"}, later: []string{}, visits: []visit{at(0, true), at(0, true)}},
		"quoted and in capitals":      {headers: []string{"Cache-Control", `MAX-AGE="5"`}, visits: []visit{at(4*time.Second, false), at(time.Second, true)}},
		"no-store":                    {headers: []string{"Cache-Control", "no-store", "ETag", `"v1"`}, visits: []visit{at(0, true), at(0, true)}},
		"private":                     {headers: []string{"Cache-Control", "private, max-age=600"}, visits: []visit{at(0, true)}},
		"vary by everything":          {headers: []string{"Cache-Control", "max-age=600", "Vary", "*"}, visits: []visit{at(0, true)}},
		"vary by everything, in list": {headers: []string{"Vary", "Accept", "Vary", "Origin, *"}, visits: []visit{at(0, true)}},
		"vary by accept":              {headers: []string{"Vary", "Accept"}, visits: []visit{at(0, false)}},
	} {
		inTime(t, name, func(t *testing.T) {
			e := start(t, func(c *cimd.Config) { c.RevalidateAfter = 10 * time.Second })
			answer := func(req *http.Request) (*http.Response, error) {
				headers := append([]string{}, tc.headers...)
				for i := 1; i < len(headers); i += 2 {
					if d, err := time.ParseDuration(headers[i]); err == nil && headers[i] != "0" && (headers[i-1] == date || headers[i-1] == "Expires") {
						headers[i] = time.Now().Add(d).UTC().Format(http.TimeFormat)
					}
				}
				return named("Client", headers...)(req)
			}
			if tc.later != nil {
				answer = notModified(answer, tc.later...)
			}
			e.web.set(clientID, answer)
			e.want(t, clientID)
			n := 1
			for i, v := range tc.visits {
				time.Sleep(v.after)
				e.want(t, clientID)
				if v.fetch {
					n++
				}
				if got := e.web.count(clientID); got != n {
					t.Fatalf("visit %d: %d requests, want %d", i, got, n)
				}
			}
			if req := e.web.last(); tc.later != nil {
				for _, h := range [][2]string{{"ETag", "If-None-Match"}, {"Last-Modified", "If-Modified-Since"}} {
					want := ""
					for i := 0; i < len(tc.headers); i += 2 {
						if tc.headers[i] == h[0] {
							want = tc.headers[i+1]
						}
					}
					if got := req.Header.Get(h[1]); got != want {
						t.Errorf("%s is %q, want %q", h[1], got, want)
					}
				}
			} else if n > 1 && (req.Header.Get("If-None-Match") != "" || req.Header.Get("If-Modified-Since") != "") {
				t.Error("the request is conditional, although nothing may be stored")
			}
		})
	}
}

func TestCacheSize(t *testing.T) {
	t.Parallel()
	inTime(t, "least recently used", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.MaxEntries, c.Limits.RetryInterval = 2, -1 })
		// One origin, since MaxEntries also bounds the records of origins.
		ids := []string{"https://client.example.com/a", "https://client.example.com/b", "https://client.example.com/c"}
		for _, id := range ids {
			e.web.set(id, named("Client", "Cache-Control", "max-age=60"))
		}
		for _, id := range []string{ids[0], ids[1], ids[0], ids[2], ids[0], ids[1]} {
			e.want(t, id)
		}
		e.fetched(t, ids[0], 1)
		e.fetched(t, ids[1], 2)
		e.fetched(t, ids[2], 1)
	})
}

// TestRefusedAnswers covers answers without a valid document. Nothing is stored.
func TestRefusedAnswers(t *testing.T) {
	t.Parallel()
	js := []string{"Content-Type", "application/json"}
	tooLarge := "Metadata document exceeds 5KB size limit"
	for name, tc := range map[string]struct {
		page page
		want string
	}{
		"wrong type":          {respond(200, "not metadata", "Content-Type", "text/plain"), `Metadata document must be JSON (got Content-Type "text/plain")`},
		"no type":             {respond(200, "{}"), `Metadata document must be JSON (got Content-Type "(none)")`},
		"JSON-like type":      {respond(200, "{}", "Content-Type", "application/jsonp"), `Metadata document must be JSON (got Content-Type "application/jsonp")`},
		"too large":           {respond(200, strings.Repeat("x", 5<<10+1), js...), tooLarge},
		"invalid JSON":        {respond(200, "{", js...), "Metadata document is not valid JSON"},
		"no body":             {respond(200, "", js...), "Metadata document is not valid JSON"},
		"redirect":            {status(302, "Location", "https://other.example/client.json"), "Metadata document fetch returned HTTP 302"},
		"redirect to nowhere": {status(302, "Location", "://"), "Metadata document fetch returned HTTP 302"},
		"created":             {respond(201, "{}", js...), "Metadata document fetch returned HTTP 201"},
		"not modified":        {status(304), "Metadata document returned 304 without a conditional validator"},
		"other id":            {document(object{"client_id": "https://wrong.example.com/other.json"}), `client_id "https://wrong.example.com/other.json" does not match the metadata document URL`},
		"network":             {failing(errors.New("network unavailable")), noAnswer},
		"broken body":         {brokenBody(errors.New("response stream failed"), nil), noAnswer},
		"announced size": {func(req *http.Request) (*http.Response, error) {
			res, _ := brokenBody(errors.New("not read"), errors.New("not closed"))(req)
			res.ContentLength = 5<<10 + 1
			return res, nil
		}, tooLarge},
	} {
		inTime(t, name, func(t *testing.T) {
			e := start(t, nil)
			e.web.set(clientID, tc.page)
			r := e.authorize(t, clientID, nil).Want(t, 400)
			if got := r.Decode[map[string]any](t); got["error"] != "invalid_client" || got["error_description"] != tc.want {
				t.Errorf("answer %s, want %q", r.Body, tc.want)
			}
			if e.stored(t, clientID) != nil {
				t.Error("the client was stored")
			}
			e.fetched(t, clientID, 1) // redirects are not followed
		})
	}
}

// body is one that fails.
type body struct {
	read, close error
	closed      func()
}

func (b *body) Read([]byte) (int, error) { return 0, b.read }

func (b *body) Close() error {
	if b.closed != nil {
		b.closed()
	}
	return b.close
}

func brokenBody(read, closing error) page {
	return func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: &body{read: read, close: closing}, ContentLength: -1, Request: req}, nil
	}
}

func TestDeadline(t *testing.T) {
	t.Parallel()
	inTime(t, "while reading", func(t *testing.T) {
		e := start(t, nil)
		r, w := io.Pipe() // does not know the context of the request
		defer w.Close()
		e.web.set(clientID, func(req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: r, ContentLength: -1}, nil
		})
		begin := time.Now()
		e.refused(t, clientID, timedOut)
		if d := time.Since(begin); d != 5*time.Second {
			t.Errorf("after %s", d)
		}
	})
	inTime(t, "without an answer", func(t *testing.T) {
		e := start(t, nil)
		e.web.set(clientID, hanging(true))
		e.refused(t, clientID, timedOut)
	})
	inTime(t, "request is released", func(t *testing.T) {
		for _, p := range []page{status(404), respond(200, "", "Content-Type", "text/html")} {
			e := start(t, nil)
			var ctx context.Context
			closed := false
			e.web.set(clientID, func(req *http.Request) (*http.Response, error) {
				res, err := p(req)
				ctx, res.Body = req.Context(), &body{read: errors.New("read"), closed: func() { closed = true }}
				return res, err
			})
			if _, err := e.find(t.Context(), clientID); err == nil || strings.Contains(description(err), "Failed") {
				t.Errorf("error %v", err)
			}
			if !closed || ctx.Err() == nil {
				t.Errorf("closed %t, context %v", closed, ctx.Err())
			}
		}
	})
}

// TestFailedRefresh keeps the client and the document of before.
func TestFailedRefresh(t *testing.T) {
	t.Parallel()
	const tag = `"v1"`
	inTime(t, "304 without validator", func(t *testing.T) {
		e := start(t, always)
		e.web.queue(clientID, named("Client", "Cache-Control", "no-cache"), status(304))
		e.want(t, clientID)
		e.refused(t, clientID, "Metadata document returned 304 without a conditional validator")
		if r := e.web.last(); r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "" {
			t.Error("the request is conditional")
		}
	})
	for name, tc := range map[string]struct {
		page page
		want string
	}{
		"wrong document": {document(object{"client_name": "Invalid", "application_type": "desktop"}, "Cache-Control", "max-age=60"), `application_type: Invalid option: expected one of "web"|"native"`},
		"network":        {failing(errors.New("network unavailable")), noAnswer},
	} {
		inTime(t, name, func(t *testing.T) {
			e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval = -1 })
			e.web.queue(clientID, named("Original", "Cache-Control", "no-cache", "ETag", tag), tc.page, status(304, "Cache-Control", "max-age=60"))
			e.want(t, clientID)
			e.refused(t, clientID, tc.want)
			if c := e.stored(t, clientID); *c.Name != "Original" {
				t.Errorf("stored client is %q", *c.Name)
			}
			e.wantName(t, clientID, "Original")
			if got := e.web.last().Header.Get("If-None-Match"); got != tag {
				t.Errorf("the tag is %q", got)
			}
			e.want(t, clientID)
			e.fetched(t, clientID, 3)
		})
	}
	inTime(t, "database", func(t *testing.T) {
		e := start(t, func(c *cimd.Config) { c.Limits.RetryInterval = -1 })
		e.web.set(clientID, named("Client", "Cache-Control", "max-age=60"))
		e.tap.next(func(context.Context) error { return errDatabase })
		if _, err := e.find(t.Context(), clientID); !errors.Is(err, errDatabase) {
			t.Errorf("error %v", err)
		}
		e.want(t, clientID)
		e.fetched(t, clientID, 2)
	})
}
