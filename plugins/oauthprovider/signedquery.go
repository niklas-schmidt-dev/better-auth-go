package oauthprovider

import (
	"encoding/base64"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Pages of the application get the authorization request as a signed query and
// send it back as oauth_query. These parameters are added to it.
const (
	paramSignature = "sig"
	paramExpiry    = "exp"
	// paramIssuedAt is in milliseconds. A session that is newer proves that the
	// user has signed in for this request.
	paramIssuedAt = "ba_iat"
	// paramPostLogin holds the id of the session for which the post-login step is
	// done. Only the redirect to the consent page carries it.
	paramPostLogin = "ba_pl"
	// paramNames lists the signed parameters, since pages may add their own.
	paramNames = "ba_param"
)

// signQuery returns the query for a page.
func (p *Plugin) signQuery(q netx.Query, postLoginSession string) string {
	now := time.Now()
	q.Set(paramExpiry, strconv.FormatInt(now.Unix()+int64(p.config.Lifetimes.SignedQuery/time.Second), 10))
	q.Set(paramIssuedAt, strconv.FormatInt(now.UnixMilli(), 10))
	q.Del(paramSignature)
	q.Del(paramPostLogin)
	if postLoginSession != "" {
		q.Set(paramPostLogin, postLoginSession)
	}
	q.Del(paramNames)
	names := []string{paramNames}
	for _, param := range q {
		names = append(names, param.Name)
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		q.Add(paramNames, name)
	}
	signature := base64.StdEncoding.EncodeToString(p.Auth().Keys().Sign(canonicalQuery(q)))
	q.Add(paramSignature, signature)
	return q.String()
}

// canonicalQuery is independent of the order of parameters, which routers of
// applications like to change.
func canonicalQuery(q netx.Query) []byte {
	sorted := slices.Clone(q)
	slices.SortStableFunc(sorted, func(a, b netx.Param) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Value, b.Value)
	})
	return []byte(sorted.String())
}

// VerifyQuery reports whether oauthQuery is an authorization request that this
// server has sent to a page and that has not expired. A consent page rendered on
// the server checks it before it shows anything. It says nothing about the user.
func (p *Plugin) VerifyQuery(oauthQuery string) bool {
	return verifyQuery(p.Auth().Keys(), netx.ParseQuery(oauthQuery))
}

func verifyQuery(keys *secret.Keyring, q netx.Query) bool {
	signatures := values(q, paramSignature)
	if len(signatures) != 1 || signatures[0] == "" {
		return false
	}
	expiry, _ := q.Get(paramExpiry)
	q = slices.Clone(q)
	q.Del(paramSignature)
	want := base64.RawURLEncoding.EncodeToString(keys.Sign(canonicalQuery(q)))
	// A plus sign turns into a space if something decodes the query once too
	// often. Both alphabets of base64 are accepted.
	got := strings.NewReplacer(" ", "-", "+", "-", "/", "_").Replace(strings.TrimRight(signatures[0], "="))
	if !secret.Equal(got, want) {
		return false
	}
	seconds := js.ParseNumber(expiry)
	return seconds >= float64(time.Now().UnixMilli())/1000
}

func values(q netx.Query, name string) []string {
	var out []string
	for _, p := range q {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}
	return out
}

// flow is the authorization request that a page has sent back.
type flow struct {
	query     netx.Query // without the parameters added for the page
	issuedAt  time.Time  // when the query was signed, zero if unknown
	postLogin string     // see paramPostLogin
}

type flowKey struct{}

func flowOf(r *betterauth.Request) *flow {
	f, _ := r.Value(flowKey{}).(*flow)
	return f
}

// AuthorizationQuery returns the parameters of the authorization request that a
// request belongs to, such as the sign-in on the login page. Hooks use it to
// find out which client the user is on the way to. It reports false if there is
// none.
func AuthorizationQuery(r *betterauth.Request) (netx.Query, bool) {
	f := flowOf(r)
	if f == nil {
		return nil, false
	}
	q := slices.Clone(f.query)
	q.Del(paramNames) // which stays in the stored request, as in Better Auth
	return q, true
}

func parseFlow(q netx.Query) *flow {
	f := &flow{query: slices.Clone(q)}
	issuedAt, _ := q.Get(paramIssuedAt)
	f.issuedAt = millis(js.ParseNumber(issuedAt))
	f.postLogin, _ = q.Get(paramPostLogin)
	for _, name := range []string{paramSignature, paramExpiry, paramIssuedAt, paramPostLogin, paramNames} {
		f.query.Del(name)
	}
	return f
}

// millis converts a time in milliseconds, or returns the zero time.
func millis(n float64) time.Time {
	if math.IsNaN(n) || n <= 0 || n > 8.64e15 {
		return time.Time{}
	}
	return time.UnixMilli(int64(n)).UTC()
}

// signedInSince reports whether the session was created after the query was
// signed.
func (f *flow) signedInSince(s *betterauth.Session) bool {
	return !f.issuedAt.IsZero() && !s.CreatedAt.Before(f.issuedAt)
}

// withoutPrompt returns q without one of the values of prompt.
func withoutPrompt(q netx.Query, prompt string) netx.Query {
	q = slices.Clone(q)
	value, _ := q.Get("prompt")
	list := strings.Split(value, " ")
	i := slices.IndexFunc(list, func(s string) bool { return js.TrimSpace(s) == prompt }) // as in Prompt.Has
	if i < 0 {
		return q
	}
	if list = slices.Delete(list, i, i+1); len(list) == 0 {
		q.Del("prompt")
	} else {
		q.Set("prompt", strings.Join(list, " "))
	}
	return q
}

func withoutMaxAge(q netx.Query) netx.Query {
	q = slices.Clone(q)
	q.Del("max_age")
	return q
}

// input converts a query to decoded parameters: repeated ones are lists.
func input(q netx.Query) map[string]any {
	out := make(map[string]any, len(q))
	for _, p := range q {
		switch v := out[p.Name].(type) {
		case nil:
			out[p.Name] = p.Value
		case string:
			out[p.Name] = []any{v, p.Value}
		case []any:
			out[p.Name] = append(v, p.Value)
		}
	}
	return out
}
