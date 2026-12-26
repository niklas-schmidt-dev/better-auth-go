package stripeapi_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// transport answers requests in the same goroutine, which works in a synctest
// bubble.
type transport func(req *http.Request, form url.Values) (status int, header http.Header, body string)

func (f transport) RoundTrip(req *http.Request) (*http.Response, error) {
	var form url.Values
	if req.Body != nil {
		body, _ := io.ReadAll(req.Body)
		form, _ = url.ParseQuery(string(body))
	}
	status, header, body := f(req, form)
	if status == 0 {
		return nil, errors.New("connection reset")
	}
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: status, Status: http.StatusText(status), Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func newClient(f transport) *stripeapi.Client {
	return &stripeapi.Client{Key: "sk_test", HTTPClient: &http.Client{Transport: f}}
}

func TestRequest(t *testing.T) {
	t.Parallel()
	var got *http.Request
	var form url.Values
	c := newClient(func(req *http.Request, f url.Values) (int, http.Header, string) {
		got, form = req, f
		return 200, nil, `{"id":"cus_1","email":null,"name":"Ada","metadata":{"a":"b"},"balance":5}`
	})
	customer, err := c.Post[stripeapi.Customer](t.Context(), stripeapi.Path("customers"), stripeapi.Params{"name": "Ada"})
	if err != nil {
		t.Fatal(err)
	}
	if customer.ID != "cus_1" || customer.Email != "" || customer.Metadata["a"] != "b" || !strings.Contains(string(customer.Raw), `"balance":5`) {
		t.Errorf("the customer is %+v", customer)
	}
	if got.Method != "POST" || got.URL.String() != "https://api.stripe.com/v1/customers" || form.Encode() != "name=Ada" {
		t.Errorf("the request is %s %s %s", got.Method, got.URL, form.Encode())
	}
	key := got.Header.Get("Idempotency-Key")
	for name, want := range map[string]string{
		"Authorization": "Bearer sk_test", "Stripe-Version": stripeapi.APIVersion, "Content-Type": "application/x-www-form-urlencoded", "Stripe-Account": "",
	} {
		if v := got.Header.Get(name); v != want {
			t.Errorf("%s is %q, want %q", name, v, want)
		}
	}

	c.Account, c.Version, c.URL = "acct_1", "2025-03-31.basil", "http://stripe.test/"
	if _, err := c.Get[stripeapi.Customer](t.Context(), stripeapi.Path("customers", "a/b?c"), stripeapi.Params{"expand": []string{"sources", "tax"}}); err != nil {
		t.Fatal(err)
	}
	if got.URL.String() != "http://stripe.test/v1/customers/a%2Fb%3Fc?expand%5B0%5D=sources&expand%5B1%5D=tax" || got.Header.Get("Idempotency-Key") != "" ||
		got.Header.Get("Stripe-Account") != "acct_1" || got.Header.Get("Stripe-Version") != "2025-03-31.basil" || got.Body != nil {
		t.Errorf("the request is %s %v", got.URL, got.Header)
	}
	if _, err := c.Delete[stripeapi.Customer](t.Context(), stripeapi.Path("customers", "cus_1"), nil, stripeapi.Options{Account: "acct_2", Version: "2026"}); err != nil {
		t.Fatal(err)
	}
	if got.Method != "DELETE" || got.Header.Get("Stripe-Account") != "acct_2" || got.Header.Get("Stripe-Version") != "2026" {
		t.Errorf("the request is %s %v", got.Method, got.Header)
	}
	if _, err := c.Post[stripeapi.Customer](t.Context(), stripeapi.Path("customers"), nil, stripeapi.Options{IdempotencyKey: "mine"}); err != nil {
		t.Fatal(err)
	}
	if mine := got.Header.Get("Idempotency-Key"); mine != "mine" || key == "" {
		t.Errorf("the idempotency keys are %q and %q", key, mine)
	}
}

// An id from a client must not reach another resource, or a list of all.
func TestPaths(t *testing.T) {
	t.Parallel()
	c := newClient(func(req *http.Request, _ url.Values) (int, http.Header, string) {
		t.Errorf("a request to %s was sent", req.URL)
		return 200, nil, "{}"
	})
	for _, path := range []string{
		stripeapi.Path("customers", ""), stripeapi.Path("customers", ".."), stripeapi.Path("customers", "."), "", "v1/customers", "//evil.example/v1", "/v1/%2e%2E/x",
		"/v1/customers?x=1", "/v1/customers#x", "/v1/%zz",
	} {
		if _, err := c.Get[stripeapi.Customer](t.Context(), path, nil); err == nil {
			t.Errorf("the path %q is accepted", path)
		}
	}
}

func TestParams(t *testing.T) {
	t.Parallel()
	type name string
	n := 5
	var none *int
	for _, test := range []struct {
		params stripeapi.Params
		want   string // decoded, or "" for an error
	}{
		{stripeapi.Params{"b": 1, "a": "x y&z"}, "a=x y&z&b=1"},
		{stripeapi.Params{"on": true, "off": false, "u": uint8(3), "f": 2.5, "whole": 5.0, "named": name("n"), "p": &n}, "f=2.5&named=n&off=false&on=true&p=5&u=3&whole=5"},
		{stripeapi.Params{"clear": "", "null": nil, "missing": none, "list": []any{nil, "x"}}, "clear=&list[0]=&list[1]=x&null="},
		{stripeapi.Params{"at": time.Unix(1_700_000_000, 999).UTC()}, "at=1700000000"},
		{stripeapi.Params{"items": []stripeapi.Params{{"price": "a", "n": 1}, {"price": "b"}}}, "items[0][n]=1&items[0][price]=a&items[1][price]=b"},
		{stripeapi.Params{"a": map[string]string{"b": "c"}, "d": map[string]any{"e": map[string]any{"f": []int{1, 2}}}}, "a[b]=c&d[e][f][0]=1&d[e][f][1]=2"},
		{stripeapi.Params{"empty": stripeapi.Params{}, "none": []string{}}, "-"},
		{stripeapi.Params{"big": 1e21, "small": math.Copysign(0, -1)}, "big=1e+21&small=0"},
		{stripeapi.Params{"x": struct{}{}}, ""},
		{stripeapi.Params{"x": map[int]string{1: "a"}}, ""},
		{stripeapi.Params{"x": func() {}}, ""},
	} {
		got, err := test.params.Encode()
		if (err != nil) != (test.want == "") {
			t.Errorf("%v: %v", test.params, err)
			continue
		}
		if err != nil {
			continue
		}
		if got, err = url.QueryUnescape(got); err != nil || got != strings.TrimPrefix(test.want, "-") {
			t.Errorf("%v is encoded as %s, want %s", test.params, got, test.want)
		}
	}
	// The items of a list stay in order.
	list := make([]int, 12)
	got, err := stripeapi.Params{"l": list}.Encode()
	if err != nil || !strings.HasSuffix(got, "l%5B9%5D=0&l%5B10%5D=0&l%5B11%5D=0") {
		t.Errorf("the list is encoded as %s, %v", got, err)
	}
	// Metadata may come from a client.
	var deep any = "x"
	for range 10_000 {
		deep = map[string]any{"a": deep}
	}
	if _, err := (stripeapi.Params{"metadata": deep}).Encode(); err == nil {
		t.Error("any depth is accepted")
	}
}

func TestMerge(t *testing.T) {
	t.Parallel()
	own := stripeapi.Params{"email": "a", "metadata": stripeapi.Params{"userId": "u"}, "list": []string{"x"}, "empty": ""}
	theirs := stripeapi.Params{"email": "b", "phone": "1", "metadata": map[string]string{"userId": "forged", "x": "y"}, "list": []string{"z"}, "empty": "full"}
	got, err := own.Merge(theirs).Encode()
	if err != nil || got != "email=a&empty=&list%5B0%5D=x&metadata%5BuserId%5D=u&metadata%5Bx%5D=y&phone=1" {
		t.Errorf("the result is %s, %v", got, err)
	}
	if text, _ := own.Encode(); text != "email=a&empty=&list%5B0%5D=x&metadata%5BuserId%5D=u" {
		t.Errorf("Merge has changed the params to %s", text)
	}
	if got := stripeapi.Params(nil).Merge(stripeapi.Params{"a": 1}); got["a"] != 1 {
		t.Errorf("nil merges to %v", got)
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		status  int
		body    string
		want    string
		missing bool
	}{
		"refused":  {402, `{"error":{"type":"card_error","code":"card_declined","decline_code":"expired_card","message":"Your card has expired.","param":"exp_year"}}`, "[req_1] Your card has expired.", false},
		"missing":  {404, `{"error":{"type":"invalid_request_error","code":"resource_missing","message":"No such customer: 'x'"}}`, "[req_1] No such customer: 'x'", true},
		"no JSON":  {502, `<html>`, "", false},
		"no error": {404, `{}`, "", false},
		"redirect": {301, ``, "", false},
		"cut off":  {200, `{"id":`, "", false},
		"lost":     {0, ``, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newClient(func(*http.Request, url.Values) (int, http.Header, string) {
				return test.status, http.Header{"Request-Id": {"req_1"}}, test.body
			})
			c.MaxRetries = -1
			_, err := c.Get[stripeapi.Customer](t.Context(), stripeapi.Path("customers", "x"), nil)
			refused, ok := errors.AsType[*stripeapi.Error](err)
			if ok != (test.want != "") || ok && (refused.Error() != test.want || refused.Status != test.status || refused.RequestID != "req_1") {
				t.Errorf("the error is %v", err)
			}
			if _, lost := errors.AsType[*stripeapi.ConnectionError](err); lost == ok {
				t.Errorf("the error is a lost connection: %t (%v)", lost, err)
			}
			if stripeapi.IsMissing(err) != test.missing {
				t.Errorf("the object is missing: %t", !test.missing)
			}
			if name == "refused" && (refused.Code != "card_declined" || refused.DeclineCode != "expired_card" || refused.Param != "exp_year" || refused.Type != "card_error") {
				t.Errorf("the error is %+v", refused)
			}
			if err != nil && strings.Contains(err.Error(), "sk_test") {
				t.Error("the error contains the key")
			}
		})
	}
}

func TestRetries(t *testing.T) {
	t.Parallel()
	refused := `{"error":{"message":"no"}}`
	for name, test := range map[string]struct {
		status, retries int
		advice          string
		want            int // requests
	}{
		"failure":          {500, 0, "", 3},
		"conflict":         {409, 0, "", 3},
		"lost connection":  {0, 0, "", 3},
		"refusal":          {400, 0, "", 1},
		"limit":            {500, 5, "", 6},
		"off":              {500, -1, "", 1},
		"Stripe says no":   {500, 0, "false", 1},
		"Stripe says yes":  {400, 0, "true", 3},
		"off, despite yes": {400, -1, "true", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				keys := map[string]int{}
				start := time.Now()
				c := newClient(func(req *http.Request, form url.Values) (int, http.Header, string) {
					keys[req.Header.Get("Idempotency-Key")+form.Encode()]++
					return test.status, http.Header{"Stripe-Should-Retry": {test.advice}}, refused
				})
				c.MaxRetries = test.retries
				if _, err := c.Post[stripeapi.Customer](t.Context(), stripeapi.Path("customers"), stripeapi.Params{"name": "Ada"}); err == nil {
					t.Error("there is no error")
				}
				if len(keys) != 1 {
					t.Errorf("the attempts differ: %v", keys)
				}
				for _, n := range keys {
					if n != test.want {
						t.Errorf("%d requests, want %d", n, test.want)
					}
				}
				if waited := time.Since(start); (waited > 0) != (test.want > 1) || waited > time.Duration(test.want)*2*time.Second {
					t.Errorf("it took %s", waited)
				}
			})
		})
	}
	t.Run("success", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			n := 0
			c := newClient(func(*http.Request, url.Values) (int, http.Header, string) {
				if n++; n == 1 {
					return 503, nil, ""
				}
				return 200, nil, `{"id":"cus_1"}`
			})
			if got, err := c.Get[stripeapi.Customer](t.Context(), stripeapi.Path("customers", "cus_1"), nil); err != nil || got.ID != "cus_1" {
				t.Errorf("got %+v, %v", got, err)
			}
		})
	})
	t.Run("canceled", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			n := 0
			c := newClient(func(*http.Request, url.Values) (int, http.Header, string) { n++; return 500, nil, refused })
			start := time.Now()
			_, err := c.Get[stripeapi.Customer](ctx, stripeapi.Path("customers", "cus_1"), nil)
			if err == nil || n != 1 || time.Since(start) != 100*time.Millisecond {
				t.Errorf("%d requests in %s: %v", n, time.Since(start), err)
			}
		})
	})
}

func TestList(t *testing.T) {
	t.Parallel()
	var asked []string
	c := newClient(func(req *http.Request, _ url.Values) (int, http.Header, string) {
		q := req.URL.Query()
		asked = append(asked, q.Get("email")+" "+q.Get("starting_after"))
		switch q.Get("starting_after") {
		case "":
			return 200, nil, `{"data":[{"id":"a"},{"id":"b"}],"has_more":true}`
		case "b":
			return 200, nil, `{"data":[{"id":"c"}],"has_more":true}`
		}
		return 404, nil, `{"error":{"message":"gone"}}`
	})
	c.MaxRetries = -1
	params := stripeapi.Params{"email": "x"}
	read := func(stop string) (ids string, err error) {
		asked = nil
		for customer, e := range c.List[stripeapi.Customer](t.Context(), stripeapi.Path("customers"), params) {
			if e != nil {
				return ids, e
			}
			if ids += customer.ID; customer.ID == stop {
				break
			}
		}
		return ids, nil
	}
	if ids, err := read("b"); ids != "ab" || err != nil || fmt.Sprint(asked) != "[x ]" {
		t.Errorf("got %s, %v with %v", ids, err, asked)
	}
	if ids, err := read(""); ids != "abc" || err == nil || fmt.Sprint(asked) != "[x  x b x c]" || len(params) != 1 {
		t.Errorf("got %s, %v with %v", ids, err, asked)
	}
}

func TestRealServer(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("name") != "Ada" {
			t.Errorf("the form is %v, %v", r.Form, err)
		}
		_ = json.MarshalWrite(w, map[string]string{"id": "cus_1"})
	}))
	defer srv.Close()
	c := &stripeapi.Client{Key: "sk_test", URL: srv.URL}
	if got, err := c.Post[stripeapi.Customer](t.Context(), stripeapi.Path("customers"), stripeapi.Params{"name": "Ada"}); err != nil || got.ID != "cus_1" {
		t.Errorf("got %+v, %v", got, err)
	}
}
