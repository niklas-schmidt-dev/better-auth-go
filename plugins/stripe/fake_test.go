package stripe_test

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

type object = map[string]any

// request is what the plugin has asked of Stripe.
type request struct {
	Method, Path string
	Form         url.Values
	Header       http.Header
}

func (r request) is(method, path string) bool { return r.Method == method && r.Path == "/v1/"+path }

// refuse is an answer of the fake with an error.
type refuse struct {
	status        int
	code, message string
}

// fakeStripe is the part of Stripe the plugin uses. It answers as an
// http.RoundTripper, so it also serves requests while the server starts.
type fakeStripe struct {
	mu            sync.Mutex
	counter       int
	order         []string // ids of customers and subscriptions
	customers     map[string]object
	subscriptions map[string]object
	sessions      map[string]object
	schedules     map[string]object
	requests      []request
	// intercept may answer in place of the fake with an object or a refuse. It
	// must not call methods that lock.
	intercept func(r request) any
}

func newFake() *fakeStripe {
	return &fakeStripe{customers: map[string]object{}, subscriptions: map[string]object{}, sessions: map[string]object{}, schedules: map[string]object{}}
}

func (s *fakeStripe) RoundTrip(req *http.Request) (*http.Response, error) {
	form := req.URL.Query()
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if form, err = url.ParseQuery(string(body)); err != nil {
			return nil, err
		}
	}
	r := request{req.Method, req.URL.Path, form, req.Header}

	s.mu.Lock()
	s.requests = append(s.requests, r)
	intercept := s.intercept
	s.mu.Unlock()
	var answer any
	if intercept != nil {
		answer = intercept(r)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if answer == nil {
		answer = s.answer(r)
	}
	status, header := http.StatusOK, http.Header{"Content-Type": {"application/json"}}
	if no, ok := answer.(refuse); ok {
		status = no.status
		answer = object{"error": object{"type": "invalid_request_error", "code": no.code, "message": no.message}}
	}
	text, err := json.Marshal(answer)
	return &http.Response{StatusCode: status, Status: strconv.Itoa(status), Header: header, Body: io.NopCloser(bytes.NewReader(text)), Request: req}, err
}

func (s *fakeStripe) id(prefix string) string {
	s.counter++
	return prefix + "_" + strconv.Itoa(s.counter)
}

func missing(kind, id string) refuse {
	return refuse{http.StatusNotFound, "resource_missing", fmt.Sprintf("No such %s: '%s'", kind, id)}
}

// metadataOf returns the members of a form like name[key]=value.
func metadataOf(form url.Values, name string) object {
	out := object{}
	for key, values := range form {
		if rest, ok := strings.CutPrefix(key, name+"["); ok {
			out[strings.TrimSuffix(rest, "]")] = values[0]
		}
	}
	return out
}

var (
	searchEmail    = regexp.MustCompile(`email:"((?:[^"\\]|\\.)*)"`)
	searchMetadata = regexp.MustCompile(`(-?)metadata\["([^"]+)"\]:"([^"]*)"`)
)

func (s *fakeStripe) search(query string) []object {
	out := []object{}
	email := searchEmail.FindStringSubmatch(query)
	for _, c := range s.sorted(s.customers) {
		fits := email == nil || c["email"] == strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(email[1])
		for _, m := range searchMetadata.FindAllStringSubmatch(query, -1) {
			have, _ := c["metadata"].(object)[m[2]].(string)
			fits = fits && (have == m[3]) == (m[1] == "")
		}
		if fits {
			out = append(out, c)
		}
	}
	return out
}

func (s *fakeStripe) sorted(from map[string]object) []object {
	out := []object{}
	for _, id := range s.order {
		if o := from[id]; o != nil {
			out = append(out, o)
		}
	}
	return out
}

func page(list []object, form url.Values) object {
	if after := form.Get("starting_after"); after != "" {
		list = list[slices.IndexFunc(list, func(o object) bool { return o["id"] == after })+1:]
	}
	limit, err := strconv.Atoi(form.Get("limit"))
	if err != nil {
		limit = 10
	}
	more := len(list) > limit
	if more {
		list = list[:limit]
	}
	return object{"object": "list", "data": list, "has_more": more}
}

func (s *fakeStripe) answer(r request) any {
	parts := strings.Split(strings.TrimPrefix(r.Path, "/v1/"), "/")
	resource, id, action := parts[0], "", ""
	if len(parts) > 1 {
		id = parts[1]
	}
	if len(parts) > 2 {
		action = parts[2]
	}
	post := r.Method == http.MethodPost
	switch {
	case resource == "customers" && id == "search":
		return page(s.search(r.Form.Get("query")), r.Form)
	case resource == "customers" && id == "" && post:
		c := object{"id": s.id("cus"), "object": "customer", "email": nil, "name": nil, "metadata": metadataOf(r.Form, "metadata")}
		for _, name := range []string{"email", "name"} {
			if r.Form.Has(name) {
				c[name] = r.Form.Get(name)
			}
		}
		s.addCustomer(c)
		return c
	case resource == "customers" && id == "":
		return page(slices.DeleteFunc(s.sorted(s.customers), func(c object) bool { return r.Form.Has("email") && c["email"] != r.Form.Get("email") }), r.Form)
	case resource == "customers":
		c := s.customers[id]
		if c == nil {
			return missing("customer", id)
		}
		for _, name := range []string{"email", "name"} {
			if post && r.Form.Has(name) {
				c[name] = r.Form.Get(name)
			}
		}
		return c
	case resource == "prices" && id == "":
		key := r.Form.Get("lookup_keys[0]")
		return object{"data": []object{price("price_"+key, key)}}
	case resource == "prices":
		return price(id, "")
	case resource == "checkout" && post:
		session := object{"id": s.id("cs"), "object": "checkout.session", "mode": "subscription", "status": "open", "payment_status": "unpaid",
			"url": "https://checkout.stripe.com/c/pay", "subscription": nil, "customer": r.Form.Get("customer"),
			"client_reference_id": r.Form.Get("client_reference_id"), "metadata": metadataOf(r.Form, "metadata")}
		s.sessions[session["id"].(string)] = session
		return session
	case resource == "checkout":
		if session := s.sessions[action]; session != nil {
			return session
		}
		return missing("checkout.session", action)
	case resource == "billing_portal":
		return object{"id": s.id("bps"), "url": "https://billing.stripe.com/p/session"}
	case resource == "subscriptions" && id == "":
		return page(slices.DeleteFunc(s.sorted(s.subscriptions), func(sub object) bool {
			return sub["customer"] != r.Form.Get("customer") || r.Form.Get("status") != "all" && sub["status"] == "canceled"
		}), r.Form)
	case resource == "subscriptions":
		sub := s.subscriptions[id]
		if sub == nil {
			return missing("subscription", id)
		}
		if post {
			s.changeSubscription(sub, r.Form)
		}
		return sub
	case resource == "subscription_schedules" && id == "" && post:
		sub := s.subscriptions[r.Form.Get("from_subscription")]
		var items []object
		for _, item := range sub["items"].(object)["data"].([]object) {
			phase := object{"price": item["price"].(object)["id"]}
			if q, ok := item["quantity"]; ok {
				phase["quantity"] = q
			}
			items = append(items, phase)
		}
		schedule := object{"id": s.id("sub_sched"), "status": "active", "subscription": sub["id"], "customer": sub["customer"], "metadata": object{},
			"phases": []object{{"start_date": 1_700_000_000, "end_date": 1_702_000_000, "items": items}}}
		s.addSchedule(schedule)
		return schedule
	case resource == "subscription_schedules" && id == "":
		return page(s.sorted(s.schedules), r.Form)
	case resource == "subscription_schedules":
		schedule := s.schedules[id]
		if schedule == nil {
			return missing("subscription_schedule", id)
		}
		if action == "release" {
			schedule["status"] = "released"
			s.subscriptions[schedule["subscription"].(string)]["schedule"] = nil
		} else if post {
			schedule["metadata"] = metadataOf(r.Form, "metadata")
		}
		return schedule
	}
	return refuse{http.StatusNotFound, "", "Unrecognized request URL " + r.Path}
}

func (s *fakeStripe) addCustomer(c object) {
	id := c["id"].(string)
	s.customers[id] = c
	s.order = append(s.order, id)
}

func (s *fakeStripe) addSchedule(schedule object) {
	id := schedule["id"].(string)
	s.schedules[id] = schedule
	s.order = append(s.order, id)
	if sub := s.subscriptions[schedule["subscription"].(string)]; sub != nil {
		sub["schedule"] = id
	}
}

func (s *fakeStripe) changeSubscription(sub object, form url.Values) {
	if form.Has("cancel_at_period_end") {
		sub["cancel_at_period_end"] = form.Get("cancel_at_period_end") == "true"
	}
	if form.Has("cancel_at") {
		sub["cancel_at"] = nil
	}
	items := sub["items"].(object)["data"].([]object)
	for i := 0; ; i++ {
		field := func(name string) string { return fmt.Sprintf("items[%d][%s]", i, name) }
		if !form.Has(field("id")) && !form.Has(field("price")) {
			break
		}
		at := slices.IndexFunc(items, func(item object) bool { return item["id"] == form.Get(field("id")) })
		if at < 0 {
			items = append(items, object{"id": s.id("si"), "price": price(form.Get(field("price")), "")})
			at = len(items) - 1
		}
		if form.Has(field("deleted")) {
			items = slices.Delete(items, at, at+1)
			continue
		}
		if form.Has(field("price")) {
			items[at]["price"] = price(form.Get(field("price")), "")
		}
		if n, err := strconv.Atoi(form.Get(field("quantity"))); err == nil {
			items[at]["quantity"] = n
		}
	}
	sub["items"].(object)["data"] = items
}

func price(id, lookupKey string) object {
	usage, interval := "licensed", "month"
	if strings.Contains(id, "metered") {
		usage = "metered"
	}
	if strings.Contains(id, "annual") {
		interval = "year"
	}
	p := object{"id": id, "object": "price", "lookup_key": nil, "recurring": object{"interval": interval, "usage_type": usage}}
	if lookupKey != "" {
		p["lookup_key"] = lookupKey
	}
	return p
}

// item is a price of a subscription. A negative quantity is none.
func item(id, priceID string, quantity int) object {
	start := time.Now().Truncate(time.Second)
	out := object{"id": id, "price": price(priceID, ""), "current_period_start": start.Unix(), "current_period_end": start.AddDate(0, 0, 30).Unix()}
	if quantity >= 0 {
		out["quantity"] = quantity
	}
	return out
}

// subscription returns an active one. It exists at Stripe once it is passed to
// add.
func subscription(id, customer string, items ...object) object {
	return object{
		"id": id, "object": "subscription", "customer": customer, "status": "active", "cancel_at_period_end": false, "cancel_at": nil,
		"canceled_at": nil, "ended_at": nil, "trial_start": nil, "trial_end": nil, "schedule": nil, "metadata": object{},
		"items": object{"object": "list", "data": items},
	}
}

// with returns a copy of an object with other members.
func with(o object, change object) object {
	out := object{}
	for name, v := range o {
		out[name] = v
	}
	for name, v := range change {
		out[name] = v
	}
	return out
}

func (s *fakeStripe) add(sub object) object {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := sub["id"].(string)
	if s.subscriptions[id] == nil {
		s.order = append(s.order, id)
	}
	s.subscriptions[id] = sub
	return sub
}

func (s *fakeStripe) customer(id, email string, metadata object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addCustomer(object{"id": id, "email": email, "name": nil, "metadata": metadata})
}

func (s *fakeStripe) schedule(id, subscriptionID, status string, metadata object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.addSchedule(object{"id": id, "status": status, "subscription": subscriptionID, "metadata": metadata, "phases": []object{}})
}

// answerWith sets intercept.
func (s *fakeStripe) answerWith(f func(r request) any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.intercept = f
}

func (s *fakeStripe) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = nil
}

// calls returns the requests to a resource since the last reset.
func (s *fakeStripe) calls(method, path string) []request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(s.requests), func(r request) bool { return !r.is(method, path) })
}

// call returns the only request to a resource.
func (s *fakeStripe) call(t testing.TB, method, path string) url.Values {
	t.Helper()
	calls := s.calls(method, path)
	if len(calls) != 1 {
		t.Fatalf("%d requests %s %s, want 1", len(calls), method, path)
	}
	return calls[0].Form
}

// silent fails the test if the plugin has sent a request that changes something.
func (s *fakeStripe) silent(t testing.TB) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requests {
		if r.Method == http.MethodPost {
			t.Errorf("unexpected request %s %s %v", r.Method, r.Path, r.Form)
		}
	}
}

// wantForm compares some fields of a request. An empty want means that the field
// must not be sent.
func wantForm(t testing.TB, got url.Values, want map[string]string) {
	t.Helper()
	for name, v := range want {
		if v == "" && got.Has(name) || got.Get(name) != v {
			t.Errorf("%s is %q, want %q", name, got.Get(name), v)
		}
	}
}

// rows returns the items of a list in a form as "id price quantity deleted".
func rows(form url.Values, name string) []string {
	var out []string
	for i := 0; ; i++ {
		var fields []string
		for _, f := range []string{"id", "price", "quantity", "deleted"} {
			if key := fmt.Sprintf("%s[%d][%s]", name, i, f); form.Has(key) {
				fields = append(fields, f+"="+form.Get(key))
			}
		}
		if fields == nil {
			return out
		}
		out = append(out, strings.Join(fields, " "))
	}
}

func client(s *fakeStripe) *stripeapi.Client {
	return &stripeapi.Client{Key: "sk_test", MaxRetries: -1, HTTPClient: &http.Client{Transport: s}}
}
