package stripeapi_test

import (
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

const secret = "whsec_test"

func TestParseEvent(t *testing.T) {
	t.Parallel()
	payload := []byte(`{"id":"evt_1","object":"event","type":"invoice.paid","created":1700000000,"data":{"object":{"id":"in_1"}}}`)
	v1 := func(at time.Time) string {
		_, s, _ := strings.Cut(stripeapi.SignPayload(payload, secret, at), ",")
		return s
	}
	other := strings.Repeat("0", 64)
	for name, test := range map[string]struct {
		header string
		secret string
		want   error // nil, or any if it is not one of the two
	}{
		"valid":              {"t=%,NOW", secret, nil},
		"another order":      {"NOW,t=%", secret, nil},
		"after a rotation":   {"t=%,v1=" + other + ",NOW", secret, nil},
		"with spaces":        {"t=%, NOW", secret, nil},
		"with other schemes": {"t=%,v0=" + other + ",NOW", secret, nil},
		"empty":              {"", secret, stripeapi.ErrSignature},
		"no time":            {"NOW", secret, stripeapi.ErrSignature},
		"no signature":       {"t=%", secret, stripeapi.ErrSignature},
		"only v0":            {"t=%,v0=NOW", secret, stripeapi.ErrSignature},
		"wrong":              {"t=%,v1=" + other, secret, stripeapi.ErrSignature},
		"short":              {"t=%,v1=00", secret, stripeapi.ErrSignature},
		"no hex":             {"t=%,v1=zz", secret, stripeapi.ErrSignature},
		"another time":       {"t=1,NOW", secret, stripeapi.ErrSignature},
		"odd time":           {"t=x,NOW", secret, stripeapi.ErrSignature},
		"another secret":     {"t=%,NOW", "whsec_other", stripeapi.ErrSignature},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				now := time.Now()
				stamp, _, _ := strings.Cut(stripeapi.SignPayload(payload, secret, now), ",")
				header := strings.ReplaceAll(strings.ReplaceAll(test.header, "NOW", v1(now)), "t=%", stamp)
				e, err := stripeapi.ParseEvent(payload, header, test.secret)
				if !errors.Is(err, test.want) {
					t.Fatalf("got %v, want %v", err, test.want)
				}
				if err == nil && (e.ID != "evt_1" || e.Type != "invoice.paid" || e.Created != 1_700_000_000 || string(e.Data.Object) != `{"id":"in_1"}` || string(e.Raw) != string(payload)) {
					t.Errorf("the event is %+v", e)
				}
				if err != nil && strings.Contains(err.Error(), test.secret) {
					t.Error("the error contains the secret")
				}
			})
		})
	}
}

func TestSignatureExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		payload := []byte(`{"type":"x"}`)
		header := stripeapi.SignPayload(payload, secret, time.Now())
		for _, step := range []struct {
			wait time.Duration
			want error
		}{{0, nil}, {300 * time.Second, nil}, {time.Second, stripeapi.ErrSignatureExpired}} {
			time.Sleep(step.wait)
			if _, err := stripeapi.ParseEvent(payload, header, secret); !errors.Is(err, step.want) {
				t.Errorf("after another %s: %v, want %v", step.wait, err, step.want)
			}
		}
	})
}

func TestParseEventRefuses(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ payload, secret string }{
		"no secret":    {`{"type":"x"}`, ""},
		"blank secret": {`{"type":"x"}`, " \n"},
		"no JSON":      {`x`, secret},
		"null":         {`null`, secret},
		"no type":      {`{}`, secret},
		"a list":       {`[]`, secret},
	} {
		header := stripeapi.SignPayload([]byte(test.payload), test.secret, time.Now())
		if e, err := stripeapi.ParseEvent([]byte(test.payload), header, test.secret); err == nil {
			t.Errorf("%s: got %+v", name, e)
		}
	}
}

func TestEventSubscription(t *testing.T) {
	t.Parallel()
	e := &stripeapi.Event{}
	e.Data.Object = []byte(`{"id":"sub","customer":{"id":"cus","object":"customer"},"status":"active","cancel_at":1700000000,"schedule":null,
		"items":{"data":[{"id":"si_1","quantity":2,"price":{"id":"new"}},{"id":"si_2","price":{"id":"more"}}]},"metadata":{"a":"1","b":"2"}}`)
	now, before, err := e.Subscription()
	if err != nil || before != nil || now.Customer != "cus" || now.Schedule != "" || len(now.Items.Data) != 2 || now.Items.Data[1].Quantity != nil {
		t.Fatalf("got %+v, %+v, %v", now, before, err)
	}
	e.Data.PreviousAttributes = []byte(`{"status":"trialing","cancel_at":null,"items":{"data":[{"id":"si_1","quantity":1,"price":{"id":"old"}}]},"metadata":{"a":"0"}}`)
	now, before, err = e.Subscription()
	if err != nil {
		t.Fatal(err)
	}
	if before.ID != "sub" || before.Status != "trialing" || before.CancelAt != 0 || len(before.Items.Data) != 1 || before.Items.Data[0].Price.ID != "old" ||
		*before.Items.Data[0].Quantity != 1 || before.Metadata["a"] != "0" || before.Metadata["b"] != "2" {
		t.Errorf("before it was %+v", before)
	}
	if now.Status != "active" || now.CancelAt != 1_700_000_000 || len(now.Items.Data) != 2 || now.Items.Data[0].Price.ID != "new" || *now.Items.Data[0].Quantity != 2 || now.Metadata["a"] != "1" {
		t.Errorf("now it is %+v", now)
	}
}

func TestObjectsKeepWhatStripeSent(t *testing.T) {
	t.Parallel()
	const text = `{"id":"sub_1","object":"subscription","status":"active","cancel_at":null,"items":{"object":"list","data":[]},"livemode":false}`
	sub := &stripeapi.Subscription{}
	if err := json.Unmarshal([]byte("\n"+strings.ReplaceAll(text, ",", ",\n  ")), sub); err != nil {
		t.Fatal(err)
	}
	if got, err := json.Marshal(sub); err != nil || string(got) != text {
		t.Errorf("it is written as %s, %v", got, err)
	}
	if got, err := json.Marshal(stripeapi.CheckoutSession{ID: "cs_1"}); err != nil || !strings.Contains(string(got), `"id":"cs_1"`) {
		t.Errorf("an object without text is written as %s, %v", got, err)
	}
	if err := json.Unmarshal([]byte(`{"id":"sub_2"}`), sub); err != nil || sub.Status != "" || sub.ID != "sub_2" {
		t.Errorf("a second object leaves %+v, %v", sub, err)
	}
}
