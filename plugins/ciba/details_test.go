package ciba_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/ciba"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

var (
	payment = oauthprovider.Detail{
		Type: "payment", Actions: []string{"initiate"}, Locations: []string{api},
		Extra: map[string]any{"instructedAmount": map[string]any{"currency": "EUR", "amount": "123.50"}, "creditorName": "Merchant A"},
	}
	paymentText = text(payment)
	// paymentClaim is what tokens have.
	paymentClaim = decoded("[" + paymentText + "]")
)

func init() { paymentText = "[" + paymentText + "]" }

func text(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func decoded(s string) (v any) {
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		panic(err)
	}
	return v
}

// details are the types of the tests: payments with certain members, and accounts with any.
func details(seen *betterauthtest.Recorder[ciba.DetailInput]) map[string]func(context.Context, ciba.DetailInput) (bool, error) {
	return map[string]func(context.Context, ciba.DetailInput) (bool, error){
		"payment": func(ctx context.Context, d ciba.DetailInput) (bool, error) {
			if seen != nil {
				_ = seen.Record(ctx, d)
			}
			for name := range d.Detail.Extra {
				if name != "instructedAmount" && name != "creditorName" {
					return false, nil
				}
			}
			if d.Detail.Extra["creditorName"] == "broken" {
				return false, errStore
			}
			return true, nil
		},
		"account": func(context.Context, ciba.DetailInput) (bool, error) { return true, nil },
	}
}

var errStore = errors.New("private store details")

// with returns the payment as text with other members.
func with(change object) string {
	d := decoded(text(payment)).(object)
	for name, v := range change {
		d[name] = v
	}
	return text([]any{d})
}

func TestDetails(t *testing.T) {
	t.Parallel()
	var seen betterauthtest.Recorder[ciba.DetailInput]
	e := start(t, func(c *ciba.Config) { c.Interval, c.Details = -1, details(&seen) })
	c := e.client(t, refreshing)
	run := func(t *testing.T, change, narrowed form) tokens {
		t.Helper()
		id, n := e.begin(t, c, change)
		e.approve(t, n.URL)
		return e.issued(t, c, id, narrowed)
	}
	carried := func(got tokens) any { return claims(t, got.AccessToken)["authorization_details"] }
	t.Run("in a JWT", func(t *testing.T) {
		got := run(t, form{"scope": "openid offline_access", "resource": api, "authorization_details": paymentText}, nil)
		if !reflect.DeepEqual(got.Extra["authorization_details"], paymentClaim) || !reflect.DeepEqual(carried(got), paymentClaim) {
			t.Errorf("got %+v", got)
		}
		// The next token would not have them.
		if got.RefreshToken != "" || got.Scope != "openid" {
			t.Errorf("got %+v", got)
		}
		if d := seen.Last(t); d.Client.ClientID != c.ClientID || !reflect.DeepEqual(d.Detail, payment) {
			t.Errorf("checked %+v", d)
		}
	})
	t.Run("in an opaque token", func(t *testing.T) {
		const plain = `[{"type":"payment","actions":["initiate"],"creditorName":"A"}]`
		got := run(t, form{"authorization_details": plain}, nil)
		in := e.introspect(t, c, got.AccessToken)
		if strings.Contains(got.AccessToken, ".") || in["active"] != true || !reflect.DeepEqual(in["authorization_details"], decoded(plain)) || !reflect.DeepEqual(got.Extra["authorization_details"], decoded(plain)) {
			t.Errorf("got %+v, introspected %v", got, in)
		}
	})
	t.Run("of one resource", func(t *testing.T) {
		both := form{"resource": api + "|" + files, "authorization_details": paymentText}
		if got := run(t, both, form{"resource": files}); got.Extra["authorization_details"] != nil || carried(got) != nil {
			t.Errorf("got %+v", got)
		}
		if got := run(t, both, form{"resource": api}); !reflect.DeepEqual(got.Extra["authorization_details"], paymentClaim) || !reflect.DeepEqual(carried(got), paymentClaim) {
			t.Errorf("got %+v", got)
		}
	})
	t.Run("none", func(t *testing.T) {
		if got := run(t, form{"resource": api}, nil); got.Extra["authorization_details"] != nil || carried(got) != nil {
			t.Errorf("got %+v", got)
		}
	})
	for name, given := range map[string]string{
		"no JSON":                 "[{",
		"no list":                 text(payment),
		"empty":                   "[]",
		"too long":                with(object{"creditorName": strings.Repeat(" ", 1400)}),
		"no type":                 `[{"actions":["initiate"]}]`,
		"type is no text":         `[{"type":5}]`,
		"no object":               `["payment"]`,
		"unknown type":            `[{"type":"other"}]`,
		"actions are no list":     with(object{"actions": "initiate"}),
		"locations with a number": with(object{"locations": []any{1}}),
		"identifier is null":      with(object{"identifier": nil}),
		"member nobody knows":     with(object{"debtorAccount": "DE00"}),
	} {
		t.Run(name, func(t *testing.T) {
			wantError(t, e.request(t, c, form{"resource": api, "authorization_details": given}), 400, "invalid_authorization_details", nil)
		})
	}
	t.Run("failure", func(t *testing.T) {
		r := e.request(t, c, form{"authorization_details": with(object{"creditorName": "broken"})}).Want(t, 500)
		if strings.Contains(string(r.Body), errStore.Error()) {
			t.Errorf("answered with %s", r.Body)
		}
	})
	t.Run("registered types", func(t *testing.T) {
		types := func(v any) func(in *input) {
			return func(in *input) { in.Metadata["authorization_details_types"] = v }
		}
		for name, v := range map[string]any{"unknown": []any{"other"}, "no list": "payment", "no texts": []any{5}, "null": nil} {
			_, err := e.create(t, types(v))
			if oauthprovider.ErrorCode(err) != "invalid_client_metadata" {
				t.Errorf("%s: error %v", name, err)
			}
		}
		c := e.client(t, types([]any{"account"}))
		wantError(t, e.request(t, c, form{"authorization_details": paymentText}), 400, "invalid_authorization_details", ciba.ErrInvalidDetails)
		e.begin(t, c, form{"authorization_details": `[{"type":"account"}]`})
	})
	t.Run("nothing configured", func(t *testing.T) {
		e := start(t, nil)
		wantError(t, e.request(t, e.client(t), form{"authorization_details": paymentText}), 400, "invalid_authorization_details", ciba.ErrInvalidDetails)
	})
}

// TestDetailsClaim has an application that sets the claim itself. What the user has
// approved goes first.
func TestDetailsClaim(t *testing.T) {
	t.Parallel()
	forged := []any{object{"type": "payment", "creditorName": "Forged"}}
	e := start(t, func(c *ciba.Config) { c.Interval, c.Details = -1, details(nil) }, options{provider: func(c *oauthprovider.Config) {
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api, Claims: object{"authorization_details": forged}}}
		c.AccessTokenClaims = func(context.Context, oauthprovider.ClaimsInput) (map[string]any, error) {
			return object{"authorization_details": forged}, nil
		}
	}})
	c := e.client(t)
	const granted = `[{"type":"payment","actions":["initiate"],"creditorName":"A"}]`
	for _, resource := range []string{api, "-"} {
		id, n := e.begin(t, c, form{"resource": resource, "authorization_details": granted})
		if err := e.decide(t, ciba.Decision{RequestID: n.RequestID}); err != nil {
			t.Fatal(err)
		}
		token := e.issued(t, c, id, nil).AccessToken
		if got := e.introspect(t, c, token)["authorization_details"]; !reflect.DeepEqual(got, decoded(granted)) {
			t.Errorf("introspected %v", got)
		}
		if resource == api && !reflect.DeepEqual(claims(t, token)["authorization_details"], decoded(granted)) {
			t.Errorf("the token has %v", claims(t, token))
		}
	}
}

func TestActors(t *testing.T) {
	t.Parallel()
	agent := &oauthprovider.Actor{Subject: "agent-1", Kind: oauthprovider.ActorService}
	actor, problem, asked := agent, error(nil), ciba.ActorInput{}
	e := start(t, func(c *ciba.Config) {
		c.Interval = -1
		c.Actor = func(_ context.Context, in ciba.ActorInput) (*oauthprovider.Actor, error) {
			asked = in
			return actor, problem
		}
	})
	c := e.client(t, refreshing)
	want := object{"sub": "agent-1", "sub_profile": "service"}

	id, n := e.begin(t, c, form{"scope": "openid offline_access", "resource": api})
	if asked.Client.ClientID != c.ClientID || asked.User.ID != n.User.ID || len(asked.Scopes) != 2 || !reflect.DeepEqual(n.Actor, agent) {
		t.Errorf("asked about %+v, told about %+v", asked, n.Actor)
	}
	e.approve(t, n.URL)
	got := e.issued(t, c, id, nil)
	if access, id := claims(t, got.AccessToken), claims(t, got.IDToken); !reflect.DeepEqual(access["act"], want) || access["sub"] != n.User.ID || id["act"] != nil || id["sub"] != n.User.ID {
		t.Errorf("got %v and %v", access, id)
	}
	if got.RefreshToken != "" || got.Scope != "openid" {
		t.Errorf("got %+v", got)
	}
	id, n = e.begin(t, c, nil)
	if err := e.decide(t, ciba.Decision{RequestID: n.RequestID}); err != nil {
		t.Fatal(err)
	}
	if in := e.introspect(t, c, e.issued(t, c, id, nil).AccessToken); in["active"] != true || !reflect.DeepEqual(in["act"], want) {
		t.Errorf("introspected %v", in)
	}

	// What is stored is checked again.
	id, n = e.begin(t, c, nil)
	e.approve(t, n.URL)
	for _, broken := range []any{object{"sub_profile": "service"}, false} {
		// The answer of the update cannot be read either.
		if _, err := e.DB().Update[ciba.Request](t.Context(), db.Patch{"actor": broken}, db.Eq("id", n.RequestID)); (err != nil) != (broken == false) {
			t.Fatal(err)
		}
		e.poll(t, c, id, nil).Want(t, 500)
	}
	e.patch(t, n.RequestID, db.Patch{"actor": want})
	e.issued(t, c, id, nil)

	told := e.sent.Len()
	for _, actor = range []*oauthprovider.Actor{{Kind: oauthprovider.ActorService}, {Subject: "agent-1", Actor: &oauthprovider.Actor{}}} {
		wantError(t, e.request(t, c, nil), 500, "server_error", ciba.ErrInvalidActor)
	}
	problem = oauthprovider.Error(400, "access_denied", "agent attestation failed")
	wantError(t, e.request(t, c, nil), 400, "access_denied", nil)
	if e.sent.Len() != told {
		t.Error("the user was told")
	}
}

func actor(a *oauthprovider.Actor) func(context.Context, ciba.ActorInput) (*oauthprovider.Actor, error) {
	return func(context.Context, ciba.ActorInput) (*oauthprovider.Actor, error) { return a, nil }
}
