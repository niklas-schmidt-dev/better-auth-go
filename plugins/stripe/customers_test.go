package stripe_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// verified marks new users as verified, as a sign-in with a provider does.
func verified(c *betterauth.Config) {
	c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error {
		u.EmailVerified = true
		return nil
	}
}

func TestSignUpCreatesCustomer(t *testing.T) {
	t.Parallel()
	var events betterauthtest.Recorder[*stripe.CustomerEvent]
	a := start(t, stripe.Config{CreateCustomerOnSignUp: true, OnCustomerCreate: events.Record, Subscriptions: subscriptions(starter)})
	p := a.person(t, "ada@example.com")
	wantForm(t, a.stripe.call(t, "GET", "customers/search"), map[string]string{
		"query": `email:"ada@example.com" AND -metadata["customerType"]:"organization"`, "limit": "1",
	})
	if form := a.stripe.call(t, "POST", "customers"); form.Encode() != "email=ada%40example.com&metadata%5BcustomerType%5D=user&metadata%5BuserId%5D="+p.ID+"&name=Ada" {
		t.Errorf("the customer is created with %s", form.Encode())
	}
	id := a.customerOf(t, p.ID)
	if e := events.Last(t); id == "" || e.Customer.ID != id || e.User.ID != p.ID || stripe.CustomerID(e.User) != id {
		t.Errorf("the user has the customer %q, and the function got %+v", id, e)
	}

	p.upgrade(t, object{"plan": "starter"})
	if n := len(a.stripe.calls("POST", "customers")); n != 1 {
		t.Errorf("%d customers were created", n)
	}
	if a.customerOf(t, p.ID) != id {
		t.Error("the first subscription has changed the customer")
	}
}

func TestSignUpWithoutCustomer(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	p := a.person(t, "ada@example.com")
	if a.customerOf(t, p.ID) != "" || len(a.stripe.calls("GET", "customers/search")) != 0 {
		t.Error("a customer was created although the option is off")
	}
	// Work outside of a request creates none either.
	a = start(t, stripe.Config{CreateCustomerOnSignUp: true})
	if u := betterauthtest.AddUser(t, a.Auth); a.customerOf(t, u.ID) != "" {
		t.Error("a customer was created without a request")
	}
}

func TestCustomerParams(t *testing.T) {
	t.Parallel()
	var user *betterauth.User
	a := start(t, stripe.Config{CreateCustomerOnSignUp: true, CustomerParams: func(_ context.Context, u *betterauth.User) (stripeapi.Params, error) {
		user = u
		return stripeapi.Params{
			"phone":    "+1234567890",
			"email":    "other@example.com",
			"address":  stripeapi.Params{"line1": "123 Main St", "city": "San Francisco"},
			"metadata": map[string]string{"customField": "customValue", "userId": "forged"},
		}, nil
	}})
	p := a.person(t, "ada@example.com")
	if user == nil || user.ID != p.ID || user.Email != p.Email {
		t.Errorf("the function got the user %+v", user)
	}
	wantForm(t, a.stripe.call(t, "POST", "customers"), map[string]string{
		"email": "ada@example.com", "name": "Ada", "phone": "+1234567890", "address[line1]": "123 Main St", "address[city]": "San Francisco",
		"metadata[customField]": "customValue", "metadata[userId]": p.ID, "metadata[customerType]": "user",
	})
}

// A sign-up must not fail because of Stripe or the application's functions.
func TestSignUpSurvivesFailures(t *testing.T) {
	t.Parallel()
	failure := errors.New("no")
	for name, c := range map[string]stripe.Config{
		"stripe":   {},
		"params":   {CustomerParams: func(context.Context, *betterauth.User) (stripeapi.Params, error) { return nil, failure }},
		"function": {OnCustomerCreate: func(context.Context, *stripe.CustomerEvent) error { return failure }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.CreateCustomerOnSignUp = true
			a := start(t, c)
			if name == "stripe" {
				a.stripe.answerWith(func(request) any { return refuse{500, "", "down"} })
			}
			p := a.person(t, "ada@example.com")
			if got := a.customerOf(t, p.ID); (got != "") != (name == "function") {
				t.Errorf("the user has the customer %q", got)
			}
		})
	}
}

// Whoever signs up with the address of somebody else must not get their
// customer, with all invoices and payment methods.
func TestTakeOverCustomer(t *testing.T) {
	t.Parallel()
	const email = "shared@example.com"
	for _, test := range []struct {
		name     string
		metadata object
		verified bool
		taken    bool
	}{
		{"of another user", object{"userId": "another_user_id", "customerType": "user"}, true, false},
		{"with an unverified address", object{}, false, false},
		{"without an owner", object{}, true, true},
		{"without an owner but with a type", object{"customerType": "user"}, true, true},
		{"of an organization", object{"customerType": "organization"}, true, false},
	} {
		for _, searchable := range []bool{true, false} {
			for _, when := range []string{"sign-up", "upgrade"} {
				name := test.name + " at " + when
				if !searchable {
					name += " without search"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					var options []func(*betterauth.Config)
					if test.verified {
						options = append(options, verified)
					}
					a := start(t, stripe.Config{CreateCustomerOnSignUp: when == "sign-up", Subscriptions: subscriptions(starter)}, options...)
					a.stripe.customer("cus_existing", email, test.metadata)
					if !searchable {
						a.stripe.answerWith(func(r request) any {
							if r.is("GET", "customers/search") {
								return refuse{400, "", "search feature unavailable for merchant"}
							}
							return nil
						})
					}
					p := a.person(t, email)
					if when == "upgrade" {
						p.upgrade(t, object{"plan": "starter"})
					}
					if got := a.customerOf(t, p.ID); (got == "cus_existing") != test.taken || got == "" {
						t.Errorf("the user has the customer %q", got)
					}
					if created := len(a.stripe.calls("POST", "customers")); (created == 0) != test.taken {
						t.Errorf("%d customers were created", created)
					}
					if searchable {
						return
					}
					wantForm(t, a.stripe.call(t, "GET", "customers"), map[string]string{"email": email, "limit": "100"})
				})
			}
		}
	}
}

func TestSearchEscapes(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ email, want string }{
		"quote":     {`te"st@example.com`, `te\"st@example.com`},
		"quotes":    {`"a"b"@example.com`, `\"a\"b\"@example.com`},
		"backslash": {`customer\segment"admin@example.com`, `customer\\segment\"admin@example.com`},
		"plain":     {`simple@example.com`, `simple@example.com`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
			u := betterauthtest.AddUser(t, a.Auth, func(u *betterauth.User) { u.Email = test.email })
			p := &person{Client: a.SignedInAs(t, u.ID)}
			p.upgrade(t, object{"plan": "starter"})
			if got := a.stripe.call(t, "GET", "customers/search").Get("query"); !strings.HasPrefix(got, `email:"`+test.want+`" AND `) {
				t.Errorf("the query is %s", got)
			}
		})
	}
}

func TestEmailReachesCustomer(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{CreateCustomerOnSignUp: true}, func(c *betterauth.Config) {
		c.User.ChangeEmail.Enabled = true
		c.User.ChangeEmail.UpdateWithoutVerification = true
	})
	p := a.person(t, "ada@example.com")
	id := a.customerOf(t, p.ID)
	a.stripe.reset()

	p.Post(t, "/update-user", object{"name": "Ada Lovelace"}).Want(t, http.StatusOK)
	a.stripe.call(t, "GET", "customers/"+id)
	a.stripe.silent(t) // the address is the same

	p.Post(t, "/change-email", object{"newEmail": "new@example.com"}).Want(t, http.StatusOK)
	if form := a.stripe.call(t, "POST", "customers/"+id); form.Encode() != "email=new%40example.com" {
		t.Errorf("the customer is changed with %s", form.Encode())
	}

	for name, answer := range map[string]any{"a deleted customer": object{"id": id, "deleted": true}, "a failure": refuse{500, "", "down"}} {
		a.stripe.reset()
		a.stripe.answerWith(func(request) any { return answer })
		p.Post(t, "/update-user", object{"name": name}).Want(t, http.StatusOK)
		a.stripe.silent(t)
	}
}

// The customer id decides whose invoices the portal shows.
func TestCustomerIDIsReadOnly(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{CreateCustomerOnSignUp: true, Subscriptions: subscriptions(starter)})
	a.Client().Post(t, "/sign-up/email", object{"email": "eve@example.com", "password": "password123", "name": "Eve", "stripeCustomerId": "cus_planted"}).
		WantError(t, http.StatusBadRequest, betterauth.ErrFieldNotAllowed)
	a.stripe.silent(t)

	victim, p := a.person(t, "victim@example.com"), a.person(t, "ada@example.com")
	other, own := a.customerOf(t, victim.ID), a.customerOf(t, p.ID)
	a.stripe.reset()
	p.Post(t, "/update-user", object{"stripeCustomerId": other}).WantError(t, http.StatusBadRequest, betterauth.ErrFieldNotAllowed)
	a.stripe.silent(t)
	if own == "" || own == other || a.customerOf(t, p.ID) != own {
		t.Errorf("the user has the customer %q", a.customerOf(t, p.ID))
	}

	p.Post(t, "/subscription/billing-portal", object{"returnUrl": "/"}).Want(t, http.StatusOK)
	p.upgrade(t, object{"plan": "starter"})
	wantForm(t, a.stripe.call(t, "POST", "billing_portal/sessions"), map[string]string{"customer": own})
	wantForm(t, a.stripe.call(t, "POST", "checkout/sessions"), map[string]string{"customer": own})
}

func TestCustomerMetadata(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	p := a.person(t, "ada@example.com")
	p.upgrade(t, object{"plan": "starter", "metadata": object{
		"custom": "value", "userId": "forged", "customerType": "organization", "__proto__": object{"polluted": "yes"}, "constructor": object{"prototype": object{"polluted": "yes"}}, "prototype": "x",
	}})
	form := a.stripe.call(t, "POST", "customers")
	want := url.Values{"email": {"ada@example.com"}, "name": {"Ada"}, "metadata[custom]": {"value"}, "metadata[userId]": {p.ID}, "metadata[customerType]": {"user"}}
	if form.Encode() != want.Encode() {
		t.Errorf("the customer is created with %s", form.Encode())
	}
}

// A session in a cookie or in secondary storage may not know the customer yet.
func TestCustomerFromStaleSession(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)}, func(c *betterauth.Config) { c.Session.CookieCache.Enabled = true })
	p := a.person(t, "ada@example.com")
	p.Get(t, "/get-session").Want(t, http.StatusOK)
	p.upgrade(t, object{"plan": "starter"})
	p.upgrade(t, object{"plan": "starter"})
	p.Post(t, "/subscription/billing-portal", object{}).Want(t, http.StatusOK)
	if n := len(a.stripe.calls("POST", "customers")); n != 1 {
		t.Errorf("%d customers were created", n)
	}
}

// Two requests at once may create two customers, but both use the same one.
func TestConcurrentCustomers(t *testing.T) {
	t.Parallel()
	a := start(t, stripe.Config{Subscriptions: subscriptions(starter)})
	p := a.person(t, "ada@example.com")
	var both sync.WaitGroup
	both.Add(2)
	a.stripe.answerWith(func(r request) any {
		if r.is("GET", "customers/search") {
			both.Done()
			both.Wait()
		}
		return nil
	})
	var requests sync.WaitGroup
	for range 2 {
		requests.Go(func() { p.Post(t, "/subscription/upgrade", object{"plan": "starter"}).Want(t, http.StatusOK) })
	}
	requests.Wait()
	id := a.customerOf(t, p.ID)
	for _, call := range a.stripe.calls("POST", "checkout/sessions") {
		if got := call.Form.Get("customer"); id == "" || got != id {
			t.Errorf("a payment page is for the customer %q, but the user has %q", got, id)
		}
	}
}

func TestOrganizationCustomer(t *testing.T) {
	t.Parallel()
	allow := func(context.Context, stripe.Reference) (bool, error) { return true, nil }
	configure := func(o stripe.Organizations) stripe.Config {
		o.Enabled = true
		subs := subscriptions(starter)
		subs.AuthorizeReference = allow
		return stripe.Config{Organizations: o, Subscriptions: subs}
	}
	subscribe := func(id string) object {
		return object{"plan": "starter", "customerType": "organization", "referenceId": id, "metadata": object{"source": "test", "organizationId": "forged"}}
	}

	t.Run("new", func(t *testing.T) {
		t.Parallel()
		var events betterauthtest.Recorder[*stripe.OrganizationCustomerEvent]
		var asked string
		a := start(t, configure(stripe.Organizations{
			OnCustomerCreate: events.Record,
			CustomerParams: func(_ context.Context, o *organization.Organization) (stripeapi.Params, error) {
				asked = o.ID
				return stripeapi.Params{"email": "billing@org.com", "description": "Custom", "name": "ignored"}, nil
			},
		}))
		p := a.person(t, "ada@example.com")
		id := a.organization(t, p, "acme", "")
		p.upgrade(t, subscribe(id))
		wantForm(t, a.stripe.call(t, "GET", "customers/search"), map[string]string{
			"query": `metadata["organizationId"]:"` + id + `" AND metadata["customerType"]:"organization"`, "limit": "1",
		})
		wantForm(t, a.stripe.call(t, "POST", "customers"), map[string]string{
			"name": "acme", "email": "billing@org.com", "description": "Custom",
			"metadata[organizationId]": id, "metadata[customerType]": "organization", "metadata[source]": "test",
		})
		customer := a.organizationCustomer(t, id)
		if e := events.Last(t); asked != id || customer == "" || e.Customer.ID != customer || e.Organization.ID != id || stripe.OrganizationCustomerID(e.Organization) != customer {
			t.Errorf("the organization has the customer %q, and the function got %+v", customer, e)
		}
		wantForm(t, a.stripe.call(t, "POST", "checkout/sessions"), map[string]string{"customer": customer, "customer_update[address]": "auto", "customer_update[name]": ""})
	})
	t.Run("known", func(t *testing.T) {
		t.Parallel()
		a := start(t, configure(stripe.Organizations{}))
		p := a.person(t, "ada@example.com")
		id := a.organization(t, p, "acme", "cus_existing")
		p.upgrade(t, subscribe(id))
		if len(a.stripe.calls("POST", "customers")) != 0 {
			t.Error("a second customer was created")
		}
		wantForm(t, a.stripe.call(t, "POST", "checkout/sessions"), map[string]string{"customer": "cus_existing"})
	})
	t.Run("found", func(t *testing.T) {
		t.Parallel()
		for _, searchable := range []bool{true, false} {
			a := start(t, configure(stripe.Organizations{}))
			p := a.person(t, "ada@example.com")
			id := a.organization(t, p, "acme", "")
			// Users choose the metadata of their own customer.
			a.stripe.customer("cus_user", "", object{"organizationId": id, "customerType": "user"})
			a.stripe.customer("cus_acme", "", object{"organizationId": id, "customerType": "organization"})
			if !searchable {
				a.stripe.answerWith(func(r request) any {
					if r.is("GET", "customers/search") {
						return refuse{400, "", "unavailable"}
					}
					return nil
				})
			}
			p.upgrade(t, subscribe(id))
			if got := a.organizationCustomer(t, id); got != "cus_acme" {
				t.Errorf("the organization has the customer %q", got)
			}
		}
	})
	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		a := start(t, configure(stripe.Organizations{}))
		p := a.person(t, "ada@example.com")
		id := a.organization(t, p, "acme", "")
		a.stripe.answerWith(func(r request) any {
			if r.is("POST", "customers") {
				return refuse{500, "", "Stripe API error"}
			}
			return nil
		})
		p.Post(t, "/subscription/upgrade", subscribe(id)).WantError(t, http.StatusBadRequest, stripe.ErrCustomerNotCreated)
		p.Post(t, "/subscription/upgrade", object{"plan": "starter"}).WantError(t, http.StatusBadRequest, stripe.ErrCustomerNotCreated)
		p.Post(t, "/subscription/upgrade", subscribe("nobody")).WantError(t, http.StatusBadRequest, stripe.ErrOrganizationNotFound)
	})
	t.Run("failed params", func(t *testing.T) {
		t.Parallel()
		a := start(t, configure(stripe.Organizations{CustomerParams: func(context.Context, *organization.Organization) (stripeapi.Params, error) {
			return nil, errors.New("Callback error")
		}}))
		p := a.person(t, "ada@example.com")
		id := a.organization(t, p, "acme", "")
		p.Post(t, "/subscription/upgrade", subscribe(id)).WantError(t, http.StatusBadRequest, stripe.ErrCustomerNotCreated)
		if len(a.rows(t, db.NoLimit())) != 0 {
			t.Error("a subscription was stored")
		}
	})
}
