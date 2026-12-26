package stripe

import (
	"context"
	"errors"
	"maps"
	"strings"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// Names of metadata in Stripe. The TypeScript plugin uses the same.
const (
	metaUser         = "userId"
	metaOrganization = "organizationId"
	metaCustomer     = "customerType"
	metaSubscription = "subscriptionId"
	metaReference    = "referenceId"
	metaSource       = "source"
)

const scheduleSource = "@better-auth/stripe"

// metadata joins the plugin's metadata with that of others. Later ones win over
// earlier ones, and the plugin's always.
func metadata(own stripeapi.Params, others ...stripeapi.Params) stripeapi.Params {
	out := stripeapi.Params{}
	for _, m := range append(others, own) {
		maps.Copy(out, m)
	}
	// The TypeScript plugin drops these, because they are special in JavaScript.
	for _, name := range []string{"__proto__", "constructor", "prototype"} {
		delete(out, name)
	}
	return out
}

var (
	customers     = stripeapi.Path("customers")
	subscriptions = stripeapi.Path("subscriptions")
	schedules     = stripeapi.Path("subscription_schedules")
)

func (p *Plugin) loadCustomer(ctx context.Context, id string) (*stripeapi.Customer, error) {
	return p.client.Get[stripeapi.Customer](ctx, stripeapi.Path("customers", id), nil)
}

func (p *Plugin) loadSubscription(ctx context.Context, id string) (*stripeapi.Subscription, error) {
	return p.client.Get[stripeapi.Subscription](ctx, stripeapi.Path("subscriptions", id), nil)
}

func (p *Plugin) changeSubscription(ctx context.Context, id string, params stripeapi.Params) (*stripeapi.Subscription, error) {
	return p.client.Post[stripeapi.Subscription](ctx, stripeapi.Path("subscriptions", id), params)
}

var searchEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// findCustomer returns the first customer a search finds, or nil. Accounts in
// some countries cannot search. Then it goes through a list and picks the first
// one that fits.
func (p *Plugin) findCustomer(ctx context.Context, query string, list stripeapi.Params, fits func(*stripeapi.Customer) bool) (*stripeapi.Customer, error) {
	found, err := p.client.Get[stripeapi.Page[stripeapi.Customer]](ctx, stripeapi.Path("customers", "search"), stripeapi.Params{"query": query, "limit": 1})
	if err == nil {
		if len(found.Data) == 0 {
			return nil, nil
		}
		return &found.Data[0], nil
	}
	p.Auth().Logger().WarnContext(ctx, "Stripe cannot search for customers, so the plugin lists them", "error", err)
	list["limit"] = 100
	for c, err := range p.client.List[stripeapi.Customer](ctx, customers, list) {
		if err != nil {
			return nil, err
		}
		if fits(c) {
			return c, nil
		}
	}
	return nil, nil
}

// findCustomerOf returns a customer with the address of the user that the user
// may take over, or nil. Anybody can sign up with the address of somebody else,
// so it has to be verified, and the customer must not belong to another user.
func (p *Plugin) findCustomerOf(ctx context.Context, u *betterauth.User) (*stripeapi.Customer, error) {
	c, err := p.findCustomer(ctx,
		`email:"`+searchEscaper.Replace(u.Email)+`" AND -metadata["`+metaCustomer+`"]:"`+string(OrganizationCustomer)+`"`,
		stripeapi.Params{"email": u.Email},
		func(c *stripeapi.Customer) bool { return c.Metadata[metaCustomer] != string(OrganizationCustomer) })
	if err != nil || c == nil {
		return nil, err
	}
	if owner := c.Metadata[metaUser]; !u.EmailVerified || owner != "" && owner != u.ID {
		return nil, nil
	}
	return c, nil
}

func userMetadata(u *betterauth.User, others ...stripeapi.Params) stripeapi.Params {
	return metadata(stripeapi.Params{metaUser: u.ID, metaCustomer: string(UserCustomer)}, others...)
}

func customerParams(u *betterauth.User) stripeapi.Params {
	return stripeapi.Params{"email": u.Email, "name": u.Name}
}

// createCustomer is the hook after a sign-up. A problem with Stripe must not
// undo it: the user gets a customer with the first subscription instead.
func (p *Plugin) createCustomer(ctx context.Context, u *betterauth.User) error {
	if _, ok := betterauth.RequestFrom(ctx); !ok || !p.config.CreateCustomerOnSignUp || CustomerID(u) != "" {
		return nil
	}
	if err := p.signUpCustomer(ctx, u); err != nil {
		p.Auth().Logger().ErrorContext(ctx, "the new user has no Stripe customer yet", "user", u.ID, "error", err)
	}
	return nil
}

func (p *Plugin) signUpCustomer(ctx context.Context, u *betterauth.User) error {
	c, err := p.findCustomerOf(ctx, u)
	if err != nil {
		return err
	}
	if c == nil {
		params := customerParams(u)
		var more stripeapi.Params
		if f := p.config.CustomerParams; f != nil {
			if more, err = f(ctx, u); err != nil {
				return err
			}
		}
		params["metadata"] = userMetadata(u, more.Nested("metadata"))
		if c, err = p.client.Post[stripeapi.Customer](ctx, customers, params.Merge(more)); err != nil {
			return err
		}
	}
	linked, err := p.Auth().Users.Update(ctx, u.ID, db.Patch{customerColumn: c.ID})
	if err != nil {
		return err
	}
	if f := p.config.OnCustomerCreate; f != nil {
		return f(ctx, &CustomerEvent{Customer: c, User: linked})
	}
	return nil
}

// syncUser is the hook after a change of a user. It gives the customer the
// user's address.
func (p *Plugin) syncUser(ctx context.Context, u *betterauth.User) error {
	id := CustomerID(u)
	if _, ok := betterauth.RequestFrom(ctx); !ok || id == "" {
		return nil
	}
	log := p.Auth().Logger().With("customer", id)
	c, err := p.loadCustomer(ctx, id)
	switch {
	case err != nil:
	case c.Deleted:
		log.WarnContext(ctx, "the Stripe customer of a user has been deleted, so its address cannot be updated")
	case c.Email != u.Email:
		_, err = p.client.Post[stripeapi.Customer](ctx, stripeapi.Path("customers", id), stripeapi.Params{"email": u.Email})
	}
	if err != nil {
		log.ErrorContext(ctx, "could not update the address of a Stripe customer", "error", err)
	}
	return nil
}

// noCustomer matches a row that has no customer yet.
var noCustomer = db.Or(db.Eq(customerColumn, nil), db.Eq(customerColumn, ""))

// customerOf returns the id of the user's customer, or "". A session from a cache
// may be older than the customer.
func (p *Plugin) customerOf(ctx context.Context, u *betterauth.User) (string, error) {
	if id := CustomerID(u); id != "" {
		return id, nil
	}
	stored, err := optional(p.Auth().Users.Get(ctx, u.ID))
	if err != nil || stored == nil {
		return "", err
	}
	return CustomerID(stored), nil
}

// ensureCustomer returns the id of the user's customer and creates one if there
// is none. The metadata comes from the client.
func (p *Plugin) ensureCustomer(ctx context.Context, u *betterauth.User, given stripeapi.Params) (string, error) {
	id, err := p.customerOf(ctx, u)
	if err != nil || id != "" {
		return id, err
	}
	c, err := p.findCustomerOf(ctx, u)
	if err != nil {
		return "", err
	}
	if c == nil {
		params := customerParams(u)
		params["metadata"] = userMetadata(u, given)
		if c, err = p.client.Post[stripeapi.Customer](ctx, customers, params); err != nil {
			return "", err
		}
	}
	// Without the hooks: the customer is up to date.
	_, err = p.Auth().DB().Update[betterauth.User](ctx, db.Patch{customerColumn: c.ID}, db.Eq("id", u.ID), noCustomer)
	if errors.Is(err, db.ErrNotFound) { // a request at the same time was faster
		if id, err = p.customerOf(ctx, u); err == nil && id == "" {
			err = db.ErrNotFound
		}
		return id, err
	}
	return c.ID, err
}

// ensureOrganizationCustomer is ensureCustomer for an organization.
func (p *Plugin) ensureOrganizationCustomer(ctx context.Context, o *organization.Organization, given stripeapi.Params) (string, error) {
	c, err := p.findCustomer(ctx,
		`metadata["`+metaOrganization+`"]:"`+searchEscaper.Replace(o.ID)+`" AND metadata["`+metaCustomer+`"]:"`+string(OrganizationCustomer)+`"`,
		stripeapi.Params{},
		func(c *stripeapi.Customer) bool {
			return c.Metadata[metaOrganization] == o.ID && c.Metadata[metaCustomer] == string(OrganizationCustomer)
		})
	if err != nil {
		return "", err
	}
	config := &p.config.Organizations
	if c == nil {
		params := stripeapi.Params{"name": o.Name, "metadata": metadata(
			stripeapi.Params{metaOrganization: o.ID, metaCustomer: string(OrganizationCustomer)}, given)}
		if config.CustomerParams != nil {
			more, err := config.CustomerParams(ctx, o)
			if err != nil {
				return "", err
			}
			params = params.Merge(more)
		}
		if c, err = p.client.Post[stripeapi.Customer](ctx, customers, params); err != nil {
			return "", err
		}
		if config.OnCustomerCreate != nil {
			linked := *o
			if linked.Extra = maps.Clone(o.Extra); linked.Extra == nil {
				linked.Extra = db.Values{}
			}
			linked.Extra[customerColumn] = c.ID
			if err := config.OnCustomerCreate(ctx, &OrganizationCustomerEvent{Customer: c, Organization: &linked}); err != nil {
				return "", err
			}
		}
	}
	_, err = p.Auth().DB().Update[organization.Organization](ctx, db.Patch{customerColumn: c.ID}, db.Eq("id", o.ID), noCustomer)
	if errors.Is(err, db.ErrNotFound) {
		if o, err = p.organization(ctx, o.ID); err == nil && OrganizationCustomerID(o) == "" {
			err = db.ErrNotFound
		}
		if err != nil {
			return "", err
		}
		return OrganizationCustomerID(o), nil
	}
	return c.ID, err
}

func (p *Plugin) organization(ctx context.Context, id string) (*organization.Organization, error) {
	return p.Auth().DB().First[organization.Organization](ctx, db.Eq("id", id))
}
