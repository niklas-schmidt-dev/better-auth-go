package stripe

import (
	"context"
	"maps"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

func (p *Plugin) plans(ctx context.Context) ([]Plan, error) {
	if f := p.config.Subscriptions.PlansFunc; f != nil {
		return f(ctx)
	}
	return p.config.Subscriptions.Plans, nil
}

// Plan returns the plan with a name, ignoring case, or db.ErrNotFound.
func (p *Plugin) Plan(ctx context.Context, name string) (*Plan, error) {
	plans, err := p.plans(ctx)
	if err != nil {
		return nil, err
	}
	if plan := named(plans, name); plan != nil {
		return plan, nil
	}
	return nil, db.ErrNotFound
}

func named(plans []Plan, name string) *Plan {
	name = strings.ToLower(name)
	for i := range plans {
		if strings.ToLower(plans[i].Name) == name {
			return &plans[i]
		}
	}
	return nil
}

func (p *Plan) key() string { return strings.ToLower(p.Name) }

func (p *Plan) proration() string {
	if p.Proration != "" {
		return p.Proration
	}
	return "create_prorations"
}

// has reports whether one of the plan's own prices is the given one.
func (p *Plan) has(price *stripeapi.Price) bool {
	is := func(id, lookupKey string) bool {
		return id != "" && id == price.ID || lookupKey != "" && lookupKey == price.LookupKey
	}
	return is(p.PriceID, p.LookupKey) || is(p.AnnualPriceID, p.AnnualLookupKey)
}

// resolve finds the plan of a subscription and the item with its price. Other
// items are seats and additional prices. The plan of a single item may be nil;
// with several unknown ones the item is nil, too.
func (p *Plugin) resolve(ctx context.Context, sub *stripeapi.Subscription) (*stripeapi.SubscriptionItem, *Plan, error) {
	items := sub.Items.Data
	if len(items) == 0 {
		return nil, nil, nil
	}
	plans, err := p.plans(ctx)
	if err != nil {
		return nil, nil, err
	}
	for i := range items {
		for j := range plans {
			if plans[j].has(&items[i].Price) {
				return &items[i], &plans[j], nil
			}
		}
	}
	if len(items) == 1 {
		return &items[0], nil, nil
	}
	return nil, nil, nil
}

// seats returns the quantity of the price per seat or else of the plan's price.
func seats(sub *stripeapi.Subscription, item *stripeapi.SubscriptionItem, plan *Plan) int64 {
	if plan != nil && plan.SeatPriceID != "" {
		for i := range sub.Items.Data {
			if sub.Items.Data[i].Price.ID == plan.SeatPriceID {
				item = &sub.Items.Data[i]
				break
			}
		}
	}
	if item.Quantity == nil {
		return 1
	}
	return *item.Quantity
}

func (i *LineItem) params() stripeapi.Params {
	out := maps.Clone(i.Params)
	if out == nil {
		out = stripeapi.Params{}
	}
	if i.Price != "" {
		out["price"] = i.Price
	}
	if i.Quantity != 0 {
		out["quantity"] = i.Quantity
	}
	return out
}

// lineItemChanges counts how often each additional price has to be added to a
// subscription, or removed if the number is negative.
type lineItemChanges struct {
	order []string
	count map[string]int
}

func diffLineItems(from, to *Plan) *lineItemChanges {
	c := &lineItemChanges{count: map[string]int{}}
	add := func(p *Plan, n int) {
		if p == nil {
			return
		}
		for _, item := range p.LineItems {
			if item.Price == "" {
				continue
			}
			if _, ok := c.count[item.Price]; !ok {
				c.order = append(c.order, item.Price)
			}
			c.count[item.Price] += n
		}
	}
	add(from, -1)
	add(to, 1)
	return c
}

func (c *lineItemChanges) any() bool {
	for _, n := range c.count {
		if n != 0 {
			return true
		}
	}
	return false
}

// remove reports whether an item with the price has to go, and counts it.
func (c *lineItemChanges) remove(price string) bool {
	if c.count[price] >= 0 {
		return false
	}
	c.count[price]++
	return true
}

// keep counts an item that is already there and need not be added.
func (c *lineItemChanges) keep(price string) {
	if c.count[price] > 0 {
		c.count[price]--
	}
}

// missing returns the prices that are still to be added.
func (c *lineItemChanges) missing() []string {
	var out []string
	for _, price := range c.order {
		for range c.count[price] {
			out = append(out, price)
		}
	}
	return out
}
