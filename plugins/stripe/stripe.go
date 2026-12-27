// Package stripe connects users and organizations with customers of Stripe and
// manages their subscriptions.
//
//	betterauth.Config{
//		Plugins: []betterauth.Plugin{stripe.New(stripe.Config{
//			Client:                 &stripeapi.Client{Key: os.Getenv("STRIPE_SECRET_KEY")},
//			WebhookSecret:          os.Getenv("STRIPE_WEBHOOK_SECRET"),
//			CreateCustomerOnSignUp: true,
//			Subscriptions: stripe.Subscriptions{Enabled: true, Plans: []stripe.Plan{
//				{Name: "basic", PriceID: "price_123", AnnualPriceID: "price_456"},
//				{Name: "pro", LookupKey: "pro_monthly", Trial: stripe.Trial{Days: 14}},
//			}},
//		})},
//		...
//	}
//
// Create a webhook in Stripe's dashboard that sends the events
// checkout.session.completed and customer.subscription.created, updated and
// deleted to /api/auth/stripe/webhook.
//
// The browser posts to /subscription/upgrade and is sent to a page of Stripe.
// Whether somebody has paid is never up to the browser: Stripe tells the webhook,
// or the plugin asks when the customer comes back. It keeps a copy of every
// subscription in the table subscription, which [Plugin.Active] reads.
//
// The plugin talks to Stripe with the small client of package stripeapi, because
// it needs a dozen kinds of requests with one pinned API version, which tests
// answer through an http.RoundTripper, and stripe-go would add 120,000 lines and
// a new major version to follow every few months.
package stripe

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/keylock"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/stripe/stripeapi"
)

// Config configures the plugin. Client and WebhookSecret are required.
type Config struct {
	Client *stripeapi.Client
	// WebhookSecret is the signing secret of the webhook, "whsec_...".
	WebhookSecret string

	// CreateCustomerOnSignUp gives every new user a customer. Otherwise users get
	// one when they first subscribe. A customer that already has the address of
	// the user is only taken over once the address is verified.
	CreateCustomerOnSignUp bool
	// CustomerParams returns further parameters for the customer of a new user.
	// They do not replace those of the plugin.
	CustomerParams func(ctx context.Context, u *betterauth.User) (stripeapi.Params, error)
	// OnCustomerCreate runs after a sign-up, once the user has a customer.
	OnCustomerCreate func(ctx context.Context, e CustomerEvent) error

	Subscriptions Subscriptions
	Organizations Organizations

	// OnEvent runs for every event the webhook receives, of any type, after the
	// plugin has handled it. An error makes Stripe send the event again. That can
	// also happen without an error, so it may run more than once for one Event.ID.
	OnEvent func(ctx context.Context, e *stripeapi.Event) error
	// RetryFailedEvents makes Stripe send an event again if it could not be stored, for
	// example while the database was not reachable. The webhook answers it with an error,
	// and OnEvent does not run before a later attempt succeeds. By default the failure is
	// only logged, and the stored subscription stays as it is until its next event.
	//
	// Stripe repeats an event for up to three days. For one that is more than a minute old
	// the plugin stores the current state of the subscription, which it asks Stripe for,
	// and not the one in the event. If Stripe does not answer that is a failure, too. The
	// functions of Subscriptions run when the state is stored, so OnUpdate can also run
	// for an event that has changed nothing. Neither their errors nor events that cannot be
	// read cause a repetition.
	RetryFailedEvents bool

	Tables Tables
}

// Subscriptions configures what customers can subscribe to.
type Subscriptions struct {
	Enabled bool
	Plans   []Plan
	// PlansFunc returns the plans instead, for example from a database. It runs
	// several times per request.
	PlansFunc func(ctx context.Context) ([]Plan, error)
	// RequireEmailVerification lets only users with a verified address subscribe.
	RequireEmailVerification bool
	// AuthorizeReference decides whether a user may act for somebody else: another
	// reference id than their own, or an organization. Without it nobody may.
	AuthorizeReference func(ctx context.Context, r Reference) (bool, error)
	// CheckoutParams returns further parameters for a payment page, such as
	// "allow_promotion_codes" or "automatic_tax". Mode, customer, prices, URLs and
	// the plugin's metadata cannot be changed.
	CheckoutParams func(ctx context.Context, c Checkout) (CheckoutParams, error)

	// The functions below run when the webhook has stored a change. Their errors
	// are logged and do not make Stripe send the event again. An event can arrive
	// more than once.

	// OnComplete runs when a customer has paid on a payment page.
	OnComplete func(ctx context.Context, e SubscriptionEvent) error
	// OnCreate runs for subscriptions that began elsewhere, such as in Stripe's
	// dashboard.
	OnCreate func(ctx context.Context, e SubscriptionEvent) error
	// OnUpdate runs for every change.
	OnUpdate func(ctx context.Context, e SubscriptionEvent) error
	// OnCancel runs once when a subscription is going to end. The reason is in
	// Stripe.CancellationDetails.
	OnCancel func(ctx context.Context, e SubscriptionEvent) error
	// OnDelete runs when a subscription has ended.
	OnDelete func(ctx context.Context, e SubscriptionEvent) error
}

// Organizations makes organizations customers of their own. It needs the
// organization plugin and Subscriptions.AuthorizeReference.
//
// An organization gets a customer when it first subscribes. Its name is kept in
// sync, and it cannot be deleted while it has a subscription. See also
// Plan.SeatPriceID.
type Organizations struct {
	Enabled bool
	// CustomerParams returns further parameters for the customer, such as an
	// email address.
	CustomerParams func(ctx context.Context, o *organization.Organization) (stripeapi.Params, error)
	// OnCustomerCreate runs when an organization has got a new customer.
	OnCustomerCreate func(ctx context.Context, e OrganizationCustomerEvent) error
}

// Plan is something customers can subscribe to.
type Plan struct {
	// Name identifies the plan, ignoring case. It is stored in lower case.
	Name string
	// PriceID is the price per month. LookupKey names a price instead and wins if
	// both are set.
	PriceID   string
	LookupKey string
	// AnnualPriceID and AnnualLookupKey are for customers who pay by the year.
	AnnualPriceID   string
	AnnualLookupKey string
	// SeatPriceID is a price per member of an organization, in addition to the
	// other one or, if it is the same, in place of it. The quantity follows the
	// number of members.
	SeatPriceID string
	// LineItems are further prices of the plan. They must have the same interval.
	LineItems []LineItem
	// Proration is how to charge for the rest of the period when prices or seats
	// change: "create_prorations" (the default), "always_invoice" or "none".
	Proration string
	Trial     Trial
	// Limits is free-form data that clients get with their subscriptions.
	Limits map[string]any
	// Group is not used by the plugin.
	Group string
}

// LineItem is a price of a plan.
type LineItem struct {
	Price string
	// Quantity is left out if it is 0, as it has to be for prices by usage.
	Quantity int64
	// Params are further parameters of the item on the payment page, such as
	// "adjustable_quantity" or "price_data".
	Params stripeapi.Params
}

// Trial lets customers use a plan for free at first. Everybody gets one trial,
// whatever the plan.
type Trial struct {
	Days int
	// OnStart runs with the payment page completed, OnEnd when the customer keeps
	// the subscription after the trial, and OnExpire when no payment came. See
	// Subscriptions about errors and repeated events.
	OnStart  func(ctx context.Context, e SubscriptionEvent) error
	OnEnd    func(ctx context.Context, e SubscriptionEvent) error
	OnExpire func(ctx context.Context, e SubscriptionEvent) error
}

// Tables sets names in the database and adds columns.
type Tables struct {
	// Subscription may have additional columns, which clients get with
	// ListActiveSubscriptions unless they are hidden. The plugin does not set them,
	// so they have to be nullable or have a default.
	Subscription db.TableOptions
	// UserCustomerID and OrganizationCustomerID are names of the column
	// stripeCustomerId.
	UserCustomerID         string
	OrganizationCustomerID string
}

// CustomerEvent is about the customer of a user.
type CustomerEvent struct {
	Customer *stripeapi.Customer
	User     *betterauth.User
}

// OrganizationCustomerEvent is about the customer of an organization.
type OrganizationCustomerEvent struct {
	Customer     *stripeapi.Customer
	Organization *organization.Organization
}

// SubscriptionEvent is about a subscription.
type SubscriptionEvent struct {
	Event *stripeapi.Event
	// Subscription is the stored copy after the change.
	Subscription *Subscription
	// Stripe is the subscription as Stripe has it.
	Stripe *stripeapi.Subscription
	// Plan is nil if no plan has the price of the subscription.
	Plan *Plan
}

// Checkout is what a payment page is about to be created for.
type Checkout struct {
	User         *betterauth.User
	Session      *betterauth.Session
	Plan         *Plan
	Subscription *Subscription
}

// CheckoutParams customizes a payment page.
type CheckoutParams struct {
	Params  stripeapi.Params
	Options stripeapi.Options
}

// API holds the endpoints. They act for the user whose headers a call passes.
type API struct {
	// Webhook receives events. To serve it at another address, call it with
	// betterauth.WithRequest and the unread request.
	Webhook *betterauth.Endpoint[betterauth.None, betterauth.SuccessResult]

	// Registered with Subscriptions.Enabled.

	UpgradeSubscription     *betterauth.Endpoint[UpgradeSubscriptionInput, UpgradeSubscriptionResult]
	CancelSubscription      *betterauth.Endpoint[CancelSubscriptionInput, RedirectResult]
	RestoreSubscription     *betterauth.Endpoint[RestoreSubscriptionInput, stripeapi.Subscription]
	ListActiveSubscriptions *betterauth.Endpoint[ListActiveSubscriptionsInput, []ActiveSubscription]
	SubscriptionSuccess     *betterauth.Endpoint[SubscriptionSuccessInput, betterauth.None]
	CreateBillingPortal     *betterauth.Endpoint[CreateBillingPortalInput, RedirectResult]
}

// Plugin implements betterauth.Plugin. Create it with [New].
type Plugin struct {
	betterauth.Base

	// API holds the endpoints, for calls from Go.
	API API

	config Config
	client *stripeapi.Client
	// creating is held per Stripe subscription while its copy is created.
	creating keylock.Lock
	columns  []*db.Column // of subscriptions, without a field
}

// New returns the plugin. It belongs to one server.
func New(c Config) *Plugin {
	p := &Plugin{config: c}
	p.addEndpoints()
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "stripe" }

// Client returns the client of the plugin for further requests.
func (p *Plugin) Client() *stripeapi.Client { return p.client }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	c := &p.config
	if c.Client == nil {
		return errors.New("Config.Client is required")
	}
	if err := c.Subscriptions.check(); err != nil {
		return err
	}
	client := *c.Client
	client.HTTPClient = cmp.Or(client.HTTPClient, p.Auth().HTTPClient())
	p.client = &client

	reg.Tables(customerIDs("user", c.Tables.UserCustomerID))
	reg.DatabaseHooks(betterauth.DatabaseHooks{User: betterauth.Hooks[betterauth.User]{
		AfterCreate: p.createCustomer, AfterUpdate: p.syncUser,
	}})
	reg.Endpoints(&p.API)
	if c.Subscriptions.Enabled {
		subscriptions := db.TableOf[Subscription]()
		subscriptions.Indexes = slices.Concat(lookup("referenceId"), lookup("stripeSubscriptionId"), lookup(customerColumn))
		reg.Tables(subscriptions)
		reg.TableOptions("subscription", c.Tables.Subscription)
		reg.OnInit(func(context.Context) (err error) {
			p.columns, err = p.Auth().DB().ExtraColumns[Subscription]()
			return err
		})
	}
	if c.Organizations.Enabled {
		organizations, ok := reg.Plugin[*organization.Plugin]()
		if !ok {
			return errors.New("Config.Organizations needs the organization plugin")
		}
		reg.Tables(customerIDs("organization", c.Tables.OrganizationCustomerID))
		organizations.AddHooks(p.organizationHooks())
	} else if c.Subscriptions.Enabled {
		reg.OnInit(func(ctx context.Context) error { p.warnAboutSeats(ctx); return nil })
	}
	reg.Errors(errorCodes...)
	return nil
}

func customerIDs(table, name string) *db.Table {
	return &db.Table{
		Key:     table,
		Columns: []*db.Column{{Name: customerColumn, DBName: name, Kind: db.KindString, Nullable: true, ReadOnly: true}},
		Indexes: lookup(customerColumn),
	}
}

// lookup returns the index for a column by which events or requests find their row.
func lookup(column string) []db.Index { return []db.Index{{Columns: []string{column}, Advisory: true}} }

func (s *Subscriptions) check() error {
	if !s.Enabled {
		return nil
	}
	// Several plans may share a name, for example one with a former price.
	if slices.ContainsFunc(s.Plans, func(p Plan) bool { return p.Name == "" }) {
		return errors.New("Subscriptions.Plans: a plan has no name")
	}
	return nil
}

// warnAboutSeats finds plans whose price per seat will never apply.
func (p *Plugin) warnAboutSeats(ctx context.Context) {
	check := func(ctx context.Context) error {
		plans, err := p.plans(ctx)
		if err == nil && slices.ContainsFunc(plans, func(plan Plan) bool { return plan.SeatPriceID != "" }) {
			p.Auth().Logger().ErrorContext(ctx, "a plan has a SeatPriceID, which only applies with Config.Organizations.Enabled")
		}
		return err
	}
	if p.config.Subscriptions.PlansFunc == nil {
		_ = check(ctx)
		return
	}
	p.Auth().Background(ctx, "check the plans", check)
}

func (p *Plugin) addEndpoints() {
	post, get := []string{http.MethodPost}, []string{http.MethodGet}
	p.API.Webhook = betterauth.NewEndpoint(betterauth.Spec{
		Name: "stripeWebhook", Methods: post, Path: "/stripe/webhook", IgnoreBody: true,
		Doc: betterauth.Doc{OperationID: "handleStripeWebhook", Hidden: true},
	}, p.webhook)
	if !p.config.Subscriptions.Enabled {
		return
	}
	p.API.UpgradeSubscription = betterauth.NewEndpoint(betterauth.Spec{
		Name: "upgradeSubscription", Methods: post, Path: "/subscription/upgrade",
		Use: []betterauth.Middleware{betterauth.NeedSession, p.authorize(ActionUpgrade), betterauth.CheckRedirects(func(r *betterauth.Request) []string {
			in := r.Input().(*UpgradeSubscriptionInput)
			return []string{in.SuccessURL, in.CancelURL, in.ReturnURL}
		})},
	}, p.upgrade)
	p.API.CancelSubscription = betterauth.NewEndpoint(betterauth.Spec{
		Name: "cancelSubscription", Methods: post, Path: "/subscription/cancel",
		Use: []betterauth.Middleware{betterauth.NeedSession, p.authorize(ActionCancel), betterauth.CheckRedirects(func(r *betterauth.Request) []string {
			return []string{r.Input().(*CancelSubscriptionInput).ReturnURL}
		})},
	}, p.cancel)
	p.API.RestoreSubscription = betterauth.NewEndpoint(betterauth.Spec{
		Name: "restoreSubscription", Methods: post, Path: "/subscription/restore",
		Use: []betterauth.Middleware{betterauth.NeedSession, p.authorize(ActionRestore)},
	}, p.restore)
	p.API.ListActiveSubscriptions = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listActiveSubscriptions", Methods: get, Path: "/subscription/list",
		Use: []betterauth.Middleware{betterauth.NeedSession, p.authorize(ActionList)},
	}, p.list)
	p.API.SubscriptionSuccess = betterauth.NewEndpoint(betterauth.Spec{
		Name: "subscriptionSuccess", Methods: get, Path: "/subscription/success",
		Use: []betterauth.Middleware{betterauth.CheckRedirects(func(r *betterauth.Request) []string {
			in := r.Input().(*SubscriptionSuccessInput)
			// The browser is sent to the second one, whose origin may differ.
			return []string{in.CallbackURL, in.target()}
		})},
		Doc: betterauth.Doc{OperationID: "handleSubscriptionSuccess"},
	}, p.success)
	p.API.CreateBillingPortal = betterauth.NewEndpoint(betterauth.Spec{
		Name: "createBillingPortal", Methods: post, Path: "/subscription/billing-portal",
		Use: []betterauth.Middleware{betterauth.NeedSession, p.authorize(ActionBillingPortal), betterauth.CheckRedirects(func(r *betterauth.Request) []string {
			return []string{r.Input().(*CreateBillingPortalInput).ReturnURL}
		})},
	}, p.billingPortal)
}

// Active returns the subscription a user, an organization or another reference
// can use now, or db.ErrNotFound. [Plugin.Plan] tells what it contains.
//
//	sub, err := billing.Active(ctx, user.ID)
//	if errors.Is(err, db.ErrNotFound) { ... } // the free plan
func (p *Plugin) Active(ctx context.Context, referenceID string) (*Subscription, error) {
	return p.Auth().DB().First[Subscription](ctx, db.Eq("referenceId", referenceID), usable)
}

var usable = db.In("status", []Status{Active, Trialing})

func (p *Plugin) activeOrNil(ctx context.Context, referenceID string) (*Subscription, error) {
	return optional(p.Active(ctx, referenceID))
}

// optional turns a missing row into nil.
func optional[T any](v *T, err error) (*T, error) {
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return v, err
}
