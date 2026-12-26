// Package scim lets directories such as Okta and Microsoft Entra ID create, change
// and deactivate the users of an application. It implements the server side of
// SCIM 2.0 (RFC 7643 and 7644) with Users, Groups, PATCH and filters.
//
//	directories := scim.New(scim.Config{
//		Connections: []scim.Connection{{
//			ID:                   "workforce-acme",
//			ProvisioningDomainID: "workspace-acme",
//			Credentials:          []scim.Credential{{ID: "2026", Token: os.Getenv("ACME_SCIM_TOKEN")}},
//		}},
//	})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{directories},
//		...
//	})
//
// The directory is given the URL https://example.com/api/auth/scim/v2 and the
// token. When it deactivates a user in all connections, the user is signed out
// everywhere.
//
// Provisioning grants no access by itself. [Projection] turns the membership in
// Groups into roles of the application, and [Identity] links Users to existing
// users. Connections that come and go at run time belong into the catalog, see
// [ManagedConfig], or into a table of the application, see Config.VerifyToken.
//
// The database must support transactions.
package scim

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Config configures the plugin. At least one of Connections, VerifyToken and
// Managed has to be set.
type Config struct {
	// Connections are the directories known when the server starts.
	Connections []Connection
	// VerifyToken authenticates tokens that belong to no static credential, such
	// as OAuth access tokens. It returns nil for a token that is not valid, and an
	// error only if it cannot tell. The request holds the headers and the method.
	VerifyToken func(ctx context.Context, r *betterauth.Request, token string) (*Verification, error)
	// Managed turns on the catalog of connections in the database.
	Managed ManagedConfig

	Identity   Identity
	Projection Projection

	// AcceptEntraGroupSchema accepts the extra schema without attributes that the
	// classic provisioning client of Microsoft Entra ID adds to new Groups. It is
	// not stored.
	AcceptEntraGroupSchema bool
}

// Plugin is the SCIM server. The embedded structs hold its endpoints.
type Plugin struct {
	UserAPI
	GroupAPI
	DiscoveryAPI
	CatalogAPI

	// Reconcile runs Projection.Reconcile for all users of a provisioning domain,
	// for example after the rules for roles have changed. It can only be called
	// from Go.
	Reconcile *betterauth.Endpoint[ReconcileInput, *ReconcileResult]
	// Decommission ends a connection for good: its credentials stop working, and
	// its Users and Groups no longer count. If another process is at work, or the
	// call fails, call it again. It can only be called from Go. For connections of
	// the catalog use RetireConnection.
	Decommission *betterauth.Endpoint[DecommissionInput, *DecommissionResult]

	config       Config
	auth         *betterauth.Auth
	log          *slog.Logger
	maxBody      int64
	transactions atomic.Int32 // one of the constants below
}

// Whether the database has transactions.
const (
	unknown int32 = iota
	supported
	unsupported
)

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin {
	c.Connections = slices.Clone(c.Connections)
	return &Plugin{config: c}
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "scim" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if err := p.config.check(); err != nil {
		return err
	}
	p.auth, p.log, p.maxBody = reg.Auth(), reg.Config().Logger, reg.Config().Advanced.MaxBodyBytes
	p.UserAPI, p.GroupAPI, p.DiscoveryAPI, p.CatalogAPI = newUserAPI(p), newGroupAPI(p), newDiscoveryAPI(), newCatalogAPI(p)
	p.Reconcile, p.Decommission = newReconcile(p), newDecommission(p)
	reg.Endpoints(
		p.CreateUser, p.GetUser, p.ListUsers, p.ReplaceUser, p.PatchUser, p.DeleteUser,
		p.CreateGroup, p.GetGroup, p.ListGroups, p.ReplaceGroup, p.PatchGroup, p.DeleteGroup,
		p.ServiceProviderConfig, p.ListSchemas, p.GetSchema, p.ListResourceTypes, p.GetResourceType,
		p.CreateConnection, p.ListConnections, p.GetConnection, p.RotateCredential, p.RevokeCredential, p.ListEvents, p.RetireConnection,
		p.Reconcile, p.Decommission,
	)
	reg.Tables(tables(p.config.Managed.enabled())...)
	reg.OnInit(p.checkDatabase)
	reg.DatabaseHooks(betterauth.DatabaseHooks{User: betterauth.Hooks[betterauth.User]{BeforeDelete: p.forgetUser}})

	forDirectories := func(r *betterauth.Request) bool { return strings.HasPrefix(r.Path+"/", basePath) }
	reg.OnRequest(p.intercept)
	reg.Before(forDirectories, func(ctx context.Context, _ *betterauth.Request) error { return p.requireTransactions(ctx) })
	reg.After(forDirectories, func(_ context.Context, r *betterauth.Request) error {
		r.SetValue(protocolKey{}, true)
		if err := r.Err(); err != nil {
			return asAnswer(err)
		}
		return nil
	})
	reg.OnResponse(func(ctx context.Context, _ *http.Request, res *betterauth.Response) error {
		if r, ok := betterauth.RequestFrom(ctx); ok && r.Value(protocolKey{}) != nil {
			res.Header.Set("Content-Type", mediaType)
		}
		return nil
	})
	return nil
}

// forgetUser runs in the transaction that deletes a user. Databases with foreign
// keys would do the same.
func (p *Plugin) forgetUser(ctx context.Context, u *betterauth.User) error {
	of := db.Eq("userId", u.ID)
	rows, err := p.db().Find[UserRow](ctx, of, db.NoLimit())
	if err != nil {
		return err
	}
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	if err := deleteIn[MemberRow](ctx, p.db(), "scimUserId", ids); err != nil {
		return err
	}
	if _, err := p.db().Delete[GrantRow](ctx, of); err != nil {
		return err
	}
	if _, err := p.db().Delete[UserRow](ctx, of); err != nil {
		return err
	}
	if _, err := p.db().Delete[TombstoneRow](ctx, of); err != nil {
		return err
	}
	_, err = p.db().Delete[SubjectRow](ctx, of)
	return err
}

// protocolKey marks requests that an endpoint for directories has answered.
type protocolKey struct{}

func (p *Plugin) db() *db.Conn { return p.auth.DB() }

const noTransactions = "The scim plugin requires a database adapter with native transaction support."

// ErrNoTransactions is returned by operations that write if the database has no
// transactions.
var ErrNoTransactions = betterauth.NewError("SCIM_REQUIRES_NATIVE_TRANSACTIONS", noTransactions)

func (p *Plugin) checkDatabase(ctx context.Context) error {
	if p.lacksTransactions(ctx) {
		p.log.ErrorContext(ctx, noTransactions+" SCIM routes and SCIM connection changes will return 501.")
	}
	return nil
}

// lacksTransactions remembers the answer of the database. If that cannot be
// reached, the operation fails for that reason soon enough.
func (p *Plugin) lacksTransactions(ctx context.Context) bool {
	if known := p.transactions.Load(); known != unknown {
		return known == unsupported
	}
	if db.InTransaction(ctx) {
		return false // the one of the caller may hold the only connection
	}
	tx, err := p.db().Driver().Begin(ctx)
	switch {
	case errors.Is(err, db.ErrNoTransactions):
		p.transactions.Store(unsupported)
		return true
	case err == nil:
		p.transactions.Store(supported)
		err = tx.Rollback(ctx)
	}
	if err != nil {
		p.log.WarnContext(ctx, "failed to ask the database for transactions", "error", err)
	}
	return false
}

// requireTransactions fails in the format of the protocol, checkTransactions in
// that of calls from Go.
func (p *Plugin) requireTransactions(ctx context.Context) error {
	if p.lacksTransactions(ctx) {
		return refuse(http.StatusNotImplemented, "", noTransactions)
	}
	return nil
}

func (p *Plugin) checkTransactions(ctx context.Context) error {
	if p.lacksTransactions(ctx) {
		return ErrNoTransactions.With(http.StatusNotImplemented)
	}
	return nil
}

func (c *Config) check() error {
	if err := c.Managed.complete(); err != nil {
		return err
	}
	switch p := &c.Projection; {
	case len(c.Connections) == 0 && c.VerifyToken == nil && !c.Managed.enabled():
		return errors.New("one of Connections, VerifyToken and Managed is required")
	case p.MapRoles != nil && p.RoleExists == nil:
		return errors.New("Projection.MapRoles needs Projection.RoleExists")
	case p.Reconcile == nil && (p.MapRoles != nil || p.RoleExists != nil):
		return errors.New("Projection.Reconcile is required to apply roles")
	}
	ids, tokens := map[string]bool{}, map[string]bool{}
	for i := range c.Connections {
		connection := &c.Connections[i]
		if err := connection.check(tokens, c.VerifyToken != nil); err != nil {
			return fmt.Errorf("connection %q: %w", connection.ID, err)
		}
		if ids[connection.ID] {
			return fmt.Errorf("connection %q: the id is not unique", connection.ID)
		}
		ids[connection.ID] = true
	}
	return nil
}

const idRule = "must have between 1 and 255 characters and no blanks around it"

// check adds the tokens of the connection to tokens, which holds those of others.
func (c *Connection) check(tokens map[string]bool, hasVerifier bool) error {
	switch {
	case !validID(c.ID):
		return errors.New("the id " + idRule)
	case strings.HasPrefix(c.ID, managedConnectionPrefix):
		return errors.New("the prefix " + managedConnectionPrefix + " is reserved for the catalog")
	case c.ProvisioningDomainID != "" && !validID(c.ProvisioningDomainID):
		return errors.New("ProvisioningDomainID " + idRule)
	case len(c.Credentials) == 0 && !hasVerifier:
		return errors.New("Credentials or Config.VerifyToken is required")
	}
	ids := map[string]bool{}
	for i := range c.Credentials {
		credential := &c.Credentials[i]
		fail := func(text string) error { return fmt.Errorf("credential %q: %s", credential.ID, text) }
		switch {
		case !validID(credential.ID):
			return fail("the id " + idRule)
		case ids[credential.ID]:
			return fail("the id is not unique")
		case credential.Token == "" || strings.ContainsFunc(credential.Token, isSpace):
			return fail("the token is empty or contains blanks")
		case tokens[credential.Token]:
			return fail("the token is used twice")
		case credential.Scopes != nil && !validScopes(credential.Scopes):
			return fail("the scopes are empty, repeated or unknown")
		}
		ids[credential.ID], tokens[credential.Token] = true, true
	}
	return nil
}
