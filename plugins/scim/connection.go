package scim

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Scope is a permission of a credential.
type Scope string

const (
	UsersRead   Scope = "scim.users.read"
	UsersWrite  Scope = "scim.users.write"
	GroupsRead  Scope = "scim.groups.read"
	GroupsWrite Scope = "scim.groups.write"
)

// AllScopes returns every scope.
func AllScopes() []Scope { return []Scope{UsersRead, UsersWrite, GroupsRead, GroupsWrite} }

func validScopes(scopes []Scope) bool {
	return len(scopes) > 0 && len(unique(scopes)) == len(scopes) &&
		!slices.ContainsFunc(scopes, func(s Scope) bool { return !slices.Contains(AllScopes(), s) })
}

// Connection is a directory that provisions users. Everything it creates belongs
// to it, and other connections do not see it.
type Connection struct {
	// ID is stored with every resource and must never change or be used again for
	// another directory.
	ID string
	// ProvisioningDomainID is the part of the application that the connection
	// provisions, such as a workspace. Several connections may share one. The
	// default is ID. It is fixed by the first request of the connection.
	ProvisioningDomainID string
	// Credentials are accepted for this connection. There may be none if
	// Config.VerifyToken knows some.
	Credentials []Credential
}

func (c Connection) domain() string {
	if c.ProvisioningDomainID == "" {
		return c.ID
	}
	return c.ProvisioningDomainID
}

// Credential is a bearer token of a directory.
type Credential struct {
	// ID identifies the credential in a [Principal], so that logs need not name
	// the token.
	ID string
	// Token is the secret. Keep it out of the source code.
	Token string
	// Scopes limits what the credential may do. The default is everything.
	Scopes []Scope
	// ExpiresAt ends the credential, for a rotation in steps. The zero time never
	// does.
	ExpiresAt time.Time
}

// PrincipalKind says how a directory was authenticated.
type PrincipalKind string

const (
	StaticBearer  PrincipalKind = "static-bearer"  // by Connection.Credentials
	OAuthBearer   PrincipalKind = "oauth-bearer"   // by Config.VerifyToken
	ManagedBearer PrincipalKind = "managed-bearer" // by the catalog, see ManagedConfig
)

// Principal is the directory that sent a request.
type Principal struct {
	Kind                 PrincipalKind
	ConnectionID         string
	ProvisioningDomainID string
	CredentialID         string
	Scopes               []Scope
	ExpiresAt            time.Time // zero if it never does
}

type principalKey struct{}

// PrincipalFrom returns the directory that sent the request of ctx. Database hooks
// and callbacks can use it.
func PrincipalFrom(ctx context.Context) (*Principal, bool) {
	r, ok := betterauth.RequestFrom(ctx)
	if !ok {
		return nil, false
	}
	p, ok := r.Value(principalKey{}).(*Principal)
	return p, ok
}

// Verification is what Config.VerifyToken knows about a valid token.
type Verification struct {
	// ConnectionID names a connection of Config.Connections. For one that only the
	// application knows, leave it empty and set Connection.
	ConnectionID string
	// Connection is a connection of the application. Its id must not be one of
	// Config.Connections, and both ids are required. Its credentials are ignored.
	Connection *Connection

	CredentialID string
	Scopes       []Scope
	ExpiresAt    time.Time // zero if it never does
}

// maxID is the longest identifier of a connection, credential or domain.
const maxID = 255

func validID(id string) bool {
	return id != "" && js.Len(id) <= maxID && js.TrimSpace(id) == id
}

func expired(t time.Time) bool { return !t.IsZero() && !t.After(time.Now()) }

// authenticate returns the middleware for endpoints that need a scope.
func (p *Plugin) authenticate(scope Scope) betterauth.Middleware {
	return func(ctx context.Context, r *betterauth.Request) error {
		principal, err := p.principal(ctx, r)
		if err != nil {
			return err
		}
		if !slices.Contains(principal.Scopes, scope) {
			return refuse(http.StatusForbidden, "", "The SCIM bearer token is missing the "+string(scope)+" scope")
		}
		row, err := p.bind(ctx, principal)
		if err != nil {
			return err
		}
		if row.Status != Active {
			return unauthorized("SCIM connection is decommissioned")
		}
		r.SetValue(principalKey{}, principal)
		return nil
	}
}

func unauthorized(detail string) error {
	return refuse(http.StatusUnauthorized, "", detail).WithHeader("WWW-Authenticate", `Bearer realm="SCIM"`)
}

// bearerToken returns the token in an Authorization header, or "".
func bearerToken(header string) string {
	token, ok := cutPrefixFold(header, "Bearer")
	trimmed := strings.TrimLeftFunc(token, isSpace)
	if !ok || len(trimmed) == len(token) {
		return ""
	}
	return trimmed
}

func (p *Plugin) principal(ctx context.Context, r *betterauth.Request) (*Principal, error) {
	token := bearerToken(r.Header.Get("Authorization"))
	if token == "" {
		return nil, unauthorized("SCIM bearer token is required")
	}
	principal := p.static(token)
	if principal != nil {
		return principal, nil
	}
	var err error
	if strings.HasPrefix(token, managedCredentialPrefix) {
		// Such a token never reaches the application.
		if p.config.Managed.enabled() {
			principal, err = p.verifyManaged(ctx, token)
		}
	} else if verify := p.config.VerifyToken; verify != nil {
		var v *Verification
		if v, err = verify(ctx, token); v != nil && err == nil {
			principal = p.verified(v)
		}
	}
	if err != nil {
		return nil, err
	}
	if principal == nil {
		return nil, unauthorized("Invalid SCIM bearer token")
	}
	return principal, nil
}

// static compares the token with all configured ones, so that the time it takes
// tells nothing about them.
func (p *Plugin) static(token string) *Principal {
	var found *Principal
	for i := range p.config.Connections {
		c := &p.config.Connections[i]
		for j := range c.Credentials {
			credential := &c.Credentials[j]
			if !secret.Equal(credential.Token, token) || expired(credential.ExpiresAt) {
				continue
			}
			scopes := credential.Scopes
			if scopes == nil {
				scopes = AllScopes()
			}
			found = &Principal{StaticBearer, c.ID, c.domain(), credential.ID, scopes, credential.ExpiresAt}
		}
	}
	return found
}

// verified checks what the application has returned. An invalid answer is treated
// like an invalid token.
func (p *Plugin) verified(v *Verification) *Principal {
	c := v.Connection
	configured := func(id string) *Connection {
		if i := slices.IndexFunc(p.config.Connections, func(c Connection) bool { return c.ID == id }); i >= 0 {
			return &p.config.Connections[i]
		}
		return nil
	}
	switch {
	case (c == nil) == (v.ConnectionID == ""), !validID(v.CredentialID), !validScopes(v.Scopes), expired(v.ExpiresAt):
		return nil
	case c == nil:
		if c = configured(v.ConnectionID); c == nil {
			return nil
		}
	case !validID(c.ID), !validID(c.ProvisioningDomainID), strings.HasPrefix(c.ID, managedConnectionPrefix), configured(c.ID) != nil:
		return nil
	}
	return &Principal{OAuthBearer, c.ID, c.domain(), v.CredentialID, v.Scopes, v.ExpiresAt}
}

func errDomain(event string) error {
	return conflict("The connection provisioningDomainId changed after " + event)
}

// bind returns the row of a connection and creates it for the first request.
func (p *Plugin) bind(ctx context.Context, principal *Principal) (*connectionRow, error) {
	row, err := p.connectionRow(ctx, &connectionRow{
		ConnectionID: principal.ConnectionID, ProvisioningDomainID: principal.ProvisioningDomainID, Status: Active,
	})
	if err != nil {
		return nil, err
	}
	if row.ProvisioningDomainID != principal.ProvisioningDomainID {
		return nil, errDomain("the connection was first used")
	}
	return row, nil
}

// connectionRow returns the row of a connection. If there is none it stores
// initial, of which one of several concurrent callers wins.
func (p *Plugin) connectionRow(ctx context.Context, initial *connectionRow) (*connectionRow, error) {
	row, err := p.findConnection(ctx, initial.ConnectionID)
	if !errors.Is(err, db.ErrNotFound) {
		return row, err
	}
	if initial.ProvisioningDomainID == "" {
		return nil, fmt.Errorf("%w: %q", ErrUnknownConnection, initial.ConnectionID)
	}
	initial.ConnectionKey, initial.CreatedAt = connectionKey(initial.ConnectionID), js.Now()
	if err = p.db().Insert(ctx, initial); err == nil {
		return initial, nil
	}
	if !errors.Is(err, db.ErrUnique) {
		return nil, err
	}
	return p.findConnection(ctx, initial.ConnectionID)
}

func (p *Plugin) findConnection(ctx context.Context, id string) (*connectionRow, error) {
	return p.db().First[connectionRow](ctx, db.Eq("connectionKey", connectionKey(id)))
}

// fence fails if the connection has been retired in the meantime. It is the last
// step of every transaction that writes for a connection: the update makes a
// retirement wait for the transaction, or the other way round.
func (p *Plugin) fence(ctx context.Context, connection string) error {
	_, err := p.tryFence(ctx, connection)
	if errors.Is(err, db.ErrNotFound) {
		return refuse(http.StatusUnauthorized, "", "SCIM connection is decommissioned")
	}
	return err
}

func (p *Plugin) tryFence(ctx context.Context, connection string) (*connectionRow, error) {
	return p.db().Update[connectionRow](ctx, db.Patch{"decommissionRevision": db.Add(1)},
		db.Eq("connectionKey", connectionKey(connection)), db.Eq("connectionId", connection), db.Eq("decommissionStatus", Active))
}

// retired returns which of the connections no longer count.
func (p *Plugin) retired(ctx context.Context, connections []string) (map[string]bool, error) {
	rows, err := findIn[connectionRow](ctx, p.db(), "connectionId", unique(connections))
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for i := range rows {
		if rows[i].Status != Active {
			out[rows[i].ConnectionID] = true
		}
	}
	return out, nil
}
