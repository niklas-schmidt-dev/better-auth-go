package scim

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// ManagedConfig turns on the catalog: connections and their credentials live in
// the database and are managed with the endpoints of [CatalogAPI]. It is on when
// Secret is set.
type ManagedConfig struct {
	// Secret keys the digests under which tokens are stored. It has at least 32
	// characters. Changing it makes all tokens of the catalog invalid.
	Secret string
	// MaxActiveCredentials limits the credentials of a connection, so that a
	// rotation cannot leave many behind. It is 5 by default and 100 at most.
	MaxActiveCredentials int
	// LastUsedInterval is how old ManagedCredential.LastUsedAt gets before a
	// request updates it, 5 minutes by default.
	LastUsedInterval time.Duration
}

func (c *ManagedConfig) enabled() bool { return c.Secret != "" }

func (c *ManagedConfig) complete() error {
	if *c == (ManagedConfig{}) {
		return nil
	}
	if c.MaxActiveCredentials == 0 {
		c.MaxActiveCredentials = 5
	}
	if c.LastUsedInterval == 0 {
		c.LastUsedInterval = 5 * time.Minute
	}
	switch {
	case len(c.Secret) < 32:
		return errors.New("Managed.Secret must have at least 32 characters")
	case c.MaxActiveCredentials < 1 || c.MaxActiveCredentials > maxActiveCredentials:
		return errors.New("Managed.MaxActiveCredentials must be between 1 and 100")
	case c.LastUsedInterval < 0:
		return errors.New("Managed.LastUsedInterval must not be negative")
	}
	return nil
}

const (
	maxActiveCredentials    = 100
	managedConnectionPrefix = "ba_scim_connection_"
	managedCredentialPrefix = "ba_scim_credential_"
	hashVersion             = "v1"
	// managedAttempts bounds how often a change starts again after a conflict.
	managedAttempts = 5
)

// ErrCreationRequestUsed refuses to create a second connection for one
// CreationRequestID.
var ErrCreationRequestUsed = betterauth.NewError("SCIM_MANAGED_CREATION_REQUEST_ID_CONFLICT", "Managed SCIM connection creation request ID already exists")

// ManagedStatus is the state of a connection of the catalog.
type ManagedStatus string

const (
	ManagedActive          ManagedStatus = "active"
	ManagedDecommissioning ManagedStatus = "decommissioning"
	ManagedDecommissioned  ManagedStatus = "decommissioned"
)

// CredentialStatus is the state of a credential of the catalog.
type CredentialStatus string

const (
	CredentialActive         CredentialStatus = "active"
	CredentialExpired        CredentialStatus = "expired"
	CredentialRevoked        CredentialStatus = "revoked"
	CredentialDecommissioned CredentialStatus = "decommissioned"
)

// EventType says what has happened to a connection of the catalog.
type EventType string

const (
	ConnectionCreated         EventType = "connection.created"
	ConnectionDecommissioning EventType = "connection.decommissioning"
	ConnectionDecommissioned  EventType = "connection.decommissioned"
	CredentialIssued          EventType = "credential.issued"
	CredentialRotated         EventType = "credential.rotated"
	CredentialWasRevoked      EventType = "credential.revoked"
)

// ManagedConnection is a connection of the catalog.
type ManagedConnection struct {
	// CreationRequestID is the value the application has created it with.
	CreationRequestID     string        `json:"creationRequestId"`
	ConnectionID          string        `json:"connectionId"`
	ProvisioningDomainID  string        `json:"provisioningDomainId"`
	Status                ManagedStatus `json:"status"`
	CreatedAt             time.Time     `json:"createdAt"`
	CreatedBy             string        `json:"createdBy"`
	DecommissionStartedAt *time.Time    `json:"decommissionStartedAt"`
	DecommissionStartedBy *string       `json:"decommissionStartedBy"`
	DecommissionedAt      *time.Time    `json:"decommissionedAt"`
	DecommissionedBy      *string       `json:"decommissionedBy"`
}

func (c *ManagedConnectionRow) public() ManagedConnection {
	return ManagedConnection{
		c.CreationRequestID, c.ConnectionID, c.ProvisioningDomainID, c.Status, c.CreatedAt, c.CreatedBy,
		c.DecommissionStartedAt, c.DecommissionStartedBy, c.DecommissionedAt, c.DecommissionedBy,
	}
}

// ManagedCredential describes a credential of the catalog without its token.
type ManagedCredential struct {
	CredentialID string           `json:"credentialId"`
	Status       CredentialStatus `json:"status"`
	Scopes       []Scope          `json:"scopes"`
	ExpiresAt    time.Time        `json:"expiresAt"`
	CreatedAt    time.Time        `json:"createdAt"`
	CreatedBy    string           `json:"createdBy"`
	LastUsedAt   *time.Time       `json:"lastUsedAt"`
	RevokedAt    *time.Time       `json:"revokedAt"`
	RevokedBy    *string          `json:"revokedBy"`
}

func (c *ManagedCredentialRow) public(at time.Time) (*ManagedCredential, error) {
	scopes, err := c.scopes()
	if err != nil {
		return nil, err
	}
	status := c.Status
	if status == CredentialActive && !c.ExpiresAt.After(at) {
		status = CredentialExpired
	}
	return &ManagedCredential{
		c.CredentialID, status, scopes, c.ExpiresAt, c.CreatedAt, c.CreatedBy, c.LastUsedAt, c.RevokedAt, c.RevokedBy,
	}, nil
}

func (c *ManagedCredentialRow) scopes() ([]Scope, error) {
	var scopes []Scope
	if err := jsonx.Unmarshal([]byte(c.Scopes), &scopes); err != nil || !validScopes(scopes) {
		return nil, betterauth.Status(http.StatusInternalServerError, "Managed SCIM credential scope policy is invalid")
	}
	return scopes, nil
}

// ManagedEvent is an entry in the history of a connection.
type ManagedEvent struct {
	Sequence     int       `json:"sequence"`
	Type         EventType `json:"type"`
	ActorID      string    `json:"actorId"`
	CredentialID *string   `json:"credentialId"`
	CreatedAt    time.Time `json:"createdAt"`
}

// IssuedCredential holds a new token. It cannot be read again.
type IssuedCredential struct {
	Connection ManagedConnection  `json:"connection"`
	Credential *ManagedCredential `json:"credential"`
	Token      string             `json:"token"`
}

// ConnectionState is a connection with all credentials it ever had, newest first.
type ConnectionState struct {
	Connection  ManagedConnection    `json:"connection"`
	Credentials []*ManagedCredential `json:"credentials"`
}

// ConnectionList holds connections, newest first.
type ConnectionList struct {
	Connections []ManagedConnection `json:"connections"`
}

// EventList is a page of the history of a connection.
type EventList struct {
	Events []ManagedEvent `json:"events"`
	Limit  int            `json:"limit"`
	Offset int            `json:"offset"`
	Total  int            `json:"total"`
}

// RetiredConnection is a connection whose retirement has begun. If it was complete
// before, Decommission only has a status.
type RetiredConnection struct {
	ConnectionState
	Decommission *DecommissionResult `json:"decommission"`
}

// Policy limits a new credential.
type Policy struct {
	Scopes    []Scope   `json:"scopes" check:"nonempty" each:"oneof=scim.users.read scim.users.write scim.groups.read scim.groups.write"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func (c *Policy) check() error {
	if !c.ExpiresAt.After(time.Now()) {
		return betterauth.Status(http.StatusBadRequest, "Managed SCIM credential expiry must be in the future")
	}
	if len(unique(c.Scopes)) != len(c.Scopes) {
		return betterauth.Status(http.StatusBadRequest, "Managed SCIM credential scopes must be unique")
	}
	return nil
}

// ConnectionRef names a connection of the catalog. The domain is part of the name,
// so that an administrator of one cannot reach the connections of another.
type ConnectionRef struct {
	ConnectionID         string `json:"connectionId" check:"startswith=ba_scim_connection_,max=255"`
	ProvisioningDomainID string `json:"provisioningDomainId" check:"trim,nonempty,max=255"`
}

// CreateConnectionInput describes a connection and its first credential.
type CreateConnectionInput struct {
	// CreationRequestID is a value the application chooses and never uses again.
	// It finds the connection if the answer to the call gets lost.
	CreationRequestID    string `json:"creationRequestId" check:"trim,min=16,max=255"`
	ProvisioningDomainID string `json:"provisioningDomainId" check:"trim,nonempty,max=255"`
	// ActorID is who is responsible, for the history. It is not checked.
	ActorID string `json:"actorId" check:"trim,nonempty,max=255"`
	Policy
}

// ListConnectionsInput selects connections.
type ListConnectionsInput struct {
	ProvisioningDomainID string `json:"provisioningDomainId" check:"trim,nonempty,max=255"`
}

// RotateCredentialInput describes another credential of a connection. The others
// stay valid.
type RotateCredentialInput struct {
	ConnectionRef
	ActorID string `json:"actorId" check:"trim,nonempty,max=255"`
	Policy
}

// RevokeCredentialInput names a credential to revoke.
type RevokeCredentialInput struct {
	ConnectionRef
	CredentialID string `json:"credentialId" check:"startswith=ba_scim_credential_,max=255"`
	ActorID      string `json:"actorId" check:"trim,nonempty,max=255"`
}

// ListEventsInput selects a page of the history of a connection.
type ListEventsInput struct {
	ConnectionRef
	Limit  int `json:"limit" check:"int,min=1,max=100" default:"100"`
	Offset int `json:"offset" check:"int,min=0" default:"0"`
	// SortDirection is "asc" or "desc". Without it, the page holds the latest
	// events in the order in which they happened.
	SortDirection string `json:"sortDirection,omitzero" check:"optional,oneof=asc desc"`
}

// RetireConnectionInput names a connection of the catalog to retire.
type RetireConnectionInput struct {
	ConnectionRef
	ActorID string `json:"actorId" check:"trim,nonempty,max=255"`
}

// CatalogAPI holds the operations of the catalog. They can only be called from Go,
// and they trust the caller: check first that the current user may manage the
// provisioning domain.
type CatalogAPI struct {
	CreateConnection *betterauth.Endpoint[CreateConnectionInput, *IssuedCredential]
	ListConnections  *betterauth.Endpoint[ListConnectionsInput, *ConnectionList]
	GetConnection    *betterauth.Endpoint[ConnectionRef, *ConnectionState]
	RotateCredential *betterauth.Endpoint[RotateCredentialInput, *IssuedCredential]
	RevokeCredential *betterauth.Endpoint[RevokeCredentialInput, *ConnectionState]
	ListEvents       *betterauth.Endpoint[ListEventsInput, *EventList]
	// RetireConnection ends a connection of the catalog for good. If another
	// process is at work, or the call fails, call it again.
	RetireConnection *betterauth.Endpoint[RetireConnectionInput, *RetiredConnection]
}

func newCatalogAPI(p *Plugin) CatalogAPI {
	return CatalogAPI{
		CreateConnection: betterauth.NewEndpoint(serverOnly("createSCIMManagedConnection", true), managed(p, true, p.createConnection)),
		ListConnections:  betterauth.NewEndpoint(serverOnly("listSCIMManagedConnections", false), managed(p, false, p.listConnections)),
		GetConnection:    betterauth.NewEndpoint(serverOnly("getSCIMManagedConnection", false), managed(p, false, p.getConnection)),
		RotateCredential: betterauth.NewEndpoint(serverOnly("rotateSCIMManagedCredential", true), managed(p, true, p.rotateCredential)),
		RevokeCredential: betterauth.NewEndpoint(serverOnly("revokeSCIMManagedCredential", false), managed(p, true, p.revokeCredential)),
		ListEvents:       betterauth.NewEndpoint(serverOnly("listSCIMManagedConnectionEvents", false), managed(p, false, p.listEvents)),
		RetireConnection: betterauth.NewEndpoint(serverOnly("decommissionSCIMManagedConnection", false), managed(p, true, p.retireConnection)),
	}
}

func serverOnly(name string, noStore bool) betterauth.Spec {
	return betterauth.Spec{Name: name, Methods: []string{http.MethodPost}, NoStore: noStore}
}

// managed refuses calls while the catalog is off.
func managed[In, Out any](p *Plugin, writes bool, f func(ctx context.Context, in *In) (Out, error)) betterauth.Handler[In, Out] {
	return func(ctx context.Context, _ *betterauth.Request, in *In) (out Out, err error) {
		if writes {
			if err := p.checkTransactions(ctx); err != nil {
				return out, err
			}
		}
		if !p.config.Managed.enabled() {
			return out, betterauth.Status(http.StatusBadRequest, "SCIM managed connections are not configured")
		}
		return f(ctx, in)
	}
}

var errNoManagedConnection = betterauth.Status(http.StatusNotFound, "Managed SCIM connection not found")

func managedConflict(message string) error { return betterauth.Status(http.StatusConflict, message) }

func (p *Plugin) managedRow(ctx context.Context, ref ConnectionRef) (*ManagedConnectionRow, error) {
	row, err := p.db().First[ManagedConnectionRow](ctx, db.Eq("connectionId", ref.ConnectionID), db.Eq("provisioningDomainId", ref.ProvisioningDomainID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, errNoManagedConnection
	}
	return row, err
}

// changeManaged changes the row of a connection as long as nobody else has since
// it was read. It fails with errManagedChanged otherwise.
func (p *Plugin) changeManaged(ctx context.Context, c *ManagedConnectionRow, set db.Patch) (*ManagedConnectionRow, error) {
	if set == nil {
		set = db.Patch{}
	}
	set["revision"] = db.Add(1)
	row, err := p.db().Update[ManagedConnectionRow](ctx, set, db.Eq("id", c.ID), db.Eq("status", c.Status), db.Eq("revision", c.Revision))
	if errors.Is(err, db.ErrNotFound) {
		return nil, errManagedChanged
	}
	return row, err
}

var errManagedChanged = errors.New("scim: the managed connection changed concurrently")

// retryManaged runs a transaction until no other one gets in between.
func (p *Plugin) retryManaged(ctx context.Context, doing string, tx func(ctx context.Context) error) error {
	for range managedAttempts {
		if err := p.db().InTx(ctx, tx); !errors.Is(err, errManagedChanged) {
			return err
		}
	}
	return managedConflict("Managed SCIM connection changed repeatedly " + doing)
}

// logEvent adds to the history. Its sequence is the revision of the connection.
func (p *Plugin) logEvent(ctx context.Context, connection string, sequence int, typ EventType, actor, credential string, at time.Time) error {
	return p.db().Insert(ctx, &ManagedEventRow{
		ConnectionRowID: connection, Key: connection + ":" + strconv.Itoa(sequence), Sequence: sequence,
		Type: typ, ActorID: actor, CredentialID: pointer(credential), CreatedAt: at,
	})
}

// issued is a token with the row that stores its digest.
type issued struct {
	token string
	row   ManagedCredentialRow
}

func (p *Plugin) issue(policy Policy, actor string, at time.Time) (*issued, error) {
	scopes, err := jsonx.Marshal(policy.Scopes)
	if err != nil {
		return nil, err
	}
	id := managedCredentialPrefix + secret.RandomString(32)
	token := id + "." + secret.RandomString(48)
	return &issued{token, ManagedCredentialRow{
		CredentialID: id, TokenDigest: p.digest(token), HashVersion: hashVersion, Status: CredentialActive,
		Scopes: string(scopes), ExpiresAt: policy.ExpiresAt, CreatedAt: at, CreatedBy: actor,
	}}, nil
}

func (p *Plugin) digest(token string) string {
	return base64.RawURLEncoding.EncodeToString(secret.MAC([]byte(p.config.Managed.Secret), []byte(token)))
}

func (i *issued) result(c *ManagedConnectionRow) (*IssuedCredential, error) {
	credential, err := i.row.public(i.row.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &IssuedCredential{Connection: c.public(), Credential: credential, Token: i.token}, nil
}

// A credential that is active holds one of the slots of its connection. Since a
// slot key is unique, no race can lead to more credentials than slots.
func activeSlot(connection string, slot int) string {
	return connection + ":active:" + strconv.Itoa(slot)
}

func inactiveSlot(credential string) string { return credential + ":inactive" }

func (p *Plugin) createConnection(ctx context.Context, in *CreateConnectionInput) (*IssuedCredential, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	at := now()
	credential, err := p.issue(in.Policy, in.ActorID, at)
	if err != nil {
		return nil, err
	}
	connection := &ManagedConnectionRow{
		CreationRequestID: in.CreationRequestID, ConnectionID: managedConnectionPrefix + secret.RandomString(32),
		ProvisioningDomainID: in.ProvisioningDomainID, Status: ManagedActive, Revision: 2, CreatedAt: at, CreatedBy: in.ActorID,
	}
	used := ErrCreationRequestUsed.With(http.StatusConflict)
	requested := db.Eq("creationRequestId", in.CreationRequestID)
	err = p.db().InTx(ctx, func(ctx context.Context) error {
		if n, err := p.db().Count[ManagedConnectionRow](ctx, requested); err != nil {
			return err
		} else if n > 0 {
			return used
		}
		if err := p.db().Insert(ctx, connection); err != nil {
			return err
		}
		credential.row.ConnectionRowID, credential.row.SlotKey = connection.ID, activeSlot(connection.ID, 0)
		if err := p.db().Insert(ctx, &credential.row); err != nil {
			return err
		}
		if err := p.logEvent(ctx, connection.ID, 1, ConnectionCreated, in.ActorID, "", at); err != nil {
			return err
		}
		return p.logEvent(ctx, connection.ID, 2, CredentialIssued, in.ActorID, credential.row.CredentialID, at)
	})
	if errors.Is(err, db.ErrUnique) && !db.InTransaction(ctx) {
		if n, countErr := p.db().Count[ManagedConnectionRow](ctx, requested); countErr == nil && n > 0 {
			return nil, used
		}
	}
	if err != nil {
		return nil, err
	}
	return credential.result(connection)
}

func (p *Plugin) listConnections(ctx context.Context, in *ListConnectionsInput) (*ConnectionList, error) {
	rows, err := p.db().Find[ManagedConnectionRow](ctx,
		db.Eq("provisioningDomainId", in.ProvisioningDomainID), db.OrderByDesc("createdAt"), db.NoLimit())
	if err != nil {
		return nil, err
	}
	out := &ConnectionList{Connections: make([]ManagedConnection, len(rows))}
	for i := range rows {
		out.Connections[i] = rows[i].public()
	}
	return out, nil
}

func (p *Plugin) getConnection(ctx context.Context, in *ConnectionRef) (*ConnectionState, error) {
	row, err := p.managedRow(ctx, *in)
	if err != nil {
		return nil, err
	}
	return p.connectionState(ctx, row)
}

func (p *Plugin) connectionState(ctx context.Context, c *ManagedConnectionRow) (*ConnectionState, error) {
	rows, err := p.db().Find[ManagedCredentialRow](ctx, db.Eq("connectionRecordId", c.ID), db.OrderByDesc("createdAt"), db.NoLimit())
	if err != nil {
		return nil, err
	}
	out := &ConnectionState{Connection: c.public(), Credentials: make([]*ManagedCredential, len(rows))}
	at := time.Now()
	for i := range rows {
		if out.Credentials[i], err = rows[i].public(at); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (p *Plugin) rotateCredential(ctx context.Context, in *RotateCredentialInput) (*IssuedCredential, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	at := now()
	credential, err := p.issue(in.Policy, in.ActorID, at)
	if err != nil {
		return nil, err
	}
	var connection *ManagedConnectionRow
	err = p.retryManaged(ctx, "during credential rotation", func(ctx context.Context) error {
		row, err := p.managedRow(ctx, in.ConnectionRef)
		if err != nil {
			return err
		}
		if row.Status != ManagedActive {
			return managedConflict("Managed SCIM connection is not active")
		}
		if connection, err = p.changeManaged(ctx, row, nil); err != nil {
			return err
		}
		slot, err := p.freeSlot(ctx, row.ID, at)
		if err != nil {
			return err
		}
		credential.row.ConnectionRowID, credential.row.SlotKey = row.ID, slot
		if err := p.db().Insert(ctx, &credential.row); err != nil {
			return err
		}
		return p.logEvent(ctx, row.ID, connection.Revision, CredentialRotated, in.ActorID, credential.row.CredentialID, at)
	})
	if err != nil {
		return nil, err
	}
	return credential.result(connection)
}

// freeSlot returns the key of a slot for a new credential. Expired credentials
// give theirs up.
func (p *Plugin) freeSlot(ctx context.Context, connection string, at time.Time) (string, error) {
	rows, err := p.activeCredentials(ctx, connection)
	if err != nil {
		return "", err
	}
	var live []string
	for i := range rows {
		if rows[i].ExpiresAt.After(at) {
			live = append(live, rows[i].SlotKey)
			continue
		}
		if err := p.endCredential(ctx, &rows[i], db.Patch{"status": CredentialExpired}); err != nil {
			return "", err
		}
	}
	// The limit may be lower than when the credentials were issued.
	if limit := p.config.Managed.MaxActiveCredentials; len(live) < limit {
		for i := range limit {
			if slot := activeSlot(connection, i); !slices.Contains(live, slot) {
				return slot, nil
			}
		}
	}
	return "", managedConflict("Managed SCIM connection has the maximum number of active credentials")
}

func (p *Plugin) activeCredentials(ctx context.Context, connection string) ([]ManagedCredentialRow, error) {
	return p.db().Find[ManagedCredentialRow](ctx, db.Eq("connectionRecordId", connection), db.Eq("status", CredentialActive), db.NoLimit())
}

// endCredential makes a credential unusable and frees its slot.
func (p *Plugin) endCredential(ctx context.Context, c *ManagedCredentialRow, set db.Patch) error {
	set["activeSlotKey"] = inactiveSlot(c.CredentialID)
	_, err := p.db().Update[ManagedCredentialRow](ctx, set, db.Eq("id", c.ID), db.Eq("status", CredentialActive), db.Eq("activeSlotKey", c.SlotKey))
	if errors.Is(err, db.ErrNotFound) {
		return errManagedChanged
	}
	return err
}

func (p *Plugin) revokeCredential(ctx context.Context, in *RevokeCredentialInput) (*ConnectionState, error) {
	var connection *ManagedConnectionRow
	err := p.retryManaged(ctx, "during credential revocation", func(ctx context.Context) (err error) {
		if connection, err = p.managedRow(ctx, in.ConnectionRef); err != nil {
			return err
		}
		credential, err := p.db().First[ManagedCredentialRow](ctx, db.Eq("credentialId", in.CredentialID), db.Eq("connectionRecordId", connection.ID))
		if errors.Is(err, db.ErrNotFound) {
			return errNoManagedConnection
		}
		if err != nil || credential.Status == CredentialRevoked {
			return err
		}
		if connection.Status != ManagedActive || credential.Status != CredentialActive {
			return managedConflict("Managed SCIM credential is not active")
		}
		if connection, err = p.changeManaged(ctx, connection, nil); err != nil {
			return err
		}
		at := now()
		if err := p.endCredential(ctx, credential, db.Patch{"status": CredentialRevoked, "revokedAt": at, "revokedBy": in.ActorID}); err != nil {
			return err
		}
		return p.logEvent(ctx, connection.ID, connection.Revision, CredentialWasRevoked, in.ActorID, credential.CredentialID, at)
	})
	if err != nil {
		return nil, err
	}
	return p.connectionState(ctx, connection)
}

func (p *Plugin) listEvents(ctx context.Context, in *ListEventsInput) (*EventList, error) {
	connection, err := p.managedRow(ctx, in.ConnectionRef)
	if err != nil {
		return nil, err
	}
	where := db.Eq("connectionRecordId", connection.ID)
	order := db.OrderByDesc("sequence")
	if in.SortDirection == "asc" {
		order = db.OrderBy("sequence")
	}
	rows, err := p.db().Find[ManagedEventRow](ctx, where, order, db.Limit(in.Limit), db.Offset(in.Offset))
	if err != nil {
		return nil, err
	}
	if in.SortDirection == "" {
		slices.Reverse(rows)
	}
	out := &EventList{Events: make([]ManagedEvent, len(rows)), Limit: in.Limit, Offset: in.Offset}
	for i, e := range rows {
		out.Events[i] = ManagedEvent{e.Sequence, e.Type, e.ActorID, e.CredentialID, e.CreatedAt}
	}
	out.Total, err = p.db().Count[ManagedEventRow](ctx, where)
	return out, err
}

// retireConnection disables the credentials first. The connection stays in the
// status "decommissioning" until its users are reconciled, whatever happens.
func (p *Plugin) retireConnection(ctx context.Context, in *RetireConnectionInput) (*RetiredConnection, error) {
	connection, err := p.moveManaged(ctx, in, ManagedActive, "while decommissioning began")
	if err != nil {
		return nil, err
	}
	progress := &DecommissionResult{Status: Complete}
	if connection.Status != ManagedDecommissioned {
		if progress, err = p.decommission(ctx, connection.ConnectionID, connection.ProvisioningDomainID); err != nil {
			return nil, err
		}
		if progress.Status == Complete {
			if connection, err = p.moveManaged(ctx, in, ManagedDecommissioning, "while decommissioning completed"); err != nil {
				return nil, err
			}
		}
	}
	state, err := p.connectionState(ctx, connection)
	if err != nil {
		return nil, err
	}
	return &RetiredConnection{ConnectionState: *state, Decommission: progress}, nil
}

// moveManaged moves a connection from a status to the next one. If it is already
// further, nothing changes.
func (p *Plugin) moveManaged(ctx context.Context, in *RetireConnectionInput, from ManagedStatus, doing string) (*ManagedConnectionRow, error) {
	var connection *ManagedConnectionRow
	err := p.retryManaged(ctx, doing, func(ctx context.Context) (err error) {
		if connection, err = p.managedRow(ctx, in.ConnectionRef); err != nil || connection.Status != from {
			return err
		}
		at := now()
		if from == ManagedDecommissioning {
			connection, err = p.changeManaged(ctx, connection, db.Patch{"status": ManagedDecommissioned, "decommissionedAt": at, "decommissionedBy": in.ActorID})
			if err != nil {
				return err
			}
			return p.logEvent(ctx, connection.ID, connection.Revision, ConnectionDecommissioned, in.ActorID, "", at)
		}
		connection, err = p.changeManaged(ctx, connection, db.Patch{"status": ManagedDecommissioning, "decommissionStartedAt": at, "decommissionStartedBy": in.ActorID})
		if err != nil {
			return err
		}
		credentials, err := p.activeCredentials(ctx, connection.ID)
		if err != nil {
			return err
		}
		for i := range credentials {
			if err := p.endCredential(ctx, &credentials[i], db.Patch{"status": CredentialDecommissioned, "decommissionedAt": at}); err != nil {
				return err
			}
		}
		return p.logEvent(ctx, connection.ID, connection.Revision, ConnectionDecommissioning, in.ActorID, "", at)
	})
	return connection, err
}

// verifyManaged returns the directory a token of the catalog belongs to, or nil if
// it is not valid.
func (p *Plugin) verifyManaged(ctx context.Context, token string) (*Principal, error) {
	id, random, ok := strings.Cut(token, ".")
	if !ok || random == "" {
		return nil, nil
	}
	credential, err := p.db().First[ManagedCredentialRow](ctx, db.Eq("credentialId", id))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !secret.Equal(p.digest(token), credential.TokenDigest) || credential.HashVersion != hashVersion ||
		credential.Status != CredentialActive || expired(credential.ExpiresAt) {
		return nil, nil
	}
	connection, err := p.db().First[ManagedConnectionRow](ctx, db.Eq("id", credential.ConnectionRowID), db.Eq("status", ManagedActive))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	scopes, err := credential.scopes()
	if err != nil {
		return nil, err
	}
	p.recordUse(ctx, credential)
	return &Principal{ManagedBearer, connection.ConnectionID, connection.ProvisioningDomainID, id, scopes, credential.ExpiresAt}, nil
}

// recordUse updates LastUsedAt from time to time. A failure must not keep a
// directory out.
func (p *Plugin) recordUse(ctx context.Context, c *ManagedCredentialRow) {
	at := now()
	if c.LastUsedAt != nil && c.LastUsedAt.Add(p.config.Managed.LastUsedInterval).After(at) {
		return
	}
	_, err := p.db().UpdateAll[ManagedCredentialRow](ctx, db.Patch{"lastUsedAt": at},
		db.Eq("id", c.ID), db.Eq("status", CredentialActive), db.Eq("lastUsedAt", c.LastUsedAt))
	if err != nil {
		p.log.WarnContext(ctx, "failed to record the use of a SCIM credential", "credential", c.CredentialID, "error", err)
	}
}
