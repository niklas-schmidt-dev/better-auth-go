package scim

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// DecommissionStatus says how far the retirement of a connection has come.
type DecommissionStatus string

const (
	Active      DecommissionStatus = "active"
	Reconciling DecommissionStatus = "reconciling"
	Complete    DecommissionStatus = "complete"
)

var (
	// ErrUnknownConnection reports a connection that has never been used. Pass its
	// provisioning domain to retire it all the same.
	ErrUnknownConnection = errors.New("scim: connection has no persisted binding")
	// ErrDomainMismatch reports a connection that belongs to another provisioning
	// domain.
	ErrDomainMismatch = errors.New("scim: connection is bound to another provisioning domain")
	// ErrLeaseLost reports that another process has taken over the retirement of a
	// connection.
	ErrLeaseLost = errors.New("scim: another process retires the connection")
)

// leaseDuration is how long a process may take for one batch before another one
// takes over.
const leaseDuration = 5 * time.Minute

// DecommissionInput names the connection to retire.
type DecommissionInput struct {
	ConnectionID string `json:"connectionId" check:"trim,nonempty,max=255"`
	// ProvisioningDomainID is required for a connection that may never have been
	// used. Otherwise it is only compared.
	ProvisioningDomainID string `json:"provisioningDomainId,omitzero" check:"optional,trim,nonempty,max=255"`
}

// DecommissionResult says how far the retirement has come.
type DecommissionResult struct {
	ConnectionID         string             `json:"connectionId"`
	ProvisioningDomainID string             `json:"provisioningDomainId"`
	Status               DecommissionStatus `json:"status"` // Reconciling or Complete
	DecommissionedAt     *time.Time         `json:"decommissionedAt"`
	CompletedAt          *time.Time         `json:"completedAt"`
	// RetryAfter is when to call again if another process is at work.
	RetryAfter      *time.Time `json:"retryAfter"`
	ReconciledUsers int        `json:"reconciledUsers"`
	Batches         int        `json:"batches"`
}

type plainResult DecommissionResult

// MarshalJSONTo implements json.MarshalerTo.
func (r *DecommissionResult) MarshalJSONTo(enc *jsontext.Encoder) error {
	if r.ConnectionID == "" { // see RetiredConnection
		return json.MarshalEncode(enc, struct {
			Status     DecommissionStatus `json:"status"`
			RetryAfter *time.Time         `json:"retryAfter"`
		}{r.Status, r.RetryAfter})
	}
	return json.MarshalEncode(enc, (*plainResult)(r))
}

func (c *connectionRow) result() DecommissionResult {
	out := DecommissionResult{
		ConnectionID: c.ConnectionID, ProvisioningDomainID: c.ProvisioningDomainID, Status: c.Status,
		DecommissionedAt: c.RetiredAt, CompletedAt: c.CompletedAt, ReconciledUsers: c.ReconciledUsers, Batches: c.Batches,
	}
	if c.Status == Reconciling {
		out.RetryAfter = c.LeaseExpiresAt
	}
	return out
}

func newDecommission(p *Plugin) *betterauth.Endpoint[DecommissionInput, DecommissionResult] {
	return betterauth.NewEndpoint(betterauth.Spec{
		Name: "decommissionSCIMConnection", Methods: []string{http.MethodPost},
	}, func(ctx context.Context, _ *betterauth.Request, in *DecommissionInput) (DecommissionResult, error) {
		if err := p.checkTransactions(ctx); err != nil {
			return DecommissionResult{}, err
		}
		return p.decommission(ctx, in.ConnectionID, in.ProvisioningDomainID)
	})
}

// decommission retires a connection for good. Its credentials stop working at
// once. Then the users of its domain are reconciled in batches, each in a
// transaction that also moves a cursor, so that an interrupted retirement goes on
// where it stopped. A lease keeps two processes from working at the same time.
func (p *Plugin) decommission(ctx context.Context, connection, domain string) (DecommissionResult, error) {
	row, lease, err := p.acquireLease(ctx, connection, domain)
	if err != nil {
		return DecommissionResult{}, err
	}
	for lease != "" && row.Status != Complete {
		if row, err = p.retireBatch(ctx, row.ID, lease); err != nil {
			p.releaseLease(context.WithoutCancel(ctx), connection, lease)
			return DecommissionResult{}, err
		}
	}
	return row.result(), nil
}

// updateConnection changes a row if nobody else has since it was read.
func (p *Plugin) updateConnection(ctx context.Context, c *connectionRow, set db.Patch) (*connectionRow, error) {
	set = maps.Clone(set)
	set["decommissionRevision"] = db.Add(1)
	return p.db().Update[connectionRow](ctx, set, db.Eq("id", c.ID), db.Eq("decommissionRevision", c.Revision))
}

// acquireLease returns the row of the connection and a lease. It is empty if there
// is nothing to do or another process is at work.
func (p *Plugin) acquireLease(ctx context.Context, connection, domain string) (*connectionRow, string, error) {
	lease := secret.RandomStringFrom(32, secret.Alphanumeric)
	for range 10 {
		at := js.Now()
		row, err := p.connectionRow(ctx, &connectionRow{
			ConnectionID: connection, ProvisioningDomainID: domain, Status: Complete, RetiredAt: &at, CompletedAt: &at,
		})
		if err != nil {
			return nil, "", err
		}
		if domain != "" && row.ProvisioningDomainID != domain {
			return nil, "", fmt.Errorf("%w: %q belongs to %q", ErrDomainMismatch, connection, row.ProvisioningDomainID)
		}
		busy := row.Status == Reconciling && row.LeaseID != nil && row.LeaseExpiresAt != nil && row.LeaseExpiresAt.After(at)
		if row.Status == Complete || busy {
			return row, "", nil
		}
		retired := at
		if row.RetiredAt != nil {
			retired = *row.RetiredAt
		}
		row, err = p.updateConnection(ctx, row, db.Patch{
			"decommissionStatus": Reconciling, "decommissionedAt": retired, "decommissionCompletedAt": nil,
			"decommissionLeaseId": lease, "decommissionLeaseExpiresAt": at.Add(leaseDuration),
		})
		if !errors.Is(err, db.ErrNotFound) {
			return row, lease, err
		}
	}
	return nil, "", fmt.Errorf("scim: connection %q changed repeatedly while it was retired; try again", connection)
}

// releaseLease lets another call go on after a failure. If that fails too, the
// lease expires.
func (p *Plugin) releaseLease(ctx context.Context, connection, lease string) {
	_, err := p.db().UpdateAll[connectionRow](ctx, db.Patch{
		"decommissionLeaseId": nil, "decommissionLeaseExpiresAt": nil, "decommissionRevision": db.Add(1),
	}, db.Eq("connectionKey", connectionKey(connection)), db.Eq("decommissionLeaseId", lease), db.Eq("decommissionStatus", Reconciling))
	if err != nil {
		p.log.WarnContext(ctx, "failed to release the lease of a SCIM connection", "connection", connection, "error", err)
	}
}

// retireBatch reconciles the next users and returns the row afterwards.
func (p *Plugin) retireBatch(ctx context.Context, id, lease string) (row *connectionRow, err error) {
	err = p.retry(ctx, "identity", func(ctx context.Context) error {
		if row, err = p.db().First[connectionRow](ctx, db.Eq("id", id)); err != nil {
			return err
		}
		if row.Status == Complete {
			return nil
		}
		if deref(row.LeaseID) != lease {
			return ErrLeaseLost
		}
		batch, err := p.nextBatch(ctx, row.ProvisioningDomainID, deref(row.Cursor))
		if err != nil {
			return err
		}
		if batch != nil {
			// Requests lock users first and the connection last. Any other order
			// could make a request and a retirement wait for each other.
			if err := p.lockUsers(ctx, row.ProvisioningDomainID, batch.scimUserIDs); err != nil {
				return err
			}
		}
		// The write keeps others from taking over while callbacks run, also if
		// they take longer than the lease.
		renewed := db.Patch{"decommissionLeaseExpiresAt": time.Now().Add(leaseDuration)}
		if row, err = p.updateLeased(ctx, row, lease, renewed); err != nil {
			return err
		}
		done := db.Patch{
			"decommissionStatus": Complete, "decommissionCompletedAt": js.Now(),
			"decommissionLeaseId": nil, "decommissionLeaseExpiresAt": nil, "decommissionRevision": db.Add(1),
		}
		if batch == nil {
			row, err = p.updateLeased(ctx, row, lease, done)
			return err
		}
		if err := p.reconcileUsers(ctx, row.ProvisioningDomainID, batch.scimUserIDs); err != nil {
			return err
		}
		subjects, err := findIn[subjectRow](ctx, p.db(), "userId", batch.userIDs)
		if err != nil {
			return err
		}
		for i := range subjects {
			if err := p.reconcileIdentity(ctx, &subjects[i]); err != nil {
				return err
			}
		}
		progress := db.Patch{"decommissionLeaseExpiresAt": time.Now().Add(leaseDuration), "decommissionRevision": db.Add(1)}
		if batch.last {
			progress = done
			progress["decommissionCompletedAt"] = js.Now()
		}
		progress["decommissionCursorUserId"] = batch.cursor()
		progress["decommissionReconciledUserCount"] = db.Add(len(batch.userIDs))
		progress["decommissionBatchCount"] = db.Add(1)
		row, err = p.updateLeased(ctx, row, lease, progress)
		return err
	})
	return row, err
}

func (p *Plugin) updateLeased(ctx context.Context, c *connectionRow, lease string, set db.Patch) (*connectionRow, error) {
	row, err := p.db().Update[connectionRow](ctx, set, db.Eq("id", c.ID), db.Eq("decommissionRevision", c.Revision),
		db.Eq("decommissionStatus", Reconciling), db.Eq("decommissionLeaseId", lease))
	if errors.Is(err, db.ErrNotFound) {
		return nil, ErrLeaseLost
	}
	return row, err
}
