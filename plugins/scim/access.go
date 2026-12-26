package scim

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Projection gives provisioned users access to parts of the application. Without
// one, provisioning grants nothing.
//
// The functions run inside the transaction of the request, which their context
// carries, and an error undoes all of it. They may run more than once.
type Projection struct {
	// MapRoles returns the roles of the application that a Group stands for, if
	// any.
	MapRoles func(ctx context.Context, in RoleMapping) ([]string, error)
	// RoleExists confirms a role that MapRoles has returned. One that does not
	// exist is ignored. It is required if MapRoles is set.
	RoleExists func(ctx context.Context, in RoleQuery) (bool, error)
	// Reconcile brings the access of one user in one provisioning domain in line
	// with the complete state. It is required, and calling it again with the same
	// state must change nothing.
	Reconcile func(ctx context.Context, state AccessState) error
}

// GroupSource is a Group that a role comes from.
type GroupSource struct {
	ID          string
	ExternalID  string // empty if the directory has not set one
	DisplayName string
}

// RoleMapping asks for the roles of a User who is a member of a Group.
type RoleMapping struct {
	ConnectionID         string
	ProvisioningDomainID string
	SCIMUserID           string
	UserID               string
	Group                GroupSource
}

// RoleQuery asks whether a role exists.
type RoleQuery struct {
	ConnectionID         string
	ProvisioningDomainID string
	Role                 string
}

// Grant is a role and the Group it comes from.
type Grant struct {
	Role  string
	Group GroupSource
}

// AccessState is the access a user has to have in a provisioning domain.
type AccessState struct {
	ProvisioningDomainID string
	UserID               string
	// Active is false if no directory of the domain has the user as active. There
	// are no grants then.
	Active  bool
	Sources []Source // sorted by id, without those of retired connections
	Grants  []Grant
}

// batchSize is the number of users whose access is computed at once.
const batchSize = 50

// lockUsers makes the transaction the only one that changes the users behind some
// Users. All transactions lock them in the same order, so that they never wait for
// each other in a circle.
func (p *Plugin) lockUsers(ctx context.Context, domain string, scimUserIDs []string) error {
	rows, err := findIn[userRow](ctx, p.db(), "id", unique(scimUserIDs), db.Eq("provisioningDomainId", domain))
	if err != nil {
		return err
	}
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].UserID
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	subjects, err := findIn[subjectRow](ctx, p.db(), "userId", ids)
	if err != nil {
		return err
	}
	if len(subjects) != len(ids) {
		return errors.New("scim: a User has no subject")
	}
	slices.SortFunc(subjects, func(a, b subjectRow) int { return cmp.Compare(a.UserID, b.UserID) })
	at := js.Now()
	for i := range subjects {
		if _, err := p.lockSubject(ctx, &subjects[i], at); err != nil {
			return err
		}
	}
	return nil
}

// reconcileUsers computes the access of the users behind some Users, which have to
// be locked. Its queries are per batch, not per user.
func (p *Plugin) reconcileUsers(ctx context.Context, domain string, scimUserIDs []string) error {
	for batch := range slices.Chunk(unique(scimUserIDs), batchSize) {
		rows, err := p.db().Find[userRow](ctx, db.In("id", batch), db.Eq("provisioningDomainId", domain), db.NoLimit())
		if err != nil {
			return err
		}
		users := make(map[string]string, len(rows))
		for i := range rows {
			users[rows[i].ID] = rows[i].UserID
		}
		ids := make([]string, 0, len(batch))
		for _, id := range batch {
			if user := users[id]; user != "" {
				ids = append(ids, user)
			}
		}
		if err := p.reconcileAccess(ctx, domain, unique(ids)); err != nil {
			return err
		}
	}
	return nil
}

// reconcileAccess computes the access of users of the application.
func (p *Plugin) reconcileAccess(ctx context.Context, domain string, userIDs []string) error {
	if len(userIDs) == 0 {
		return nil
	}
	inDomain := db.Eq("provisioningDomainId", domain)
	sources, err := p.participating(ctx, db.In("userId", userIDs), inDomain)
	if err != nil {
		return err
	}
	stored, err := p.db().Find[grantRow](ctx, db.In("userId", userIDs), inDomain, db.NoLimit())
	if err != nil {
		return err
	}
	wanted, err := p.grants(ctx, domain, sources)
	if err != nil {
		return err
	}
	sourcesOfUser, storedOfUser := map[string][]userRow{}, map[string][]grantRow{}
	for _, u := range sources {
		sourcesOfUser[u.UserID] = append(sourcesOfUser[u.UserID], u)
	}
	for _, g := range stored {
		storedOfUser[g.UserID] = append(storedOfUser[g.UserID], g)
	}
	for _, id := range userIDs {
		if err := p.applyAccess(ctx, domain, id, sourcesOfUser[id], storedOfUser[id], wanted[id]); err != nil {
			return err
		}
	}
	return nil
}

// grant is a grantRow with the Group it comes from.
type grant struct {
	grantRow
	group GroupSource
}

// grants returns the roles that active Users get from their Groups, by user.
func (p *Plugin) grants(ctx context.Context, domain string, sources []userRow) (map[string][]grant, error) {
	mapRoles := p.config.Projection.MapRoles
	active := map[string]*userRow{}
	for i := range sources {
		if sources[i].Active {
			active[sources[i].ID] = &sources[i]
		}
	}
	if mapRoles == nil || len(active) == 0 {
		return nil, nil
	}
	members, err := findIn[memberRow](ctx, p.db(), "scimUserId", slices.Sorted(maps.Keys(active)))
	if err != nil {
		return nil, err
	}
	groupIDs := make([]string, len(members))
	for i := range members {
		groupIDs[i] = members[i].GroupID
	}
	rows, err := findIn[groupRow](ctx, p.db(), "id", unique(groupIDs), db.Eq("provisioningDomainId", domain))
	if err != nil {
		return nil, err
	}
	groups := make(map[string]*groupRow, len(rows))
	for i := range rows {
		groups[rows[i].ID] = &rows[i]
	}

	exists := map[RoleQuery]bool{}
	out := map[string][]grant{}
	for _, m := range members {
		u, g := active[m.SCIMUserID], groups[m.GroupID]
		if g == nil || g.ConnectionID != u.ConnectionID {
			continue
		}
		source := GroupSource{ID: g.ID, ExternalID: deref(g.ExternalID), DisplayName: g.DisplayName}
		roles, err := mapRoles(ctx, RoleMapping{
			ConnectionID: u.ConnectionID, ProvisioningDomainID: domain, SCIMUserID: u.ID, UserID: u.UserID, Group: source,
		})
		if err != nil {
			return nil, callback("SCIM role mapping failed", err)
		}
		names := make([]string, len(roles)) // the slice belongs to the application
		for i, role := range roles {
			names[i] = js.TrimSpace(role)
		}
		for _, role := range unique(names) {
			if role == "" {
				continue
			}
			q := RoleQuery{ConnectionID: u.ConnectionID, ProvisioningDomainID: domain, Role: role}
			ok, asked := exists[q]
			if !asked {
				if ok, err = p.config.Projection.RoleExists(ctx, q); err != nil {
					return nil, callback("SCIM role validation failed", err)
				}
				exists[q] = ok
			}
			if !ok {
				continue
			}
			value := cmp.Or(source.ExternalID, source.DisplayName)
			out[u.UserID] = append(out[u.UserID], grant{group: source, grantRow: grantRow{
				ConnectionID: u.ConnectionID, ProvisioningDomainID: domain, SCIMUserID: u.ID, UserID: u.UserID,
				SourceKind: "group", SourceID: g.ID, SourceValue: &value, Role: role,
				Key: scopedKey("scim-projection-grant", u.ConnectionID, u.ID, "group", g.ID, role),
			}})
		}
	}
	return out, nil
}

// applyAccess stores the grants of a user and hands the state to the application.
func (p *Plugin) applyAccess(ctx context.Context, domain, userID string, sources []userRow, stored []grantRow, wanted []grant) error {
	keep := make(map[string]bool, len(wanted))
	for i := range wanted {
		keep[wanted[i].Key] = true
	}
	var obsolete []string
	for i := range stored {
		if key := stored[i].Key; keep[key] {
			delete(keep, key) // what stays in keep is new
		} else {
			obsolete = append(obsolete, key)
		}
	}
	if err := deleteIn[grantRow](ctx, p.db(), "grantKey", obsolete, db.Eq("userId", userID), db.Eq("provisioningDomainId", domain)); err != nil {
		return err
	}
	at := js.Now()
	for i := range wanted {
		if g := &wanted[i]; keep[g.Key] {
			g.CreatedAt, g.UpdatedAt = at, at
			if err := p.db().Insert(ctx, &g.grantRow); err != nil {
				return err
			}
		}
	}
	reconcile := p.config.Projection.Reconcile
	if reconcile == nil {
		return nil
	}
	slices.SortFunc(wanted, func(a, b grant) int { return cmp.Compare(a.Key, b.Key) })
	state := AccessState{
		ProvisioningDomainID: domain, UserID: userID, Sources: sourcesOf(sources), Grants: make([]Grant, len(wanted)),
		Active: slices.ContainsFunc(sources, func(u userRow) bool { return u.Active }),
	}
	for i := range wanted {
		state.Grants[i] = Grant{Role: wanted[i].Role, Group: wanted[i].group}
	}
	return callback("SCIM projection reconciliation failed", reconcile(ctx, state))
}

// domainBatch is a part of the users of a provisioning domain, in the order of
// their ids.
type domainBatch struct {
	scimUserIDs []string // one for each user
	userIDs     []string
	last        bool
}

// nextBatch returns the users after a cursor, or nil if there are none.
func (p *Plugin) nextBatch(ctx context.Context, domain, cursor string) (*domainBatch, error) {
	where := []db.Query{db.Eq("provisioningDomainId", domain), db.OrderBy("userId"), db.Limit(batchSize + 1)}
	if cursor != "" {
		where = append(where, db.Gt("userId", cursor))
	}
	rows, err := p.db().Find[userRow](ctx, where...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	b := &domainBatch{last: len(rows) <= batchSize}
	for _, u := range rows[:min(len(rows), batchSize)] {
		if n := len(b.userIDs); n > 0 && b.userIDs[n-1] == u.UserID {
			continue
		}
		b.userIDs = append(b.userIDs, u.UserID)
		b.scimUserIDs = append(b.scimUserIDs, u.ID)
	}
	return b, nil
}

func (b *domainBatch) cursor() string { return b.userIDs[len(b.userIDs)-1] }

// ReconcileInput names a provisioning domain.
type ReconcileInput struct {
	ProvisioningDomainID string `json:"provisioningDomainId" check:"trim,nonempty,max=255"`
}

// ReconcileResult counts what was done.
type ReconcileResult struct {
	ProvisioningDomainID string `json:"provisioningDomainId"`
	ReconciledUsers      int    `json:"reconciledUsers"`
	Batches              int    `json:"batches"`
}

func newReconcile(p *Plugin) *betterauth.Endpoint[ReconcileInput, ReconcileResult] {
	return betterauth.NewEndpoint(betterauth.Spec{
		Name: "reconcileSCIMProjection", Methods: []string{http.MethodPost},
	}, p.reconcileDomain)
}

// reconcileDomain computes the access of all users of a domain again.
func (p *Plugin) reconcileDomain(ctx context.Context, _ *betterauth.Request, in *ReconcileInput) (ReconcileResult, error) {
	if err := p.checkTransactions(ctx); err != nil {
		return ReconcileResult{}, err
	}
	if p.config.Projection.Reconcile == nil {
		return ReconcileResult{}, errors.New("scim: Config.Projection is not set")
	}
	out := ReconcileResult{ProvisioningDomainID: in.ProvisioningDomainID}
	for cursor := ""; ; {
		b, err := p.nextBatch(ctx, in.ProvisioningDomainID, cursor)
		if err != nil || b == nil {
			return out, err
		}
		err = p.retry(ctx, "identity", func(ctx context.Context) error {
			if err := p.lockUsers(ctx, in.ProvisioningDomainID, b.scimUserIDs); err != nil {
				return err
			}
			return p.reconcileUsers(ctx, in.ProvisioningDomainID, b.scimUserIDs)
		})
		if err != nil {
			return ReconcileResult{}, err
		}
		out.Batches++
		out.ReconciledUsers += len(b.userIDs)
		if b.last {
			return out, nil
		}
		cursor = b.cursor()
	}
}
