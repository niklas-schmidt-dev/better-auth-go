package scim

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// GroupAPI holds the endpoints for Groups. Calls from Go need the credential of a
// connection as well, see [betterauth.WithHeader].
type GroupAPI struct {
	CreateGroup *betterauth.Endpoint[CreateGroupInput, *Group]
	GetGroup    *betterauth.Endpoint[GetGroupInput, *Group]
	ListGroups  *betterauth.Endpoint[ListInput, *List[*Group]]
	// ReplaceGroup removes all members that the input does not have.
	ReplaceGroup *betterauth.Endpoint[ReplaceGroupInput, *Group]
	PatchGroup   *betterauth.Endpoint[PatchGroupInput, *Group]
	DeleteGroup  *betterauth.Endpoint[DeleteGroupInput, betterauth.None]
}

// CreateGroupInput describes a new Group.
type CreateGroupInput struct {
	GroupBody
	Selection
}

// GetGroupInput names a Group by the id the server has given it.
type GetGroupInput struct {
	GroupID string `path:"groupId"`
	Selection
}

// ReplaceGroupInput describes what takes the place of a Group.
type ReplaceGroupInput struct {
	GroupID string `path:"groupId"`
	GroupBody
	Selection
}

// PatchGroupInput changes a Group.
type PatchGroupInput struct {
	GroupID string `path:"groupId"`
	PatchBody
	Selection
}

// DeleteGroupInput names a Group.
type DeleteGroupInput struct {
	GroupID string `path:"groupId"`
}

func newGroupAPI(p *Plugin) GroupAPI {
	read, write := p.authenticate(GroupsRead), p.authenticate(GroupsWrite)
	return GroupAPI{
		CreateGroup:  betterauth.NewEndpoint(spec("createSCIMGroup", http.MethodPost, "/Groups", "Create SCIM Group", write), p.createGroup),
		GetGroup:     betterauth.NewEndpoint(spec("getSCIMGroup", http.MethodGet, "/Groups/{groupId}", "Get SCIM Group", read), p.getGroup),
		ListGroups:   betterauth.NewEndpoint(spec("listSCIMGroups", http.MethodGet, "/Groups", "List SCIM Groups", read), p.listGroups),
		ReplaceGroup: betterauth.NewEndpoint(spec("replaceSCIMGroup", http.MethodPut, "/Groups/{groupId}", "Replace SCIM Group", write), p.replaceGroup),
		PatchGroup:   betterauth.NewEndpoint(spec("patchSCIMGroup", http.MethodPatch, "/Groups/{groupId}", "Patch SCIM Group", write), p.patchGroup),
		DeleteGroup:  betterauth.NewEndpoint(spec("deleteSCIMGroup", http.MethodDelete, "/Groups/{groupId}", "Delete SCIM Group", write), p.deleteGroup),
	}
}

func (p *Plugin) groupRow(ctx context.Context, c *Principal, id string) (*GroupRow, error) {
	g, err := p.db().First[GroupRow](ctx, db.Eq("id", id), db.Eq("connectionId", c.ConnectionID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, notFound("SCIM Group not found")
	}
	if err == nil && g.ProvisioningDomainID != c.ProvisioningDomainID {
		return nil, errDomain("resources were created")
	}
	return g, err
}

// lockGroup makes the transaction the only one that changes a Group. It fails with
// errGroupChanged if another one has done so in the meantime.
func (p *Plugin) lockGroup(ctx context.Context, c *Principal, id string) (*GroupRow, error) {
	g, err := p.groupRow(ctx, c, id)
	if err != nil {
		return nil, err
	}
	locked, err := p.db().Update[GroupRow](ctx, db.Patch{"revision": db.Add(1)}, db.Eq("id", g.ID), db.Eq("revision", g.Revision))
	if errors.Is(err, db.ErrNotFound) {
		return nil, errGroupChanged
	}
	return locked, err
}

// lockedGroups are Groups that a transaction has locked.
type lockedGroups []*GroupRow

func (l lockedGroups) are(ids []string) bool {
	ids = unique(ids)
	return len(l) == len(ids) && !slices.ContainsFunc(l, func(g *GroupRow) bool { return !slices.Contains(ids, g.ID) })
}

// lockGroups locks Groups in the order of their ids. One that is gone counts as
// changed.
func (p *Plugin) lockGroups(ctx context.Context, c *Principal, ids []string) (lockedGroups, error) {
	ids = unique(ids)
	slices.Sort(ids)
	out := make(lockedGroups, len(ids))
	for i, id := range ids {
		g, err := p.lockGroup(ctx, c, id)
		if e, ok := errors.AsType[*Error](err); ok && e.Status == http.StatusNotFound {
			return nil, errGroupChanged
		}
		if err != nil {
			return nil, err
		}
		out[i] = g
	}
	return out, nil
}

// touchGroups sets the time of the last change of locked Groups.
func (p *Plugin) touchGroups(ctx context.Context, groups lockedGroups, at time.Time) error {
	ids := make([]string, len(groups))
	for i, g := range groups {
		ids[i] = g.ID
	}
	for chunk := range slices.Chunk(ids, chunkSize) {
		if _, err := p.db().UpdateAll[GroupRow](ctx, db.Patch{"updatedAt": at}, db.In("id", chunk)); err != nil {
			return err
		}
	}
	return nil
}

// checkGroupKeys fails if another Group of the connection has the name or external
// id of g.
func (p *Plugin) checkGroupKeys(ctx context.Context, g *GroupRow) error {
	other, err := p.db().First[GroupRow](ctx, db.Eq("displayNameKey", g.DisplayNameKey))
	if err == nil && other.ID != g.ID {
		return taken("SCIM Group displayName already exists")
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return err
	}
	if g.ExternalIDKey == nil {
		return nil
	}
	other, err = p.db().First[GroupRow](ctx, db.Eq("externalIdKey", *g.ExternalIDKey))
	if err == nil && other.ID != g.ID {
		return taken("SCIM Group externalId already exists")
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return err
	}
	return nil
}

func (g *GroupRow) name(displayName, externalID string) {
	g.DisplayName, g.DisplayNameKey = displayName, groupNameKey(g.ConnectionID, displayName)
	g.ExternalID, g.ExternalIDKey = pointer(externalID), groupExternalKey(g.ConnectionID, externalID)
}

// checkMembers fails if one of the ids is not a User of the connection.
func (p *Plugin) checkMembers(ctx context.Context, connection string, ids []string) error {
	found := 0
	for chunk := range slices.Chunk(ids, chunkSize) {
		n, err := p.db().Count[UserRow](ctx, db.In("id", chunk), db.Eq("connectionId", connection))
		if err != nil {
			return err
		}
		found += n
	}
	if found != len(ids) {
		return invalid(InvalidValue, "One or more Group members are invalid")
	}
	return nil
}

func (p *Plugin) memberIDs(ctx context.Context, groupID string) ([]string, error) {
	rows, err := p.db().Find[MemberRow](ctx, db.Eq("groupId", groupID), db.NoLimit())
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].SCIMUserID
	}
	return ids, err
}

func (p *Plugin) addMembers(ctx context.Context, g *GroupRow, ids []string, at time.Time) error {
	for _, id := range ids {
		err := p.db().Insert(ctx, &MemberRow{
			ConnectionID: g.ConnectionID, GroupID: g.ID, SCIMUserID: id, Key: memberKey(g.ConnectionID, g.ID, id), CreatedAt: at,
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *Plugin) dropMembers(ctx context.Context, g *GroupRow, ids []string) error {
	return deleteIn[MemberRow](ctx, p.db(), "scimUserId", ids, db.Eq("groupId", g.ID))
}

// replaceMembers makes ids the members of a Group that has the members current. It
// returns those that were added and removed.
func (p *Plugin) replaceMembers(ctx context.Context, g *GroupRow, current, ids []string, at time.Time) (added, removed []string, err error) {
	if err := p.checkMembers(ctx, g.ConnectionID, ids); err != nil {
		return nil, nil, err
	}
	added, removed = without(ids, current), without(current, ids)
	if err := p.dropMembers(ctx, g, removed); err != nil {
		return nil, nil, err
	}
	return added, removed, p.addMembers(ctx, g, added, at)
}

// without returns the values that are not in others.
func without(values, others []string) []string {
	known := newMemberSet(others).have
	var out []string
	for _, v := range values {
		if !known[v] {
			out = append(out, v)
		}
	}
	return out
}

// groupResources returns Groups as the response to a request. All members are read
// with one query, and only if the response shows them.
func (p *Plugin) groupResources(ctx context.Context, base string, rows []GroupRow, s *selection) ([]*Group, error) {
	members := map[string][]Member{}
	if len(rows) > 0 && s.wants("members") {
		var err error
		if members, err = p.membersOf(ctx, base, rows); err != nil {
			return nil, err
		}
	}
	out := make([]*Group, len(rows))
	for i, g := range rows {
		out[i] = &Group{
			Schemas: []string{GroupSchema}, ID: g.ID, ExternalID: deref(g.ExternalID), DisplayName: g.DisplayName, Members: members[g.ID],
			Meta: &Meta{ResourceType: groups.kind, Created: g.CreatedAt, LastModified: g.UpdatedAt, Location: location(base, groups, g.ID)},
		}
		if s == nil {
			continue
		}
		tree, err := s.apply(out[i])
		if err != nil {
			return nil, err
		}
		selected := &plainGroup{}
		if err := readSelected(tree, selected); err != nil {
			return nil, err
		}
		selected.selected = tree
		out[i] = (*Group)(selected)
	}
	return out, nil
}

func (p *Plugin) membersOf(ctx context.Context, base string, rows []GroupRow) (map[string][]Member, error) {
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	// One more than allowed is enough to find a Group that is too large.
	list, err := p.db().Find[MemberRow](ctx, db.In("groupId", ids), db.OrderBy("createdAt"), db.Limit(len(rows)*maxMembers+1))
	if err != nil {
		return nil, err
	}
	sizes := map[string]int{}
	userIDs := make([]string, len(list))
	for i, m := range list {
		userIDs[i] = m.SCIMUserID
		if sizes[m.GroupID]++; sizes[m.GroupID] > maxMembers {
			return nil, broken("Persisted SCIM Group membership exceeds the server limit")
		}
	}
	found, err := findIn[UserRow](ctx, p.db(), "id", unique(userIDs), db.Eq("connectionId", rows[0].ConnectionID))
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(found))
	for i := range found {
		names[found[i].ID] = found[i].DisplayName
	}
	out := make(map[string][]Member, len(rows))
	for _, m := range list {
		if name, ok := names[m.SCIMUserID]; ok {
			out[m.GroupID] = append(out[m.GroupID], Member{
				Value: m.SCIMUserID, Ref: location(base, users, m.SCIMUserID), Display: name, Type: users.kind,
			})
		}
	}
	return out, nil
}

// respond returns the resource of a Group that a request has written.
func (p *Plugin) respond(ctx context.Context, r *betterauth.Request, status int, g *GroupRow, s *selection) (*Group, error) {
	list, err := p.groupResources(ctx, r.BaseURL(), []GroupRow{*g}, s)
	if err != nil {
		return nil, err
	}
	located(r, status, location(r.BaseURL(), groups, g.ID))
	return list[0], nil
}

func (p *Plugin) createGroup(ctx context.Context, r *betterauth.Request, in *CreateGroupInput) (*Group, error) {
	c := caller(r)
	s, err := groups.parseSelection(&in.Selection)
	if err != nil {
		return nil, err
	}
	ids, err := in.userIDs()
	if err != nil {
		return nil, err
	}
	blank := GroupRow{ConnectionID: c.ConnectionID, ProvisioningDomainID: c.ProvisioningDomainID}
	blank.name(in.DisplayName, in.ExternalID)
	if err := p.checkGroupKeys(ctx, &blank); err != nil {
		return nil, err
	}
	var g *GroupRow
	err = p.retry(ctx, "Group", func(ctx context.Context) error {
		g = new(blank)
		if err := p.checkGroupKeys(ctx, g); err != nil {
			return err
		}
		at := now()
		g.OrderKey, g.CreatedAt, g.UpdatedAt = orderKey(), at, at
		if err := p.db().Insert(ctx, g); err != nil {
			return err
		}
		if err := p.lockUsers(ctx, c.ProvisioningDomainID, ids); err != nil {
			return err
		}
		if _, _, err := p.replaceMembers(ctx, g, nil, ids, at); err != nil {
			return err
		}
		return p.settleGroup(ctx, c, ids)
	})
	if err = orTaken(ctx, err, func(ctx context.Context) error { return p.checkGroupKeys(ctx, &blank) }); err != nil {
		return nil, err
	}
	return p.respond(ctx, r, http.StatusCreated, g, s)
}

// settleGroup runs at the end of a transaction that has changed a Group. ids are
// the Users whose access may have changed.
func (p *Plugin) settleGroup(ctx context.Context, c *Principal, ids []string) error {
	if err := p.reconcileUsers(ctx, c.ProvisioningDomainID, ids); err != nil {
		return err
	}
	return p.fence(ctx, c.ConnectionID)
}

func (p *Plugin) getGroup(ctx context.Context, r *betterauth.Request, in *GetGroupInput) (*Group, error) {
	g, err := p.groupRow(ctx, caller(r), in.GroupID)
	if err != nil {
		return nil, err
	}
	s, err := groups.parseSelection(&in.Selection)
	if err != nil {
		return nil, err
	}
	list, err := p.groupResources(ctx, r.BaseURL(), []GroupRow{*g}, s)
	if err != nil {
		return nil, err
	}
	return list[0], nil
}

func (p *Plugin) listGroups(ctx context.Context, r *betterauth.Request, in *ListInput) (*List[*Group], error) {
	q, err := groups.parseList(caller(r).ConnectionID, in)
	if err != nil {
		return nil, err
	}
	rows, total, err := page[GroupRow](ctx, p, q)
	if err != nil {
		return nil, err
	}
	list, err := p.groupResources(ctx, r.BaseURL(), rows, q.selection)
	if err != nil {
		return nil, err
	}
	return newList(list, total, q.start), nil
}

// storeGroup writes the name, external id and time of a Group.
func (p *Plugin) storeGroup(ctx context.Context, g *GroupRow, at time.Time) (*GroupRow, error) {
	stored, err := p.db().Update[GroupRow](ctx, db.Patch{
		"displayName": g.DisplayName, "displayNameKey": g.DisplayNameKey,
		"externalId": g.ExternalID, "externalIdKey": g.ExternalIDKey, "updatedAt": at,
	}, db.Eq("id", g.ID), db.Eq("connectionId", g.ConnectionID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, notFound("SCIM Group not found")
	}
	return stored, err
}

func (p *Plugin) replaceGroup(ctx context.Context, r *betterauth.Request, in *ReplaceGroupInput) (*Group, error) {
	c := caller(r)
	s, err := groups.parseSelection(&in.Selection)
	if err != nil {
		return nil, err
	}
	before, err := p.groupRow(ctx, c, in.GroupID)
	if err != nil {
		return nil, err
	}
	ids, err := in.userIDs()
	if err != nil {
		return nil, err
	}
	wanted := new(*before)
	wanted.name(in.DisplayName, in.ExternalID)
	if err := p.checkGroupKeys(ctx, wanted); err != nil {
		return nil, err
	}
	var g *GroupRow
	err = p.retry(ctx, "Group", func(ctx context.Context) error {
		if g, err = p.lockGroup(ctx, c, in.GroupID); err != nil {
			return err
		}
		at := now()
		if err := p.checkGroupKeys(ctx, wanted); err != nil {
			return err
		}
		current, err := p.memberIDs(ctx, g.ID)
		if err != nil {
			return err
		}
		if err := p.lockUsers(ctx, c.ProvisioningDomainID, slices.Concat(ids, current)); err != nil {
			return err
		}
		_, removed, err := p.replaceMembers(ctx, g, current, ids, at)
		if err != nil {
			return err
		}
		if g, err = p.storeGroup(ctx, wanted, at); err != nil {
			return err
		}
		return p.settleGroup(ctx, c, slices.Concat(ids, removed))
	})
	if err = orTaken(ctx, err, func(ctx context.Context) error { return p.checkGroupKeys(ctx, wanted) }); err != nil {
		return nil, err
	}
	return p.respond(ctx, r, http.StatusOK, g, s)
}

func (p *Plugin) patchGroup(ctx context.Context, r *betterauth.Request, in *PatchGroupInput) (*Group, error) {
	c := caller(r)
	s, err := groups.parseSelection(&in.Selection)
	if err != nil {
		return nil, err
	}
	if _, err := p.groupRow(ctx, c, in.GroupID); err != nil {
		return nil, err
	}
	steps, err := operations(r, in.Operations)
	if err != nil {
		return nil, err
	}
	if steps, err = expandNulls(steps, groupNullRule); err != nil {
		return nil, err
	}
	changes, onlyMembers, err := membershipChanges(steps)
	if err != nil {
		return nil, err
	}
	var g, wanted *GroupRow // wanted is what the last attempt was going to write
	err = p.retry(ctx, "Group", func(ctx context.Context) error {
		wanted = nil
		if g, err = p.lockGroup(ctx, c, in.GroupID); err != nil {
			return err
		}
		at := now()
		var affected []string
		if onlyMembers {
			if affected, err = p.changeMembers(ctx, c, g, changes, at); err != nil {
				return err
			}
		} else {
			wanted = new(*g)
			if affected, err = p.changeGroup(ctx, c, g, wanted, steps, at); err != nil {
				return err
			}
			if len(affected) == 0 && wanted.DisplayName == g.DisplayName && deref(wanted.ExternalID) == deref(g.ExternalID) {
				return p.fence(ctx, c.ConnectionID)
			}
			g = wanted
		}
		if len(affected) == 0 && onlyMembers {
			return p.fence(ctx, c.ConnectionID)
		}
		if g, err = p.storeGroup(ctx, g, at); err != nil {
			return err
		}
		return p.settleGroup(ctx, c, affected)
	})
	if wanted != nil {
		err = orTaken(ctx, err, func(ctx context.Context) error { return p.checkGroupKeys(ctx, wanted) })
	}
	if err != nil {
		return nil, err
	}
	return p.respond(ctx, r, http.StatusOK, g, s)
}

// changeMembers adds and removes members without reading the others. It returns
// the Users for whom something has changed.
func (p *Plugin) changeMembers(ctx context.Context, c *Principal, g *GroupRow, changes *memberChanges, at time.Time) ([]string, error) {
	if err := p.lockUsers(ctx, c.ProvisioningDomainID, changes.ids); err != nil {
		return nil, err
	}
	if err := p.checkMembers(ctx, c.ConnectionID, changes.added); err != nil {
		return nil, err
	}
	rows, err := findIn[MemberRow](ctx, p.db(), "scimUserId", changes.ids, db.Eq("groupId", g.ID))
	if err != nil {
		return nil, err
	}
	present := make(map[string]bool, len(rows))
	var added, removed []string
	for i := range rows {
		id := rows[i].SCIMUserID
		present[id] = true
		if !changes.wanted[id] {
			removed = append(removed, id)
		}
	}
	for _, id := range changes.ids {
		if changes.wanted[id] && !present[id] {
			added = append(added, id)
		}
	}
	if len(added) > 0 {
		n, err := p.db().Count[MemberRow](ctx, db.Eq("groupId", g.ID))
		if err != nil {
			return nil, err
		}
		if err := checkMemberCount(n + len(added) - len(removed)); err != nil {
			return nil, err
		}
	}
	if err := p.dropMembers(ctx, g, removed); err != nil {
		return nil, err
	}
	return slices.Concat(added, removed), p.addMembers(ctx, g, added, at)
}

// changeGroup applies operations that may change anything. It sets the new names
// in wanted and returns the Users whose access may have changed.
func (p *Plugin) changeGroup(ctx context.Context, c *Principal, g, wanted *GroupRow, steps []operation, at time.Time) ([]string, error) {
	current, err := p.memberIDs(ctx, g.ID)
	if err != nil {
		return nil, err
	}
	state := &groupState{id: g.ID, displayName: g.DisplayName, externalID: deref(g.ExternalID), members: newMemberSet(current)}
	if err := state.apply(steps); err != nil {
		return nil, err
	}
	if err := p.lockUsers(ctx, c.ProvisioningDomainID, slices.Concat(state.members.ids, current)); err != nil {
		return nil, err
	}
	wanted.name(state.displayName, state.externalID)
	if err := p.checkGroupKeys(ctx, wanted); err != nil {
		return nil, err
	}
	added, removed, err := p.replaceMembers(ctx, g, current, state.members.ids, at)
	if err != nil {
		return nil, err
	}
	affected := slices.Concat(added, removed)
	if state.displayName != g.DisplayName || state.externalID != deref(g.ExternalID) {
		// Roles may depend on the name.
		affected = slices.Concat(state.members.ids, affected)
	}
	return affected, nil
}

func (p *Plugin) deleteGroup(ctx context.Context, r *betterauth.Request, in *DeleteGroupInput) (none betterauth.None, err error) {
	c := caller(r)
	if _, err := p.groupRow(ctx, c, in.GroupID); err != nil {
		return none, err
	}
	err = p.retry(ctx, "Group", func(ctx context.Context) error {
		g, err := p.lockGroup(ctx, c, in.GroupID)
		if err != nil {
			return err
		}
		ids, err := p.memberIDs(ctx, g.ID)
		if err != nil {
			return err
		}
		if err := p.lockUsers(ctx, c.ProvisioningDomainID, ids); err != nil {
			return err
		}
		if _, err := p.db().Delete[MemberRow](ctx, db.Eq("groupId", g.ID)); err != nil {
			return err
		}
		if _, err := p.db().Delete[GroupRow](ctx, db.Eq("id", g.ID)); err != nil {
			return err
		}
		return p.settleGroup(ctx, c, ids)
	})
	if err == nil {
		r.SetStatus(http.StatusNoContent)
	}
	return none, err
}
