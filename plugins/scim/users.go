package scim

import (
	"context"
	"errors"
	"net/http"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// UserAPI holds the endpoints for Users. Calls from Go need the credential of a
// connection as well, see [betterauth.WithHeader].
type UserAPI struct {
	// CreateUser links the User to the user that Identity.Resolve names, or creates
	// one. If the connection has an inactive User with the same external id, that
	// one is replaced.
	CreateUser *betterauth.Endpoint[CreateUserInput, *User]
	GetUser    *betterauth.Endpoint[GetUserInput, *User]
	ListUsers  *betterauth.Endpoint[ListInput, *List[*User]]
	// ReplaceUser clears all attributes that the input does not have.
	ReplaceUser *betterauth.Endpoint[ReplaceUserInput, *User]
	PatchUser   *betterauth.Endpoint[PatchUserInput, *User]
	// DeleteUser removes the User and its access, not the user of the application.
	DeleteUser *betterauth.Endpoint[DeleteUserInput, betterauth.None]
}

// CreateUserInput describes a new User.
type CreateUserInput struct {
	UserBody
	Selection
}

// GetUserInput names a User by the id the server has given it.
type GetUserInput struct {
	UserID string `path:"userId"`
	Selection
}

// ReplaceUserInput describes what takes the place of a User.
type ReplaceUserInput struct {
	UserID string `path:"userId"`
	UserBody
	Selection
}

// PatchUserInput changes a User.
type PatchUserInput struct {
	UserID string `path:"userId"`
	PatchBody
	Selection
}

// DeleteUserInput names a User.
type DeleteUserInput struct {
	UserID string `path:"userId"`
}

func newUserAPI(p *Plugin) UserAPI {
	read, write := p.authenticate(UsersRead), p.authenticate(UsersWrite)
	return UserAPI{
		CreateUser:  betterauth.NewEndpoint(spec("createSCIMUser", http.MethodPost, "/Users", "Create SCIM User", write), p.createUser),
		GetUser:     betterauth.NewEndpoint(spec("getSCIMUser", http.MethodGet, "/Users/{userId}", "Get SCIM User", read), p.getUser),
		ListUsers:   betterauth.NewEndpoint(spec("listSCIMUsers", http.MethodGet, "/Users", "List SCIM Users", read), p.listUsers),
		ReplaceUser: betterauth.NewEndpoint(spec("replaceSCIMUser", http.MethodPut, "/Users/{userId}", "Replace SCIM User", write), p.replaceUser),
		PatchUser:   betterauth.NewEndpoint(spec("patchSCIMUser", http.MethodPatch, "/Users/{userId}", "Patch SCIM User", write), p.patchUser),
		DeleteUser:  betterauth.NewEndpoint(spec("deleteSCIMUser", http.MethodDelete, "/Users/{userId}", "Delete SCIM User", write), p.deleteUser),
	}
}

// caller returns the directory that sent the request.
func caller(r *betterauth.Request) *Principal { return r.Value(principalKey{}).(*Principal) }

func (p *Plugin) userRow(ctx context.Context, c *Principal, id string) (*UserRow, error) {
	u, err := p.db().First[UserRow](ctx, db.Eq("id", id), db.Eq("connectionId", c.ConnectionID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, notFound("SCIM User not found")
	}
	if err == nil && u.ProvisioningDomainID != c.ProvisioningDomainID {
		return nil, errDomain("resources were created")
	}
	return u, err
}

// checkUserKeys fails if another User of the connection has the user name or
// external id of u.
func (p *Plugin) checkUserKeys(ctx context.Context, u *UserRow) error {
	other, err := p.db().First[UserRow](ctx, db.Eq("userNameKey", u.UserNameKey))
	if err == nil && other.ID != u.ID {
		return taken("SCIM User userName already exists")
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return err
	}
	if u.ExternalIDKey == nil {
		return nil
	}
	other, err = p.db().First[UserRow](ctx, db.Eq("externalIdKey", *u.ExternalIDKey))
	if err == nil && other.ID != u.ID {
		return taken("SCIM User externalId already exists")
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return err
	}
	return nil
}

func (p *Plugin) checkEmail(ctx context.Context, address, userID string) error {
	other, err := p.auth.Users.ByEmail(ctx, address)
	if err == nil && other.ID != userID {
		return taken("A Better Auth User already uses this email")
	}
	if errors.Is(err, db.ErrNotFound) {
		return nil
	}
	return err
}

// checkLinked fails if the connection already has a User for a user.
func (p *Plugin) checkLinked(ctx context.Context, connection, userID string) error {
	n, err := p.db().Count[UserRow](ctx, db.Eq("connectionUserKey", connectionUserKey(connection, userID)))
	if err == nil && n > 0 {
		return taken("This connection already provisions the resolved Better Auth User")
	}
	return err
}

// orTaken explains why a write failed. If the reason is that another request has
// taken a name or address in the meantime, check finds out after the rollback.
func orTaken(ctx context.Context, err error, check func(ctx context.Context) error) error {
	if err == nil {
		return nil
	}
	if _, refused := errors.AsType[*betterauth.Error](err); refused {
		return err
	}
	if _, stored := errors.AsType[*db.AfterCommitError](err); stored || ctx.Err() != nil {
		return err
	}
	if reason := check(ctx); isType(reason, Uniqueness) {
		return reason
	}
	return err
}

// updateProfile gives the user of the application the name and address of a User
// that decides on them. Nobody has proved to own a new address.
func (p *Plugin) updateProfile(ctx context.Context, u *UserRow, at time.Time) error {
	gone := conflict("The linked Better Auth User no longer exists")
	user, err := p.auth.Users.Get(ctx, u.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return gone
	}
	if err != nil {
		return err
	}
	if err := p.checkEmail(ctx, u.PrimaryEmail, user.ID); err != nil {
		return err
	}
	set := db.Patch{"email": u.PrimaryEmail, "name": u.DisplayName, "updatedAt": at}
	if user.Email != u.PrimaryEmail {
		set["emailVerified"] = false
	}
	_, err = p.auth.Users.Update(ctx, user.ID, set)
	if errors.Is(err, db.ErrNotFound) || errors.Is(err, betterauth.ErrCancelWrite) {
		return gone
	}
	return err
}

// settle runs at the end of a transaction that has changed a User: access and
// lifecycle follow, and the connection must still be there.
func (p *Plugin) settle(ctx context.Context, c *Principal, s *SubjectRow) error {
	if err := p.reconcileAccess(ctx, c.ProvisioningDomainID, []string{s.UserID}); err != nil {
		return err
	}
	if err := p.reconcileIdentity(ctx, s); err != nil {
		return err
	}
	return p.fence(ctx, c.ConnectionID)
}

func (p *Plugin) createUser(ctx context.Context, r *betterauth.Request, in *CreateUserInput) (*User, error) {
	c := caller(r)
	s, err := users.parseSelection(&in.Selection)
	if err != nil {
		return nil, err
	}
	rec := newRecord(&in.UserBody)
	u, err := p.reviveUser(ctx, c, rec)
	if err == nil && u == nil {
		u, err = p.insertUser(ctx, c, rec)
	}
	if err != nil {
		return nil, err
	}
	located(r, http.StatusCreated, location(r.BaseURL(), users, u.ID))
	return u.resource(r.BaseURL(), s)
}

func (p *Plugin) insertUser(ctx context.Context, c *Principal, rec *record) (*UserRow, error) {
	blank := UserRow{ConnectionID: c.ConnectionID, ProvisioningDomainID: c.ProvisioningDomainID}
	if err := rec.write(&blank); err != nil {
		return nil, err
	}
	if err := p.checkUserKeys(ctx, &blank); err != nil {
		return nil, err
	}
	link, tombstone, err := p.resolve(ctx, ResolveInput{c.ConnectionID, c.ProvisioningDomainID, rec.user()})
	if err != nil {
		return nil, err
	}

	var u *UserRow
	insert := func(ctx context.Context) error {
		u = new(blank)
		if err := p.checkUserKeys(ctx, u); err != nil {
			return err
		}
		if err := p.linkUser(ctx, u, link); err != nil {
			return err
		}
		at := now()
		subject, err := p.lockUser(ctx, u.UserID, at)
		if err != nil {
			return err
		}
		u.ConnectionUserKey, u.OrderKey, u.CreatedAt, u.UpdatedAt = connectionUserKey(c.ConnectionID, u.UserID), orderKey(), at, at
		if err := p.db().Insert(ctx, u); err != nil {
			return err
		}
		if link == nil || link.Profile == ManageProfile {
			if subject, err = p.claimProfile(ctx, subject, u.ID, at); err != nil {
				return err
			}
			if link != nil {
				if err := p.updateProfile(ctx, u, at); err != nil {
					return err
				}
			}
		}
		if tombstone != "" {
			if _, err := p.db().Delete[TombstoneRow](ctx, db.Eq("id", tombstone)); err != nil {
				return err
			}
		}
		return p.settle(ctx, c, subject)
	}
	err = p.retry(ctx, "identity", insert)
	if link != nil && errors.Is(err, db.ErrUnique) {
		// Two connections may link a user for the first time at once. The one that
		// was slower finds the subject of the other.
		if n, countErr := p.db().Count[SubjectRow](ctx, db.Eq("userId", link.UserID)); countErr == nil && n > 0 {
			err = p.retry(ctx, "identity", insert)
		}
	}
	return u, orTaken(ctx, err, func(ctx context.Context) error {
		if err := p.checkUserKeys(ctx, &blank); err != nil {
			return err
		}
		if link == nil {
			return p.checkEmail(ctx, blank.PrimaryEmail, "")
		}
		return p.checkLinked(ctx, c.ConnectionID, link.UserID)
	})
}

// linkUser sets the user of the application, whom it creates without a link.
func (p *Plugin) linkUser(ctx context.Context, u *UserRow, link *Link) error {
	if link == nil {
		if err := p.checkEmail(ctx, u.PrimaryEmail, ""); err != nil {
			return err
		}
		user := &betterauth.User{Email: u.PrimaryEmail, Name: u.DisplayName}
		err := p.auth.Users.Create(ctx, user, betterauth.ProvisioningSource{Method: "scim"})
		u.UserID = user.ID
		return err
	}
	user, err := p.auth.Users.Get(ctx, link.UserID)
	if errors.Is(err, db.ErrNotFound) {
		return conflict("The resolved Better Auth User does not exist")
	}
	if err != nil {
		return err
	}
	u.UserID = user.ID
	return p.checkLinked(ctx, u.ConnectionID, user.ID)
}

// reviveUser replaces the inactive User with the external id of rec. Directories
// create a User again after they have deactivated it. It returns nil if there is
// none.
func (p *Plugin) reviveUser(ctx context.Context, c *Principal, rec *record) (*UserRow, error) {
	key := userExternalKey(c.ConnectionID, rec.externalID)
	if key == nil {
		return nil, nil
	}
	find := func(ctx context.Context) (*UserRow, error) {
		u, err := p.db().First[UserRow](ctx, db.Eq("externalIdKey", *key))
		if errors.Is(err, db.ErrNotFound) {
			return nil, nil
		}
		if err == nil && u.ProvisioningDomainID != c.ProvisioningDomainID {
			return nil, errDomain("resources were created")
		}
		return u, err
	}
	retained, err := find(ctx)
	if err != nil || retained == nil || retained.Active {
		return nil, err
	}
	var out *UserRow
	err = p.retry(ctx, "identity", func(ctx context.Context) error {
		out = nil
		u, err := find(ctx)
		if err != nil || u == nil {
			return err
		}
		if u.Active {
			return taken("SCIM User externalId already exists")
		}
		out, err = p.overwrite(ctx, c, u, rec, db.Eq("externalIdKey", *key), db.Eq("active", false))
		return err
	})
	return out, p.orUserTaken(ctx, err, retained, rec)
}

// overwrite replaces the User in a row. It fails with errIdentityChanged if the
// row does not match guard any more.
func (p *Plugin) overwrite(ctx context.Context, c *Principal, u *UserRow, rec *record, guard ...db.Query) (*UserRow, error) {
	at := now()
	subject, err := p.lockUser(ctx, u.UserID, at)
	if err != nil {
		return nil, err
	}
	return p.store(ctx, c, u, rec, subject, at, guard...)
}

// store writes a changed User. The subject has to be locked.
func (p *Plugin) store(ctx context.Context, c *Principal, u *UserRow, rec *record, subject *SubjectRow, at time.Time, guard ...db.Query) (*UserRow, error) {
	changed := new(*u)
	if err := rec.write(changed); err != nil {
		return nil, err
	}
	if err := p.checkUserKeys(ctx, changed); err != nil {
		return nil, err
	}
	if deref(subject.ProfileSourceID) == u.ID {
		if err := p.updateProfile(ctx, changed, at); err != nil {
			return nil, err
		}
	}
	stored, err := p.db().Update[UserRow](ctx, db.Patch{
		"userName": changed.UserName, "userNameKey": changed.UserNameKey,
		"primaryEmail": changed.PrimaryEmail, "workEmailValueIndex": changed.WorkEmailIndex, "emailValueIndex": changed.EmailIndex,
		"displayName": changed.DisplayName, "formattedName": changed.FormattedName,
		"givenName": changed.GivenName, "familyName": changed.FamilyName,
		"serializedEmails": changed.Emails, "serializedAttributes": changed.Attributes,
		"externalId": changed.ExternalID, "externalIdKey": changed.ExternalIDKey,
		"active": changed.Active, "updatedAt": at,
	}, append(guard, db.Eq("id", u.ID), db.Eq("connectionId", c.ConnectionID))...)
	if errors.Is(err, db.ErrNotFound) {
		if len(guard) > 0 {
			return nil, errIdentityChanged
		}
		return nil, notFound("SCIM User not found")
	}
	if err != nil {
		return nil, err
	}
	return stored, p.settle(ctx, c, subject)
}

// orUserTaken is orTaken for a write that changes u to rec.
func (p *Plugin) orUserTaken(ctx context.Context, err error, u *UserRow, rec *record) error {
	return orTaken(ctx, err, func(ctx context.Context) error {
		changed := new(*u)
		if err := rec.write(changed); err != nil {
			return err
		}
		if err := p.checkUserKeys(ctx, changed); err != nil {
			return err
		}
		subject, err := p.subject(ctx, u.UserID)
		if err != nil || deref(subject.ProfileSourceID) != u.ID {
			return err
		}
		return p.checkEmail(ctx, changed.PrimaryEmail, u.UserID)
	})
}

func (p *Plugin) getUser(ctx context.Context, r *betterauth.Request, in *GetUserInput) (*User, error) {
	u, err := p.userRow(ctx, caller(r), in.UserID)
	if err != nil {
		return nil, err
	}
	s, err := users.parseSelection(&in.Selection)
	if err != nil {
		return nil, err
	}
	return u.resource(r.BaseURL(), s)
}

func (p *Plugin) listUsers(ctx context.Context, r *betterauth.Request, in *ListInput) (*List[*User], error) {
	c := caller(r)
	q, err := users.parseList(c.ConnectionID, in)
	if err != nil {
		return nil, err
	}
	rows, total, err := page[UserRow](ctx, p, q)
	if err != nil {
		return nil, err
	}
	list := make([]*User, len(rows))
	for i := range rows {
		if list[i], err = rows[i].resource(r.BaseURL(), q.selection); err != nil {
			return nil, err
		}
	}
	return newList(list, total, q.start), nil
}

// page returns the rows of a page and the number of all matches.
func page[T db.Model](ctx context.Context, p *Plugin, q *listQuery) ([]T, int, error) {
	total, err := p.db().Count[T](ctx, q.where...)
	if err != nil || q.count == 0 {
		return nil, total, err
	}
	rows, err := p.db().Find[T](ctx, q.page()...)
	return rows, total, err
}

func (p *Plugin) replaceUser(ctx context.Context, r *betterauth.Request, in *ReplaceUserInput) (*User, error) {
	c := caller(r)
	s, err := users.parseSelection(&in.Selection)
	if err != nil {
		return nil, err
	}
	u, err := p.userRow(ctx, c, in.UserID)
	if err != nil {
		return nil, err
	}
	rec := newRecord(&in.UserBody)
	var out *UserRow
	err = p.retry(ctx, "identity", func(ctx context.Context) error {
		current, err := p.userRow(ctx, c, u.ID)
		if err != nil {
			return err
		}
		out, err = p.overwrite(ctx, c, current, rec)
		return err
	})
	if err := p.orUserTaken(ctx, err, u, rec); err != nil {
		return nil, err
	}
	located(r, http.StatusOK, location(r.BaseURL(), users, out.ID))
	return out.resource(r.BaseURL(), s)
}

func (p *Plugin) patchUser(ctx context.Context, r *betterauth.Request, in *PatchUserInput) (*User, error) {
	c := caller(r)
	s, err := users.parseSelection(&in.Selection)
	if err != nil {
		return nil, err
	}
	u, err := p.userRow(ctx, c, in.UserID)
	if err != nil {
		return nil, err
	}
	steps, err := operations(r, in.Operations)
	if err != nil {
		return nil, err
	}
	var out *UserRow
	var rec *record // what the last attempt was going to write
	err = p.retry(ctx, "identity", func(ctx context.Context) error {
		rec = nil
		current, subject, err := p.lockUserRow(ctx, c, u.ID)
		if err != nil {
			return err
		}
		before, err := current.record()
		if err != nil {
			return err
		}
		after, err := applyToUser(before, steps)
		if err != nil {
			return err
		}
		if !after.changes(before) {
			out = current
			return p.fence(ctx, c.ConnectionID)
		}
		rec = after
		out, err = p.store(ctx, c, current, after, subject, subject.UpdatedAt)
		return err
	})
	if rec != nil {
		err = p.orUserTaken(ctx, err, u, rec)
	}
	if err != nil {
		return nil, err
	}
	located(r, http.StatusOK, location(r.BaseURL(), users, out.ID))
	return out.resource(r.BaseURL(), s)
}

// lockUserRow locks the subject of a User and returns the User as it is after
// that.
func (p *Plugin) lockUserRow(ctx context.Context, c *Principal, id string) (*UserRow, *SubjectRow, error) {
	before, err := p.userRow(ctx, c, id)
	if err != nil {
		return nil, nil, err
	}
	subject, err := p.subject(ctx, before.UserID)
	if err != nil {
		return nil, nil, err
	}
	if subject, err = p.lockSubject(ctx, subject, now()); err != nil {
		return nil, nil, err
	}
	u, err := p.userRow(ctx, c, id)
	if err == nil && u.UserID != before.UserID {
		err = conflict("The SCIM User identity changed concurrently")
	}
	return u, subject, err
}

func (p *Plugin) deleteUser(ctx context.Context, r *betterauth.Request, in *DeleteUserInput) (none betterauth.None, err error) {
	c := caller(r)
	if _, err := p.userRow(ctx, c, in.UserID); err != nil {
		return none, err
	}
	err = p.retry(ctx, "Group", func(ctx context.Context) error { return p.removeUser(ctx, c, in.UserID) })
	if err == nil {
		r.SetStatus(http.StatusNoContent)
	}
	return none, err
}

func (p *Plugin) removeUser(ctx context.Context, c *Principal, id string) error {
	memberships := func() ([]string, error) {
		rows, err := p.db().Find[MemberRow](ctx, db.Eq("scimUserId", id), db.NoLimit())
		ids := make([]string, len(rows))
		for i := range rows {
			ids[i] = rows[i].GroupID
		}
		return ids, err
	}
	// Groups are locked before users everywhere, so that nobody waits in a circle.
	groupIDs, err := memberships()
	if err != nil {
		return err
	}
	locked, err := p.lockGroups(ctx, c, groupIDs)
	if err != nil {
		return err
	}
	u, subject, err := p.lockUserRow(ctx, c, id)
	if err != nil {
		return err
	}
	if groupIDs, err = memberships(); err != nil {
		return err
	}
	if !locked.are(groupIDs) {
		return errGroupChanged
	}

	at := subject.UpdatedAt
	if err := p.bury(ctx, u, subject, at); err != nil {
		return err
	}
	if _, err := p.db().Delete[MemberRow](ctx, db.Eq("scimUserId", id)); err != nil {
		return err
	}
	if err := p.touchGroups(ctx, locked, at); err != nil {
		return err
	}
	if _, err := p.db().Delete[GrantRow](ctx, db.Eq("scimUserId", id)); err != nil {
		return err
	}
	if _, err := p.db().Delete[UserRow](ctx, db.Eq("id", id)); err != nil {
		return err
	}
	if subject, err = p.releaseProfile(ctx, subject, id, at); err != nil {
		return err
	}
	return p.settle(ctx, c, subject)
}
