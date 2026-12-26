package scim

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Identity connects provisioned Users to users of the application.
type Identity struct {
	// Resolve decides whether a new User belongs to an existing user. It runs
	// before the transaction. Return nil to create a user, which is the default.
	//
	// Never link by an email address alone: a directory can claim any address.
	Resolve func(ctx context.Context, in ResolveInput) (*Link, error)
	// Reconcile is told whether a user is still active in any directory, for
	// applications that keep such a state. ctx carries the transaction of the
	// request, and an error undoes all of it. Sessions of an inactive user end in
	// any case.
	Reconcile func(ctx context.Context, state LifecycleState) error
}

// ResolveInput describes a User that a directory creates.
type ResolveInput struct {
	ConnectionID         string
	ProvisioningDomainID string
	// User is normalized. It has no ID yet.
	User User
}

// Link names the user a new User belongs to.
type Link struct {
	UserID string
	// Profile says whether the directory decides on name and email address of the
	// user. Only one connection can.
	Profile ProfileAuthority
}

// ProfileAuthority says who decides on the profile of a linked user.
type ProfileAuthority string

const (
	PreserveProfile ProfileAuthority = "preserve"
	ManageProfile   ProfileAuthority = "manage"
)

// Source is a User that is linked to a user of the application.
type Source struct {
	ID                   string // of the User
	ConnectionID         string
	ProvisioningDomainID string
	Active               bool
}

func sourcesOf(rows []userRow) []Source {
	out := make([]Source, len(rows))
	for i, u := range rows {
		out[i] = Source{u.ID, u.ConnectionID, u.ProvisioningDomainID, u.Active}
	}
	slices.SortFunc(out, func(a, b Source) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// LifecycleState is what all directories together say about a user.
type LifecycleState struct {
	UserID string
	// Active is true while one of the sources is.
	Active bool
	// ProfileSourceID is the source that decides on the profile, if any does.
	ProfileSourceID string
	Sources         []Source // sorted by id, without those of retired connections
}

// subject returns the row that the Users linked to a user share.
func (p *Plugin) subject(ctx context.Context, userID string) (*subjectRow, error) {
	s, err := p.db().First[subjectRow](ctx, db.Eq("userId", userID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, broken("The SCIM User subject is missing")
	}
	return s, err
}

// lockSubject makes the transaction the only one that changes a user. It fails
// with errIdentityChanged if somebody else has since s was read.
func (p *Plugin) lockSubject(ctx context.Context, s *subjectRow, at time.Time) (*subjectRow, error) {
	return p.updateSubject(ctx, s, db.Patch{"updatedAt": at})
}

func (p *Plugin) updateSubject(ctx context.Context, s *subjectRow, set db.Patch, where ...db.Query) (*subjectRow, error) {
	set["revision"] = db.Add(1)
	out, err := p.db().Update[subjectRow](ctx, set, append(where, db.Eq("id", s.ID), db.Eq("revision", s.Revision))...)
	if errors.Is(err, db.ErrNotFound) {
		return nil, errIdentityChanged
	}
	return out, err
}

// lockUser is lockSubject for a user who may not have a subject yet.
func (p *Plugin) lockUser(ctx context.Context, userID string, at time.Time) (*subjectRow, error) {
	s, err := p.db().First[subjectRow](ctx, db.Eq("userId", userID))
	if errors.Is(err, db.ErrNotFound) {
		s = &subjectRow{UserID: userID, Revision: 1, CreatedAt: at, UpdatedAt: at}
		return s, p.db().Insert(ctx, s)
	}
	if err != nil {
		return nil, err
	}
	return p.lockSubject(ctx, s, at)
}

// claimProfile makes a User the one that decides on the profile.
func (p *Plugin) claimProfile(ctx context.Context, s *subjectRow, scimUserID string, at time.Time) (*subjectRow, error) {
	if source := deref(s.ProfileSourceID); source != "" && source != scimUserID {
		return nil, taken("Another SCIM source already manages this User profile")
	}
	return p.updateSubject(ctx, s, db.Patch{"profileSourceId": scimUserID, "updatedAt": at}, db.Eq("profileSourceId", nil))
}

// releaseProfile is the opposite. It does nothing if the User does not decide.
func (p *Plugin) releaseProfile(ctx context.Context, s *subjectRow, scimUserID string, at time.Time) (*subjectRow, error) {
	if deref(s.ProfileSourceID) != scimUserID {
		return s, nil
	}
	return p.updateSubject(ctx, s, db.Patch{"profileSourceId": nil, "updatedAt": at}, db.Eq("profileSourceId", scimUserID))
}

// resolve finds the user for a new User. Without a link it is to be created. The
// tombstone is that of an earlier User with the same external id.
func (p *Plugin) resolve(ctx context.Context, in ResolveInput) (link *Link, tombstone string, err error) {
	if key := userExternalKey(in.ConnectionID, in.User.ExternalID); key != nil {
		t, err := p.db().First[tombstoneRow](ctx, db.Eq("connectionId", in.ConnectionID), db.Eq("externalIdKey", *key))
		switch {
		case err == nil && t.ProvisioningDomainID != in.ProvisioningDomainID:
			return nil, "", errDomain("this User was deleted")
		case err == nil:
			return &Link{t.UserID, t.Profile}, t.ID, nil
		case !errors.Is(err, db.ErrNotFound):
			return nil, "", err
		}
	}
	if p.config.Identity.Resolve == nil {
		return nil, "", nil
	}
	link, err = p.config.Identity.Resolve(ctx, in)
	return link, "", callback("SCIM identity resolution failed", err)
}

// bury remembers whom a User was linked to before it is deleted.
func (p *Plugin) bury(ctx context.Context, u *userRow, s *subjectRow, at time.Time) error {
	if u.ExternalID == nil || u.ExternalIDKey == nil {
		return nil
	}
	profile := PreserveProfile
	if deref(s.ProfileSourceID) == u.ID {
		profile = ManageProfile
	}
	n, err := p.db().UpdateAll[tombstoneRow](ctx, db.Patch{"userId": u.UserID, "profile": profile, "deletedAt": at},
		db.Eq("externalIdKey", *u.ExternalIDKey))
	if err != nil || n > 0 {
		return err
	}
	return p.db().Insert(ctx, &tombstoneRow{
		ConnectionID: u.ConnectionID, ProvisioningDomainID: u.ProvisioningDomainID, UserID: u.UserID,
		ExternalID: *u.ExternalID, ExternalIDKey: *u.ExternalIDKey, Profile: profile, DeletedAt: at,
	})
}

// reconcileIdentity applies what the directories say about a user as a whole. A
// user who is active in none loses all sessions.
func (p *Plugin) reconcileIdentity(ctx context.Context, s *subjectRow) error {
	rows, err := p.participating(ctx, db.Eq("userId", s.UserID))
	if err != nil {
		return err
	}
	if source := deref(s.ProfileSourceID); source != "" && !slices.ContainsFunc(rows, func(u userRow) bool { return u.ID == source }) {
		if s, err = p.releaseProfile(ctx, s, source, js.Now()); err != nil {
			return err
		}
	}
	active := slices.ContainsFunc(rows, func(u userRow) bool { return u.Active })
	if f := p.config.Identity.Reconcile; f != nil {
		err := f(ctx, LifecycleState{
			UserID: s.UserID, Active: active, ProfileSourceID: deref(s.ProfileSourceID), Sources: sourcesOf(rows),
		})
		if err != nil {
			return callback("SCIM identity reconciliation failed", err)
		}
	}
	if active {
		return nil
	}
	return p.Auth().Sessions.DeleteByUser(ctx, s.UserID)
}

// participating returns Users without those of retired connections.
func (p *Plugin) participating(ctx context.Context, where ...db.Query) ([]userRow, error) {
	rows, err := p.db().Find[userRow](ctx, append(where, db.NoLimit())...)
	if err != nil {
		return nil, err
	}
	connections := make([]string, len(rows))
	for i := range rows {
		connections[i] = rows[i].ConnectionID
	}
	retired, err := p.retired(ctx, connections)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(rows, func(u userRow) bool { return retired[u.ConnectionID] }), nil
}

// UserLink is an active User and the user it is linked to.
type UserLink struct {
	SCIMUserID string
	UserID     string
}

// LinkedUser returns the user that a connection has provisioned with an external
// id. Single sign-on uses it to let only provisioned, active users in, with the
// identifier the directory and the identity provider share.
//
// ctx must carry a transaction. Until it ends, no directory can deactivate the
// user. If one is about to, the error is a conflict with status 409, and the
// caller may repeat the transaction. Without such a user it is db.ErrNotFound; the
// user name and the email address are never compared.
func (p *Plugin) LinkedUser(ctx context.Context, connectionID, externalID string) (UserLink, error) {
	if !db.InTransaction(ctx) {
		return UserLink{}, errors.New("scim: LinkedUser needs a transaction")
	}
	key := userExternalKey(connectionID, externalID)
	if key == nil {
		return UserLink{}, db.ErrNotFound
	}
	sameSource := []db.Query{
		db.Eq("connectionId", connectionID), db.Eq("externalIdKey", *key), db.Eq("externalId", externalID), db.Eq("active", true),
	}
	source, err := p.db().First[userRow](ctx, sameSource...)
	if err != nil {
		return UserLink{}, err
	}
	connection, err := p.findConnection(ctx, connectionID)
	if err != nil {
		return UserLink{}, err
	}
	if connection.Status != Active || connection.ProvisioningDomainID != source.ProvisioningDomainID {
		return UserLink{}, db.ErrNotFound
	}
	if err := p.checkLink(ctx, source); err != nil {
		return UserLink{}, err
	}
	subject, err := p.db().First[subjectRow](ctx, db.Eq("userId", source.UserID))
	if err != nil {
		return UserLink{}, err
	}

	// Everything has to be the same once the subject is locked.
	changed := func(err error) error {
		if errors.Is(err, db.ErrNotFound) || errors.Is(err, errIdentityChanged) {
			return answer(&Error{
				Status: http.StatusConflict, Detail: "The SCIM identity changed concurrently; retry the request", Err: errIdentityChanged,
			})
		}
		return err
	}
	if _, err := p.lockSubject(ctx, subject, js.Now()); err != nil {
		return UserLink{}, changed(err)
	}
	sameSource = append(sameSource, db.Eq("id", source.ID), db.Eq("userId", source.UserID),
		db.Eq("provisioningDomainId", source.ProvisioningDomainID))
	if _, err := p.db().First[userRow](ctx, sameSource...); err != nil {
		return UserLink{}, changed(err)
	}
	if err := p.checkLink(ctx, source); err != nil {
		return UserLink{}, changed(err)
	}
	fenced, err := p.tryFence(ctx, connectionID)
	if err != nil {
		return UserLink{}, changed(err)
	}
	if fenced.ProvisioningDomainID != source.ProvisioningDomainID {
		return UserLink{}, changed(errIdentityChanged)
	}
	return UserLink{SCIMUserID: source.ID, UserID: source.UserID}, nil
}

// checkLink returns db.ErrNotFound if the user is gone or the User is buried.
func (p *Plugin) checkLink(ctx context.Context, u *userRow) error {
	n, err := p.db().Count[tombstoneRow](ctx, db.Eq("externalIdKey", *u.ExternalIDKey))
	if err != nil {
		return err
	}
	if n > 0 {
		return db.ErrNotFound
	}
	_, err = p.db().First[betterauth.User](ctx, db.Eq("id", u.UserID))
	return err
}
