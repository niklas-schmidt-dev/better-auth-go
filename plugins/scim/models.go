package scim

import (
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// ConnectionRow remembers the provisioning domain of a connection from its first
// request on, and how far its retirement has come.
type ConnectionRow struct {
	ID                   string             `db:"id"`
	ConnectionID         string             `db:"connectionId,index"`
	ConnectionKey        string             `db:"connectionKey,unique,hidden"`
	ProvisioningDomainID string             `db:"provisioningDomainId"`
	CreatedAt            time.Time          `db:"createdAt"`
	RetiredAt            *time.Time         `db:"decommissionedAt"`
	Status               DecommissionStatus `db:"decommissionStatus,default=active"`
	Cursor               *string            `db:"decommissionCursorUserId,hidden"` // the last user that was reconciled
	ReconciledUsers      int                `db:"decommissionReconciledUserCount,default=0"`
	Batches              int                `db:"decommissionBatchCount,default=0"`
	Revision             int                `db:"decommissionRevision,default=0,hidden"`
	CompletedAt          *time.Time         `db:"decommissionCompletedAt"`
	LeaseID              *string            `db:"decommissionLeaseId,hidden"`
	LeaseExpiresAt       *time.Time         `db:"decommissionLeaseExpiresAt,hidden"`
}

// TableKey implements db.Model.
func (ConnectionRow) TableKey() string { return "scimConnectionBinding" }

// TombstoneRow remembers whom a deleted User was linked to, so that a directory
// that creates it again gets the same user back.
type TombstoneRow struct {
	ID                   string           `db:"id"`
	ConnectionID         string           `db:"connectionId,index"`
	ProvisioningDomainID string           `db:"provisioningDomainId,index"`
	ExternalID           string           `db:"externalId"`
	ExternalIDKey        string           `db:"externalIdKey,unique,hidden"`
	UserID               string           `db:"userId,index,ref=user.id"`
	Profile              ProfileAuthority `db:"profile"`
	DeletedAt            time.Time        `db:"deletedAt"`
}

// TableKey implements db.Model.
func (TombstoneRow) TableKey() string { return "scimIdentityTombstone" }

// SubjectRow holds what the sources of a user have in common. Its revision
// orders concurrent writes that concern the user.
type SubjectRow struct {
	ID     string `db:"id"`
	UserID string `db:"userId,unique,ref=user.id"`
	// ProfileSourceID is the UserRow that decides on name and email address.
	ProfileSourceID *string   `db:"profileSourceId,index"`
	Revision        int       `db:"revision"`
	CreatedAt       time.Time `db:"createdAt"`
	UpdatedAt       time.Time `db:"updatedAt"`
}

// TableKey implements db.Model.
func (SubjectRow) TableKey() string { return "scimSubject" }

// UserRow is a User of one connection. Several of them may be linked to one user
// of the application.
type UserRow struct {
	ID                   string  `db:"id"`
	ConnectionID         string  `db:"connectionId,index"`
	ProvisioningDomainID string  `db:"provisioningDomainId,index"`
	UserID               string  `db:"userId,index,ref=user.id"`
	ConnectionUserKey    string  `db:"connectionUserKey,unique,hidden"`
	UserName             string  `db:"userName"`
	UserNameKey          string  `db:"userNameKey,unique,hidden"`
	PrimaryEmail         string  `db:"primaryEmail"`
	WorkEmailIndex       string  `db:"workEmailValueIndex,hidden"`
	EmailIndex           string  `db:"emailValueIndex,hidden"`
	DisplayName          string  `db:"displayName"`
	FormattedName        string  `db:"formattedName"`
	GivenName            *string `db:"givenName"`
	FamilyName           *string `db:"familyName"`
	Emails               string  `db:"serializedEmails,hidden"`
	// Attributes is JSON and the source of truth for everything that has no
	// column. The four columns above repeat parts of it for older versions.
	Attributes    *string   `db:"serializedAttributes,hidden"`
	ExternalID    *string   `db:"externalId"`
	ExternalIDKey *string   `db:"externalIdKey,unique,hidden"`
	Active        bool      `db:"active"`
	OrderKey      string    `db:"orderKey,unique,hidden"`
	CreatedAt     time.Time `db:"createdAt"`
	UpdatedAt     time.Time `db:"updatedAt"`
}

// TableKey implements db.Model.
func (UserRow) TableKey() string { return "scimUser" }

// GroupRow is a Group of one connection.
type GroupRow struct {
	ID                   string    `db:"id"`
	ConnectionID         string    `db:"connectionId,index"`
	ProvisioningDomainID string    `db:"provisioningDomainId,index"`
	Revision             int       `db:"revision,default=0,hidden"`
	DisplayName          string    `db:"displayName"`
	DisplayNameKey       string    `db:"displayNameKey,unique,hidden"`
	ExternalID           *string   `db:"externalId"`
	ExternalIDKey        *string   `db:"externalIdKey,unique,hidden"`
	OrderKey             string    `db:"orderKey,unique,hidden"`
	CreatedAt            time.Time `db:"createdAt"`
	UpdatedAt            time.Time `db:"updatedAt"`
}

// TableKey implements db.Model.
func (GroupRow) TableKey() string { return "scimGroup" }

// MemberRow makes a User a member of a Group.
type MemberRow struct {
	ID           string    `db:"id"`
	ConnectionID string    `db:"connectionId,index"`
	GroupID      string    `db:"groupId,index,ref=scimGroup.id"`
	SCIMUserID   string    `db:"scimUserId,index,ref=scimUser.id"`
	Key          string    `db:"membershipKey,unique,hidden"`
	CreatedAt    time.Time `db:"createdAt"`
}

// TableKey implements db.Model.
func (MemberRow) TableKey() string { return "scimGroupMember" }

// GrantRow is a role of the application that a User has because of a Group.
type GrantRow struct {
	ID                   string    `db:"id"`
	ConnectionID         string    `db:"connectionId,index"`
	ProvisioningDomainID string    `db:"provisioningDomainId,index"`
	SCIMUserID           string    `db:"scimUserId,index,ref=scimUser.id"`
	UserID               string    `db:"userId,index,ref=user.id"`
	SourceKind           string    `db:"sourceKind"` // "group"
	SourceID             string    `db:"sourceId"`
	SourceValue          *string   `db:"sourceValue"` // the external id or name of the Group
	Role                 string    `db:"role"`
	Key                  string    `db:"grantKey,unique,hidden"`
	CreatedAt            time.Time `db:"createdAt"`
	UpdatedAt            time.Time `db:"updatedAt"`
}

// TableKey implements db.Model.
func (GrantRow) TableKey() string { return "scimProjectionGrant" }

// ManagedConnectionRow is a connection of the catalog, see [ManagedConfig].
type ManagedConnectionRow struct {
	ID                    string        `db:"id"`
	CreationRequestID     string        `db:"creationRequestId,unique"`
	ConnectionID          string        `db:"connectionId,unique"`
	ProvisioningDomainID  string        `db:"provisioningDomainId,index"`
	Status                ManagedStatus `db:"status"`
	Revision              int           `db:"revision,hidden"` // also the sequence of the latest event
	CreatedAt             time.Time     `db:"createdAt"`
	CreatedBy             string        `db:"createdBy"`
	DecommissionStartedAt *time.Time    `db:"decommissionStartedAt"`
	DecommissionStartedBy *string       `db:"decommissionStartedBy"`
	DecommissionedAt      *time.Time    `db:"decommissionedAt"`
	DecommissionedBy      *string       `db:"decommissionedBy"`
}

// TableKey implements db.Model.
func (ManagedConnectionRow) TableKey() string { return "scimManagedConnection" }

// ManagedCredentialRow is a credential of a connection of the catalog.
type ManagedCredentialRow struct {
	ID              string           `db:"id"`
	ConnectionRowID string           `db:"connectionRecordId,index,ref=scimManagedConnection.id"`
	CredentialID    string           `db:"credentialId,unique"`
	TokenDigest     string           `db:"tokenDigest,hidden"`
	HashVersion     string           `db:"hashVersion,hidden"`
	SlotKey         string           `db:"activeSlotKey,unique,hidden"` // limits the number of active credentials
	Status          CredentialStatus `db:"status"`
	Scopes          string           `db:"serializedScopes,hidden"` // JSON
	ExpiresAt       time.Time        `db:"expiresAt"`
	CreatedAt       time.Time        `db:"createdAt"`
	CreatedBy       string           `db:"createdBy"`
	LastUsedAt      *time.Time       `db:"lastUsedAt"`
	RevokedAt       *time.Time       `db:"revokedAt"`
	RevokedBy       *string          `db:"revokedBy"`
	RetiredAt       *time.Time       `db:"decommissionedAt"`
}

// TableKey implements db.Model.
func (ManagedCredentialRow) TableKey() string { return "scimManagedCredential" }

// ManagedEventRow is an entry in the history of a connection of the catalog.
type ManagedEventRow struct {
	ID              string    `db:"id"`
	ConnectionRowID string    `db:"connectionRecordId,index,ref=scimManagedConnection.id"`
	Key             string    `db:"eventKey,unique,hidden"`
	Sequence        int       `db:"sequence"`
	Type            EventType `db:"type"`
	ActorID         string    `db:"actorId"`
	CredentialID    *string   `db:"credentialId"`
	CreatedAt       time.Time `db:"createdAt"`
}

// TableKey implements db.Model.
func (ManagedEventRow) TableKey() string { return "scimManagedConnectionEvent" }

func tables(managed bool) []*db.Table {
	list := []*db.Table{
		db.TableOf[ConnectionRow](), db.TableOf[TombstoneRow](), db.TableOf[SubjectRow](), db.TableOf[UserRow](),
		db.TableOf[GrantRow](), db.TableOf[GroupRow](), db.TableOf[MemberRow](),
	}
	if managed {
		list = append([]*db.Table{
			db.TableOf[ManagedConnectionRow](), db.TableOf[ManagedCredentialRow](), db.TableOf[ManagedEventRow](),
		}, list...)
	}
	return list
}
