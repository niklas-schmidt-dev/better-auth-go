package scim

import (
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// connectionRow remembers the provisioning domain of a connection from its first
// request on, and how far its retirement has come.
type connectionRow struct {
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

func (connectionRow) TableKey() string { return "scimConnectionBinding" }

// tombstoneRow remembers whom a deleted User was linked to, so that a directory
// that creates it again gets the same user back.
type tombstoneRow struct {
	ID                   string           `db:"id"`
	ConnectionID         string           `db:"connectionId,index"`
	ProvisioningDomainID string           `db:"provisioningDomainId,index"`
	ExternalID           string           `db:"externalId"`
	ExternalIDKey        string           `db:"externalIdKey,unique,hidden"`
	UserID               string           `db:"userId,index,ref=user.id"`
	Profile              ProfileAuthority `db:"profile"`
	DeletedAt            time.Time        `db:"deletedAt"`
}

func (tombstoneRow) TableKey() string { return "scimIdentityTombstone" }

// subjectRow holds what the sources of a user have in common. Its revision
// orders concurrent writes that concern the user.
type subjectRow struct {
	ID     string `db:"id"`
	UserID string `db:"userId,unique,ref=user.id"`
	// ProfileSourceID is the userRow that decides on name and email address.
	ProfileSourceID *string   `db:"profileSourceId,index"`
	Revision        int       `db:"revision"`
	CreatedAt       time.Time `db:"createdAt"`
	UpdatedAt       time.Time `db:"updatedAt"`
}

func (subjectRow) TableKey() string { return "scimSubject" }

// userRow is a User of one connection. Several of them may be linked to one user
// of the application.
type userRow struct {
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

func (userRow) TableKey() string { return "scimUser" }

// userName is what a Group shows of a User.
type userName struct {
	_           struct{} `db:",partial"`
	ID          string   `db:"id"`
	DisplayName string   `db:"displayName"`
}

func (userName) TableKey() string { return "scimUser" }

// groupRow is a Group of one connection.
type groupRow struct {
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

func (groupRow) TableKey() string { return "scimGroup" }

// memberRow makes a User a member of a Group.
type memberRow struct {
	ID           string    `db:"id"`
	ConnectionID string    `db:"connectionId,index"`
	GroupID      string    `db:"groupId,index,ref=scimGroup.id"`
	SCIMUserID   string    `db:"scimUserId,index,ref=scimUser.id"`
	Key          string    `db:"membershipKey,unique,hidden"`
	CreatedAt    time.Time `db:"createdAt"`
}

func (memberRow) TableKey() string { return "scimGroupMember" }

// grantRow is a role of the application that a User has because of a Group.
type grantRow struct {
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

func (grantRow) TableKey() string { return "scimProjectionGrant" }

// managedConnectionRow is a connection of the catalog, see [ManagedConfig].
type managedConnectionRow struct {
	ID string `db:"id"`
	ManagedConnection
	Revision int `db:"revision,hidden"` // also the sequence of the latest event
}

func (managedConnectionRow) TableKey() string { return "scimManagedConnection" }

// managedCredentialRow is a credential of a connection of the catalog.
type managedCredentialRow struct {
	ID              string `db:"id"`
	ConnectionRowID string `db:"connectionRecordId,index,ref=scimManagedConnection.id"`
	ManagedCredential
	TokenDigest string     `db:"tokenDigest,hidden"`
	HashVersion string     `db:"hashVersion,hidden"`
	SlotKey     string     `db:"activeSlotKey,unique,hidden"` // limits the number of active credentials
	ScopeText   string     `db:"serializedScopes,hidden"`     // ManagedCredential.Scopes as JSON
	RetiredAt   *time.Time `db:"decommissionedAt"`
}

func (managedCredentialRow) TableKey() string { return "scimManagedCredential" }

// managedEventRow is an entry in the history of a connection of the catalog.
type managedEventRow struct {
	ID              string `db:"id"`
	ConnectionRowID string `db:"connectionRecordId,index,ref=scimManagedConnection.id"`
	Key             string `db:"eventKey,unique,hidden"`
	ManagedEvent
}

func (managedEventRow) TableKey() string { return "scimManagedConnectionEvent" }

func tables(managed bool) []*db.Table {
	list := []*db.Table{
		db.TableOf[connectionRow](), db.TableOf[tombstoneRow](), db.TableOf[subjectRow](), db.TableOf[userRow](),
		db.TableOf[grantRow](), db.TableOf[groupRow](), db.TableOf[memberRow](),
	}
	if managed {
		list = append([]*db.Table{
			db.TableOf[managedConnectionRow](), db.TableOf[managedCredentialRow](), db.TableOf[managedEventRow](),
		}, list...)
	}
	return list
}
