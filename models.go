package betterauth

import (
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// User is an account holder. Columns added by configuration or plugins are in
// Extra; plugins export typed accessors for theirs.
type User struct {
	ID            string    `db:"id" json:"id"`
	Name          string    `db:"name,sortable" json:"name"`
	Email         string    `db:"email,unique,sortable" json:"email"`
	EmailVerified bool      `db:"emailVerified,readonly,default=false" json:"emailVerified"`
	Image         *string   `db:"image" json:"image"`
	CreatedAt     time.Time `db:"createdAt,default=now" json:"createdAt"`
	UpdatedAt     time.Time `db:"updatedAt,default=now,onupdate=now" json:"updatedAt"`
	Extra         db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (User) TableKey() string { return "user" }

// Session is a signed-in device of a user.
type Session struct {
	ID        string    `db:"id" json:"id"`
	ExpiresAt time.Time `db:"expiresAt" json:"expiresAt"`
	Token     string    `db:"token,unique" json:"token"`
	CreatedAt time.Time `db:"createdAt,default=now" json:"createdAt"`
	UpdatedAt time.Time `db:"updatedAt,onupdate=now" json:"updatedAt"`
	IPAddress *string   `db:"ipAddress" json:"ipAddress"`
	UserAgent *string   `db:"userAgent" json:"userAgent"`
	UserID    string    `db:"userId,index,ref=user.id" json:"userId"`
	Extra     db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Session) TableKey() string { return "session" }

// Account links a user to a way of signing in: a password (provider
// "credential") or an external identity.
type Account struct {
	ID                    string     `db:"id" json:"id"`
	AccountID             string     `db:"accountId" json:"accountId"`
	ProviderID            string     `db:"providerId" json:"providerId"`
	UserID                string     `db:"userId,index,ref=user.id" json:"userId"`
	AccessToken           *string    `db:"accessToken,hidden" json:"-"`
	RefreshToken          *string    `db:"refreshToken,hidden" json:"-"`
	IDToken               *string    `db:"idToken,hidden" json:"-"`
	AccessTokenExpiresAt  *time.Time `db:"accessTokenExpiresAt,hidden" json:"-"`
	RefreshTokenExpiresAt *time.Time `db:"refreshTokenExpiresAt,hidden" json:"-"`
	Scope                 *string    `db:"scope" json:"scope"`
	Password              *string    `db:"password,hidden" json:"-"`
	CreatedAt             time.Time  `db:"createdAt,default=now" json:"createdAt"`
	UpdatedAt             time.Time  `db:"updatedAt,onupdate=now" json:"updatedAt"`
	Extra                 db.Values  `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Account) TableKey() string { return "account" }

// CredentialProvider is the provider id of password accounts.
const CredentialProvider = "credential"

// Verification is a short-lived, usually single-use value such as a mailed
// token or OAuth state.
type Verification struct {
	ID         string    `db:"id" json:"id"`
	Identifier string    `db:"identifier,index" json:"identifier"`
	Value      string    `db:"value" json:"value"`
	ExpiresAt  time.Time `db:"expiresAt" json:"expiresAt"`
	CreatedAt  time.Time `db:"createdAt,default=now" json:"createdAt"`
	UpdatedAt  time.Time `db:"updatedAt,default=now,onupdate=now" json:"updatedAt"`
	Extra      db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Verification) TableKey() string { return "verification" }

// rateLimitRow backs the database storage of rate limits.
type rateLimitRow struct {
	ID          string `db:"id"`
	Key         string `db:"key,unique"`
	Count       int64  `db:"count"`
	LastRequest int64  `db:"lastRequest,bigint"`
}

func (rateLimitRow) TableKey() string { return "rateLimit" }

// SessionUser is a session together with its user.
type SessionUser struct {
	Session Session `json:"session"`
	User    User    `json:"user"`
}

// PublicUser is a User without hidden columns. Responses use it instead of
// User, so that a hidden column cannot leave the server by accident.
// [Auth.PublicUser] creates one.
type PublicUser struct{ User }

// PublicSession is a Session without hidden columns, see [PublicUser].
type PublicSession struct{ Session }
