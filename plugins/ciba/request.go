package ciba

import (
	"context"
	"errors"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// Status is the state of a request.
type Status string

// The states of a request. One that is approved is deleted when the client gets its
// tokens, others when the client asks after they were denied or have expired.
const (
	StatusPending Status = "pending"
	Approved      Status = "approved"
	Denied        Status = "denied"
)

// Request is a row of cibaRequest. In oauthprovider.Issuance it is the Request.
type Request struct {
	ID string `db:"id" json:"id"`
	// AuthReqID is hashed like the tokens of the provider.
	AuthReqID string `db:"authReqId,unique" json:"-"`
	ClientID  string `db:"clientId,index,ref=oauthClient.clientId" json:"clientId"`
	// UserID is that of the user the hint has meant, who alone may decide.
	UserID string `db:"userId,index,ref=user.id" json:"userId"`
	// Scope has the requested scopes and, after the approval, those the user has granted.
	Scope          string                `db:"scope" json:"scope"`
	BindingMessage *string               `db:"bindingMessage" json:"bindingMessage"`
	ACRValues      oauthprovider.Strings `db:"acrValues,null" json:"acrValues"`
	// Details are JSON as text. After the approval they are the granted ones.
	Details   *string               `db:"authorizationDetails" json:"authorizationDetails"`
	Resources oauthprovider.Strings `db:"resources,null" json:"resources"`
	Actor     *oauthprovider.Actor  `db:"actor,json" json:"actor"`
	Status    Status                `db:"status" json:"status"`

	// These are set for [Ping] clients. The token and the id are encrypted.
	Endpoint           *string `db:"clientNotificationEndpoint" json:"clientNotificationEndpoint"`
	EncryptedToken     *string `db:"encryptedClientNotificationToken" json:"-"`
	EncryptedAuthReqID *string `db:"encryptedAuthReqId" json:"-"`

	// ReferenceID is that of the consent, see oauthprovider.PostLogin.
	ReferenceID *string `db:"referenceId" json:"referenceId"`
	// ViaConsent is true if the user has approved on the consent page. The consent then
	// has to exist still when the client gets its tokens.
	ViaConsent *bool `db:"approvedViaConsent" json:"approvedViaConsent"`
	// AuthTime, ACR and AMR are the claims of the ID token.
	AuthTime *time.Time            `db:"authTime" json:"authTime"`
	ACR      *string               `db:"acr" json:"acr"`
	AMR      oauthprovider.Strings `db:"amr,null" json:"amr"`

	LastPolledAt *time.Time `db:"lastPolledAt" json:"lastPolledAt"`
	ExpiresAt    time.Time  `db:"expiresAt,index" json:"expiresAt"`
	CreatedAt    time.Time  `db:"createdAt" json:"createdAt"`
	Extra        db.Values  `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Request) TableKey() string { return "cibaRequest" }

func (r *Request) expired() bool { return !r.ExpiresAt.After(time.Now()) }

// pendingFor reports whether the user can decide about the request.
func (r *Request) pendingFor(userID string) bool {
	return r.UserID == userID && r.Status == StatusPending && !r.expired()
}

// viaConsent returns what the consent has to cover, or false if it needs none.
func (r *Request) viaConsent() (oauthprovider.Granted, bool) {
	return oauthprovider.Granted{
		UserID: r.UserID, ReferenceID: value(r.ReferenceID), Scopes: strings.Fields(r.Scope), Resources: r.Resources,
	}, r.ViaConsent != nil && *r.ViaConsent
}

// view returns what the user has to see.
func (r *Request) view(c *oauthprovider.Client) (Pending, error) {
	details, err := r.details()
	v := Pending{
		RequestID: r.ID, ClientID: r.ClientID, ClientName: value(c.Name), Scopes: strings.Fields(r.Scope), Resources: filled(r.Resources),
		BindingMessage: value(r.BindingMessage), ACRValues: filled(r.ACRValues), Details: details, Actor: r.Actor, ExpiresAt: r.ExpiresAt,
	}
	return v, err
}

func (r *Request) details() ([]oauthprovider.Detail, error) {
	if value(r.Details) == "" {
		return nil, nil
	}
	var list []oauthprovider.Detail
	err := jsonx.Unmarshal([]byte(*r.Details), &list)
	return list, err
}

func value[T any](v *T) T {
	if v == nil {
		return *new(T)
	}
	return *v
}

// optional returns nil for the zero value.
func optional[T comparable](v T) *T {
	if v == *new(T) {
		return nil
	}
	return &v
}

// filled returns nil for an empty list. Some databases have no NULL for lists.
func filled[S ~[]string](list S) []string {
	if len(list) == 0 {
		return nil
	}
	return list
}

// find returns nil for a request that does not exist.
func (p *Plugin) find(ctx context.Context, where db.Query) (*Request, error) {
	r, err := p.Auth().DB().First[Request](ctx, where)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return r, err
}

// forget removes the requests that whoever has registered a user with the address of
// somebody else has approved.
func (p *Plugin) forget(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
	user, err := u.Load(ctx)
	if err != nil {
		return err
	}
	_, err = p.Auth().DB().Delete[Request](ctx, db.Eq("userId", user.ID))
	return err
}

// Members of the metadata of a client (CIBA §4, RFC 9396 §10).
const (
	memberMode     = "backchannel_token_delivery_mode"
	memberEndpoint = "backchannel_client_notification_endpoint"
	memberDetails  = "authorization_details_types"
)
