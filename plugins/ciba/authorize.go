package ciba

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	codeInvalidRequest = "invalid_request"
	codeInvalidScope   = "invalid_scope"
	codeInvalidMessage = "invalid_binding_message"
)

const scopeOpenID = "openid"

// AuthorizeInput is a request of a client (CIBA §7.1). It has to authenticate.
type AuthorizeInput struct {
	oauthprovider.ClientCredentials
	Scope string `json:"scope"`
	// LoginHint says who the user is. The other two hints are refused.
	LoginHint      *string `json:"login_hint"`
	IDTokenHint    *string `json:"id_token_hint"`
	LoginHintToken *string `json:"login_hint_token"`
	BindingMessage *string `json:"binding_message" check:"max=64"`
	ACRValues      *string `json:"acr_values" check:"max=1024"`
	// Details are for the types of Config.Details.
	Details *DetailsParam `json:"authorization_details"`
	// NotificationToken is what a Ping client wants to be told with. It is a bearer token
	// (RFC 6750 §2.1).
	NotificationToken *string `json:"client_notification_token" check:"max=1024,regex='^[\\w.~+/-]+=*$'"`
	// RequestedExpiry is in seconds.
	RequestedExpiry *int64                  `json:"requested_expiry" check:"coerce,int,positive"`
	Resource        oauthprovider.Resources `json:"resource" check:"single,min=1,optional" each:"type=string"`
}

// AuthorizeResult is the answer (CIBA §7.3).
type AuthorizeResult struct {
	// AuthReqID is what the client sends to the token endpoint.
	AuthReqID string `json:"auth_req_id"`
	ExpiresIn int64  `json:"expires_in"`
	// Interval is Config.Interval in seconds.
	Interval int64 `json:"interval"`
}

// authorize begins a request. The client is authenticated first, so that nobody else can
// try out what is accepted.
func (p *Plugin) authorize(ctx context.Context, r *betterauth.Request, in *AuthorizeInput) (none AuthorizeResult, err error) {
	scopes := strings.Fields(in.Scope)
	client, err := p.provider.AuthenticateClient(ctx, r, in.ClientCredentials, oauthprovider.ClientAuthOptions{Scopes: scopes, GrantType: GrantType})
	if err != nil {
		return none, oauthprovider.Unauthenticated(err, in.unnamed(r))
	}
	endpoint, err := p.endpointOf(client.Metadata)
	if err != nil { // the metadata or the configuration has changed since the registration
		return none, refuse("unauthorized_client", ErrUnsupportedMode)
	}
	row := &Request{ClientID: client.ClientID, Scope: strings.Join(scopes, " "), BindingMessage: in.BindingMessage, Resources: in.resources(), Status: StatusPending}
	switch {
	case endpoint != "" && value(in.NotificationToken) == "":
		return none, refuse(codeInvalidRequest, ErrNotificationTokenRequired)
	case !slices.Contains(scopes, scopeOpenID):
		return none, refuse(codeInvalidScope, ErrInvalidScope)
	case strings.ContainsFunc(value(in.BindingMessage), notPlain):
		return none, refuse(codeInvalidMessage, ErrInvalidBindingMessage)
	case in.hints() != 1:
		return none, refuse(codeInvalidRequest, ErrExactlyOneHint)
	case value(in.LoginHint) == "":
		return none, refuse(codeInvalidRequest, ErrUnsupportedHint)
	}
	// A resource that does not allow openid would leave the client without an ID token.
	allowed, err := p.provider.AllowedScopes(ctx, r, client.ClientID, row.Resources, scopes)
	if err != nil {
		return none, err
	}
	if !slices.Contains(allowed, scopeOpenID) {
		return none, refuse(codeInvalidScope, ErrResourceDropsOpenID)
	}
	if in.Details != nil {
		details, err := in.Details.parse()
		if err != nil {
			return none, err
		}
		registered, _ := texts(client.Metadata[memberDetails])
		if err := p.checkDetails(ctx, client.Client, details, registered); err != nil {
			return none, err
		}
		if row.Details, err = encodeDetails(details); err != nil {
			return none, err
		}
	}
	if acr := strings.Fields(value(in.ACRValues)); len(acr) > 0 {
		row.ACRValues = acr
	}
	user, err := p.findUser(ctx, Hint{Value: *in.LoginHint, Client: client.Client})
	if err != nil {
		return none, err
	}
	if user == nil {
		return none, refuse("unknown_user_id", ErrUnknownUser)
	}
	row.UserID = user.ID
	if p.config.Actor != nil {
		row.Actor, err = p.config.Actor(ctx, ActorInput{Client: client.Client, User: user, Scopes: slices.Clone(scopes)})
		if err == nil {
			err = checkActor(row.Actor)
		}
		if err != nil {
			return none, err
		}
	}

	lifetime := p.config.ExpiresIn.Truncate(time.Second)
	if e := in.RequestedExpiry; e != nil && *e < int64(lifetime/time.Second) {
		lifetime = time.Duration(*e) * time.Second
	}
	id := secret.RandomStringFrom(32, secret.Alphanumeric)
	if row.AuthReqID, err = p.stored(ctx, id); err != nil {
		return none, err
	}
	if endpoint != "" {
		keys := p.Auth().Keys()
		row.Endpoint, row.EncryptedToken, row.EncryptedAuthReqID = &endpoint, new(keys.Encrypt(*in.NotificationToken)), new(keys.Encrypt(id))
	}
	conn, now := p.Auth().DB(), time.Now()
	// Clients that never come back leave their requests here.
	if _, err := conn.Delete[Request](ctx, db.Lt("expiresAt", now)); err != nil {
		return none, err
	}
	row.CreatedAt, row.ExpiresAt = now, now.Add(lifetime)
	if err := conn.Insert(ctx, row); err != nil {
		return none, err
	}
	p.notify(ctx, row, client.Client, user)
	return AuthorizeResult{AuthReqID: id, ExpiresIn: int64(lifetime / time.Second), Interval: int64(p.config.Interval / time.Second)}, nil
}

// unnamed reports whether the request does not say which client it is from.
func (in *AuthorizeInput) unnamed(r *betterauth.Request) bool {
	return in.ClientID == nil && in.ClientAssertion == nil && in.ClientAssertionType == nil && r.Header.Get("Authorization") == ""
}

func (in *AuthorizeInput) hints() (n int) {
	for _, h := range []*string{in.LoginHint, in.IDTokenHint, in.LoginHintToken} {
		if value(h) != "" {
			n++
		}
	}
	return n
}

func (in *AuthorizeInput) resources() []string {
	var out []string
	for _, uri := range in.Resource {
		out = append(out, string(uri))
	}
	return out
}

// notPlain reports whether a character changes how the text around it looks, such as a
// line break or a change of direction.
func notPlain(r rune) bool { return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) }

func (p *Plugin) findUser(ctx context.Context, h Hint) (*betterauth.User, error) {
	find := p.config.FindUser
	if find == nil {
		find = func(ctx context.Context, h Hint) (*betterauth.User, error) {
			return p.Auth().Users.ByEmail(ctx, h.Value)
		}
	}
	user, err := find(ctx, h)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return user, err
}

// checkActor refuses an actor without a name (RFC 8693 §4.1), which is a mistake of the
// application.
func checkActor(a *oauthprovider.Actor) error {
	for ; a != nil; a = a.Actor {
		if a.Subject == "" {
			return serverError(ErrInvalidActor)
		}
	}
	return nil
}

func (p *Plugin) stored(ctx context.Context, authReqID string) (string, error) {
	return p.provider.StoredToken(ctx, oauthprovider.Token{Kind: oauthprovider.KindAuthRequestID, Value: authReqID})
}

// notify tells the user. The request exists whether that works or not.
func (p *Plugin) notify(ctx context.Context, row *Request, c *oauthprovider.Client, user *betterauth.User) {
	p.Auth().AfterCommit(ctx, "tell a user about a CIBA request", func(ctx context.Context) error {
		n := Notification{User: user}
		var err error
		if n.Pending, err = row.view(c); err != nil {
			return err
		}
		if n.URL, err = p.approvalURL(ctx, row.ID); err != nil {
			return err
		}
		return p.config.Notify(ctx, n)
	})
}

// approvalURL returns the link for the user, or "".
func (p *Plugin) approvalURL(ctx context.Context, id string) (string, error) {
	if p.config.DisableApprovalLink {
		return "", nil
	}
	page := p.config.ApprovalPage
	if page == "" {
		r, _ := betterauth.RequestFrom(ctx)
		page = endpointURL(r, pathApprove)
	}
	u, err := pageURL(ctx, page)
	if err != nil {
		return "", err
	}
	return withParameter(u, parameter, id), nil
}
