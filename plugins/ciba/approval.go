package ciba

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// unknownRequest is the answer for a request that the user cannot decide about, whatever
// the reason. Whoever else has got the link learns nothing from it.
func unknownRequest() error { return refuse(codeInvalidRequest, ErrUnknownRequest) }

// RequestInput names a request and the user who wants to see it.
type RequestInput struct {
	// RequestID is that of the [Notification], or the parameter ciba_request_id of
	// Config.ApprovalPage.
	RequestID string `json:"requestId" check:"nonempty"`
	// UserID is the user who has signed in.
	UserID string `json:"userId" check:"nonempty"`
}

// Decision is what a user has decided on a page or in an app of your own.
type Decision struct {
	RequestID string `json:"requestId" check:"nonempty"`
	// UserID is the user who has decided. The request has to be for this user.
	UserID string `json:"userId" check:"nonempty"`
	// Status is Approved or Denied. Everything else is only for an approval.
	Status Status `json:"decision" check:"oneof=approved denied"`
	// Scopes are the granted ones, with openid. The default are all that were requested.
	Scopes []string `json:"scopes,omitzero" check:"optional"`
	// AuthTime is when the user has signed in, and ACR and AMR say how. The ACR has to be
	// one of oauthprovider.AuthContextConfig.Supported.
	AuthTime time.Time `json:"authTime,omitzero" check:"optional"`
	ACR      string    `json:"acr,omitzero" check:"optional"`
	AMR      []string  `json:"amr,omitzero" check:"optional"`
	// Details are the granted ones, each of a type that was requested. nil grants what was
	// requested, and an empty list nothing.
	Details Details `json:"authorizationDetails,omitzero" check:"optional"`
}

func (p *Plugin) getRequest(ctx context.Context, _ *betterauth.Request, in *RequestInput) (*Pending, error) {
	row, client, err := p.pending(ctx, in.RequestID, in.UserID)
	if row == nil || err != nil {
		return nil, err
	}
	v, err := row.view(client)
	return &v, err
}

// pending returns a request that the user can decide about with its client, or nil.
func (p *Plugin) pending(ctx context.Context, id, userID string) (*Request, *oauthprovider.Client, error) {
	row, err := p.find(ctx, db.Eq("id", id))
	if err != nil || row == nil || !row.pendingFor(userID) {
		return nil, nil, err
	}
	client, err := p.provider.Client(ctx, row.ClientID)
	if err != nil || client == nil {
		return nil, nil, err
	}
	return row, client, nil
}

func (p *Plugin) decide(ctx context.Context, _ *betterauth.Request, in *Decision) (done betterauth.StatusResult, err error) {
	set := db.Patch{"status": in.Status}
	if in.Status == Approved {
		if set, err = p.approval(ctx, in); err != nil {
			return done, err
		}
	}
	err = p.record(ctx, in.RequestID, in.UserID, set)
	return betterauth.StatusResult{Status: err == nil}, err
}

// approval checks a [Decision] and returns what to store.
func (p *Plugin) approval(ctx context.Context, in *Decision) (db.Patch, error) {
	row, client, err := p.pending(ctx, in.RequestID, in.UserID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, unknownRequest()
	}
	requested := strings.Fields(row.Scope)
	scopes := in.Scopes
	if scopes == nil {
		scopes = requested
	}
	switch {
	case slices.ContainsFunc(scopes, func(s string) bool { return !slices.Contains(requested, s) }):
		return nil, refuse(codeInvalidScope, ErrScopeNotRequested)
	case !slices.Contains(scopes, scopeOpenID):
		return nil, refuse(codeInvalidScope, ErrInvalidScope)
	case !p.provider.SupportsACR(in.ACR):
		return nil, refuse(codeInvalidRequest, ErrUnsupportedACR)
	}
	set := db.Patch{"status": Approved, "scope": strings.Join(scopes, " "), "authTime": optional(in.AuthTime), "acr": optional(in.ACR)}
	if len(in.AMR) > 0 {
		set["amr"] = in.AMR
	}
	if in.Details != nil {
		details, err := row.details()
		if err != nil {
			return nil, err
		}
		types := []string{}
		for _, d := range details {
			types = append(types, d.Type)
		}
		if err := p.checkDetails(ctx, client, in.Details, types); err != nil {
			return nil, err
		}
		if set["authorizationDetails"], err = encodeDetails(in.Details); err != nil {
			return nil, err
		}
	}
	return set, nil
}

// record stores a decision and tells the client. The first one counts, and only if it is of
// the right user and in time.
func (p *Plugin) record(ctx context.Context, id, userID string, set db.Patch) error {
	row, err := p.Auth().DB().Update[Request](ctx, set,
		db.Eq("id", id), db.Eq("userId", userID), db.Eq("status", StatusPending), db.Gt("expiresAt", time.Now()))
	if errors.Is(err, db.ErrNotFound) {
		return unknownRequest()
	}
	if err != nil {
		return err
	}
	if row.Endpoint != nil {
		p.Auth().AfterCommit(ctx, "tell a client about a CIBA decision", func(ctx context.Context) error { p.ping(ctx, row); return nil })
	}
	return nil
}

// loadApproval lets the user decide on the pages of the provider.
func (p *Plugin) loadApproval(ctx context.Context, in oauthprovider.ApprovalInput) (*oauthprovider.ApprovalRequest, error) {
	if in.Session == nil {
		return nil, unknownRequest()
	}
	row, client, err := p.pending(ctx, in.ID, in.Session.User.ID)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, unknownRequest()
	}
	scope := row.Scope
	if narrowed, given := in.Signed.Get("scope"); given {
		scope = narrowed
	}
	q := netx.Params(parameter, row.ID, "client_id", client.ClientID, "scope", scope)
	for _, uri := range row.Resources {
		q.Add("resource", uri)
	}
	// What follows is for the consent page to show, except for acr_values.
	add := func(name string, v *string) {
		if value(v) != "" {
			q.Add(name, *v)
		}
	}
	add("binding_message", row.BindingMessage)
	add("acr_values", optional(strings.Join(row.ACRValues, " ")))
	add("authorization_details", row.Details)
	if row.Actor != nil {
		b, err := jsonx.Marshal(row.Actor)
		if err != nil {
			return nil, err
		}
		q.Add("actor", string(b))
	}
	return &oauthprovider.ApprovalRequest{
		Query: q, Client: client, RequireConsent: true,
		Approve: func(ctx context.Context, a oauthprovider.Approval) (string, error) {
			granted, given := a.Query.Get("scope")
			if !given {
				granted = row.Scope
			}
			if !slices.Contains(strings.Fields(granted), scopeOpenID) {
				return "", refuse(codeInvalidScope, ErrInvalidScope) // the user can try again
			}
			set := db.Patch{
				"status": Approved, "scope": granted, "referenceId": optional(a.ReferenceID), "approvedViaConsent": true,
				"authTime": a.AuthTime, "acr": optional(a.AuthContext.ACR),
			}
			if len(a.AuthContext.AMR) > 0 {
				set["amr"] = a.AuthContext.AMR
			}
			if err := p.record(ctx, row.ID, a.UserID, set); err != nil {
				return "", err
			}
			return p.resultURL(ctx, Approved)
		},
	}, nil
}

func (p *Plugin) deny(ctx context.Context, id, userID string) (string, error) {
	if err := p.record(ctx, id, userID, db.Patch{"status": Denied}); err != nil {
		return "", err
	}
	return p.resultURL(ctx, Denied)
}

func (p *Plugin) resultURL(ctx context.Context, status Status) (string, error) {
	u, err := pageURL(ctx, p.config.ResultPage)
	if err != nil {
		return "", err
	}
	if status == "" {
		return u.String(), nil
	}
	return netx.AppendQuery(u.String(), netx.Params("status", string(status)))
}

func withParameter(u *netx.URL, name, v string) string {
	q := netx.ParseQuery(u.Query)
	q.Set(name, v)
	return u.WithQuery(q.String()).String()
}

// pingTimeout bounds the lookup of the host and the request together.
const pingTimeout = 5 * time.Second

// ping tells the client that the user has decided (CIBA §10.2). It happens once. A client
// that does not get it can ask for the tokens all the same.
func (p *Plugin) ping(ctx context.Context, row *Request) {
	log := p.Auth().Logger().With("client", row.ClientID)
	switch status, err := p.send(ctx, row); {
	case errors.Is(err, netx.ErrUnresolved), errors.As(err, new(*netx.NotPublicError)), oauthprovider.ErrorCode(err) != "":
		log.WarnContext(ctx, "CIBA ping skipped, since not everybody can reach the "+memberEndpoint, "error", err)
	case err != nil:
		log.WarnContext(ctx, "CIBA ping failed", "error", err)
	case status < 200 || status > 299:
		log.WarnContext(ctx, "CIBA ping was refused", "status", status)
	}
}

func (p *Plugin) send(ctx context.Context, row *Request) (status int, err error) {
	// The rules may have changed since the request has begun.
	if err := oauthprovider.CheckDeliveryURI(memberEndpoint, *row.Endpoint); err != nil {
		return 0, err
	}
	keys := p.Auth().Keys()
	token, tokenErr := keys.Decrypt(value(row.EncryptedToken))
	id, idErr := keys.Decrypt(value(row.EncryptedAuthReqID))
	if err := errors.Join(tokenErr, idErr); err != nil {
		return 0, err
	}
	body, err := jsonx.Marshal(struct {
		AuthReqID string `json:"auth_req_id"`
	}{id})
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, *row.Endpoint, strings.NewReader(string(body)))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", oauth.SchemeBearer+" "+token)
	req.Header.Set("Content-Type", "application/json")
	res, err := p.Auth().PublicClient().Do(req)
	if err != nil {
		return 0, err
	}
	return res.StatusCode, res.Body.Close()
}
