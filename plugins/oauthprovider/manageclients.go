package oauthprovider

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

// ClientQuery names a client.
type ClientQuery struct {
	ClientID string `query:"client_id"`
}

// ClientIDInput names a client.
type ClientIDInput struct {
	ClientID string `json:"client_id"`
}

// PreloginInput asks for a client before the user has signed in.
type PreloginInput struct {
	ClientID string `json:"client_id"`
	// Query is what the page was opened with. It allows only a look at the client
	// that is in it.
	Query *string `json:"oauth_query"`
}

func (p *Plugin) authorizeClient(ctx context.Context, r *betterauth.Request, s *betterauth.SessionUser, action Action, clientID string) error {
	switch {
	case s == nil:
		return bare(http.StatusUnauthorized)
	case r.Trusted():
		return bare(http.StatusBadRequest)
	case p.config.AuthorizeClient == nil:
		if action == ActionConfigureScopes {
			return bare(http.StatusUnauthorized) // too powerful to be a default
		}
		return nil
	}
	ok, err := p.config.AuthorizeClient(ctx, ClientAction{User: &s.User, Session: &s.Session, Action: action, ClientID: clientID})
	if err == nil && !ok {
		err = bare(http.StatusUnauthorized)
	}
	return err
}

// owns reports whether a client belongs to the user or to what the user acts for.
func (p *Plugin) owns(ctx context.Context, s *betterauth.SessionUser, c *Client) (bool, error) {
	switch {
	case text(c.UserID) != "":
		return *c.UserID == s.User.ID, nil
	case text(c.ReferenceID) != "" && p.config.ClientOwner != nil:
		owner, err := p.config.ClientOwner(ctx, s)
		return err == nil && owner == *c.ReferenceID, err
	}
	return false, nil
}

// session returns the session of a request to an operation that also works
// without the middleware, or nil.
func session(ctx context.Context, r *betterauth.Request) (*betterauth.SessionUser, error) {
	return r.Authenticate(ctx, betterauth.AuthenticateOptions{})
}

// ownClient returns a client the user may do something with.
func (p *Plugin) ownClient(ctx context.Context, r *betterauth.Request, action Action, clientID string) (*Client, error) {
	s := r.Session()
	if err := p.authorizeClient(ctx, r, s, action, clientID); err != nil {
		return nil, err
	}
	if action != ActionRead {
		if err := p.refuseTrusted(clientID); err != nil {
			return nil, err
		}
	}
	c, err := p.Client(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, notFound("client not found")
	}
	ok, err := p.owns(ctx, s, c)
	if err == nil && !ok {
		err = bare(http.StatusUnauthorized)
	}
	return c, err
}

func (p *Plugin) createClient(ctx context.Context, r *betterauth.Request, in *CreateClientInput) (ClientInfo, error) {
	s := r.Session()
	if err := p.authorizeClient(ctx, r, s, ActionCreate, ""); err != nil {
		return ClientInfo{}, err
	}
	n := newClient{source: managed, spec: &clientSpec{ClientMetadata: in.ClientMetadata, ClientAuthMetadata: in.ClientAuthMetadata}}
	if err := p.setOwner(ctx, &n, s); err != nil {
		return ClientInfo{}, err
	}
	return p.create(ctx, r, n)
}

func (p *Plugin) adminCreateClient(ctx context.Context, r *betterauth.Request, in *AdminCreateClientInput) (ClientInfo, error) {
	s, err := session(ctx, r)
	if err != nil {
		return ClientInfo{}, err
	}
	if err := p.authorizeClient(ctx, r, s, ActionCreate, ""); err != nil {
		return ClientInfo{}, err
	}
	n := newClient{source: managed, machineScopes: normalScopes(in.MachineScopes), resources: Resources(in.Resources).list(), spec: &clientSpec{
		ClientMetadata: in.ClientMetadata, ClientAuthMetadata: in.ClientAuthMetadata, subjectType: in.SubjectType, skipConsent: in.SkipConsent,
		enableEndSession: in.EnableEndSession, requirePKCE: in.RequirePKCE, metadata: in.Metadata,
	}}
	if err := p.setOwner(ctx, &n, s); err != nil {
		return ClientInfo{}, err
	}
	grants := in.GrantTypes
	if grants == nil {
		grants = []string{oauth.GrantAuthorizationCode}
	}
	if err := p.checkMachineScopes(n.machineScopes, grants, text(in.AuthMethod)); err != nil {
		return ClientInfo{}, err
	}
	if len(n.machineScopes) > 0 {
		if err := p.authorizeClient(ctx, r, s, ActionConfigureScopes, ""); err != nil {
			return ClientInfo{}, err
		}
	}
	for _, id := range unique(n.resources) {
		if err := p.authorizeResource(ctx, r, s, ActionLink, id); err != nil {
			return ClientInfo{}, err
		}
	}
	return p.create(ctx, r, n)
}

// normalScopes returns a list that is never nil.
func normalScopes(scopes []string) []string {
	out := []string{}
	for _, s := range scopes {
		if s = js.TrimSpace(s); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func (p *Plugin) checkMachineScopes(scopes, grants []string, method string) error {
	switch {
	case len(scopes) == 0:
		return nil
	case !slices.Contains(grants, oauth.GrantClientCredentials):
		return badRequest(codeInvalidMetadata, "client_credentials_scopes requires the client_credentials grant")
	case method == authNone:
		return badRequest(codeInvalidMetadata, "public clients cannot be assigned client_credentials scopes")
	}
	invalid := slices.DeleteFunc(slices.Clone(scopes), func(s string) bool { return slices.Contains(p.config.Scopes, s) && !isUserScope(s) })
	if len(invalid) > 0 {
		return badRequest(codeInvalidScope, "The following client_credentials scopes are invalid: "+strings.Join(invalid, ", "))
	}
	return nil
}

func (p *Plugin) getClient(ctx context.Context, r *betterauth.Request, in *ClientQuery) (ClientInfo, error) {
	c, err := p.ownClient(ctx, r, ActionRead, in.ClientID)
	if err != nil {
		return ClientInfo{}, err
	}
	return c.info(), nil
}

// publicInfo is what everybody may know about a client.
func (p *Plugin) publicInfo(ctx context.Context, clientID string) (ClientInfo, error) {
	c, err := p.Client(ctx, clientID)
	if err != nil {
		return ClientInfo{}, err
	}
	if c == nil || is(c.Disabled) {
		return ClientInfo{}, notFound("client not found")
	}
	public := Client{ClientID: c.ClientID, Name: c.Name, URI: c.URI, Contacts: c.Contacts, Icon: c.Icon, Terms: c.Terms, Policy: c.Policy}
	return public.info(), nil
}

func (p *Plugin) getPublicClient(ctx context.Context, _ *betterauth.Request, in *ClientQuery) (ClientInfo, error) {
	return p.publicInfo(ctx, in.ClientID)
}

func (p *Plugin) getClientPrelogin(ctx context.Context, _ *betterauth.Request, in *PreloginInput) (ClientInfo, error) {
	if !p.config.AllowPrelogin {
		return ClientInfo{}, bare(http.StatusBadRequest)
	}
	q := netx.ParseQuery(text(in.Query))
	if !verifyQuery(p.Auth().Keys(), q) {
		return ClientInfo{}, Error(http.StatusUnauthorized, "invalid_signature", "")
	}
	if id, _ := q.Get("client_id"); id != in.ClientID {
		return ClientInfo{}, Error(http.StatusUnauthorized, codeInvalidClient, "client_id does not match the signed oauth_query")
	}
	return p.publicInfo(ctx, in.ClientID)
}

func (p *Plugin) listClients(ctx context.Context, r *betterauth.Request, _ *betterauth.None) ([]ClientInfo, error) {
	s := r.Session()
	if err := p.authorizeClient(ctx, r, s, ActionList, ""); err != nil {
		return nil, err
	}
	of := db.Eq("userId", s.User.ID)
	if p.config.ClientOwner != nil {
		owner, err := p.config.ClientOwner(ctx, s)
		if err != nil {
			return nil, err
		}
		if owner != "" {
			of = db.Eq("referenceId", owner)
		}
	}
	rows, err := p.Auth().DB().Find[Client](ctx, of)
	if err != nil {
		return nil, err
	}
	out := make([]ClientInfo, len(rows))
	for i := range rows {
		out[i] = rows[i].info()
	}
	return out, nil
}

func (p *Plugin) updateClient(ctx context.Context, r *betterauth.Request, in *UpdateClientInput) (ClientInfo, error) {
	c, err := p.ownClient(ctx, r, ActionUpdate, in.ClientID)
	if err != nil {
		return ClientInfo{}, err
	}
	if c, err = p.changeClient(ctx, r, c, &AdminClientUpdate{ClientMetadata: in.Update}); err != nil {
		return ClientInfo{}, err
	}
	return c.info(), nil
}

// adminUpdateClient also lets somebody who is allowed to configure scopes do that
// for clients of others, but nothing else.
func (p *Plugin) adminUpdateClient(ctx context.Context, r *betterauth.Request, in *AdminUpdateClientInput) (ClientInfo, error) {
	s, err := session(ctx, r)
	if err != nil {
		return ClientInfo{}, err
	}
	if err := p.authorizeClient(ctx, r, s, ActionUpdate, in.ClientID); err != nil {
		return ClientInfo{}, err
	}
	if err := p.refuseTrusted(in.ClientID); err != nil {
		return ClientInfo{}, err
	}
	c, err := p.Client(ctx, in.ClientID)
	if err != nil {
		return ClientInfo{}, err
	}
	if c == nil {
		return ClientInfo{}, notFound("client not found")
	}
	owns, err := p.owns(ctx, s, c)
	if err != nil {
		return ClientInfo{}, err
	}
	rest := in.Update
	rest.MachineScopes = nil
	onlyScopes := in.Update.MachineScopes != nil && reflect.ValueOf(rest).IsZero()
	if !owns && !onlyScopes {
		return ClientInfo{}, bare(http.StatusUnauthorized)
	}
	if in.Update.MachineScopes != nil {
		in.Update.MachineScopes = normalScopes(in.Update.MachineScopes)
		grants, method := in.Update.GrantTypes, text(c.AuthMethod)
		if grants == nil {
			grants = c.GrantTypes
		}
		// The order of these checks decides which error is reported.
		authorize := func() error { return p.authorizeClient(ctx, r, s, ActionConfigureScopes, in.ClientID) }
		if !owns {
			if err := authorize(); err != nil {
				return ClientInfo{}, err
			}
		}
		if err := p.checkMachineScopes(in.Update.MachineScopes, grants, method); err != nil {
			return ClientInfo{}, err
		}
		if owns && len(in.Update.MachineScopes) > 0 {
			if err := authorize(); err != nil {
				return ClientInfo{}, err
			}
		}
	}
	if c, err = p.changeClient(ctx, r, c, &in.Update); err != nil {
		return ClientInfo{}, err
	}
	return c.adminInfo(), nil
}

func (p *Plugin) changeClient(ctx context.Context, r *betterauth.Request, c *Client, u *AdminClientUpdate) (*Client, error) {
	if reflect.ValueOf(u).Elem().IsZero() {
		return c, nil
	}
	merged, err := c.spec()
	if err != nil {
		return nil, err
	}
	merged.apply(&u.ClientMetadata)
	src, d := managed, (*ClientDiscovery)(nil)
	if text(c.DiscoveryID) != "" {
		src, d = discovered, p.discovery(*c.DiscoveryID)
	}
	if err := merged.complete(p.defaultApplicationType(src, merged)); err != nil {
		return nil, err
	}
	if err := p.checkClient(ctx, r, merged, src, d); err != nil {
		return nil, err
	}

	change := &clientSpec{
		ClientMetadata: u.ClientMetadata, ClientAuthMetadata: ClientAuthMetadata{DPoPBound: u.DPoPBound},
		skipConsent: u.SkipConsent, enableEndSession: u.EnableEndSession, disabled: u.Disabled, metadata: u.Metadata,
	}
	set := change.client().patch(&u.ClientMetadata)
	grants := u.GrantTypes
	if grants == nil {
		grants = c.GrantTypes
	}
	switch {
	case !slices.Contains(grants, oauth.GrantClientCredentials) || c.Public():
		set["clientCredentialsScopes"] = []string{}
	case u.MachineScopes != nil:
		set["clientCredentialsScopes"] = u.MachineScopes
	}
	if src != discovered { // there it says when the document was read
		set["updatedAt"] = seconds()
	}
	updated, err := p.Auth().DB().Update[Client](ctx, set, db.Eq("clientId", c.ClientID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, Error(http.StatusInternalServerError, codeInvalidClient, "unable to update client")
	}
	return updated, err
}

// patch returns the columns that are set.
func (c *Client) patch(given *ClientMetadata) db.Patch {
	set := db.Patch{}
	for name, v := range map[string]any{
		"disabled": c.Disabled, "skipConsent": c.SkipConsent, "enableEndSession": c.EnableEndSession, "name": c.Name, "uri": c.URI,
		"icon": c.Icon, "tos": c.Terms, "policy": c.Policy, "softwareId": c.SoftwareID, "softwareVersion": c.SoftwareVersion,
		"softwareStatement": c.SoftwareStatement, "backchannelLogoutUri": c.BackchannelLogoutURI,
		"backchannelLogoutSessionRequired": c.BackchannelLogoutSessionRequired, "applicationType": c.ApplicationType,
		"dpopBoundAccessTokens": c.DPoPBound,
	} {
		if !reflect.ValueOf(v).IsNil() {
			set[name] = v
		}
	}
	for name, list := range map[string]Strings{
		"scopes": c.Scopes, "contacts": c.Contacts, "redirectUris": given.RedirectURIs, "postLogoutRedirectUris": c.PostLogoutRedirectURIs,
		"grantTypes": c.GrantTypes, "responseTypes": c.ResponseTypes,
	} {
		if list != nil {
			set[name] = []string(list)
		}
	}
	if c.Metadata != nil {
		set["metadata"] = nullableObject(c.Metadata)
	}
	return set
}

func (p *Plugin) rotateSecret(ctx context.Context, r *betterauth.Request, in *ClientIDInput) (ClientInfo, error) {
	c, err := p.ownClient(ctx, r, ActionRotate, in.ClientID)
	if err != nil {
		return ClientInfo{}, err
	}
	if c.Public() || text(c.Secret) == "" {
		return ClientInfo{}, badRequest(codeInvalidClient, "secret rotation is only available for clients using client_secret authentication")
	}
	plain, err := generated(ctx, p.config.GenerateClientSecret)
	if err != nil {
		return ClientInfo{}, err
	}
	stored, err := p.storeSecret(ctx, plain)
	if err != nil {
		return ClientInfo{}, err
	}
	updated, err := p.Auth().DB().Update[Client](ctx, db.Patch{"clientSecret": stored, "updatedAt": seconds()}, db.Eq("clientId", c.ClientID))
	if errors.Is(err, db.ErrNotFound) {
		return ClientInfo{}, Error(http.StatusInternalServerError, codeInvalidClient, "unable to update client")
	}
	if err != nil {
		return ClientInfo{}, err
	}
	i := updated.info()
	i.Secret = p.config.Prefix.ClientSecret + plain
	return i, nil
}

func (p *Plugin) deleteClient(ctx context.Context, r *betterauth.Request, in *ClientIDInput) (none betterauth.None, err error) {
	c, err := p.ownClient(ctx, r, ActionDelete, in.ClientID)
	if err != nil {
		return none, err
	}
	_, err = p.Auth().DB().Delete[Client](ctx, db.Eq("clientId", c.ClientID))
	return none, err
}

// RotateKeysInput replaces the keys of a client that has neither a session nor a secret.
type RotateKeysInput struct {
	// ClientAssertion is signed with a current key and made for this endpoint.
	ClientAssertion     string     `json:"client_assertion"`
	ClientAssertionType string     `json:"client_assertion_type"`
	Keys                ClientKeys `json:"jwks"`
}

// RotateKeysResult holds the keys that count from now on.
type RotateKeysResult struct {
	ClientID string      `json:"client_id"`
	Keys     *ClientKeys `json:"jwks"`
}

var rotateKeysErrors = fieldCodes{fields: map[string]fieldCode{
	"client_assertion":      {any: codeInvalidClient},
	"client_assertion_type": {any: codeInvalidClient},
	"jwks":                  {any: codeInvalidMetadata},
}}

// rotateKeys replaces the keys of a client that proves to have one of them.
func (p *Plugin) rotateKeys(ctx context.Context, r *betterauth.Request, in *RotateKeysInput) (RotateKeysResult, error) {
	if !p.config.AllowKeyRotation {
		return RotateKeysResult{}, Error(http.StatusForbidden, codeAccessDenied, "Client key rotation is disabled")
	}
	if err := in.Keys.check(); err != nil {
		return RotateKeysResult{}, err
	}
	c, err := p.verifyAssertion(ctx, r, assertionCheck{
		token: in.ClientAssertion, kind: in.ClientAssertionType, audience: endpointURL(r, pathRotateKeys), endpointOnly: true,
		accept: func(c *Client) error {
			if err := p.refuseTrusted(c.ClientID); err != nil {
				return err
			}
			if text(c.DiscoveryID) != "" || text(c.KeysURI) != "" || text(c.Keys) == "" {
				return badRequest(codeInvalidClient, "client keys are not stored inline; rotate them where the client publishes them")
			}
			return nil
		},
	})
	if err != nil {
		return RotateKeysResult{}, err
	}
	keys, err := in.Keys.encode()
	if err != nil {
		return RotateKeysResult{}, err
	}
	// Only if the keys are still those the assertion was checked with.
	_, err = p.Auth().DB().Update[Client](ctx, db.Patch{"jwks": keys, "updatedAt": time.Now()}, db.Eq("clientId", c.ClientID), db.Eq("jwks", *c.Keys))
	if errors.Is(err, db.ErrNotFound) {
		return RotateKeysResult{}, Error(http.StatusConflict, codeInvalidRequest, "client keys changed while rotating; retry with a fresh client assertion")
	}
	return RotateKeysResult{ClientID: c.ClientID, Keys: &in.Keys}, err
}
