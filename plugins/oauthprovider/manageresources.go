package oauthprovider

import (
	"context"
	"errors"
	"net/url"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

// ResourceInput describes a new resource. Its identifier is the audience of its tokens.
type ResourceInput struct {
	Identifier string `json:"identifier" check:"min=1"`
	ResourceUpdate
}

// ResourceUpdate holds the settings of a resource. Absent ones stay as they are,
// null ones follow the configuration.
type ResourceUpdate struct {
	Name                  *string                   `json:"name,omitzero"`
	AccessTokenExpiresIn  opt.Value[int64]          `json:"accessTokenTtl,omitzero" check:"int,positive"`
	RefreshTokenExpiresIn opt.Value[int64]          `json:"refreshTokenTtl,omitzero" check:"int,positive"`
	AccessTokenFormat     opt.Value[TokenFormat]    `json:"accessTokenFormat,omitzero" check:"oneof=jwt opaque"`
	Algorithm             opt.Value[jose.Algorithm] `json:"signingAlgorithm,omitzero" check:"oneof=EdDSA ES256 ES512 PS256 RS256"`
	KeyID                 opt.Value[string]         `json:"signingKeyId,omitzero"`
	AllowedScopes         opt.Value[[]string]       `json:"allowedScopes,omitzero" check:"min=1" msg.min:"\x60allowedScopes\x60 cannot be empty. Omit it (or pass null) to allow every requested scope, or set \x60disabled: true\x60 to stop issuing tokens for this resource."`
	Claims                opt.Value[map[string]any] `json:"customClaims,omitzero"`
	DPoPRequired          *bool                     `json:"dpopBoundAccessTokensRequired,omitzero"`
	Disabled              *bool                     `json:"disabled,omitzero"`
	Metadata              opt.Value[map[string]any] `json:"metadata,omitzero"`
}

// UpdateResourceInput changes the settings of a resource.
type UpdateResourceInput struct {
	ResourcePath
	// NewIdentifier is accepted and ignored: an identifier cannot change.
	NewIdentifier *string `json:"identifier,omitzero" check:"min=1"`
	ResourceUpdate
}

// ResourcePath names a resource. From Go the identifier may be escaped or not.
type ResourcePath struct {
	Identifier string `path:"identifier"`
}

func (in *ResourcePath) identifier() string { return unescaped(in.Identifier) }

// ResourceClientPath names a resource and a client.
type ResourceClientPath struct {
	Identifier string `path:"identifier"`
	ClientID   string `path:"client_id"`
}

func unescaped(s string) string {
	if plain, err := url.PathUnescape(s); err == nil {
		return plain
	}
	return s
}

// adminSession authorizes an action on a resource.
func (p *Plugin) adminSession(ctx context.Context, r *betterauth.Request, action Action, identifier string) error {
	s, err := session(ctx, r)
	if err != nil {
		return err
	}
	return p.authorizeResource(ctx, r, s, action, identifier)
}

func (p *Plugin) findResource(ctx context.Context, identifier string) (*Resource, error) {
	res, err := p.Auth().DB().First[Resource](ctx, db.Eq("identifier", identifier))
	if errors.Is(err, db.ErrNotFound) {
		return nil, notFound("resource " + identifier + " not found")
	}
	return res, err
}

func (p *Plugin) createResource(ctx context.Context, r *betterauth.Request, in *ResourceInput) (Resource, error) {
	if err := p.adminSession(ctx, r, ActionCreate, ""); err != nil {
		return Resource{}, err
	}
	if problem, err := p.checkIdentifier(ctx, in.Identifier); err != nil {
		return Resource{}, err
	} else if problem != "" {
		return Resource{}, badRequest(codeInvalidTarget, problem)
	}
	c := ResourceConfig{Identifier: in.Identifier, Name: text(in.Name), DPoPRequired: is(in.DPoPRequired), Disabled: is(in.Disabled)}
	row := c.row()
	row.AccessTokenExpiresIn, row.RefreshTokenExpiresIn = in.AccessTokenExpiresIn.Ptr(), in.RefreshTokenExpiresIn.Ptr()
	row.Algorithm, row.KeyID, row.AccessTokenFormat = in.Algorithm.Ptr(), in.KeyID.Ptr(), in.AccessTokenFormat.Ptr()
	row.AllowedScopes = unlimited(in.AllowedScopes.Or(nil))
	row.Claims, row.Metadata = in.Claims.Or(nil), in.Metadata.Or(nil)
	if in.Name != nil {
		row.Name = *in.Name
	}
	err := p.Auth().DB().Insert(ctx, row)
	if errors.Is(err, db.ErrUnique) {
		return Resource{}, badRequest(codeInvalidRequest, "resource "+in.Identifier+" already exists")
	}
	if err != nil {
		return Resource{}, err
	}
	p.resources.forget(row.Identifier)
	return row.shown(), nil
}

// shown returns a resource as clients of the API see it.
func (res *Resource) shown() Resource {
	c := *res
	if len(c.AllowedScopes) == 0 {
		c.AllowedScopes = nil
	}
	return c
}

func (p *Plugin) listResources(ctx context.Context, r *betterauth.Request, _ *betterauth.None) ([]Resource, error) {
	if err := p.adminSession(ctx, r, ActionList, ""); err != nil {
		return nil, err
	}
	list, err := p.Auth().DB().Find[Resource](ctx)
	for i := range list {
		list[i] = list[i].shown()
	}
	return list, err
}

func (p *Plugin) getResource(ctx context.Context, r *betterauth.Request, in *ResourcePath) (Resource, error) {
	if err := p.adminSession(ctx, r, ActionRead, in.identifier()); err != nil {
		return Resource{}, err
	}
	res, err := p.findResource(ctx, in.identifier())
	if err != nil {
		return Resource{}, err
	}
	return res.shown(), nil
}

func (p *Plugin) updateResource(ctx context.Context, r *betterauth.Request, in *UpdateResourceInput) (Resource, error) {
	identifier := in.identifier()
	if err := p.adminSession(ctx, r, ActionUpdate, identifier); err != nil {
		return Resource{}, err
	}
	set := db.Patch{"updatedAt": time.Now()}
	for name, v := range map[string]interface {
		Present() bool
		Any() any
	}{
		"accessTokenTtl": in.AccessTokenExpiresIn, "refreshTokenTtl": in.RefreshTokenExpiresIn, "signingAlgorithm": in.Algorithm,
		"signingKeyId": in.KeyID, "accessTokenFormat": in.AccessTokenFormat, "customClaims": in.Claims, "metadata": in.Metadata,
	} {
		if v.Present() {
			set[name] = v.Any()
		}
	}
	if in.AllowedScopes.Present() {
		set["allowedScopes"] = unlimited(in.AllowedScopes.Or(nil))
	}
	if in.Name != nil {
		set["name"] = *in.Name
	}
	if in.DPoPRequired != nil {
		set["dpopBoundAccessTokensRequired"] = *in.DPoPRequired
	}
	if in.Disabled != nil {
		set["disabled"] = *in.Disabled
	}
	res, err := p.Auth().DB().Update[Resource](ctx, set, db.Eq("identifier", identifier))
	if errors.Is(err, db.ErrNotFound) {
		return Resource{}, notFound("resource " + identifier + " not found")
	}
	if err != nil {
		return Resource{}, err
	}
	p.resources.forget(identifier)
	return res.shown(), nil
}

// DeleteResourceResult confirms that a resource is gone.
type DeleteResourceResult struct {
	Deleted bool `json:"deleted"`
}

func (p *Plugin) deleteResource(ctx context.Context, r *betterauth.Request, in *ResourcePath) (DeleteResourceResult, error) {
	identifier := in.identifier()
	if err := p.adminSession(ctx, r, ActionDelete, identifier); err != nil {
		return DeleteResourceResult{}, err
	}
	n, err := p.Auth().DB().Delete[Resource](ctx, db.Eq("identifier", identifier))
	p.resources.forget(identifier)
	if err == nil && n == 0 {
		err = notFound("resource " + identifier + " not found")
	}
	if err != nil {
		return DeleteResourceResult{}, err
	}
	return DeleteResourceResult{Deleted: true}, nil
}

// LinkResult says whether the client was allowed to use the resource before.
type LinkResult struct {
	Linked        bool `json:"linked"`
	AlreadyLinked bool `json:"alreadyLinked,omitzero"`
}

func (p *Plugin) linkResource(ctx context.Context, r *betterauth.Request, in *ResourceClientPath) (LinkResult, error) {
	identifier, clientID := unescaped(in.Identifier), unescaped(in.ClientID)
	if err := p.adminSession(ctx, r, ActionLink, identifier); err != nil {
		return LinkResult{}, err
	}
	if _, err := p.findResource(ctx, identifier); err != nil {
		return LinkResult{}, err
	}
	conn := p.Auth().DB()
	if _, err := conn.First[Client](ctx, db.Eq("clientId", clientID)); errors.Is(err, db.ErrNotFound) {
		return LinkResult{}, notFound("client " + clientID + " not found")
	} else if err != nil {
		return LinkResult{}, err
	}
	now := time.Now()
	err := conn.Insert(ctx, &ClientResource{ClientID: clientID, ResourceID: identifier, CreatedAt: &now})
	if errors.Is(err, db.ErrUnique) {
		return LinkResult{Linked: true, AlreadyLinked: true}, nil
	}
	if err != nil {
		return LinkResult{}, err
	}
	return LinkResult{Linked: true}, nil
}

// UnlinkResult confirms the end of a link. A client without one counts as well.
type UnlinkResult struct {
	Unlinked bool `json:"unlinked"`
}

func (p *Plugin) unlinkResource(ctx context.Context, r *betterauth.Request, in *ResourceClientPath) (UnlinkResult, error) {
	identifier, clientID := unescaped(in.Identifier), unescaped(in.ClientID)
	if err := p.adminSession(ctx, r, ActionUnlink, identifier); err != nil {
		return UnlinkResult{}, err
	}
	if _, err := p.Auth().DB().Delete[ClientResource](ctx, db.Eq("clientId", clientID), db.Eq("resourceId", identifier)); err != nil {
		return UnlinkResult{}, err
	}
	return UnlinkResult{Unlinked: true}, nil
}
