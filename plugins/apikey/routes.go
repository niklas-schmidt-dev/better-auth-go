package apikey

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

func (p *Plugin) endpoints(reg *betterauth.Registry) {
	get, post := []string{http.MethodGet}, []string{http.MethodPost}
	signedIn := []betterauth.Middleware{betterauth.RequireSession}
	p.CreateKey = betterauth.NewEndpoint(betterauth.Spec{
		Name: "createApiKey", Methods: post, Path: "/api-key/create",
		Doc: betterauth.Doc{Description: "Create a new API key for a user"},
	}, p.createKey)
	p.VerifyKey = betterauth.NewEndpoint(betterauth.Spec{Name: "verifyApiKey", Methods: post}, p.verifyKey)
	p.GetKey = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getApiKey", Methods: get, Path: "/api-key/get", Use: signedIn,
		Doc: betterauth.Doc{Description: "Retrieve an existing API key by ID"},
	}, p.getKey)
	p.UpdateKey = betterauth.NewEndpoint(betterauth.Spec{
		Name: "updateApiKey", Methods: post, Path: "/api-key/update",
		Doc: betterauth.Doc{Description: "Update an existing API key by ID"},
	}, p.updateKey)
	p.DeleteKey = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deleteApiKey", Methods: post, Path: "/api-key/delete", Use: signedIn,
		Doc: betterauth.Doc{Description: "Delete an existing API key"},
	}, p.deleteKey)
	p.ListKeys = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listApiKeys", Methods: get, Path: "/api-key/list", Use: signedIn,
		Doc: betterauth.Doc{Description: "List all API keys for the authenticated user or for a specific organization"},
	}, p.listKeys)
	p.DeleteExpiredKeys = betterauth.NewEndpoint(betterauth.Spec{Name: "deleteAllExpiredApiKeys", Methods: post}, p.deleteExpired)
	reg.Endpoints(p.CreateKey, p.VerifyKey, p.GetKey, p.UpdateKey, p.DeleteKey, p.ListKeys, p.DeleteExpiredKeys)
}

// CreateInput describes a new key. Clients may not set the fields marked with
// "Go only", nor UserID.
type CreateInput struct {
	ConfigID string `json:"configId" check:"optional" doc:"The configuration ID to use for the API key. If not provided, the default configuration will be used."`
	Name     string `json:"name" check:"optional" doc:"Name of the Api Key"`
	// ExpiresIn is in seconds. The default is Config.ExpiresIn.
	ExpiresIn float64 `json:"expiresIn" check:"min=1,optional,nullable" doc:"Expiration time of the Api Key in seconds"`
	Prefix    string  `json:"prefix" check:"regex=^[a-zA-Z0-9_-]+$,optional" msg.regex:"Invalid prefix format, must be alphanumeric and contain only underscores and hyphens." doc:"Prefix of the Api Key"`
	// Metadata is an object or list that is stored with the key.
	Metadata any `json:"metadata" check:"optional"`

	// UserID owns the key if the call has no session. OrganizationID owns it if
	// the configuration says so.
	UserID         string `json:"userId" check:"coerce,optional" doc:"User Id of the user that the Api Key belongs to. server-only. Eg: \"user-id\""`
	OrganizationID string `json:"organizationId" check:"coerce,optional" doc:"Organization Id of the organization that the Api Key belongs to. Eg: 'org-id'"`

	// Go only. See the fields of Key with the same names.
	Remaining           *int64            `json:"remaining" check:"min=0,nullable" doc:"Remaining number of requests. Server side only"`
	RefillAmount        *int64            `json:"refillAmount" check:"min=1" doc:"Amount to refill the remaining count of the Api Key. server-only. Eg: 100"`
	RefillInterval      *int64            `json:"refillInterval" doc:"Interval to refill the Api Key in milliseconds. server-only. Eg: 1000"`
	RateLimitTimeWindow *int64            "json:\"rateLimitTimeWindow\" doc:\"The duration in milliseconds where each request is counted. Once the `maxRequests` is reached, the request will be rejected until the `timeWindow` has passed, at which point the `timeWindow` will be reset. server-only. Eg: 1000\""
	RateLimitMax        *int64            "json:\"rateLimitMax\" doc:\"Maximum amount of requests allowed within a window. Once the `maxRequests` is reached, the request will be rejected until the `timeWindow` has passed, at which point the `timeWindow` will be reset. server-only. Eg: 100\""
	RateLimitEnabled    *bool             `json:"rateLimitEnabled" doc:"Whether the key has rate limiting enabled. server-only. Eg: true"`
	Permissions         access.Statements `json:"permissions" check:"optional" doc:"Permissions of the Api Key."`
}

// CreatedKey is a new key together with its secret, which cannot be read again.
type CreatedKey struct {
	Key
	Secret string `json:"key" doc:"The full API key (only returned on creation)"`
}

// fromOutside reports whether the call comes from a client or acts for one.
func fromOutside(r *betterauth.Request) bool { return r.HTTP != nil || r.Header != nil }

// given reports whether the body has a member, also if it is empty.
func given(r *betterauth.Request, name string) bool { _, ok := r.Body()[name]; return ok }

func seconds(n float64) time.Duration {
	const century = 100 * 365 * 24 * time.Hour
	return time.Duration(max(0, min(n/century.Seconds(), 1)) * float64(century))
}

func badRequest(e *betterauth.Error) error { return e.With(http.StatusBadRequest) }

func (p *Plugin) createKey(ctx context.Context, r *betterauth.Request, in *CreateInput) (*CreatedKey, error) {
	c, err := p.resolve(ctx, in.ConfigID)
	if err != nil {
		return nil, err
	}
	// A key outlives the session, so one that was revoked must not create it.
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{SkipCache: true})
	if err != nil {
		return nil, err
	}
	if fromOutside(r) && (in.Remaining != nil || in.RefillAmount != nil || in.RefillInterval != nil || in.RateLimitMax != nil ||
		in.RateLimitTimeWindow != nil || in.RateLimitEnabled != nil || in.Permissions != nil) {
		return nil, badRequest(ErrServerOnlyProperty)
	}
	owner, err := p.ownerOfNew(ctx, r, c, session, in)
	if err != nil {
		return nil, err
	}
	if err := c.checkNew(in); err != nil {
		return nil, err
	}
	p.clean(ctx)

	prefix := in.Prefix
	def(&prefix, c.Prefix)
	key, err := c.Generate(ctx, c.KeyLength, prefix)
	if err != nil {
		return nil, err
	}
	t := now()
	k := &Key{
		ConfigID: c.ID, ReferenceID: owner, Hash: key, Enabled: true, CreatedAt: t, UpdatedAt: t,
		Remaining: in.Remaining, RefillAmount: in.RefillAmount, RefillInterval: in.RefillInterval,
		RateLimitEnabled: !c.RateLimit.Disabled, RateLimitMax: in.RateLimitMax, RateLimitTimeWindow: in.RateLimitTimeWindow,
		Permissions: Permissions(in.Permissions), Extra: db.Defaults(p.extra),
	}
	if !c.DisableHashing {
		k.Hash = hash(key)
	}
	if given(r, "name") {
		k.Name = &in.Name
	}
	if prefix != "" {
		k.Prefix = &prefix
	}
	if !c.DisableStart {
		k.Start = new(key[:min(c.StartLength, len(key))])
	}
	if in.ExpiresIn != 0 {
		k.ExpiresAt = new(t.Add(seconds(in.ExpiresIn)))
	} else if c.ExpiresIn != 0 {
		k.ExpiresAt = new(t.Add(c.ExpiresIn))
	}
	if in.RateLimitEnabled != nil {
		k.RateLimitEnabled = *in.RateLimitEnabled
	}
	if k.RateLimitMax == nil {
		k.RateLimitMax = new(int64(c.RateLimit.Max))
	}
	if k.RateLimitTimeWindow == nil {
		k.RateLimitTimeWindow = new(c.RateLimit.Window.Milliseconds())
	}
	if js.Bool(in.Metadata) {
		k.Metadata = in.Metadata
	}
	if k.Permissions == nil {
		k.Permissions = Permissions(c.Permissions)
		if c.PermissionsFunc != nil {
			granted, err := c.PermissionsFunc(ctx, owner)
			if err != nil {
				return nil, err
			}
			k.Permissions = Permissions(granted)
		}
	}
	if err := p.create(ctx, c, k); err != nil {
		return nil, err
	}
	out := &CreatedKey{Key: *p.public(k), Secret: key}
	out.Metadata = in.Metadata
	return out, nil
}

// ownerOfNew decides who will own a new key, and whether the caller may create
// it.
func (p *Plugin) ownerOfNew(ctx context.Context, r *betterauth.Request, c *configuration, session *betterauth.SessionUser, in *CreateInput) (string, error) {
	if r.HTTP != nil && given(r, "userId") {
		return "", unauthorized(ErrUnauthorizedSession)
	}
	user := in.UserID
	if session != nil {
		user = session.User.ID
	}
	if c.Owner == OwnerOrganization {
		if in.OrganizationID == "" {
			return "", badRequest(ErrOrganizationIDRequired)
		}
		if user == "" {
			return "", unauthorized(ErrUnauthorizedSession)
		}
		return in.OrganizationID, p.authorize(ctx, in.OrganizationID, user, KeyCreate)
	}
	switch {
	case session == nil && (fromOutside(r) || in.UserID == ""), session != nil && in.UserID != "" && in.UserID != user && !fromOutside(r):
		return "", unauthorized(ErrUnauthorizedSession)
	}
	return user, nil
}

// checkNew applies the rules of the configuration to input that fits its type.
func (c *configuration) checkNew(in *CreateInput) error {
	if js.Bool(in.Metadata) {
		if !c.EnableMetadata {
			return badRequest(ErrMetadataDisabled)
		}
		if !isObject(in.Metadata) {
			return badRequest(ErrInvalidMetadata)
		}
	}
	amount, interval := in.RefillAmount != nil && *in.RefillAmount != 0, in.RefillInterval != nil && *in.RefillInterval != 0
	if err := checkRefill(amount, interval); err != nil {
		return err
	}
	if in.ExpiresIn != 0 {
		if err := c.checkExpiry(in.ExpiresIn); err != nil {
			return err
		}
	}
	if n := js.Len(in.Prefix); n > 0 && (n < c.MinPrefixLength || n > c.MaxPrefixLength) {
		return badRequest(ErrInvalidPrefixLength)
	}
	if in.Name == "" {
		if c.RequireName {
			return badRequest(ErrNameRequired)
		}
		return nil
	}
	return c.checkName(in.Name)
}

// isObject reports whether a value is an object or list. A value from Go may be
// of any such type.
func isObject(v any) bool {
	switch v.(type) {
	case string, bool, float64, int, int64:
		return false
	}
	return true
}

func checkRefill(amount, interval bool) error {
	switch {
	case amount && !interval:
		return badRequest(ErrRefillIntervalRequired)
	case interval && !amount:
		return badRequest(ErrRefillAmountRequired)
	}
	return nil
}

func (c *configuration) checkName(name string) error {
	if n := js.Len(name); n < c.MinNameLength || n > c.MaxNameLength {
		return badRequest(ErrInvalidNameLength)
	}
	return nil
}

func (c *configuration) checkExpiry(expiresIn float64) error {
	switch {
	case c.DisableCustomExpiry:
		return badRequest(ErrCustomExpirationDisabled)
	case expiresIn < c.MinExpiresIn.Seconds():
		return badRequest(ErrExpiresInTooSmall)
	case expiresIn > c.MaxExpiresIn.Seconds():
		return badRequest(ErrExpiresInTooLarge)
	}
	return nil
}

// managed loads a key that a user wants to work with. Keys of others are not
// told apart from those that do not exist.
func (p *Plugin) managed(ctx context.Context, configID, id, userID string, permission access.Permission) (*Key, *configuration, error) {
	lookup, err := p.resolve(ctx, configID)
	if err != nil {
		return nil, nil, err
	}
	notFound := ErrKeyNotFound.With(http.StatusNotFound)
	k, err := p.byID(ctx, lookup, id)
	if err != nil {
		return nil, nil, orNotFound(err, notFound)
	}
	if !same(k.ConfigID, lookup.ID) {
		return nil, nil, notFound
	}
	c, err := p.resolve(ctx, k.ConfigID)
	if err != nil {
		return nil, nil, err
	}
	if c.Owner == OwnerOrganization {
		return k, c, p.authorize(ctx, k.ReferenceID, userID, permission)
	}
	if k.ReferenceID != userID {
		return nil, nil, notFound
	}
	return k, c, nil
}

// GetInput names a key.
type GetInput struct {
	ConfigID string `query:"configId" check:"optional" doc:"The configuration ID to use for the API key lookup. If not provided, the default configuration will be used."`
	ID       string `query:"id" doc:"The id of the Api Key"`
}

func (p *Plugin) getKey(ctx context.Context, r *betterauth.Request, in *GetInput) (*Key, error) {
	k, _, err := p.managed(ctx, in.ConfigID, in.ID, r.Session().User.ID, KeyRead)
	if err != nil {
		return nil, err
	}
	p.clean(ctx)
	return p.public(k), nil
}

// UpdateInput holds new values for a key. Clients may not set the fields marked
// with "Go only", nor a UserID other than their own.
type UpdateInput struct {
	KeyID    string `json:"keyId" doc:"The id of the Api Key"`
	ConfigID string `json:"configId" check:"optional" doc:"The configuration ID to use for the API key lookup. If not provided, the default configuration will be used."`
	// UserID owns the key if the call has no session.
	UserID  string  `json:"userId" check:"coerce,optional" doc:"The id of the user which the api key belongs to. server-only. Eg: \"some-user-id\""`
	Name    *string `json:"name" doc:"The name of the key"`
	Enabled *bool   `json:"enabled" doc:"Whether the Api Key is enabled or not"`
	// ExpiresIn is in seconds from now. Null removes the expiry.
	ExpiresIn opt.Value[float64] `json:"expiresIn" check:"min=1" doc:"Expiration time of the Api Key in seconds"`
	// Metadata is ignored unless Config.EnableMetadata is set.
	Metadata opt.Value[any] `json:"metadata"`

	// Go only.
	Remaining           *int64                       `json:"remaining" check:"min=1" doc:"The number of remaining requests"`
	RefillAmount        *int64                       `json:"refillAmount" doc:"The refill amount"`
	RefillInterval      *int64                       `json:"refillInterval" doc:"The refill interval"`
	RateLimitEnabled    *bool                        `json:"rateLimitEnabled" doc:"Whether the key has rate limiting enabled."`
	RateLimitTimeWindow *int64                       `json:"rateLimitTimeWindow" doc:"The duration in milliseconds where each request is counted. server-only. Eg: 1000"`
	RateLimitMax        *int64                       "json:\"rateLimitMax\" doc:\"Maximum amount of requests allowed within a window. Once the `maxRequests` is reached, the request will be rejected until the `timeWindow` has passed, at which point the `timeWindow` will be reset. server-only. Eg: 100\""
	Permissions         opt.Value[access.Statements] `json:"permissions" doc:"Update the permissions on the API Key. server-only."`
}

func (p *Plugin) updateKey(ctx context.Context, r *betterauth.Request, in *UpdateInput) (*Key, error) {
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{SkipCache: true})
	if err != nil {
		return nil, err
	}
	user := in.UserID
	if session != nil {
		user = session.User.ID
	}
	if user == "" || session == nil && fromOutside(r) || in.UserID != "" && in.UserID != user {
		return nil, unauthorized(ErrUnauthorizedSession)
	}
	if fromOutside(r) && (in.RefillAmount != nil || in.RefillInterval != nil || in.RateLimitMax != nil || in.RateLimitTimeWindow != nil ||
		in.RateLimitEnabled != nil || in.Remaining != nil || in.Permissions.Present()) {
		return nil, badRequest(ErrServerOnlyProperty)
	}
	k, c, err := p.managed(ctx, in.ConfigID, in.KeyID, user, KeyUpdate)
	if err != nil {
		return nil, err
	}
	changes, err := c.changes(in)
	if err != nil {
		return nil, err
	}
	if len(changes) == 0 {
		return nil, badRequest(ErrNoValuesToUpdate)
	}
	set := db.Patch{}
	for _, change := range changes {
		set[change.column] = change.value
	}
	updated, err := p.change(ctx, c, k.ID, set, func(k *Key) {
		for _, change := range changes {
			change.apply(k)
		}
	})
	if errors.Is(err, db.ErrNotFound) { // deleted in the meantime
		return nil, ErrKeyNotFound.With(http.StatusNotFound)
	}
	if err != nil {
		return nil, err
	}
	p.clean(ctx)
	return p.public(updated), nil
}

// change is a new value of one column, for a row and for a Key.
type change struct {
	column string
	value  any
	apply  func(k *Key)
}

// noPermissions is stored as the JSON null, unlike in a key that never had any.
var noPermissions = jsonNull{}

type jsonNull struct{}

func (jsonNull) MarshalJSON() ([]byte, error) { return []byte("null"), nil }

func (c *configuration) changes(in *UpdateInput) ([]change, error) {
	var list []change
	add := func(column string, value any, apply func(k *Key)) { list = append(list, change{column, value, apply}) }
	if in.Name != nil {
		if err := c.checkName(*in.Name); err != nil {
			return nil, err
		}
		add("name", *in.Name, func(k *Key) { k.Name = in.Name })
	}
	if in.Enabled != nil {
		add("enabled", *in.Enabled, func(k *Key) { k.Enabled = *in.Enabled })
	}
	if in.ExpiresIn.Present() {
		if c.DisableCustomExpiry {
			return nil, badRequest(ErrCustomExpirationDisabled)
		}
		var at *time.Time
		if expiresIn, ok := in.ExpiresIn.Get(); ok {
			if err := c.checkExpiry(expiresIn); err != nil {
				return nil, err
			}
			at = new(now().Add(seconds(expiresIn)))
		}
		add("expiresAt", at, func(k *Key) { k.ExpiresAt = at })
	}
	if in.Metadata.Present() && c.EnableMetadata {
		metadata := in.Metadata.Any()
		if !isObject(metadata) {
			return nil, badRequest(ErrInvalidMetadata)
		}
		add("metadata", metadata, func(k *Key) { k.Metadata = metadata })
	}
	if in.Remaining != nil {
		add("remaining", *in.Remaining, func(k *Key) { k.Remaining = in.Remaining })
	}
	if err := checkRefill(in.RefillAmount != nil, in.RefillInterval != nil); err != nil {
		return nil, err
	}
	if in.RefillAmount != nil {
		add("refillAmount", *in.RefillAmount, func(k *Key) { k.RefillAmount = in.RefillAmount })
		add("refillInterval", *in.RefillInterval, func(k *Key) { k.RefillInterval = in.RefillInterval })
	}
	if in.RateLimitEnabled != nil {
		add("rateLimitEnabled", *in.RateLimitEnabled, func(k *Key) { k.RateLimitEnabled = *in.RateLimitEnabled })
	}
	if in.RateLimitTimeWindow != nil {
		add("rateLimitTimeWindow", *in.RateLimitTimeWindow, func(k *Key) { k.RateLimitTimeWindow = in.RateLimitTimeWindow })
	}
	if in.RateLimitMax != nil {
		add("rateLimitMax", *in.RateLimitMax, func(k *Key) { k.RateLimitMax = in.RateLimitMax })
	}
	if in.Permissions.Present() {
		granted, ok := in.Permissions.Get()
		value := any(noPermissions)
		if ok {
			value = granted
		}
		add("permissions", value, func(k *Key) { k.Permissions = Permissions(granted) })
	}
	return list, nil
}

// DeleteInput names a key.
type DeleteInput struct {
	KeyID    string `json:"keyId" doc:"The id of the Api Key"`
	ConfigID string `json:"configId" check:"optional" doc:"The configuration ID to use for the API key lookup. If not provided, the default configuration will be used."`
}

func (p *Plugin) deleteKey(ctx context.Context, r *betterauth.Request, in *DeleteInput) (res betterauth.SuccessResult, err error) {
	user := &r.Session().User
	if user.Extra["banned"] == true { // see the admin plugin
		return res, unauthorized(ErrUserBanned)
	}
	k, c, err := p.managed(ctx, in.ConfigID, in.KeyID, user.ID, KeyDelete)
	if err != nil {
		return res, err
	}
	if err := p.remove(ctx, c, k); err != nil {
		return res, err
	}
	p.clean(ctx)
	return betterauth.SuccessResult{Success: true}, nil
}

// ListInput selects keys.
type ListInput struct {
	ConfigID string `query:"configId" check:"optional" doc:"Filter by configuration ID. If not provided, returns keys from all configurations."`
	// OrganizationID lists the keys of an organization instead of the user's.
	OrganizationID string `query:"organizationId" check:"optional" doc:"Organization ID to list keys for. If provided, returns organization-owned keys. If not provided, returns user-owned keys."`
	Limit          *int   `query:"limit" check:"coerce,int,nonnegative" doc:"The number of API keys to return"`
	Offset         *int   `query:"offset" check:"coerce,int,nonnegative" doc:"The offset to start from"`
	// SortBy is a column of the key and SortDirection "asc", the default, or
	// "desc".
	SortBy        string `query:"sortBy" check:"optional" doc:"The field to sort by (e.g., createdAt, name, expiresAt)"`
	SortDirection string `query:"sortDirection" check:"oneof=asc desc,optional" doc:"The direction to sort by"`
}

// ListResult is a page of keys. Total counts all of them.
type ListResult struct {
	Keys   []Key `json:"apiKeys"`
	Total  int   `json:"total" doc:"Total number of API keys"`
	Limit  *int  `json:"limit,omitzero" doc:"The limit used for pagination"`
	Offset *int  `json:"offset,omitzero" doc:"The offset used for pagination"`
}

func (p *Plugin) listKeys(ctx context.Context, r *betterauth.Request, in *ListInput) (*ListResult, error) {
	owner, kind := r.Session().User.ID, OwnerUser
	if in.OrganizationID != "" {
		if err := p.authorize(ctx, in.OrganizationID, owner, KeyRead); err != nil {
			return nil, err
		}
		owner, kind = in.OrganizationID, OwnerOrganization
	}
	stores := p.stores()
	if in.ConfigID != "" {
		c, err := p.resolve(ctx, in.ConfigID)
		if err != nil {
			return nil, err
		}
		stores = []*configuration{c}
	}
	found := make([][]Key, len(stores))
	work := make([]func(context.Context) error, len(stores))
	for i, c := range stores {
		work[i] = func(ctx context.Context) (err error) {
			found[i], err = p.owned(ctx, c, owner, sorting{in.SortBy, in.SortDirection == "desc"})
			return err
		}
	}
	if err := parallel(ctx, work...); err != nil {
		return nil, err
	}
	keys := []Key{}
	seen := map[string]bool{}
	for _, k := range slices.Concat(found...) {
		of := OwnerUser
		if c := p.lookup(k.ConfigID); c != nil {
			of = c.Owner
		}
		if seen[k.ID] || of != kind || k.ReferenceID != owner || in.ConfigID != "" && !same(k.ConfigID, in.ConfigID) {
			continue
		}
		seen[k.ID] = true
		keys = append(keys, *p.public(&k))
	}
	res := &ListResult{Total: len(keys), Limit: in.Limit, Offset: in.Offset}
	if in.Offset != nil {
		keys = keys[min(*in.Offset, len(keys)):]
	}
	if in.Limit != nil {
		keys = keys[:min(*in.Limit, len(keys))]
	}
	res.Keys = keys
	p.clean(ctx)
	return res, nil
}

// stores returns one configuration for every place where keys are.
func (p *Plugin) stores() []*configuration {
	var list []*configuration
	for _, c := range p.all {
		if !slices.ContainsFunc(list, func(o *configuration) bool { return o.Storage == c.Storage && o.Store == c.Store }) {
			list = append(list, c)
		}
	}
	return list
}
