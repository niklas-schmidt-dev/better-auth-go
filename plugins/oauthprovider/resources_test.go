package oauthprovider_test

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

const (
	files = "https://files.example.com"
	mail  = "https://mail.example.com"
)

type settings = oauthprovider.ResourceUpdate

func (e *env) createResource(tb testing.TB, id string, s settings) (*oauthprovider.Resource, error) {
	tb.Helper()
	out, err := e.p.API.CreateResource.Call(tb.Context(), oauthprovider.ResourceInput{Identifier: id, ResourceUpdate: s}, as(e.user))
	return &out, err
}

func path(id string) oauthprovider.ResourcePath { return oauthprovider.ResourcePath{Identifier: id} }

func TestManageResources(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	create := func(t *testing.T, id string, s settings) *oauthprovider.Resource {
		t.Helper()
		res, err := e.createResource(t, id, s)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	t.Run("create", func(t *testing.T) {
		created := create(t, api, settings{Name: ptr("Files"), AccessTokenExpiresIn: opt.Of[int64](300), AllowedScopes: opt.Of([]string{"read"}), Claims: opt.Of(map[string]any{"tier": "gold"})})
		got, err := e.p.API.GetResource.Call(t.Context(), path(api), as(e.user))
		if err != nil || got.Name != "Files" || *got.AccessTokenExpiresIn != 300 || !slices.Equal(got.AllowedScopes, []string{"read"}) || got.Claims["tier"] != "gold" ||
			got.ID != created.ID || *got.Disabled || *got.PolicyVersion != 1 || got.Algorithm != nil || got.RefreshTokenExpiresIn != nil {
			t.Errorf("got %+v, %v", got, err)
		}
		_, err = e.createResource(t, api, settings{})
		if wantCallError(t, err, 400, "invalid_request"); !strings.Contains(err.Error(), "resource "+api+" already exists") {
			t.Errorf("error %v", err)
		}
		if got := create(t, "urn:example:unnamed", settings{}); got.Name != "urn:example:unnamed" {
			t.Errorf("name is %q", got.Name)
		}
	})
	t.Run("identifiers", func(t *testing.T) {
		for _, id := range []string{"not-a-uri", "/relative", api + "#fragment", api + "#", "javascript:alert(1)", "data:text/plain,x", "vbscript:x"} {
			_, err := e.createResource(t, id, settings{})
			wantCallError(t, err, 400, "invalid_target")
		}
		if _, err := e.createResource(t, "", settings{}); err == nil {
			t.Error("an empty identifier is accepted")
		}
	})
	t.Run("update", func(t *testing.T) {
		create(t, files, settings{Name: ptr("Files"), AccessTokenExpiresIn: opt.Of[int64](300), RefreshTokenExpiresIn: opt.Of[int64](600)})
		got, err := e.p.API.UpdateResource.Call(t.Context(), oauthprovider.UpdateResourceInput{ResourcePath: path(files), NewIdentifier: ptr(mail), ResourceUpdate: settings{
			AccessTokenExpiresIn: opt.Of[int64](60), RefreshTokenExpiresIn: opt.Null[int64](), Disabled: ptr(true),
		}}, as(e.user))
		if err != nil || got.Identifier != files || got.Name != "Files" || *got.AccessTokenExpiresIn != 60 || got.RefreshTokenExpiresIn != nil || !*got.Disabled {
			t.Errorf("got %+v, %v", got, err)
		}
		_, err = e.p.API.UpdateResource.Call(t.Context(), oauthprovider.UpdateResourceInput{ResourcePath: path("https://missing.example.com"), ResourceUpdate: settings{Name: ptr("x")}}, as(e.user))
		wantCallError(t, err, 404, "not_found")
	})
	t.Run("algorithms", func(t *testing.T) {
		for _, alg := range []jose.Algorithm{jose.EdDSA, jose.ES256, jose.ES512, jose.PS256, jose.RS256} {
			if got := create(t, "https://"+strings.ToLower(string(alg))+".example.com", settings{Algorithm: opt.Of(alg)}); *got.Algorithm != alg {
				t.Errorf("algorithm is %v", *got.Algorithm)
			}
		}
		for _, alg := range []jose.Algorithm{jose.HS256, "none", "unknown"} {
			if _, err := e.createResource(t, "https://other.example.com", settings{Algorithm: opt.Of(alg)}); err == nil {
				t.Errorf("%s is accepted", alg)
			}
			if _, err := e.p.API.UpdateResource.Call(t.Context(), oauthprovider.UpdateResourceInput{ResourcePath: path(api), ResourceUpdate: settings{Algorithm: opt.Of(alg)}}, as(e.user)); err == nil {
				t.Errorf("%s is accepted in an update", alg)
			}
		}
	})
	t.Run("list and delete", func(t *testing.T) {
		create(t, mail, settings{})
		before, err := e.p.API.ListResources.Call(t.Context(), betterauth.None{}, as(e.user))
		if err != nil || !slices.ContainsFunc(before, func(r oauthprovider.Resource) bool { return r.Identifier == mail }) {
			t.Errorf("resources are %v, %v", before, err)
		}
		if res, err := e.p.API.DeleteResource.Call(t.Context(), path(mail), as(e.user)); err != nil || !res.Deleted {
			t.Errorf("got %+v, %v", res, err)
		}
		for range 2 {
			_, err := e.p.API.GetResource.Call(t.Context(), path(mail), as(e.user))
			wantCallError(t, err, 404, "not_found")
			_, err = e.p.API.DeleteResource.Call(t.Context(), path(mail), as(e.user))
			wantCallError(t, err, 404, "not_found")
		}
		if after, _ := e.p.API.ListResources.Call(t.Context(), betterauth.None{}, as(e.user)); len(after) != len(before)-1 {
			t.Errorf("%d resources, %d before", len(after), len(before))
		}
	})
	t.Run("escaped identifiers", func(t *testing.T) {
		const id = "https://escaped.example.com/v1/files"
		create(t, id, settings{})
		escaped := path(url.PathEscape(id))
		if got, err := e.p.API.GetResource.Call(t.Context(), escaped, as(e.user)); err != nil || got.Identifier != id {
			t.Errorf("got %+v, %v", got, err)
		}
		if got, err := e.p.API.UpdateResource.Call(t.Context(), oauthprovider.UpdateResourceInput{ResourcePath: escaped, ResourceUpdate: settings{Name: ptr("New")}}, as(e.user)); err != nil || got.Name != "New" {
			t.Errorf("got %+v, %v", got, err)
		}
		c := e.client(t)
		link := oauthprovider.ResourceClientPath{Identifier: escaped.Identifier, ClientID: url.PathEscape(c.ClientID)}
		if got, err := e.p.API.LinkResource.Call(t.Context(), link, as(e.user)); err != nil || !got.Linked || count[oauthprovider.ClientResource](t, e, db.Eq("resourceId", id)) != 1 {
			t.Errorf("got %+v, %v", got, err)
		}
		if got, err := e.p.API.UnlinkResource.Call(t.Context(), link, as(e.user)); err != nil || !got.Unlinked || count[oauthprovider.ClientResource](t, e, db.Eq("resourceId", id)) != 0 {
			t.Errorf("got %+v, %v", got, err)
		}
		if got, err := e.p.API.DeleteResource.Call(t.Context(), escaped, as(e.user)); err != nil || !got.Deleted {
			t.Errorf("got %+v, %v", got, err)
		}
		_, err := e.p.API.GetResource.Call(t.Context(), path("%ZZ-not-valid"), as(e.user))
		wantCallError(t, err, 404, "not_found")
	})
	t.Run("without a session", func(t *testing.T) {
		_, err := e.p.API.ListResources.Call(t.Context(), betterauth.None{})
		wantCallError(t, err, 401, "")
	})
}

func TestResourceStoreFailure(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, nil, options{server: database.use})
	c := e.client(t)
	if _, err := e.createResource(t, api, settings{}); err != nil {
		t.Fatal(err)
	}
	link := oauthprovider.ResourceClientPath{Identifier: api, ClientID: c.ClientID}
	fail := func(err error) {
		database.on(func(_ context.Context, statement string) error {
			if strings.HasPrefix(statement, "insert ") {
				return err
			}
			return nil
		})
	}
	// Only the kind of an error counts, not words in its text.
	failure := errors.New("connection lost while storing https://duplicate-key.example.com")
	fail(failure)
	if _, err := e.createResource(t, "https://duplicate-key.example.com", settings{}); !errors.Is(err, failure) {
		t.Errorf("error %v", err)
	}
	if _, err := e.p.API.LinkResource.Call(t.Context(), link, as(e.user)); !errors.Is(err, failure) {
		t.Errorf("error %v", err)
	}
	fail(errors.Join(errors.New("insert failed"), db.ErrUnique))
	_, err := e.createResource(t, "https://other.example.com", settings{})
	wantCallError(t, err, 400, "invalid_request")
	if got, err := e.p.API.LinkResource.Call(t.Context(), link, as(e.user)); err != nil || !got.AlreadyLinked {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestLinkResources(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api}}
		c.Tables.Client.Name = "customOauthClient"
	})
	c := e.client(t)
	link := func(resource, client string) (oauthprovider.LinkResult, error) {
		return e.p.API.LinkResource.Call(t.Context(), oauthprovider.ResourceClientPath{Identifier: resource, ClientID: client}, as(e.user))
	}
	e.introspect(t, c, "x") // creates the configured resources
	wantError(t, e.token(t, c, exchange(e.code(t, c, nil), form{"resource": api})), 400, "invalid_target", "client "+c.ClientID+" is not linked to resource(s) "+api)
	for i, want := range []oauthprovider.LinkResult{{Linked: true}, {Linked: true, AlreadyLinked: true}} {
		if got, err := link(api, c.ClientID); err != nil || got != want {
			t.Errorf("call %d: %+v, %v", i, got, err)
		}
	}
	e.grant(t, c, params{"resource": api})
	_, err := link("https://missing.example.com", c.ClientID)
	wantCallError(t, err, 404, "not_found")
	_, err = link(api, "nobody")
	wantCallError(t, err, 404, "not_found")
	if _, err := e.p.API.UnlinkResource.Call(t.Context(), oauthprovider.ResourceClientPath{Identifier: api, ClientID: c.ClientID}, as(e.user)); err != nil {
		t.Fatal(err)
	}
	wantPage(t, e.open(t, e.user, c, params{"resource": api}), callback)
	if n := count[oauthprovider.ClientResource](t, e); n != 0 {
		t.Errorf("%d links", n)
	}

	results := make(chan oauthprovider.LinkResult, 8)
	for range cap(results) {
		go func() {
			res, err := link(api, c.ClientID)
			if err != nil {
				t.Error(err)
			}
			results <- res
		}()
	}
	created := 0
	for range cap(results) {
		if res := <-results; !res.AlreadyLinked {
			created++
		}
	}
	if n := count[oauthprovider.ClientResource](t, e); n != 1 || created != 1 {
		t.Errorf("%d links, %d created", n, created)
	}
}

func TestAuthorizeResource(t *testing.T) {
	t.Parallel()
	var actions betterauthtest.Recorder[oauthprovider.ResourceAction]
	var denied oauthprovider.Action
	e := start(t, func(c *config) {
		c.AuthorizeResource = func(ctx context.Context, a oauthprovider.ResourceAction) (bool, error) {
			return a.Action != denied && a.User != nil && a.Session != nil, actions.Record(ctx, a)
		}
	})
	c := e.client(t)
	link := oauthprovider.ResourceClientPath{Identifier: api, ClientID: c.ClientID}
	for _, o := range []struct {
		action     oauthprovider.Action
		identifier string
		do         func() error
	}{
		{oauthprovider.ActionCreate, "", func() error { _, err := e.createResource(t, api, settings{}); return err }},
		{oauthprovider.ActionRead, api, func() error { _, err := e.p.API.GetResource.Call(t.Context(), path(api), as(e.user)); return err }},
		{oauthprovider.ActionList, "", func() error {
			_, err := e.p.API.ListResources.Call(t.Context(), betterauth.None{}, as(e.user))
			return err
		}},
		{oauthprovider.ActionUpdate, api, func() error {
			_, err := e.p.API.UpdateResource.Call(t.Context(), oauthprovider.UpdateResourceInput{ResourcePath: path(api), ResourceUpdate: settings{Name: ptr("x")}}, as(e.user))
			return err
		}},
		{oauthprovider.ActionLink, api, func() error { _, err := e.p.API.LinkResource.Call(t.Context(), link, as(e.user)); return err }},
		{oauthprovider.ActionLink, api, func() error {
			_, err := e.p.API.AdminCreateClient.Call(t.Context(), oauthprovider.AdminCreateClientInput{ClientMetadata: oauthprovider.ClientMetadata{RedirectURIs: []string{callback}}, Resources: []oauthprovider.ResourceURI{api}}, as(e.user))
			return err
		}},
		{oauthprovider.ActionUnlink, api, func() error { _, err := e.p.API.UnlinkResource.Call(t.Context(), link, as(e.user)); return err }},
		{oauthprovider.ActionDelete, api, func() error { _, err := e.p.API.DeleteResource.Call(t.Context(), path(api), as(e.user)); return err }},
	} {
		denied = o.action
		wantCallError(t, o.do(), 401, "")
		denied = ""
		if err := o.do(); err != nil {
			t.Errorf("%s: %v", o.action, err)
		}
		if a := actions.Last(t); a.Action != o.action || a.Identifier != o.identifier {
			t.Errorf("%s: asked about %+v", o.action, a)
		}
	}
}

func TestSeedModes(t *testing.T) {
	t.Parallel()
	configured := oauthprovider.ResourceConfig{Identifier: api, Name: "Original", AccessTokenExpiresIn: 10 * time.Minute, AllowedScopes: []string{" a ", "b"}, Algorithm: jose.EdDSA}
	run := func(t *testing.T, database db.Opener, mode oauthprovider.SeedMode, resources ...oauthprovider.ResourceConfig) *betterauthtest.Instance {
		return betterauthtest.Options{DisableTestUser: true}.New(t, func(c *betterauth.Config) {
			c.Database = database
			c.Plugins = append(c.Plugins, oauthprovider.New(config{LoginPage: "/login", ConsentPage: "/consent", OpaqueTokens: true, Resources: resources, Seed: mode}))
		})
	}
	read := func(t *testing.T, srv *betterauthtest.Instance) *oauthprovider.Resource {
		res, err := srv.DB().First[oauthprovider.Resource](t.Context(), db.Eq("identifier", api))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	for name, tc := range map[string]struct {
		mode  oauthprovider.SeedMode
		check func(r *oauthprovider.Resource) bool
	}{
		"missing": {oauthprovider.SeedMissing, func(r *oauthprovider.Resource) bool {
			return r.Name == "Edited" && *r.AccessTokenExpiresIn == 600 && slices.Equal(r.AllowedScopes, []string{" a ", "b"})
		}},
		"merge": {oauthprovider.SeedMerge, func(r *oauthprovider.Resource) bool {
			return r.Name == "Edited" && *r.AccessTokenExpiresIn == 120 && slices.Equal(r.AllowedScopes, []string{" a ", "b"}) && *r.Algorithm == "EdDSA"
		}},
		"overwrite": {oauthprovider.SeedOverwrite, func(r *oauthprovider.Resource) bool {
			return r.Name == api && *r.AccessTokenExpiresIn == 120 && r.AllowedScopes != nil && len(r.AllowedScopes) == 0 && r.Algorithm == nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			database := memory.New()
			srv := run(t, database, oauthprovider.SeedMissing, configured)
			if r := read(t, srv); r.Name != "Original" || *r.AccessTokenExpiresIn != 600 || *r.Algorithm != "EdDSA" || *r.Disabled || *r.PolicyVersion != 1 {
				t.Errorf("created %+v", r)
			}
			if _, err := srv.DB().UpdateAll[oauthprovider.Resource](t.Context(), db.Patch{"name": "Edited"}, db.Eq("identifier", api)); err != nil {
				t.Fatal(err)
			}
			if r := read(t, run(t, database, tc.mode, oauthprovider.ResourceConfig{Identifier: api, AccessTokenExpiresIn: 2 * time.Minute})); !tc.check(r) {
				t.Errorf("got %+v", r)
			}
		})
	}
	t.Run("defaults", func(t *testing.T) {
		t.Parallel()
		if r := read(t, run(t, memory.New(), 0, oauthprovider.ResourceConfig{Identifier: api})); r.Name != api || *r.Disabled || r.AccessTokenExpiresIn != nil || r.Algorithm != nil || r.AllowedScopes == nil || len(r.AllowedScopes) != 0 || *r.PolicyVersion != 1 {
			t.Errorf("created %+v", r)
		}
		if n, err := run(t, memory.New(), 0).DB().Count[oauthprovider.Resource](t.Context()); n != 0 || err != nil {
			t.Errorf("%d resources, %v", n, err)
		}
	})
	t.Run("invalid ones are left out", func(t *testing.T) {
		t.Parallel()
		var database tap
		var log logs
		e := start(t, func(c *config) {
			for _, id := range []string{api, "not a uri", api + "/v1#fragment"} {
				c.Resources = append(c.Resources, oauthprovider.ResourceConfig{Identifier: id})
			}
			c.Resources[0].Algorithm = "HS256"
		}, options{noUser: true, server: func(c *betterauth.Config) { database.use(c); log.use(c) }})
		if r := only[oauthprovider.Resource](t, e); r.Identifier != api || r.Algorithm != nil {
			t.Errorf("created %+v", r)
		}
		log.want(t, "a configured OAuth resource is left out")
		log.want(t, `asks for an algorithm that is not supported and gets the default" resource=`+api+` algorithm=HS256`)
	})
	t.Run("own rule", func(t *testing.T) {
		t.Parallel()
		var database tap
		e := start(t, func(c *config) {
			c.Resources = []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: "https://blocked.example.com"}, {Identifier: "short-name"}}
			c.CheckResource = func(_ context.Context, id string) (bool, error) { return !strings.Contains(id, "blocked"), nil }
		}, options{server: database.use})
		if n := count[oauthprovider.Resource](t, e); n != 2 || count[oauthprovider.Resource](t, e, db.Eq("identifier", "https://blocked.example.com")) != 0 {
			t.Errorf("%d resources", n)
		}
		_, err := e.createResource(t, "https://blocked.example.com", settings{})
		wantCallError(t, err, 400, "invalid_target")
	})
}

func TestCachedResources(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, func(c *config) {
		anyResource(c)
		c.CachedResources = []string{api}
	}, options{server: database.use})
	c := e.client(t)
	lifetime := func(resource string) int64 { return e.grant(t, c, params{"resource": resource}).ExpiresIn }
	reads := 0
	database.on(func(_ context.Context, statement string) error {
		if statement == "select oauthResource" {
			reads++
		}
		return nil
	})
	const other = "https://b.example.com"
	lifetime(api)
	patch[oauthprovider.Resource](t, e, db.Patch{"accessTokenTtl": 60})
	reads = 0
	if got := lifetime(api); got != 3600 || reads != 0 {
		t.Errorf("lives %d seconds after %d reads", got, reads)
	}
	if got := lifetime(other); got != 60 || reads == 0 {
		t.Errorf("lives %d seconds after %d reads", got, reads)
	}
	// A change through the API counts at once.
	if _, err := e.p.API.UpdateResource.Call(t.Context(), oauthprovider.UpdateResourceInput{ResourcePath: path(api), ResourceUpdate: settings{AccessTokenExpiresIn: opt.Of[int64](120)}}, as(e.user)); err != nil {
		t.Fatal(err)
	}
	if got := lifetime(api); got != 120 {
		t.Errorf("lives %d seconds", got)
	}
	if _, err := e.p.API.DeleteResource.Call(t.Context(), path(api), as(e.user)); err != nil {
		t.Fatal(err)
	}
	wantQuery(t, e.open(t, e.user, c, params{"resource": api}), params{"error": "invalid_target"})
}

// TestCacheDuringChange reads a resource while it changes. The old state must not
// stay in memory.
func TestCacheDuringChange(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var database tap
		e := start(t, func(c *config) {
			anyResource(c)
			c.CachedResources = []string{api}
			c.Lifetimes.Code = time.Hour
		}, options{server: database.use})
		c := e.client(t)
		tokens := e.grant(t, c, params{"resource": api, "scope": "openid offline_access"})
		update := func(ttl int64) {
			if _, err := e.p.API.UpdateResource.Call(t.Context(), oauthprovider.UpdateResourceInput{ResourcePath: path(api), ResourceUpdate: settings{AccessTokenExpiresIn: opt.Of(ttl)}}, as(e.user)); err != nil {
				t.Error(err)
			}
		}
		update(60)
		// The change happens after the row was read, before it is kept.
		release, reached := make(chan struct{}), make(chan struct{})
		database.after("select oauthResource", func() { close(reached); <-release })
		done := make(chan struct{})
		go func() {
			defer close(done)
			tokens = decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken)))
		}()
		<-reached
		update(120)
		close(release)
		<-done
		if got := decodeTokens(t, e.token(t, c, refresh(tokens.RefreshToken))).ExpiresIn; got != 120 {
			t.Errorf("lives %d seconds", got)
		}
	})
}

func TestResourcePolicy(t *testing.T) {
	t.Parallel()
	const strict, plain, mine = "https://strict.example.com", "https://plain.example.com", "https://mine.example.com"
	e := start(t, func(c *config) {
		withScopes("read", "write")(c)
		c.AnyClientResource = true
		c.Resources = []oauthprovider.ResourceConfig{
			{Identifier: api, AccessTokenExpiresIn: 10 * time.Minute, RefreshTokenExpiresIn: 48 * time.Hour, AllowedScopes: []string{"openid", "read", "offline_access"}, Claims: map[string]any{"tier": "gold", "dept": "ops", "client_id": "evil"}},
			{Identifier: strict, AccessTokenExpiresIn: 5 * time.Minute, RefreshTokenExpiresIn: 24 * time.Hour, Claims: map[string]any{"tier": "silver"}},
			{Identifier: plain, RefreshTokenExpiresIn: 365 * 24 * time.Hour},
			{Identifier: mine, Disabled: true},
			{Identifier: files, AllowedScopes: []string{"files"}},
		}
	})
	c := e.client(t)
	userInfo := e.BaseURL + "/oauth2/userinfo"
	for name, tc := range map[string]struct {
		resource, scope string
		audience        []string
		ttl             int64
		refresh         time.Duration
		granted         string
		claims          map[string]any
	}{
		"nothing special":        {plain, "read write", []string{plain}, 3600, 0, "read write", nil},
		"UserInfo comes along":   {plain, "openid read", []string{plain, userInfo}, 3600, 0, "openid read", nil},
		"UserInfo named":         {plain + "|" + userInfo, "openid", []string{plain, userInfo}, 3600, 0, "openid", nil},
		"only UserInfo":          {userInfo, "openid", []string{userInfo}, 3600, 0, "openid", nil},
		"lifetime":               {strict, "read", []string{strict}, 300, 0, "read", map[string]any{"tier": "silver"}},
		"shortest lifetime":      {api + "|" + strict, "openid read offline_access", []string{api, strict, userInfo}, 300, 24 * time.Hour, "openid read offline_access", map[string]any{"tier": "silver", "dept": "ops"}},
		"later claims win":       {strict + "|" + api, "read", []string{strict, api}, 300, 0, "read", map[string]any{"tier": "gold", "dept": "ops"}},
		"longer than configured": {plain, "openid offline_access", []string{plain, userInfo}, 3600, 30 * 24 * time.Hour, "openid offline_access", nil},
		"fewer scopes":           {api, "openid read write", []string{api, userInfo}, 600, 0, "openid read", nil},
		"one of two limits":      {api + "|" + plain, "openid read write", []string{api, plain, userInfo}, 600, 0, "openid read", nil},
		"named twice":            {plain + "|" + plain, "read", []string{plain}, 3600, 0, "read", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got := e.grant(t, c, params{"resource": tc.resource, "scope": tc.scope})
			claims := claimsOf(t, got.AccessToken)
			if !slices.Equal(audience(claims), tc.audience) || got.ExpiresIn != tc.ttl || got.Scope != tc.granted || claims["scope"] != tc.granted || claims["client_id"] != c.ClientID || claims["azp"] != c.ClientID {
				t.Errorf("got %+v with %v", got, claims)
			}
			contains(t, claims, tc.claims)
			if (got.RefreshToken != "") != (tc.refresh > 0) {
				t.Errorf("refresh token is %q", got.RefreshToken)
			}
			if tc.refresh > 0 {
				in := e.introspect(t, c, got.RefreshToken)
				if life := time.Duration(in["exp"].(float64)-in["iat"].(float64)) * time.Second; life != tc.refresh {
					t.Errorf("the refresh token lives %s", life)
				}
			}
		})
	}
	for name, tc := range map[string]struct{ resource, scope, code, text string }{
		"unknown":          {"https://unknown.example.com", "read", "invalid_target", "requested resource https://unknown.example.com is not configured"},
		"the server":       {"BASE", "read", "invalid_target", ""},
		"disabled":         {mine, "read", "invalid_target", "requested resource " + mine + " is disabled"},
		"no allowed scope": {files, "read", "invalid_scope", "none of the requested scopes are allowed for resource " + files},
	} {
		t.Run("refuses/"+name, func(t *testing.T) {
			t.Parallel()
			resource := strings.Replace(tc.resource, "BASE", e.BaseURL, 1)
			wantError(t, e.token(t, c, exchange(e.code(t, c, params{"scope": tc.scope}), form{"resource": resource})), 400, tc.code, tc.text)
		})
	}
	t.Run("without a resource", func(t *testing.T) {
		t.Parallel()
		if got := e.grant(t, c, nil).AccessToken; strings.Contains(got, ".") {
			t.Errorf("access token is %s", got)
		}
	})
}

func TestResourceSigningKeys(t *testing.T) {
	t.Parallel()
	es, both, key := "https://es256.example.com", "https://key.example.com", "https://kid.example.com"
	e := start(t, func(c *config) {
		c.AnyClientResource = true
		c.Resources = []oauthprovider.ResourceConfig{{Identifier: api}, {Identifier: es, Algorithm: jose.ES256}, {Identifier: files, Algorithm: jose.EdDSA}}
	}, options{jwt: jwt.Config{Keys: jwt.Keys{Additional: []jwt.KeyPair{{Algorithm: jose.ES256}}}}})
	c := e.client(t)
	header := func(t *testing.T, resource string) jose.Header {
		return headerOf(t, e.grant(t, c, params{"resource": resource}).AccessToken)
	}
	if got := header(t, api); got.Algorithm != jose.EdDSA {
		t.Errorf("header is %+v", got)
	}
	pinned := header(t, es)
	if pinned.Algorithm != jose.ES256 || pinned.KeyID == "" {
		t.Errorf("header is %+v", pinned)
	}
	create := func(id string, s settings) {
		if _, err := e.createResource(t, id, s); err != nil {
			t.Fatal(err)
		}
	}
	create(key, settings{KeyID: opt.Of(pinned.KeyID)})
	create(both, settings{KeyID: opt.Of(pinned.KeyID), Algorithm: opt.Of(jose.ES256)})
	create("https://other-kid.example.com", settings{KeyID: opt.Of("other"), Algorithm: opt.Of(jose.ES256)})
	for name, resource := range map[string]string{"pins agree": es + "|" + both, "pins complement": es + "|" + key, "others have none": api + "|" + both} {
		if got := header(t, resource); got.Algorithm != jose.ES256 || got.KeyID != pinned.KeyID {
			t.Errorf("%s: header is %+v", name, got)
		}
	}
	for name, resource := range map[string]string{"algorithms": es + "|" + files, "algorithms, same key": files + "|" + both, "keys": both + "|https://other-kid.example.com"} {
		r := wantError(t, e.token(t, c, exchange(e.code(t, c, nil), form{"resource": resource})), 400, "invalid_request", "")
		if !strings.Contains(string(r.Body), "conflicting signing") {
			t.Errorf("%s: answered with %s", name, r.Body)
		}
	}
	// The key of the ID token does not depend on resources.
	if got := headerOf(t, e.grant(t, c, params{"resource": es}).IDToken); got.Algorithm != jose.EdDSA {
		t.Errorf("ID token has %+v", got)
	}
}

// TestResourceBinding covers how the resources of the authorization limit those
// of later tokens.
func TestResourceBinding(t *testing.T) {
	t.Parallel()
	const second = "https://b.example.com"
	e := start(t, func(c *config) {
		anyResource(c)
		c.Resources = append(c.Resources, oauthprovider.ResourceConfig{Identifier: files})
	})
	c := e.client(t)
	userInfo := e.BaseURL + "/oauth2/userinfo"
	both := params{"scope": "openid offline_access", "resource": api + "|" + second}
	aud := func(got *tokens) []string { return audience(claimsOf(t, got.AccessToken)) }
	redeem := func(t *testing.T, resource string) *tokens {
		return decodeTokens(t, e.token(t, c, exchange(e.code(t, c, both), form{"resource": resource})))
	}

	t.Run("same", func(t *testing.T) {
		t.Parallel()
		for _, resource := range []string{"-", api + "|" + second, second + "|" + api} {
			got := redeem(t, resource)
			if !same(aud(got), []string{api, second, userInfo}) {
				t.Errorf("%s: aud is %v", resource, aud(got))
			}
		}
	})
	t.Run("one of them", func(t *testing.T) {
		t.Parallel()
		got := redeem(t, api)
		if !same(aud(got), []string{api, userInfo}) {
			t.Errorf("aud is %v", aud(got))
		}
		// The refresh token stays good for both.
		if row := only[oauthprovider.RefreshToken](t, e, db.Eq("token", must(e.p.StoredToken(t.Context(), oauthprovider.Token{Kind: oauthprovider.KindRefreshToken, Value: got.RefreshToken})))); !slices.Equal(row.Resources, []string{api, second}) {
			t.Errorf("stored %v", row.Resources)
		}
		got = decodeTokens(t, e.token(t, c, refresh(got.RefreshToken, form{"resource": second})))
		if !same(aud(got), []string{second, userInfo}) {
			t.Errorf("aud is %v", aud(got))
		}
		got = decodeTokens(t, e.token(t, c, refresh(got.RefreshToken)))
		if !same(aud(got), []string{api, second, userInfo}) {
			t.Errorf("aud is %v", aud(got))
		}
	})
	t.Run("more", func(t *testing.T) {
		t.Parallel()
		wantError(t, e.token(t, c, exchange(e.code(t, c, both), form{"resource": files})), 400, "invalid_target", "requested resource not authorized")
		wantError(t, e.token(t, c, exchange(e.code(t, c, both), form{"resource": api + "|" + files})), 400, "invalid_target", "requested resource not authorized")
		wantError(t, e.token(t, c, refresh(redeem(t, "-").RefreshToken, form{"resource": files})), 400, "invalid_target", "requested resource invalid")
	})
	t.Run("only at the token endpoint", func(t *testing.T) {
		t.Parallel()
		got := decodeTokens(t, e.token(t, c, exchange(e.code(t, c, params{"scope": "openid offline_access"}), form{"resource": api})))
		if !same(aud(got), []string{api, userInfo}) {
			t.Errorf("aud is %v", aud(got))
		}
	})
}

// TestResourceLookup has resources that are only in the database.
func TestResourceLookup(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	if _, err := e.createResource(t, api, settings{}); err != nil {
		t.Fatal(err)
	}
	c := e.client(t, linked(api))
	if !reflect.DeepEqual(c.Resources, []string{api}) {
		t.Errorf("client has %v", c.Resources)
	}
	e.grant(t, c, params{"resource": api})
	wantQuery(t, e.open(t, e.user, c, params{"resource": files}), params{"error": "invalid_target"})
	patch[oauthprovider.Resource](t, e, db.Patch{"disabled": true})
	wantQuery(t, e.open(t, e.user, c, params{"resource": api}), params{"error": "invalid_target", "error_description": "requested resource " + api + " is disabled"})
}
