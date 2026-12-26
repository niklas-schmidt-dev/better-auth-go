package oauthprovider_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// wire is a value as the API returns it.
func wire(tb testing.TB, v any) object {
	tb.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}
	var out object
	if err := json.Unmarshal(b, &out); err != nil {
		tb.Fatal(err)
	}
	return out
}

// contains reports members of want that got does not have.
func contains(tb testing.TB, got, want object, except ...string) {
	tb.Helper()
	for name, v := range want {
		if !slices.Contains(except, name) && !reflect.DeepEqual(got[name], v) {
			tb.Errorf("%s is %v, want %v", name, got[name], v)
		}
	}
}

func (e *env) update(tb testing.TB, b browser, id string, change oauthprovider.AdminClientUpdate) (*oauthprovider.ClientInfo, error) {
	tb.Helper()
	out, err := e.p.API.AdminUpdateClient.Call(tb.Context(), oauthprovider.AdminUpdateClientInput{ClientID: id, Update: change}, as(b))
	return &out, err
}

func TestOwnClients(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { c.AllowPrelogin = true })
	other := e.signUpAnother(t, "other@example.com")
	details := object{
		"client_name": "accept name", "client_uri": "https://example.com/ok", "logo_uri": "https://example.com/logo.png",
		"contacts": []any{"test@example.com"}, "tos_uri": "https://example.com/terms", "policy_uri": "https://example.com/policy",
	}
	create := func(t *testing.T, change object) object {
		in := object{"redirect_uris": []any{callback}}
		maps.Copy(in, change)
		r := e.user.Post(t, "/oauth2/create-client", in).Want(t, 201)
		if r.Header.Get("Cache-Control") != "no-store" {
			t.Error("the secret may be cached")
		}
		return r.Decode[object](t)
	}
	get := func(t *testing.T, id any) object {
		return e.user.Get(t, "/oauth2/get-client?client_id="+id.(string)).Want(t, 200).Decode[object](t)
	}
	c, pub := create(t, details), create(t, object{"token_endpoint_auth_method": "none"})
	id := c["client_id"].(string)
	if c["user_id"] != e.userID(t) || c["client_secret"] == nil || pub["client_secret"] != nil || c["client_credentials_scopes"] != nil {
		t.Errorf("clients are %v and %v", c, pub)
	}

	t.Run("get", func(t *testing.T) {
		got := get(t, id)
		if contains(t, got, c, "client_secret"); got["client_secret"] != nil {
			t.Error("the secret is returned again")
		}
	})
	t.Run("list", func(t *testing.T) {
		list := e.user.Get(t, "/oauth2/get-clients").Want(t, 200).Decode[[]object](t)
		if len(list) != 2 {
			t.Fatalf("%d clients", len(list))
		}
		for _, got := range list {
			want := c
			if got["client_id"] != id {
				want = pub
			}
			if contains(t, got, want, "client_secret"); got["client_secret"] != nil {
				t.Error("the secret is returned again")
			}
		}
		if got := other.Get(t, "/oauth2/get-clients").Want(t, 200).Decode[[]object](t); len(got) != 0 {
			t.Errorf("another user sees %v", got)
		}
	})
	t.Run("public details", func(t *testing.T) {
		for _, b := range []browser{e.user, other} {
			got := b.Get(t, "/oauth2/public-client?client_id="+id).Want(t, 200).Decode[object](t)
			contains(t, got, details)
			for name := range got {
				if _, ok := details[name]; !ok && name != "client_id" && name != "redirect_uris" {
					t.Errorf("%s is public", name)
				}
			}
			if !reflect.DeepEqual(got["redirect_uris"], []any{}) {
				t.Errorf("redirect_uris are %v", got["redirect_uris"])
			}
		}
		e.Client().Get(t, "/oauth2/public-client?client_id="+id).Want(t, 401)
	})
	t.Run("before login", func(t *testing.T) {
		b := e.Client()
		u := wantPage(t, e.open(t, b, &oauthprovider.ClientInfo{ClientID: id}, nil), "/login")
		in := object{"client_id": id, "oauth_query": u.RawQuery}
		contains(t, b.Post(t, "/oauth2/public-client-prelogin", in).Want(t, 200).Decode[object](t), details)
		in["client_id"] = pub["client_id"]
		wantError(t, b.Post(t, "/oauth2/public-client-prelogin", in), 401, "invalid_client", "client_id does not match the signed oauth_query")
		wantError(t, b.Post(t, "/oauth2/public-client-prelogin", object{"client_id": id, "oauth_query": "client_id=" + id}), 400, "invalid_signature", "")
		strict := start(t, nil)
		c := strict.client(t)
		u = wantPage(t, strict.open(t, strict.Client(), c, nil), "/login")
		if r := strict.Client().Post(t, "/oauth2/public-client-prelogin", object{"client_id": c.ClientID, "oauth_query": u.RawQuery}); r.Status != 400 {
			t.Errorf("answered with %d although it is off", r.Status)
		}
	})
	t.Run("update", func(t *testing.T) {
		c := create(t, details)
		change := func(update object) object {
			return e.user.Post(t, "/oauth2/update-client", object{"client_id": c["client_id"], "update": update}).Want(t, 200).Decode[object](t)
		}
		got := change(object{"client_name": "new name", "redirect_uris": []any{callback, "https://rp.example.com/2"}})
		contains(t, got, c, "client_secret", "client_name", "redirect_uris")
		if got["client_name"] != "new name" || len(got["redirect_uris"].([]any)) != 2 || got["client_secret"] != nil {
			t.Errorf("client is %v", got)
		}
		// These are not for clients that exist, or not for users.
		for name, v := range (object{"token_endpoint_auth_method": "none", "client_secret": "chosen", "jwks": object{"keys": []any{}}, "disabled": true, "skip_consent": true, "enable_end_session": true, "metadata": object{"x": 1}}) {
			row := only[oauthprovider.Client](t, e, db.Eq("clientId", c["client_id"]))
			if got := change(object{name: v}); got[name] != nil && reflect.DeepEqual(got[name], v) {
				t.Errorf("%s was changed", name)
			}
			if now := only[oauthprovider.Client](t, e, db.Eq("clientId", c["client_id"])); *now.Secret != *row.Secret || *now.AuthMethod != *row.AuthMethod {
				t.Errorf("%s changes the credentials", name)
			}
		}
	})
	t.Run("rotate secret", func(t *testing.T) {
		c := create(t, nil)
		r := e.user.Post(t, "/oauth2/client/rotate-secret", object{"client_id": c["client_id"]}).Want(t, 200)
		got := r.Decode[object](t)
		contains(t, got, c, "client_secret")
		if got["client_secret"] == nil || got["client_secret"] == c["client_secret"] || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Pragma") != "no-cache" {
			t.Errorf("client is %v, headers %v", got, r.Header)
		}
		info := func(c object) *oauthprovider.ClientInfo {
			return &oauthprovider.ClientInfo{ClientID: c["client_id"].(string), Secret: c["client_secret"].(string)}
		}
		wantError(t, e.token(t, info(c), refresh("x")), 401, "invalid_client", "invalid client_secret")
		wantError(t, e.token(t, info(got), refresh("x")), 400, "invalid_grant", "")
		wantError(t, e.user.Post(t, "/oauth2/client/rotate-secret", object{"client_id": pub["client_id"]}), 400, "invalid_client", "")
	})
	t.Run("delete", func(t *testing.T) {
		c := create(t, nil)
		e.user.Post(t, "/oauth2/delete-client", object{"client_id": c["client_id"]}).Want(t, 200)
		wantError(t, e.user.Get(t, "/oauth2/get-client?client_id="+c["client_id"].(string)), 404, "not_found", "client not found")
	})
	t.Run("of others", func(t *testing.T) {
		other.Get(t, "/oauth2/get-client?client_id="+id).Want(t, 401)
		for path, in := range map[string]object{
			"/oauth2/update-client": {"client_id": id, "update": object{"client_name": "x"}}, "/oauth2/client/rotate-secret": {"client_id": id}, "/oauth2/delete-client": {"client_id": id},
		} {
			other.Post(t, path, in).Want(t, 401)
			e.Client().Post(t, path, in).Want(t, 401)
		}
		if _, err := e.update(t, other, id, oauthprovider.AdminClientUpdate{ClientChanges: oauthprovider.ClientChanges{Name: ptr("x")}}); err == nil {
			t.Error("another user changes the client")
		}
		contains(t, get(t, id), c, "client_secret")
	})
	t.Run("not over HTTP", func(t *testing.T) {
		e.user.Post(t, "/admin/oauth2/create-client", object{"redirect_uris": []string{callback}}).Want(t, 404)
		e.user.Get(t, "/admin/oauth2/resources").Want(t, 404)
	})
}

func TestApplicationTypeUpdate(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.user.Post(t, "/oauth2/create-client", object{"redirect_uris": []string{"com.example.desktop:/callback"}, "application_type": "native", "token_endpoint_auth_method": "none"}).Want(t, 201).Decode[object](t)
	if c["application_type"] != "native" || c["public"] != nil || c["type"] != nil {
		t.Errorf("client is %v", c)
	}
	update := func(in object) reply {
		return e.user.Post(t, "/oauth2/update-client", object{"client_id": c["client_id"], "update": in})
	}
	// The redirect URIs that are stored have to fit as well.
	wantError(t, update(object{"application_type": "web"}), 400, "invalid_redirect_uri", "")
	if got := update(object{"application_type": "web", "redirect_uris": []string{callback}}).Want(t, 200).Decode[object](t); got["application_type"] != "web" {
		t.Errorf("client is %v", got)
	}
	admin := e.client(t, func(in *clientInput) {
		in.ApplicationType, in.RedirectURIs = ptr(oauthprovider.ApplicationNative), []string{"com.example.admin:/callback"}
	})
	_, err := e.update(t, e.user, admin.ClientID, oauthprovider.AdminClientUpdate{ClientChanges: oauthprovider.ClientChanges{ApplicationType: ptr(oauthprovider.ApplicationWeb)}})
	wantCallError(t, err, 400, "invalid_redirect_uri")
	got, err := e.update(t, e.user, admin.ClientID, oauthprovider.AdminClientUpdate{ClientChanges: oauthprovider.ClientChanges{ApplicationType: ptr(oauthprovider.ApplicationWeb), RedirectURIs: []string{"https://admin.example.com/callback"}}})
	if err != nil || *got.ApplicationType != "web" {
		t.Errorf("client is %+v, %v", got, err)
	}
}

func TestMachineScopes(t *testing.T) {
	t.Parallel()
	credentials := []string{oauth.GrantClientCredentials}
	t.Run("nobody may give them by default", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { c.Scopes = append(oauthprovider.DefaultScopes(), "m2m:read") })
		_, err := e.p.API.AdminCreateClient.Call(t.Context(), oauthprovider.AdminCreateClientInput{
			ClientMetadata: oauthprovider.ClientMetadata{GrantTypes: credentials}, ClientSettings: oauthprovider.ClientSettings{MachineScopes: []string{"m2m:read"}},
		}, as(e.user))
		wantCallError(t, err, 401, "")
	})
	var actions betterauthtest.Recorder[oauthprovider.ClientAction]
	e := start(t, func(c *config) {
		withScopes("m2m:read")(c)
		c.AuthorizeClient = func(ctx context.Context, a oauthprovider.ClientAction) (bool, error) {
			return true, actions.Record(ctx, a)
		}
	})
	both := []string{"authorization_code", "client_credentials"}
	c := e.client(t, func(in *clientInput) { in.GrantTypes, in.MachineScopes = both, []string{"m2m:read", "m2m:read"} })
	if all := actions.All(); len(all) != 2 || all[0].Action != "create" || all[1].Action != "configure-client-credentials-scopes" || all[1].ClientID != "" || !slices.Equal(c.MachineScopes, []string{"m2m:read"}) {
		t.Errorf("asked about %+v, client has %v", all, c.MachineScopes)
	}
	for name, change := range map[string]func(in *clientInput){
		"public client":     func(in *clientInput) { in.AuthMethod = ptr("none"); in.GrantTypes = credentials },
		"without the grant": func(in *clientInput) { in.GrantTypes = []string{"authorization_code"} },
		"unknown scope":     func(in *clientInput) { in.GrantTypes, in.MachineScopes = credentials, []string{"other"} },
		"scope of a user":   func(in *clientInput) { in.GrantTypes, in.MachineScopes = credentials, []string{"openid"} },
	} {
		t.Run(name, func(t *testing.T) {
			in := oauthprovider.AdminCreateClientInput{ClientMetadata: oauthprovider.ClientMetadata{RedirectURIs: []string{callback}}, ClientSettings: oauthprovider.ClientSettings{MachineScopes: []string{"m2m:read"}}}
			change(&in)
			_, err := e.p.API.AdminCreateClient.Call(t.Context(), in, as(e.user))
			if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Status != 400 {
				t.Errorf("error %v", err)
			}
		})
	}
	t.Run("public client, later", func(t *testing.T) {
		pub := e.client(t, public, func(in *clientInput) { in.GrantTypes = both })
		_, err := e.update(t, e.user, pub.ClientID, oauthprovider.AdminClientUpdate{ClientSettings: oauthprovider.ClientSettings{MachineScopes: []string{"m2m:read"}}})
		wantCallError(t, err, 400, "invalid_client_metadata")
	})
	update := func(u oauthprovider.AdminClientUpdate) []string {
		t.Helper()
		actions.Reset()
		got, err := e.update(t, e.user, c.ClientID, u)
		if err != nil {
			t.Fatal(err)
		}
		return got.MachineScopes
	}
	names := func() (out []string) {
		for _, a := range actions.All() {
			if a.ClientID != c.ClientID {
				t.Errorf("asked about %q", a.ClientID)
			}
			out = append(out, string(a.Action))
		}
		return out
	}
	give := oauthprovider.AdminClientUpdate{ClientSettings: oauthprovider.ClientSettings{MachineScopes: []string{"m2m:read"}}}
	if update(give); !slices.Equal(names(), []string{"update", "configure-client-credentials-scopes"}) {
		t.Errorf("asked about %v", names())
	}
	// Without the grant the scopes are gone for good.
	if got := update(oauthprovider.AdminClientUpdate{ClientChanges: oauthprovider.ClientChanges{GrantTypes: []string{"authorization_code"}}}); len(got) != 0 || !slices.Equal(names(), []string{"update"}) {
		t.Errorf("client has %v, asked about %v", got, names())
	}
	if got := update(oauthprovider.AdminClientUpdate{ClientChanges: oauthprovider.ClientChanges{GrantTypes: both}}); len(got) != 0 || !slices.Equal(names(), []string{"update"}) {
		t.Errorf("client has %v, asked about %v", got, names())
	}
	update(give)
	if got := update(oauthprovider.AdminClientUpdate{ClientSettings: oauthprovider.ClientSettings{MachineScopes: []string{}}}); len(got) != 0 || !slices.Equal(names(), []string{"update"}) {
		t.Errorf("client has %v, asked about %v", got, names())
	}
}

// TestAuthorizeClient has an organization whose members may do different things.
func TestAuthorizeClient(t *testing.T) {
	t.Parallel()
	var actions betterauthtest.Recorder[oauthprovider.ClientAction]
	const restricted = "restricted-client"
	id := ""
	e := start(t, func(c *config) {
		withScopes("m2m:read")(c)
		c.Registration.Enabled, c.Registration.Anonymous = true, true
		c.ClientOwner = func(context.Context, *betterauth.SessionUser) (string, error) { return "acme", nil }
		c.GenerateClientID = func(context.Context) (string, error) { return id, nil }
		c.AuthorizeClient = func(ctx context.Context, a oauthprovider.ClientAction) (bool, error) {
			_ = actions.Record(ctx, a)
			switch {
			case a.User.Email == "forbidden@example.com":
				return false, nil
			case a.User.Email == "member@example.com" && a.ClientID == restricted:
				return a.Action == oauthprovider.ActionRead, nil
			}
			return a.User != nil && a.Session != nil, nil
		}
	})
	create := func(clientID string) *oauthprovider.ClientInfo {
		id = clientID
		return e.client(t)
	}
	c := create("shared-client")
	if c.UserID != nil || *c.ReferenceID != "acme" {
		t.Errorf("client is %+v", c)
	}
	create(restricted)
	forbidden, member := e.signUpAnother(t, "forbidden@example.com"), e.signUpAnother(t, "member@example.com")
	type operation struct {
		action oauthprovider.Action
		do     func(b browser, id string) reply
	}
	operations := []operation{
		{oauthprovider.ActionCreate, func(b browser, _ string) reply {
			return b.Post(t, "/oauth2/create-client", object{"redirect_uris": []string{callback}})
		}},
		{oauthprovider.ActionCreate, func(b browser, _ string) reply {
			return b.Post(t, "/oauth2/register", object{"redirect_uris": []string{callback}})
		}},
		{oauthprovider.ActionRead, func(b browser, id string) reply { return b.Get(t, "/oauth2/get-client?client_id="+id) }},
		{oauthprovider.ActionList, func(b browser, _ string) reply { return b.Get(t, "/oauth2/get-clients") }},
		{oauthprovider.ActionUpdate, func(b browser, id string) reply {
			return b.Post(t, "/oauth2/update-client", object{"client_id": id, "update": object{"client_name": "renamed"}})
		}},
		{oauthprovider.ActionRotate, func(b browser, id string) reply {
			return b.Post(t, "/oauth2/client/rotate-secret", object{"client_id": id})
		}},
		{oauthprovider.ActionDelete, func(b browser, id string) reply { return b.Post(t, "/oauth2/delete-client", object{"client_id": id}) }},
	}
	for i, o := range operations {
		want := ""
		if slices.Contains([]oauthprovider.Action{oauthprovider.ActionRead, oauthprovider.ActionUpdate, oauthprovider.ActionRotate, oauthprovider.ActionDelete}, o.action) {
			want = c.ClientID
		}
		id = "new-" + string(rune('a'+i))
		for _, b := range []browser{forbidden, e.user} {
			actions.Reset()
			r := o.do(b, c.ClientID)
			if b == forbidden && r.Status != 401 || b != forbidden && r.Status != 200 && r.Status != 201 {
				t.Errorf("%s: answered with %d %s", o.action, r.Status, r.Body)
			}
			if all := actions.All(); len(all) != 1 || all[0].Action != o.action || all[0].ClientID != want {
				t.Errorf("%s: asked about %+v", o.action, all)
			}
		}
		if i := slices.Index([]oauthprovider.Action{oauthprovider.ActionRead, oauthprovider.ActionUpdate, oauthprovider.ActionRotate, oauthprovider.ActionDelete}, o.action); i >= 0 {
			if r := o.do(member, restricted); (r.Status == 200) != (o.action == "read") {
				t.Errorf("%s of the restricted client: %d", o.action, r.Status)
			}
		}
	}
	if row := only[oauthprovider.Client](t, e, db.Eq("clientId", restricted)); row.Name != nil {
		t.Error("the restricted client was changed")
	}
	wantError(t, member.Get(t, "/oauth2/get-client?client_id=unknown-client"), 404, "not_found", "")
	if a := actions.Last(t); a.ClientID != "unknown-client" || a.Action != "read" {
		t.Errorf("asked about %+v", a)
	}
	// What a client shows everybody needs no permission, and neither do clients
	// that register themselves.
	actions.Reset()
	forbidden.Get(t, "/oauth2/public-client?client_id="+restricted).Want(t, 200)
	for i, method := range []string{"none", "client_secret_basic"} {
		id = "anonymous-" + string(rune('a'+i))
		e.register(t, nil, object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": method}).Want(t, 201)
	}
	if actions.Len() != 0 {
		t.Errorf("asked about %+v", actions.All())
	}
	t.Run("from Go", func(t *testing.T) {
		in := oauthprovider.AdminCreateClientInput{ClientMetadata: oauthprovider.ClientMetadata{RedirectURIs: []string{callback}}}
		_, err := e.p.API.AdminCreateClient.Call(t.Context(), in, as(forbidden))
		wantCallError(t, err, 401, "")
		_, err = e.p.API.AdminCreateClient.Call(t.Context(), in)
		wantCallError(t, err, 401, "")
	})
}

// TestAdministrator gives scopes to the client of somebody else.
func TestAdministrator(t *testing.T) {
	t.Parallel()
	var actions betterauthtest.Recorder[oauthprovider.ClientAction]
	e := start(t, func(c *config) {
		withScopes("m2m:read")(c)
		c.AuthorizeClient = func(ctx context.Context, a oauthprovider.ClientAction) (bool, error) {
			_ = actions.Record(ctx, a)
			return a.Action != "configure-client-credentials-scopes" || a.User.Email == "admin@example.com", nil
		}
	})
	admin := e.signUpAnother(t, "admin@example.com")
	c := e.client(t, machine())
	give := oauthprovider.AdminClientUpdate{ClientSettings: oauthprovider.ClientSettings{MachineScopes: []string{"m2m:read"}}}
	_, err := e.update(t, e.user, c.ClientID, give)
	wantCallError(t, err, 401, "")
	got, err := e.update(t, admin, c.ClientID, give)
	if err != nil || !slices.Equal(got.MachineScopes, []string{"m2m:read"}) {
		t.Errorf("client is %+v, %v", got, err)
	}
	if a := actions.Last(t); a.ClientID != c.ClientID || a.Action != "configure-client-credentials-scopes" {
		t.Errorf("asked about %+v", a)
	}
	// Nothing else.
	for _, u := range []oauthprovider.AdminClientUpdate{
		{ClientChanges: oauthprovider.ClientChanges{Name: ptr("x")}}, {ClientChanges: oauthprovider.ClientChanges{Name: ptr("x")}, ClientSettings: give.ClientSettings}, {Disabled: ptr(true)},
	} {
		_, err := e.update(t, admin, c.ClientID, u)
		wantCallError(t, err, 401, "")
	}
}

func TestKeyClients(t *testing.T) {
	t.Parallel()
	e := start(t, nil, options{server: func(c *betterauth.Config) { c.TrustedOrigins = []string{"https://trusted.example.com"} }})
	keys := set(t, newSigner(t, "k"))
	const uri = "https://trusted.example.com/jwks.json"
	create := func(change object) reply {
		in := object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "private_key_jwt"}
		maps.Copy(in, change)
		return e.user.Post(t, "/oauth2/create-client", in)
	}
	if r := create(object{"jwks": keys["keys"]}); r.Status != 400 {
		t.Errorf("a list of keys is answered with %d", r.Status)
	}
	for name, change := range map[string]object{"jwks": {"jwks": keys}, "jwks_uri": {"jwks_uri": uri}} {
		c := create(change).Want(t, 201).Decode[object](t)
		check := func(what string, c object) {
			t.Helper()
			if c["client_secret"] != nil || c["token_endpoint_auth_method"] != "private_key_jwt" || !reflect.DeepEqual(c[name], change[name]) {
				t.Errorf("%s: client is %v", what, c)
			}
		}
		check("create", c)
		id := c["client_id"].(string)
		check("get", e.user.Get(t, "/oauth2/get-client?client_id="+id).Want(t, 200).Decode[object](t))
		for _, c := range e.user.Get(t, "/oauth2/get-clients").Want(t, 200).Decode[[]object](t) {
			if c["client_id"] == id {
				check("list", c)
			}
		}
		updated := e.user.Post(t, "/oauth2/update-client", object{"client_id": id, "update": object{"client_name": "Updated", "redirect_uris": []string{"https://rp.example.com/2"}}}).Want(t, 200).Decode[object](t)
		check("update", updated)
		if updated["client_name"] != "Updated" {
			t.Errorf("client is %v", updated)
		}
		wantError(t, e.user.Post(t, "/oauth2/client/rotate-secret", object{"client_id": id}), 400, "invalid_client", "")
	}
}

func TestTrustedClients(t *testing.T) {
	t.Parallel()
	var database tap
	e := start(t, func(c *config) {
		c.GenerateClientID = func(context.Context) (string, error) { return "trusted-client", nil }
		c.TrustedClients = []string{"trusted-client"}
	}, options{server: database.use})
	c := e.client(t)
	e.grant(t, c, nil)
	reads := 0
	database.on(func(_ context.Context, statement string) error {
		if statement == "select oauthClient" {
			reads++
		}
		return nil
	})
	e.grant(t, c, nil)
	if reads != 0 {
		t.Errorf("the client was read %d times", reads)
	}
	for path, in := range map[string]object{
		"/oauth2/update-client": {"client_id": c.ClientID, "update": object{"client_name": "x"}}, "/oauth2/client/rotate-secret": {"client_id": c.ClientID}, "/oauth2/delete-client": {"client_id": c.ClientID},
	} {
		if r := wantError(t, e.user.Post(t, path, in), 400, "invalid_client", ""); !strings.Contains(string(r.Body), "trusted clients must be updated manually") {
			t.Errorf("%s is answered with %s", path, r.Body)
		}
	}
}

func TestRotateKeys(t *testing.T) {
	t.Parallel()
	old, fresh := newSigner(t, "old"), newSigner(t, "new")
	allowed := func(c *config) { c.AllowKeyRotation = true }
	rotate := func(t *testing.T, e *env, id string, s signer, keys any, change object) reply {
		return e.app.Post(t, "/oauth2/client/rotate-keys", object{
			"client_assertion": s.assertion(t, id, e.BaseURL+"/oauth2/client/rotate-keys", change), "client_assertion_type": oauth.ClientAssertionType, "jwks": keys,
		}, backend)
	}
	works := func(t *testing.T, e *env, id string, s signer, ok bool) {
		t.Helper()
		r := e.token(t, nil, refresh("x", asserted(s.assertion(t, id, e.BaseURL, nil))))
		if ok {
			wantError(t, r, 400, "invalid_grant", "") // the client is authenticated
		} else {
			wantError(t, r, 401, "invalid_client", wrongSignature)
		}
	}
	e := start(t, allowed)
	client := func(t *testing.T) string { return e.client(t, withKeys(t, old)).ClientID }

	t.Run("off", func(t *testing.T) {
		t.Parallel()
		e := start(t, nil)
		id := e.client(t, withKeys(t, old)).ClientID
		wantError(t, rotate(t, e, id, old, set(t, fresh), nil), 403, "access_denied", "Client key rotation is disabled")
	})
	t.Run("replace", func(t *testing.T) {
		t.Parallel()
		id := client(t)
		r := rotate(t, e, id, old, set(t, fresh), nil).Want(t, 200)
		if got := r.Decode[object](t); got["client_id"] != id || !reflect.DeepEqual(got["jwks"], any(set(t, fresh))) || r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("answered with %s and %v", r.Body, r.Header)
		}
		works(t, e, id, fresh, true)
		works(t, e, id, old, false)
	})
	t.Run("two steps", func(t *testing.T) {
		t.Parallel()
		id := client(t)
		rotate(t, e, id, old, set(t, old, fresh), nil).Want(t, 200)
		works(t, e, id, old, true)
		works(t, e, id, fresh, true)
		rotate(t, e, id, fresh, set(t, fresh), nil).Want(t, 200)
		works(t, e, id, old, false)
		works(t, e, id, fresh, true)
		attacker := newSigner(t, "attacker")
		wantError(t, rotate(t, e, id, attacker, set(t, attacker), nil), 401, "invalid_client", wrongSignature)
		works(t, e, id, attacker, false)
	})
	t.Run("audience", func(t *testing.T) {
		t.Parallel()
		id := client(t)
		here := e.BaseURL + "/oauth2/client/rotate-keys"
		for _, audience := range []any{e.BaseURL, e.BaseURL + "/oauth2/token", here + "/", []string{e.BaseURL, e.BaseURL + "/oauth2/token"}} {
			wantError(t, rotate(t, e, id, old, set(t, fresh), map[string]any{"aud": audience}), 401, "invalid_client", "client assertion aud is not an accepted audience")
		}
		works(t, e, id, old, true)
		rotate(t, e, id, old, set(t, fresh), map[string]any{"aud": []string{e.BaseURL, here}}).Want(t, 200)
	})
	t.Run("unusable keys", func(t *testing.T) {
		t.Parallel()
		id := client(t)
		for _, keys := range []any{nil, object{}, object{"keys": []any{}}, set(t, fresh)["keys"], object{"keys": []any{object{"kty": "oct", "k": "x"}}}, object{"keys": []any{object{"kty": "EC", "crv": "P-256", "x": "x"}}}} {
			wantError(t, rotate(t, e, id, old, keys, nil), 400, "invalid_client_metadata", "")
		}
		works(t, e, id, old, true)
	})
	t.Run("keys kept elsewhere", func(t *testing.T) {
		t.Parallel()
		x := discover(t, nil, allowed)
		x.host.set(document(set(t, old)))
		x.stored(t, discoveredID, keysURL(discoveredID), nil)
		managed := x.client(t, func(in *clientInput) {
			in.AuthMethod, in.KeysURI = ptr("private_key_jwt"), ptr("https://trusted.example.com/jwks.json")
		}).ClientID
		for _, id := range []string{discoveredID, managed} {
			r := wantError(t, rotate(t, x.env, id, old, set(t, fresh), nil), 400, "invalid_client", "")
			if !strings.Contains(string(r.Body), "not stored inline") {
				t.Errorf("answered with %s", r.Body)
			}
		}
	})
	t.Run("trusted client", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) {
			allowed(c)
			c.GenerateClientID = func(context.Context) (string, error) { return "trusted", nil }
			c.TrustedClients = []string{"trusted"}
		})
		e.client(t, withKeys(t, old))
		request := object{"client_assertion": old.assertion(t, "trusted", e.BaseURL+"/oauth2/client/rotate-keys", nil), "client_assertion_type": oauth.ClientAssertionType, "jwks": set(t, fresh)}
		if r := wantError(t, e.app.Post(t, "/oauth2/client/rotate-keys", request, backend), 400, "invalid_client", ""); !strings.Contains(string(r.Body), "updated manually") {
			t.Errorf("answered with %s", r.Body)
		}
		if n := count[oauthprovider.UsedAssertion](t, e); n != 0 {
			t.Error("the assertion was spent")
		}
	})
	t.Run("assertion works once", func(t *testing.T) {
		t.Parallel()
		id := client(t)
		request := object{"client_assertion": old.assertion(t, id, e.BaseURL+"/oauth2/client/rotate-keys", nil), "client_assertion_type": oauth.ClientAssertionType, "jwks": set(t, old, fresh)}
		e.app.Post(t, "/oauth2/client/rotate-keys", request, backend).Want(t, 200)
		wantError(t, e.app.Post(t, "/oauth2/client/rotate-keys", request, backend), 400, "invalid_client", "client assertion jti has already been used")
	})
	t.Run("keys change meanwhile", func(t *testing.T) {
		t.Parallel()
		var database tap
		e := start(t, allowed, options{server: database.use})
		id := e.client(t, withKeys(t, old)).ClientID
		owner := newSigner(t, "owner")
		b, _ := json.Marshal(set(t, owner))
		database.once("insert oauthClientAssertion", func() {
			patch[oauthprovider.Client](t, e, db.Patch{"jwks": string(b)}, db.Eq("clientId", id))
		})
		r := wantError(t, rotate(t, e, id, old, set(t, fresh), nil), 409, "invalid_request", "")
		if r.Header.Get("Cache-Control") != "no-store" {
			t.Error("the answer may be cached")
		}
		works(t, e, id, owner, true)
		works(t, e, id, fresh, false)
		works(t, e, id, old, false)
	})
	t.Run("base URL with a slash", func(t *testing.T) {
		t.Parallel()
		e := start(t, allowed, options{server: func(c *betterauth.Config) { c.BaseURL = "http://localhost:3000/api/auth/" }})
		id := e.client(t, withKeys(t, old)).ClientID
		r := e.app.Post(t, "http://localhost:3000/api/auth/oauth2/client/rotate-keys", object{
			"client_assertion": old.assertion(t, id, "http://localhost:3000/api/auth/oauth2/client/rotate-keys", nil), "client_assertion_type": oauth.ClientAssertionType, "jwks": set(t, fresh),
		}, backend)
		r.Want(t, 200)
	})
	t.Run("serial ids", func(t *testing.T) {
		t.Parallel()
		wantStartError(t, func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs }, allowed, "AllowKeyRotation needs client assertions that work once")
	})
}

// TestDiscoveredClientUpdate changes what the operator decides about a client
// that a discovery has found.
func TestDiscoveredClientUpdate(t *testing.T) {
	t.Parallel()
	asked, answer := 0, true
	x := discover(t, func(d *oauthprovider.ClientDiscovery) {
		d.AllowKeysURI = func(context.Context, oauthprovider.ClientKeysURI) (bool, error) { asked++; return answer, nil }
	}, func(c *config) {
		c.ClientOwner = func(context.Context, *betterauth.SessionUser) (string, error) { return "acme", nil }
	})
	read := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	give := oauthprovider.AdminClientUpdate{ClientSettings: oauthprovider.ClientSettings{MachineScopes: []string{"read"}}}
	store := func(id, uri string, managed bool) {
		x.stored(t, id, uri, func(c *oauthprovider.Client) {
			c.MachineScopes, c.ReferenceID, c.UpdatedAt = nil, ptr("acme"), &read
			if managed {
				c.DiscoveryID = nil
			}
		})
	}
	scopes := func(id string) []string {
		return only[oauthprovider.Client](t, x.env, db.Eq("clientId", id)).MachineScopes
	}

	store(discoveredID, keysURL(discoveredID), false)
	got, err := x.update(t, x.user, discoveredID, give)
	if err != nil || !slices.Equal(got.MachineScopes, []string{"read"}) || !slices.Equal(scopes(discoveredID), []string{"read"}) || asked != 0 {
		t.Errorf("client is %+v, %v, asked %d times", got, err, asked)
	}
	if row := only[oauthprovider.Client](t, x.env, db.Eq("clientId", discoveredID)); !row.UpdatedAt.Equal(read) {
		t.Errorf("updated at %s, which says when the document was read", row.UpdatedAt)
	}

	const foreign = "https://client.example.com/foreign/client.json"
	store(foreign, "https://keys.example.com/jwks.json", false)
	answer = false
	_, err = x.update(t, x.user, foreign, give)
	if wantCallError(t, err, 400, "invalid_client_metadata"); asked == 0 || len(scopes(foreign)) != 0 {
		t.Errorf("asked %d times, client has %v", asked, scopes(foreign))
	}
	answer = true
	if _, err = x.update(t, x.user, foreign, give); err != nil || !slices.Equal(scopes(foreign), []string{"read"}) {
		t.Errorf("error %v", err)
	}
	asked = 0
	store("managed", "https://keys.example.com/jwks.json", true)
	_, err = x.update(t, x.user, "managed", give)
	if wantCallError(t, err, 400, "invalid_client_metadata"); asked != 0 || len(scopes("managed")) != 0 {
		t.Errorf("asked %d times, client has %v", asked, scopes("managed"))
	}
}

func TestConsents(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	give := func(c *oauthprovider.ClientInfo, scope string) {
		u := wantPage(t, e.open(t, e.user, c, params{"scope": scope}), "/consent")
		wantPage(t, result(t, e.user.Post(t, "/oauth2/consent", object{"accept": true, "oauth_query": u.RawQuery})), callback)
	}
	first := e.client(t, needsConsent)
	second := e.client(t, needsConsent, func(in *clientInput) { in.Scope = ptr("openid profile") })
	give(first, "profile")
	give(second, "openid profile")
	list := e.user.Get(t, "/oauth2/get-consents").Want(t, 200).Decode[[]object](t)
	if len(list) != 2 {
		t.Fatalf("consents are %v", list)
	}
	byClient := map[any]object{}
	for _, c := range list {
		byClient[c["clientId"]] = c
	}
	a, b := byClient[first.ClientID], byClient[second.ClientID]
	if a["userId"] != e.userID(t) || !slices.Equal(texts(a["scopes"]), []string{"profile"}) || !slices.Equal(texts(b["scopes"]), []string{"openid", "profile"}) {
		t.Errorf("consents are %v and %v", a, b)
	}
	if got := e.user.Get(t, "/oauth2/get-consent?id="+a["id"].(string)).Want(t, 200).Decode[object](t); !reflect.DeepEqual(got, a) {
		t.Errorf("got %v, want %v", got, a)
	}
	update := func(b browser, id any, scopes ...string) reply {
		return b.Post(t, "/oauth2/update-consent", object{"id": id, "update": object{"scopes": scopes}})
	}
	wantError(t, update(e.user, b["id"], "email"), 400, "invalid_request", "unable to provide scopes to "+e.userID(t))
	if got := update(e.user, a["id"], "email").Want(t, 200).Decode[object](t); !slices.Equal(texts(got["scopes"]), []string{"email"}) {
		t.Errorf("consent is %v", got)
	}
	other := e.signUpAnother(t, "other@example.com")
	other.Get(t, "/oauth2/get-consent?id="+a["id"].(string)).Want(t, 401)
	update(other, a["id"], "profile").Want(t, 401)
	other.Post(t, "/oauth2/delete-consent", object{"id": a["id"]}).Want(t, 401)
	if got := other.Get(t, "/oauth2/get-consents").Want(t, 200).Decode[[]object](t); len(got) != 0 {
		t.Errorf("another user sees %v", got)
	}
	e.user.Post(t, "/oauth2/delete-consent", object{"id": a["id"]}).Want(t, 200)
	wantError(t, e.user.Get(t, "/oauth2/get-consent?id="+a["id"].(string)), 404, "not_found", "no consent")
	wantPage(t, e.open(t, e.user, first, params{"scope": "profile"}), "/consent")
}
