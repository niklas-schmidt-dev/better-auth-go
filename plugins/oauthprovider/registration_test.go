package oauthprovider_test

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

type (
	clientMetadata = oauthprovider.ClientMetadata
	clientUpdate   = oauthprovider.AdminClientUpdate
)

func TestSecretExpiry(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		e := start(t, func(c *config) {
			withScopes("read")(c)
			opened(c)
			c.Registration.SecretExpiresIn = time.Hour
		})
		use := func(c *oauthprovider.ClientInfo) reply {
			return e.token(t, c, form{"grant_type": "client_credentials"})
		}
		expires := func(at oauthprovider.SecretExpiry) *oauthprovider.ClientInfo {
			return e.client(t, machine("read"), func(in *clientInput) { in.SecretExpiresAt = &at })
		}
		in := object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "client_secret_basic"}
		registered := e.register(t, e.user, in).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
		at := *registered.IssuedAt + 3600
		read := e.user.Get(t, "/oauth2/get-client?client_id="+registered.ClientID).Want(t, 200).Decode[oauthprovider.ClientInfo](t)
		if row := only[oauthprovider.Client](t, e, db.Eq("clientId", registered.ClientID)); *registered.SecretExpiresAt != at || *read.SecretExpiresAt != at || row.SecretExpiresAt.Unix() != at {
			t.Errorf("registered with %d, read %d, stored %s, want %d", *registered.SecretExpiresAt, *read.SecretExpiresAt, row.SecretExpiresAt, at)
		}
		until := time.Now().Add(2 * time.Hour).Truncate(time.Second)
		c := expires(oauthprovider.SecretExpiry{Time: until})
		if *c.SecretExpiresAt != until.Unix() {
			t.Errorf("the secret expires at %d", *c.SecretExpiresAt)
		}
		use(c).Want(t, 200)
		rotated := e.user.Post(t, "/oauth2/client/rotate-secret", object{"client_id": c.ClientID}).Want(t, 200).Decode[oauthprovider.ClientInfo](t)
		if rotated.Secret == c.Secret || *rotated.SecretExpiresAt != until.Unix() {
			t.Errorf("got %+v", rotated)
		}
		time.Sleep(61 * time.Minute)
		wantError(t, e.token(t, &registered, refresh("x")), 401, "invalid_client", "client secret has expired")
		use(&rotated).Want(t, 200)
		time.Sleep(time.Hour)
		wantError(t, use(&rotated), 401, "invalid_client", "client secret has expired")
		got, err := e.update(t, e.user, c.ClientID, clientUpdate{ClientSettings: oauthprovider.ClientSettings{SecretExpiresAt: &oauthprovider.SecretExpiry{}}})
		if err != nil || *got.SecretExpiresAt != 0 {
			t.Errorf("client is %+v, %v", got, err)
		}
		use(&rotated).Want(t, 200)
		if c := expires(oauthprovider.SecretExpiry{}); *c.SecretExpiresAt != 0 {
			t.Errorf("the secret expires at %d", *c.SecretExpiresAt)
		}
		if c := e.client(t, public); c.SecretExpiresAt != nil {
			t.Errorf("client is %+v", c)
		}
	})
}

func TestSecretExpiryValues(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	const day = 24 * time.Hour
	for in, want := range map[any]time.Duration{
		"1h": time.Hour, "90d": 90 * day, "2 weeks": 14 * day, "1 Month": 30 * day, "1y": 8766 * time.Hour, "+5 mins": 5 * time.Minute, "1.5 hrs from now": 90 * time.Minute,
		"1h ago": -time.Hour, "-30s": -30 * time.Second, "3mo": 90 * day,
	} {
		var got oauthprovider.SecretExpiry
		if err := got.UnmarshalValue(in); err != nil || !within(time.Until(got.Time), want, 2*time.Second) {
			t.Errorf("%v is %s, %v", in, got.Time, err)
		}
	}
	create := func(v any) error {
		var at oauthprovider.SecretExpiry
		if err := at.UnmarshalValue(v); err != nil {
			return err
		}
		in := oauthprovider.AdminCreateClientInput{ClientMetadata: clientMetadata{RedirectURIs: []string{callback}}}
		in.SecretExpiresAt = &at
		_, err := e.p.API.AdminCreateClient.Call(t.Context(), in, as(e.user))
		return err
	}
	c := e.client(t)
	for _, v := range []any{"soon", "", 1e20, "+1h ago", "1 hour  ago", "9999999999y"} {
		wantCallError(t, create(v), 400, "invalid_client_metadata")
		var at oauthprovider.SecretExpiry
		_ = at.UnmarshalValue(v)
		_, err := e.update(t, e.user, c.ClientID, clientUpdate{ClientSettings: oauthprovider.ClientSettings{SecretExpiresAt: &at}})
		wantCallError(t, err, 400, "invalid_client_metadata")
	}
	if create(true) == nil || create(1.8e9) != nil {
		t.Error("the type of the value is not checked")
	}
}

func TestLogoutURIs(t *testing.T) {
	t.Parallel()
	const origin = "https://rp.example.com"
	e := start(t, opened)
	native := object{"redirect_uris": []string{"http://localhost:5000/callback"}, "application_type": "native", "token_endpoint_auth_method": "none"}
	for name, tc := range map[string]struct {
		uri         string
		base        object
		description string // "" is accepted
	}{
		"same origin":     {origin + "/logout?x=1", nil, ""},
		"loopback":        {"http://localhost:5000/logout", native, ""},
		"other port":      {"http://localhost:6000/logout", native, "must use the scheme, host, and port of a registered redirect_uri"},
		"fragment":        {origin + "/logout#x", nil, "-"},
		"empty fragment":  {origin + "/logout#", nil, "-"},
		"credentials":     {"https://user:password@rp.example.com/logout", nil, "must not contain credentials"},
		"other host":      {"https://other.example.com/logout", nil, "must use the scheme, host, and port of a registered redirect_uri"},
		"other scheme":    {"http://rp.example.com/logout", nil, "-"},
		"port of a host":  {"https://rp.example.com:8443/logout", nil, "must use the scheme, host, and port of a registered redirect_uri"},
		"custom scheme":   {"com.example.app:/logout", object{"redirect_uris": []string{"com.example.app:/callback"}, "application_type": "native", "token_endpoint_auth_method": "none"}, "-"},
		"not a safe link": {"javascript:alert(1)", nil, "-"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := object{"redirect_uris": []string{callback}, "frontchannel_logout_uri": tc.uri, "frontchannel_logout_session_required": true}
			maps.Copy(in, tc.base)
			r := e.register(t, nil, in)
			if tc.description == "" {
				contains(t, r.Want(t, 201).Decode[object](t), object{"frontchannel_logout_uri": tc.uri, "frontchannel_logout_session_required": true})
				return
			}
			if wantError(t, r, 400, "invalid_client_metadata", ""); tc.description != "-" {
				wantError(t, r, 400, "invalid_client_metadata", "frontchannel_logout_uri "+tc.description)
			}
		})
	}
	t.Run("without the jwt plugin", func(t *testing.T) {
		t.Parallel()
		e := start(t, func(c *config) { opened(c); c.OpaqueTokens = true })
		in := object{"redirect_uris": []string{callback}, "frontchannel_logout_uri": frontchannel}
		e.register(t, nil, in).Want(t, 201)
		in["backchannel_logout_uri"] = backchannel
		wantError(t, e.register(t, nil, in), 400, "invalid_client_metadata", "")
	})
	t.Run("update", func(t *testing.T) {
		t.Parallel()
		c := e.user.Post(t, "/oauth2/create-client", object{
			"redirect_uris": []string{callback}, "backchannel_logout_uri": backchannel, "backchannel_logout_session_required": true,
			"frontchannel_logout_uri": frontchannel, "frontchannel_logout_session_required": true,
		}).Want(t, 201).Decode[object](t)
		update := func(in object) reply {
			return e.user.Post(t, "/oauth2/update-client", object{"client_id": c["client_id"], "update": in})
		}
		wantError(t, update(object{"redirect_uris": []string{"https://other.example.com/callback"}}), 400, "invalid_client_metadata", "")
		got := update(object{"frontchannel_logout_uri": nil}).Want(t, 200).Decode[object](t)
		if got["frontchannel_logout_uri"] != nil || got["frontchannel_logout_session_required"] != nil || got["backchannel_logout_uri"] != backchannel || got["backchannel_logout_session_required"] != true {
			t.Errorf("client is %v", got)
		}
		update(object{"redirect_uris": []string{"https://other.example.com/callback"}}).Want(t, 200)
		admin, err := e.update(t, e.user, c["client_id"].(string), clientUpdate{ClientChanges: oauthprovider.ClientChanges{BackchannelLogoutURI: opt.Null[string]()}})
		if err != nil || admin.BackchannelLogoutURI != nil || admin.BackchannelLogoutSessionRequired != nil {
			t.Errorf("client is %+v, %v", admin, err)
		}
	})
}

func TestAllowEndSession(t *testing.T) {
	t.Parallel()
	const elsewhere = "https://elsewhere.example.com/landing"
	var asked betterauthtest.Recorder[oauthprovider.NewClient]
	allowing := func(c *config) {
		opened(c)
		c.Registration.AllowEndSession = func(ctx context.Context, n oauthprovider.NewClient) (bool, error) {
			return text(n.Document.Name) != "Other", asked.Record(ctx, n)
		}
	}
	register := func(e *env, change object) reply {
		in := object{"redirect_uris": []string{callback}, "token_endpoint_auth_method": "none", "post_logout_redirect_uris": []string{afterLogout}}
		maps.Copy(in, change)
		return e.register(t, nil, in)
	}
	refused := func(t *testing.T, e *env, id, uri string) {
		t.Helper()
		r := e.user.Open(t, endPath(map[string][]string{"client_id": {id}, "post_logout_redirect_uri": {uri}}))
		wantHTML(t, r, 401, "The client is not allowed to initiate logout")
	}
	closed, open := start(t, opened), start(t, allowing)

	t.Run("by default", func(t *testing.T) {
		got := register(closed, object{"enable_end_session": true}).Want(t, 201).Decode[object](t)
		if got["enable_end_session"] != nil {
			t.Errorf("client is %v", got)
		}
		refused(t, closed, got["client_id"].(string), afterLogout)
	})
	t.Run("allowed", func(t *testing.T) {
		got := register(open, object{"client_name": "Trusted"}).Want(t, 201).Decode[object](t)
		if n := asked.Last(t); got["enable_end_session"] != true || n.Source != oauthprovider.SourceRegistration || n.Document.ClientID != got["client_id"] || text(n.Document.Name) != "Trusted" ||
			!slices.Equal(n.Document.RedirectURIs, []string{callback}) || !slices.Equal(n.Document.PostLogoutRedirectURIs, []string{afterLogout}) || *n.Document.ApplicationType != "web" {
			t.Errorf("client is %v, asked about %+v", got, n)
		}
		b := open.SignIn(t)
		q := map[string][]string{"client_id": {got["client_id"].(string)}, "post_logout_redirect_uri": {afterLogout}, "state": {"after"}}
		wantHTML(t, b.Open(t, endPath(q)), 200, asksUser)
		if to := confirm(t, b).Location(); to != afterLogout+"?state=after" || alive(t, b) {
			t.Errorf("sent to %q", to)
		}
	})
	t.Run("origins", func(t *testing.T) {
		wantError(t, register(open, object{"post_logout_redirect_uris": []string{afterLogout, elsewhere}}), 400, "invalid_client_metadata", "post_logout_redirect_uri "+elsewhere+" must share an origin with its redirect_uris")
		// They do not matter for a client that cannot sign anybody out.
		if got := register(open, object{"client_name": "Other", "post_logout_redirect_uris": []string{elsewhere}}).Want(t, 201).Decode[object](t); got["enable_end_session"] != nil {
			t.Errorf("client is %v", got)
		}
		native := object{
			"application_type": "native", "redirect_uris": []string{"com.example.app:/callback", "http://127.0.0.1/callback", "http://localhost/callback"},
			"post_logout_redirect_uris": []string{"com.example.app:/logged-out", "http://127.0.0.1:8123/logged-out", "http://localhost:8123/logged-out"},
		}
		if got := register(open, native).Want(t, 201).Decode[object](t); got["enable_end_session"] != true {
			t.Errorf("client is %v", got)
		}
		for _, uri := range []string{"com.attacker.app:/logged-out", "http://[::1]/logged-out"} {
			native["post_logout_redirect_uris"] = []string{uri}
			wantError(t, register(open, native), 400, "invalid_client_metadata", "")
		}
	})
	t.Run("own clients", func(t *testing.T) {
		create := func(uri string) reply {
			return open.user.Post(t, "/oauth2/create-client", object{"redirect_uris": []string{callback}, "post_logout_redirect_uris": []string{uri}})
		}
		c := create(afterLogout).Want(t, 201).Decode[object](t)
		if c["enable_end_session"] != true || asked.Last(t).Source != oauthprovider.SourceUser {
			t.Errorf("client is %v", c)
		}
		wantError(t, create(elsewhere), 400, "invalid_client_metadata", "")
		update := func(in object) reply {
			return open.user.Post(t, "/oauth2/update-client", object{"client_id": c["client_id"], "update": in})
		}
		wantError(t, update(object{"post_logout_redirect_uris": []string{afterLogout, elsewhere}}), 400, "invalid_client_metadata", "")
		// What is there stays, also if the redirect URIs move.
		both := []string{afterLogout, "https://new.example.com/logged-out"}
		got := update(object{"redirect_uris": []string{"https://new.example.com/callback"}, "post_logout_redirect_uris": both}).Want(t, 200).Decode[oauthprovider.ClientInfo](t)
		if !slices.Equal(got.PostLogoutRedirectURIs, both) {
			t.Errorf("client is %+v", got)
		}
	})
	t.Run("of the administrator", func(t *testing.T) {
		n := asked.Len()
		c := open.client(t, func(in *clientInput) { in.PostLogoutRedirectURIs = []string{elsewhere} })
		if c.EnableEndSession != nil || asked.Len() != n {
			t.Errorf("client is %+v", c)
		}
		end := clientUpdate{ClientSettings: oauthprovider.ClientSettings{EnableEndSession: ptr(true)}}
		if got, err := open.update(t, open.user, c.ClientID, end); err != nil || !*got.EnableEndSession {
			t.Errorf("client is %+v, %v", got, err)
		}
		// The owner may keep what the administrator has set.
		r := open.user.Post(t, "/oauth2/update-client", object{"client_id": c.ClientID, "update": object{
			"redirect_uris": []string{"https://rp2.example.com/callback"}, "post_logout_redirect_uris": []string{elsewhere},
		}})
		contains(t, r.Want(t, 200).Decode[object](t), object{
			"redirect_uris": list("https://rp2.example.com/callback"), "post_logout_redirect_uris": list(elsewhere), "enable_end_session": true,
		})
	})
	t.Run("client without an owner", func(t *testing.T) {
		end := func(allow bool) clientUpdate {
			return clientUpdate{ClientSettings: oauthprovider.ClientSettings{EnableEndSession: &allow}}
		}
		off := register(closed, object{"post_logout_redirect_uris": []string{elsewhere}}).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
		_, err := closed.update(t, closed.user, off.ClientID, end(true))
		wantCallError(t, err, 400, "invalid_client_metadata")
		refused(t, closed, off.ClientID, elsewhere)
		same := register(closed, nil).Want(t, 201).Decode[oauthprovider.ClientInfo](t)
		if got, err := closed.update(t, closed.user, same.ClientID, end(true)); err != nil || !*got.EnableEndSession {
			t.Errorf("client is %+v, %v", got, err)
		}
		if got, err := closed.update(t, closed.user, same.ClientID, end(false)); err != nil || *got.EnableEndSession {
			t.Errorf("client is %+v, %v", got, err)
		}
		refused(t, closed, same.ClientID, afterLogout)
		more := end(true)
		more.Name = ptr("Renamed")
		_, err = closed.update(t, closed.user, same.ClientID, more)
		wantCallError(t, err, 401, "")
		if err == nil || !strings.Contains(err.Error(), "enable_end_session") {
			t.Errorf("error %v", err)
		}
		_, err = closed.update(t, closed.user, same.ClientID, clientUpdate{ClientChanges: oauthprovider.ClientChanges{FrontchannelLogoutURI: opt.Null[string]()}})
		wantCallError(t, err, 401, "")
	})
}

func TestInitialTokenMachineScopes(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) {
		withScopes("invoices:write")(c)
		c.Registration.Enabled = true
		c.Registration.VerifyToken = func(_ context.Context, in oauthprovider.InitialToken) (*oauthprovider.InitialGrant, error) {
			scopes := map[string][]string{"invoices": {" invoices:write ", "invoices:write"}, "unknown": {"other"}, "user": {"openid"}}[in.Token]
			return &oauthprovider.InitialGrant{ReferenceID: "org_1", MachineScopes: scopes}, nil
		}
	})
	register := func(token string, change object) reply {
		in := object{"redirect_uris": []string{callback}, "grant_types": []string{oauth.GrantClientCredentials}}
		maps.Copy(in, change)
		return e.register(t, nil, in, withToken(token))
	}
	r := register("invoices", nil).Want(t, 201)
	c := r.Decode[oauthprovider.ClientInfo](t)
	if text(c.ReferenceID) != "org_1" || c.MachineScopes != nil || strings.Contains(string(r.Body), "client_credentials_scopes") {
		t.Errorf("client is %s", r.Body)
	}
	if got := decodeTokens(t, e.token(t, &c, form{"grant_type": "client_credentials"})); got.Scope != "invoices:write" {
		t.Errorf("got %+v", got)
	}
	wantError(t, register("unknown", nil), 400, "invalid_scope", "")
	wantError(t, register("user", nil), 400, "invalid_scope", "")
	wantError(t, register("invoices", object{"grant_types": []string{"authorization_code"}}), 400, "invalid_client_metadata", "")
	wantError(t, register("invoices", object{"token_endpoint_auth_method": "none"}), 400, "invalid_client_metadata", "")
}

// TestClientMetadataExtension has a member of its own in the metadata of clients.
func TestClientMetadataExtension(t *testing.T) {
	t.Parallel()
	var seen betterauthtest.Recorder[oauthprovider.ClientMetadataInput]
	x := &oauthprovider.Extension{Name: "modes", ClientMetadata: &oauthprovider.ClientMetadataExtension{
		Fields: []string{"example_mode"},
		Check: func(ctx context.Context, in oauthprovider.ClientMetadataInput) error {
			if in.Client.Extra != nil {
				t.Errorf("client is %+v", in.Client)
			}
			if mode, given := in.Metadata["example_mode"]; given && mode != "ok" {
				return oauthprovider.Error(400, "invalid_client_metadata", "example_mode must be ok")
			}
			return seen.Record(ctx, in)
		},
	}}
	e := start(t, func(c *config) { opened(c); c.Extensions = []*oauthprovider.Extension{x} })
	in := object{"redirect_uris": []string{callback}, "example_mode": "ok", "disabled": true, "metadata": object{"injected": true}, "unknown_field": "x", "injected": 1}
	got := e.register(t, nil, in).Want(t, 201).Decode[object](t)
	if got["example_mode"] != "ok" || got["disabled"] == true || got["injected"] != nil || got["unknown_field"] != nil || got["metadata"] != nil {
		t.Errorf("client is %v", got)
	}
	if last := seen.Last(t); !reflect.DeepEqual(last.Metadata, object{"example_mode": "ok"}) || !slices.Equal(last.Client.GrantTypes, []string{"authorization_code"}) || text(last.Client.AuthMethod) != "client_secret_basic" {
		t.Errorf("asked about %+v", last)
	}
	in["example_mode"] = "bad"
	wantError(t, e.register(t, nil, in), 400, "invalid_client_metadata", "example_mode must be ok")

	settings := func(m map[string]any) func(in *clientInput) { return func(in *clientInput) { in.Metadata = m } }
	bad := oauthprovider.AdminCreateClientInput{ClientMetadata: clientMetadata{RedirectURIs: []string{callback}}}
	settings(object{"example_mode": "bad"})(&bad)
	_, err := e.p.API.AdminCreateClient.Call(t.Context(), bad, as(e.user))
	wantCallError(t, err, 400, "invalid_client_metadata")
	c := e.client(t, settings(object{"example_mode": "ok", "admin_note": "kept"}))
	update := func(u clientUpdate) (*oauthprovider.ClientInfo, error) { return e.update(t, e.user, c.ClientID, u) }
	_, err = update(clientUpdate{ClientSettings: oauthprovider.ClientSettings{Metadata: object{"example_mode": "bad"}}})
	wantCallError(t, err, 400, "invalid_client_metadata")
	renamed, err := update(clientUpdate{ClientChanges: oauthprovider.ClientChanges{Name: ptr("Renamed")}})
	if err != nil || text(renamed.Name) != "Renamed" || !reflect.DeepEqual(seen.Last(t).Metadata, object{"example_mode": "ok", "admin_note": "kept"}) {
		t.Errorf("client is %+v, %v, asked about %+v", renamed, err, seen.Last(t))
	}
	cleared, err := update(clientUpdate{ClientSettings: oauthprovider.ClientSettings{Metadata: object{}}})
	if err != nil || len(cleared.Metadata) != 0 {
		t.Errorf("client is %+v, %v", cleared, err)
	}
	if row := only[oauthprovider.Client](t, e, db.Eq("clientId", c.ClientID)); row.Metadata != nil {
		t.Errorf("stored %v", row.Metadata)
	}
}

// TestSector stores what pairwise subjects are derived from.
func TestSector(t *testing.T) {
	t.Parallel()
	e := start(t, func(c *config) { opened(c); c.PairwiseSecret = pairwiseSecret })
	native := func(uris ...string) func(in *clientInput) {
		return func(in *clientInput) {
			in.RedirectURIs, in.ApplicationType = uris, ptr(oauthprovider.ApplicationNative)
		}
	}
	sector := func(id string) string {
		return text(only[oauthprovider.Client](t, e, db.Eq("clientId", id)).Sector)
	}
	for name, change := range map[string]func(in *clientInput){
		"custom scheme": native("com.example.app:/callback"), "loopback": native("http://localhost/callback"),
		"mixed": native(callback, "com.example.app:/callback"), "no redirect URI": machine(),
	} {
		if c := e.client(t, change); sector(c.ClientID) != "client/"+c.ClientID {
			t.Errorf("%s: sector is %q", name, sector(c.ClientID))
		}
	}
	c := e.client(t, func(in *clientInput) { in.RedirectURIs = []string{"https://rp.example.com:8443/a", callback} })
	if got := sector(c.ClientID); got != "rp.example.com:8443" {
		t.Errorf("sector is %q", got)
	}
	move := clientUpdate{ClientChanges: oauthprovider.ClientChanges{RedirectURIs: []string{"https://new.example.com/callback"}}}
	if _, err := e.update(t, e.user, c.ClientID, move); err != nil || sector(c.ClientID) != "new.example.com" {
		t.Errorf("sector is %q, %v", sector(c.ClientID), err)
	}
	// An older client never gets one, since its users would become others.
	patch[oauthprovider.Client](t, e, db.Patch{"sectorIdentifier": nil}, db.Eq("clientId", c.ClientID))
	if _, err := e.update(t, e.user, c.ClientID, move); err != nil || sector(c.ClientID) != "" {
		t.Errorf("sector is %q, %v", sector(c.ClientID), err)
	}
	if strings.Contains(string(e.user.Get(t, "/oauth2/get-client?client_id="+c.ClientID).Want(t, 200).Body), "sector") {
		t.Error("the sector is in the answer")
	}
}

func TestIDTokenAlgorithmOfClient(t *testing.T) {
	t.Parallel()
	e := start(t, opened)
	in := object{"redirect_uris": []string{callback}, "id_token_signed_response_alg": "RS256"}
	wantError(t, e.register(t, nil, in), 400, "invalid_client_metadata", "id_token_signed_response_alg must be one of EdDSA")
	in["id_token_signed_response_alg"] = "EdDSA"
	c := e.register(t, e.user, in).Want(t, 201).Decode[object](t)
	contains(t, c, object{"id_token_signed_response_alg": "EdDSA"})
	update := func(in object) reply {
		return e.user.Post(t, "/oauth2/update-client", object{"client_id": c["client_id"], "update": in})
	}
	wantError(t, update(object{"id_token_signed_response_alg": "ES256"}), 400, "invalid_client_metadata", "")
	// The operator has withdrawn the algorithm. That must not be in the way of others.
	patch[oauthprovider.Client](t, e, db.Patch{"idTokenSignedResponseAlg": "ES256"}, db.Eq("clientId", c["client_id"]))
	contains(t, update(object{"client_name": "x"}).Want(t, 200).Decode[object](t), object{"id_token_signed_response_alg": "ES256"})
	contains(t, update(object{"id_token_signed_response_alg": "EdDSA"}).Want(t, 200).Decode[object](t), object{"id_token_signed_response_alg": "EdDSA"})
	// A user cannot choose it for a new client.
	if got := e.user.Post(t, "/oauth2/create-client", in).Want(t, 201).Decode[object](t); got["id_token_signed_response_alg"] != nil {
		t.Errorf("client is %v", got)
	}
}
