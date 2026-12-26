package sso_test

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/sqlite"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/samltest"
)

func stored(t *testing.T, text *string) object {
	t.Helper()
	var o object
	if err := json.Unmarshal([]byte(*text), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestUpdateProvider(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{DomainVerification: sso.DomainVerification{Enabled: true}})
	owner := s.register(t, oidc(object{"pkce": false, "mapping": object{"email": "mail", "name": "nick"}, "scopes": []string{"openid"}}, nil))
	owner.Post(t, "/sso/register", s.samlInput(object{"audience": "a", "idpInitiatedCallbackUrl": "/x", "mapping": object{"email": "mail", "extraFields": object{"a": "b"}}, "spMetadata": object{"entityID": "sp", "privateKey": "k"}}, nil)).Want(t, 200)
	update := func(t *testing.T, id string, in object) sso.ProviderInfo {
		t.Helper()
		return owner.Post(t, "/sso/update-provider", merge(object{"providerId": id}, in)).Want(t, 200).Decode[sso.ProviderInfo](t)
	}

	t.Run("domain", func(t *testing.T) {
		s.change(t, "corp", db.Patch{"domainVerified": true})
		if info := update(t, "corp", object{"domain": "example.com"}); !info.DomainVerified {
			t.Error("the same domain has to be verified again")
		}
		if info := update(t, "corp", object{"domain": "new.example.com"}); info.DomainVerified || info.Domain != "new.example.com" {
			t.Errorf("after a change: %+v", info)
		}
	})
	t.Run("OpenID Connect", func(t *testing.T) {
		info := update(t, "corp", object{"oidcConfig": object{"clientId": "new-client", "mapping": object{"image": "photo"}}})
		if info.OIDC.ClientIDLastFour != "****ient" || !*info.OIDC.PKCE {
			t.Errorf("provider %+v", info.OIDC)
		}
		c := stored(t, s.provider(t, "corp").OIDCConfig)
		// An update without pkce turns it on, and a mapping replaces the old one.
		if c["clientId"] != "new-client" || c["clientSecret"] != "corp-secret" || c["tokenEndpoint"] != issuer+"/token" || c["pkce"] != true {
			t.Errorf("stored %v", c)
		}
		equalJSON(t, c["mapping"], object{"image": "photo"})
		equalJSON(t, c["scopes"], []string{"openid"})
	})
	t.Run("SAML", func(t *testing.T) {
		info := update(t, "saml", object{"samlConfig": object{"audience": "b", "mapping": object{"extraFields": object{"c": "d"}}, "spMetadata": object{"entityID": "sp2"}, "idpMetadata": object{"isAssertionEncrypted": true}}})
		if *info.SAML.Audience != "b" || *info.SAML.EntryPoint != s.saml.SignOnURL || *info.SAML.IDPInitiatedCallbackURL != "/x" {
			t.Errorf("provider %+v", info.SAML)
		}
		c := stored(t, s.provider(t, "saml").SAMLConfig)
		equalJSON(t, c["mapping"], object{"extraFields": object{"c": "d"}})
		equalJSON(t, c["spMetadata"], object{"entityID": "sp2", "privateKey": "k"})
		equalJSON(t, c["idpMetadata"], object{"metadata": s.saml.Metadata(), "isAssertionEncrypted": true})
	})
	t.Run("remove a callback", func(t *testing.T) {
		if info := update(t, "saml", object{"samlConfig": object{"idpInitiatedCallbackUrl": nil}}); info.SAML.IDPInitiatedCallbackURL != nil {
			t.Errorf("callback %q", *info.SAML.IDPInitiatedCallbackURL)
		}
		if _, ok := stored(t, s.provider(t, "saml").SAMLConfig)["idpInitiatedCallbackUrl"]; ok {
			t.Error("the callback is still stored")
		}
	})
	t.Run("issuer", func(t *testing.T) {
		if info := update(t, "saml", object{"issuer": "https://new.example.com"}); info.Issuer != "https://new.example.com" {
			t.Errorf("issuer %q", info.Issuer)
		}
	})
	t.Run("nested certificate keeps the entity id", func(t *testing.T) {
		owner.Post(t, "/sso/register", s.samlInput(object{"cert": "a", "idpMetadata": object{"entityID": "idp"}}, object{"providerId": "manual"})).Want(t, 200)
		update(t, "manual", object{"samlConfig": object{"idpMetadata": object{"cert": samltest.IDPKey().Certificate}}})
		equalJSON(t, stored(t, s.provider(t, "manual").SAMLConfig)["idpMetadata"], object{"entityID": "idp", "cert": samltest.IDPKey().Certificate})
	})

	consumer := `<md:AssertionConsumerService index="0" Binding="` + samltest.Post + `" Location="` + home + `/acs"/>`
	metadata := func(attributes string) string {
		return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entityID + `"><md:SPSSODescriptor protocolSupportEnumeration="x" ` + attributes + `>` + consumer + `</md:SPSSODescriptor></md:EntityDescriptor>`
	}
	for name, c := range map[string]struct {
		in      object
		status  int
		message string
	}{
		"nothing":                      {object{"providerId": "corp"}, 400, "No fields provided for update"},
		"empty values":                 {object{"providerId": "corp", "domain": ""}, 400, "No fields provided for update"},
		"no such provider":             {object{"providerId": "unknown", "domain": "x.com"}, 404, "Provider not found"},
		"issuer is no URL":             {object{"providerId": "corp", "issuer": "x"}, 400, "[body.issuer] Invalid URL"},
		"callback with a fragment":     {object{"providerId": "saml", "samlConfig": object{"callbackUrl": "/x#y"}}, 400, "[body.samlConfig.callbackUrl] callbackUrl must not contain a fragment"},
		"SAML of an OIDC provider":     {object{"providerId": "corp", "samlConfig": object{"audience": "x"}}, 400, "Cannot update SAML config for a provider that doesn't have SAML configured"},
		"OIDC of a SAML provider":      {object{"providerId": "saml", "oidcConfig": object{"clientId": "x"}}, 400, "Cannot update OIDC config for a provider that doesn't have OIDC configured"},
		"private key without a source": {object{"providerId": "corp", "oidcConfig": object{"tokenEndpointAuthentication": "private_key_jwt"}}, 400, "private_key_jwt authentication requires either a resolvePrivateKey callback or a privateKey in defaultSSO"},
		"empty secret":                 {object{"providerId": "corp", "oidcConfig": object{"clientSecret": ""}}, 400, "clientSecret is required when using client_secret_basic or client_secret_post authentication"},
		"broken SP metadata":           {object{"providerId": "saml", "samlConfig": object{"spMetadata": object{"metadata": "<x"}}}, 400, "Invalid SAML service provider metadata"},
		"SP metadata asks for less":    {object{"providerId": "saml", "samlConfig": object{"wantAssertionsSigned": true, "spMetadata": object{"metadata": metadata("")}}}, 400, "SAML service provider metadata must require signed assertions"},
		"large SP metadata":            {object{"providerId": "saml", "samlConfig": object{"spMetadata": object{"metadata": strings.Repeat("x", 100<<10+1)}}}, 400, "SP metadata exceeds maximum allowed size (102400 bytes)"},
		"large IdP metadata":           {object{"providerId": "saml", "samlConfig": object{"idpMetadata": object{"metadata": strings.Repeat("x", 100<<10+1)}}}, 400, "IdP metadata exceeds maximum allowed size (102400 bytes)"},
		"broken IdP metadata":          {object{"providerId": "saml", "samlConfig": object{"idpMetadata": object{"metadata": "<x"}}}, 400, "Invalid SAML identity provider configuration"},
		"unknown algorithm":            {object{"providerId": "saml", "samlConfig": object{"digestAlgorithm": "md5"}}, 400, "SAML digest algorithm not recognized: md5"},
	} {
		t.Run(name, func(t *testing.T) {
			before := s.provider(t, "saml")
			if r := owner.Post(t, "/sso/update-provider", c.in).Want(t, c.status); r.Message() != c.message {
				t.Errorf("message %q", r.Message())
			}
			if after := s.provider(t, "saml"); *after.SAMLConfig != *before.SAMLConfig {
				t.Error("the provider was changed")
			}
		})
	}
	s.Client().Post(t, "/sso/update-provider", object{"providerId": "corp", "domain": "x.com"}).Want(t, 401)
	if r := s.user(t, "eve@example.com").Post(t, "/sso/update-provider", object{"providerId": "corp", "domain": "x.com"}).Want(t, 403); r.Message() != "You don't have access to this provider" {
		t.Errorf("message %q", r.Message())
	}
}

// TestIdentityBoundary covers which updates hand linked accounts to somebody else
// and are refused, and what the guard learns about them.
func TestIdentityBoundary(t *testing.T) {
	t.Parallel()
	idp, idpKey, other := samltest.New(), samltest.IDPKey(), samltest.OtherKey()
	renamed := samltest.New()
	renamed.EntityID = "https://other.example.com"
	spMetadata := func(attributes, formats string, consumers ...string) object {
		var b strings.Builder
		b.WriteString(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entityID + `"><md:SPSSODescriptor protocolSupportEnumeration="x"` + attributes + `>` + formats)
		for _, c := range consumers {
			b.WriteString(`<md:AssertionConsumerService index="0" Binding="` + samltest.Post + `" Location="` + c + `"/>`)
		}
		return object{"metadata": b.String() + `</md:SPSSODescriptor></md:EntityDescriptor>`}
	}
	format := func(name string) string { return `<md:NameIDFormat>` + name + `</md:NameIDFormat>` }
	base := spMetadata(` WantAssertionsSigned="true"`, format("a"), home+"/1", home+"/2")
	type change struct {
		config   object // what was registered besides the default
		update   object
		identity bool // refused with linked accounts
		boundary bool // reported to the guard
	}
	cases := map[string]change{
		"client id":                 {nil, object{"oidcConfig": object{"clientId": "x"}}, true, true},
		"token endpoint":            {nil, object{"oidcConfig": object{"tokenEndpoint": issuer + "/x"}}, true, true},
		"client secret":             {nil, object{"oidcConfig": object{"clientSecret": "x"}}, false, false},
		"scopes":                    {nil, object{"oidcConfig": object{"scopes": []string{"openid"}}}, false, false},
		"issuer":                    {nil, object{"issuer": "https://x.example.com"}, true, true},
		"same issuer":               {nil, object{"issuer": issuer}, false, false},
		"domain":                    {nil, object{"domain": "x.com"}, false, false},
		"SAML redirect":             {object{}, object{"samlConfig": object{"callbackUrl": "/y"}}, false, false},
		"SAML private key":          {object{}, object{"samlConfig": object{"privateKey": "x"}}, false, false},
		"SAML audience":             {object{}, object{"samlConfig": object{"audience": "x"}}, true, true},
		"signed assertions":         {object{}, object{"samlConfig": object{"wantAssertionsSigned": true}}, true, true},
		"other identity provider":   {object{}, object{"samlConfig": object{"idpMetadata": object{"metadata": renamed.Metadata()}}}, true, true},
		"certificate in metadata":   {object{}, object{"samlConfig": object{"idpMetadata": object{"metadata": idp.Metadata(other)}}}, false, true},
		"further certificate":       {object{"cert": idpKey.Certificate, "idpMetadata": object{"entityID": idp.EntityID}}, object{"samlConfig": object{"cert": []string{idpKey.Certificate, other.Certificate}}}, false, true},
		"certificates reordered":    {object{"cert": []string{idpKey.Certificate, other.Certificate}, "idpMetadata": object{"entityID": idp.EntityID}}, object{"samlConfig": object{"cert": []string{other.Body(), idpKey.Body()}}}, false, false},
		"entry point":               {object{"cert": idpKey.Certificate, "idpMetadata": object{"entityID": idp.EntityID}}, object{"samlConfig": object{"entryPoint": "https://saml.example.com/x"}}, true, true},
		"SP metadata, same":         {object{"spMetadata": base}, object{"samlConfig": object{"spMetadata": base}}, false, false},
		"SP metadata, unsigned":     {object{"spMetadata": base}, object{"samlConfig": object{"spMetadata": spMetadata("", format("a"), home+"/1", home+"/2")}}, true, true},
		"SP metadata, format":       {object{"spMetadata": base}, object{"samlConfig": object{"spMetadata": spMetadata(` WantAssertionsSigned="true"`, format("b"), home+"/1", home+"/2")}}, true, true},
		"SP metadata, consumers":    {object{"spMetadata": base}, object{"samlConfig": object{"spMetadata": spMetadata(` WantAssertionsSigned="true"`, format("a"), home+"/0", home+"/1", home+"/2")}}, true, true},
		"SP metadata, order":        {object{"spMetadata": base}, object{"samlConfig": object{"spMetadata": spMetadata(` WantAssertionsSigned="true"`, format("a"), home+"/2", home+"/1")}}, true, true},
		"format that has no effect": {object{"spMetadata": base}, object{"samlConfig": object{"identifierFormat": "x"}}, false, false},
		"format":                    {object{}, object{"samlConfig": object{"identifierFormat": "x"}}, true, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var seen []sso.Mutation
			s := start(t, sso.Config{GuardMutation: func(_ context.Context, m *sso.Mutation) error { seen = append(seen, *m); return nil }})
			in := oidc(nil, nil)
			if c.config != nil {
				in = s.samlInput(c.config, nil)
			}
			id := in["providerId"].(string)
			owner := s.register(t, in)
			u, err := s.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Accounts.Create(t.Context(), &betterauth.Account{UserID: u.ID, ProviderID: id, AccountID: "x"}); err != nil {
				t.Fatal(err)
			}
			before := s.provider(t, id)
			update := merge(c.update, object{"providerId": id})
			r := owner.Post(t, "/sso/update-provider", update)
			if c.identity {
				if r.Want(t, 409); r.Message() != "Cannot change SSO provider identity fields while linked accounts exist" {
					t.Errorf("message %q", r.Message())
				}
				if err := s.Accounts.DeleteByUser(t.Context(), u.ID); err != nil {
					t.Fatal(err)
				}
				owner.Post(t, "/sso/update-provider", update).Want(t, 200)
			} else {
				r.Want(t, 200)
			}
			m := seen[0]
			if m.Delete || m.ChangesAuthentication != c.boundary || m.ID != before.ID || m.ProviderID != id || m.OrganizationID != nil || m.Reference.Source.RecordID != before.ID {
				t.Errorf("the guard got %+v", m)
			}
		})
	}
}

func TestUnreadableStoredMetadata(t *testing.T) {
	t.Parallel()
	var seen []bool
	s := start(t, sso.Config{GuardMutation: func(_ context.Context, m *sso.Mutation) error {
		seen = append(seen, m.ChangesAuthentication)
		return nil
	}})
	owner := s.register(t, s.samlInput(nil, nil))
	c := stored(t, s.provider(t, "saml").SAMLConfig)
	c["spMetadata"] = object{"metadata": "<broken"}
	b, _ := json.Marshal(c)
	s.change(t, "saml", db.Patch{"samlConfig": string(b)})
	valid := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"><SPSSODescriptor><AssertionConsumerService Binding="` + samltest.Post + `" Location="https://x.example.com"/></SPSSODescriptor></EntityDescriptor>`
	owner.Post(t, "/sso/update-provider", object{"providerId": "saml", "samlConfig": object{"spMetadata": object{"metadata": valid}}}).Want(t, 200)
	if len(seen) != 1 || !seen[0] {
		t.Errorf("the guard got %v", seen)
	}
}

func TestGuardMutation(t *testing.T) {
	t.Parallel()
	var s *server
	refuse := true
	s = start(t, sso.Config{GuardMutation: func(ctx context.Context, m *sso.Mutation) error {
		if !db.InTransaction(ctx) {
			t.Error("no transaction")
		}
		if n, err := s.DB().Count[betterauth.Account](ctx, db.Eq("providerId", m.ProviderID)); err != nil || n != 1 {
			t.Errorf("%d accounts, error %v", n, err)
		}
		if refuse {
			return errors.New("the secret reason")
		}
		return nil
	}})
	owner := s.register(t, oidc(nil, nil))
	u, err := s.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accounts.Create(t.Context(), &betterauth.Account{UserID: u.ID, ProviderID: "corp", AccountID: "x"}); err != nil {
		t.Fatal(err)
	}
	for _, call := range []func() *betterauthtest.Reply{
		func() *betterauthtest.Reply {
			return owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "domain": "x.com"})
		},
		func() *betterauthtest.Reply {
			return owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"})
		},
	} {
		r := call().WantError(t, 409, sso.ErrMutationRejected)
		if strings.Contains(string(r.Body), "secret reason") {
			t.Errorf("the reason is shown: %s", r.Body)
		}
	}
	if p := s.provider(t, "corp"); p.Domain != "example.com" {
		t.Errorf("domain %q", p.Domain)
	}
	refuse = false
	owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 200)
}

// TestGuardNeedsTransaction covers databases in which a refusal would come too
// late.
func TestGuardNeedsTransaction(t *testing.T) {
	t.Parallel()
	calls := 0
	s := start(t, sso.Config{GuardMutation: func(context.Context, *sso.Mutation) error { calls++; return nil }}, func(c *betterauth.Config) {
		pool, err := sql.Open("sqlite", ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pool.Close() })
		c.Database = sqlite.New(pool, sqlite.Options{DisableTransactions: true})
	})
	owner := s.register(t, oidc(nil, nil))
	owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "domain": "x.com"}).WantError(t, 501, sso.ErrMutationNeedsTransaction)
	owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"}).WantError(t, 501, sso.ErrMutationNeedsTransaction)
	if p := s.provider(t, "corp"); p.Domain != "example.com" || calls != 0 {
		t.Errorf("domain %q after %d calls", p.Domain, calls)
	}
}

func TestDeleteProvider(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	s.Client().Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 401)
	owner := s.register(t, oidc(nil, nil))
	owner.Post(t, "/sso/register", oidc(nil, object{"providerId": "other"})).Want(t, 200)
	browser := s.Client()
	browser.Follow(t, signIn(t, browser, object{"providerId": "corp"}))
	if signedIn(t, browser) != "ada@example.com" {
		t.Fatal("not signed in")
	}
	s.user(t, "eve@example.com").Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 403)
	if r := owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 200); string(r.Body) != `{"success":true}` {
		t.Errorf("answer %s", r.Body)
	}
	if n := s.count[betterauth.Account](t, db.Eq("providerId", "corp")); n != 0 {
		t.Errorf("%d accounts left", n)
	}
	if n := s.count[sso.Provider](t); n != 1 {
		t.Errorf("%d providers left", n)
	}
	owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 404)
}

func TestAdditionalColumns(t *testing.T) {
	t.Parallel()
	table := db.TableOptions{Name: "idp", Columns: map[string]string{"samlConfig": "saml_config"}, Extra: []*db.Column{
		{Name: "displayName", Kind: db.KindString},
		{Name: "internalCode", Kind: db.KindString, Nullable: true, Hidden: true},
		{Name: "source", Kind: db.KindString, Nullable: true, ReadOnly: true, Default: func() any { return "system" }},
	}}
	s := start(t, sso.Config{Table: table})
	owner := s.SignIn(t)
	if r := owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 400); r.Message() != "[body.displayName] Invalid input: expected string, received undefined" {
		t.Errorf("message %q", r.Message())
	}
	in := object{"displayName": "Corp", "internalCode": "x-1"}
	got := owner.Post(t, "/sso/register", oidc(nil, in)).Want(t, 200).Decode[object](t)
	listed := owner.Get(t, "/sso/providers").Want(t, 200).Decode[struct {
		Providers []object `json:"providers"`
	}](t).Providers[0]
	for _, o := range []object{got, listed, owner.Get(t, "/sso/get-provider?providerId=corp").Decode[object](t)} {
		if _, shown := o["internalCode"]; shown || o["displayName"] != "Corp" || o["source"] != "system" {
			t.Errorf("provider %v", o)
		}
	}
	if p := s.provider(t, "corp"); p.Extra["internalCode"] != "x-1" {
		t.Errorf("stored %v", p.Extra)
	}
	if o := owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "displayName": "New"}).Want(t, 200).Decode[object](t); o["displayName"] != "New" {
		t.Errorf("updated %v", o)
	}

	for name, c := range map[string]struct {
		column db.Column
		want   string
	}{
		"built-in":        {db.Column{Name: "providerId"}, `additional column "providerId" conflicts with a built-in one`},
		"output":          {db.Column{Name: "type"}, `additional column "type" conflicts with a member of the output`},
		"physical column": {db.Column{Name: "x", DBName: "saml_config"}, `additional column "x" has the database name of the built-in column "samlConfig"`},
	} {
		c.column.Kind = db.KindString
		_, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: home, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{
			sso.New(sso.Config{Table: db.TableOptions{Columns: table.Columns, Extra: []*db.Column{&c.column}}}),
		}})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

// TestAdditionalColumnsReadOnly covers columns that only the application sets.
func TestAdditionalColumnsReadOnly(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Table: db.TableOptions{Extra: []*db.Column{{Name: "source", Kind: db.KindString, Nullable: true, ReadOnly: true, Default: func() any { return "system" }}}}})
	owner := s.SignIn(t)
	if r := owner.Post(t, "/sso/register", oidc(nil, object{"source": "client"})).Want(t, 400); r.Message() != "source is not allowed to be set" {
		t.Errorf("message %q", r.Message())
	}
	if n := s.count[sso.Provider](t); n != 0 {
		t.Errorf("%d providers", n)
	}
	owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 200)
	if r := owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "source": "client"}).Want(t, 400); r.Message() != "source is not allowed to be set" {
		t.Errorf("message %q", r.Message())
	}
	if p := s.provider(t, "corp"); p.Extra["source"] != "system" {
		t.Errorf("stored %v", p.Extra)
	}
}

func TestConfigErrors(t *testing.T) {
	t.Parallel()
	for want, c := range map[string]sso.Config{
		"Providers[0] has no ID":                 {Providers: []sso.ConfiguredProvider{{}}},
		`two Providers have the ID "a"`:          {Providers: []sso.ConfiguredProvider{{ID: "a", OIDC: &sso.OIDCConfig{}}, {ID: "a", OIDC: &sso.OIDCConfig{}}}},
		`provider "a" has neither OIDC nor SAML`: {Providers: []sso.ConfiguredProvider{{ID: "a"}}},
		"SAML.ClockSkew must not be negative":    {SAML: sso.SAMLOptions{ClockSkew: -1}},
		"limits must not be negative":            {MaxProviders: -1},
		"must not start with an underscore":      {DomainVerification: sso.DomainVerification{TokenPrefix: "_x"}},
	} {
		_, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: home, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{sso.New(c)}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v, want %q", err, want)
		}
	}
}
