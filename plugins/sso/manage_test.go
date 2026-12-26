package sso_test

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"reflect"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/samltest"
)

func TestRegisterOIDC(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	owner := s.SignIn(t)
	got := owner.Post(t, "/sso/register", oidc(object{"mapping": object{"email": "mail"}, "scopes": []string{"openid"}}, nil)).Want(t, 200).Decode[object](t)
	want := object{
		"issuer": issuer, "clientId": "corp-client", "clientSecret": "corp-secret", "pkce": true, "overrideUserInfo": false,
		"authorizationEndpoint": issuer + "/authorize", "tokenEndpoint": issuer + "/token", "userInfoEndpoint": issuer + "/userinfo", "jwksEndpoint": issuer + "/jwks",
		"discoveryEndpoint": issuer + "/.well-known/openid-configuration", "tokenEndpointAuthentication": "client_secret_basic",
		"mapping": object{"email": "mail"}, "scopes": []any{"openid"},
	}
	equalJSON(t, got["oidcConfig"], want)
	if got["redirectURI"] != home+"/api/auth/sso/callback/corp" || got["samlConfig"] != nil || got["providerId"] != "corp" || got["domain"] != "example.com" {
		t.Errorf("registered %v", got)
	}
	for _, name := range []string{"domainVerified", "domainVerificationToken"} {
		if _, ok := got[name]; ok {
			t.Errorf("%s without domain verification", name)
		}
	}
	equalJSON(t, jsontext.Value(*s.provider(t, "corp").OIDCConfig), want)

	t.Run("no session", func(t *testing.T) { s.Client().Post(t, "/sso/register", oidc(nil, nil)).Want(t, 401) })
	for name, c := range map[string]struct {
		in      object
		status  int
		message string
	}{
		"same id":                      {oidc(nil, nil), 422, "SSO provider with this providerId already exists"},
		"issuer is no URL":             {oidc(nil, object{"providerId": "x", "issuer": "invalid"}), 400, "[body.issuer] Invalid URL"},
		"issuer with another slash":    {oidc(nil, object{"providerId": "x", "issuer": issuer + "/"}), 400, `OIDC issuer mismatch: Discovered issuer "https://idp.example.com" does not match configured issuer "https://idp.example.com/"`},
		"mapping of the subject":       {oidc(object{"mapping": object{"id": "email"}}, object{"providerId": "x"}), 400, `[body.oidcConfig.mapping] Unrecognized key: "id"`},
		"no secret":                    {oidc(object{"clientSecret": nil}, object{"providerId": "x"}), 400, "clientSecret is required when using client_secret_basic or client_secret_post authentication"},
		"private key without a source": {oidc(object{"clientSecret": nil, "tokenEndpointAuthentication": "private_key_jwt"}, object{"providerId": "x"}), 400, "private_key_jwt authentication requires either a resolvePrivateKey callback or a privateKey in defaultSSO"},
		"id of password accounts":      {oidc(nil, object{"providerId": "credential"}), 422, "This providerId is reserved and cannot be used for an SSO provider"},
		"id of a social provider":      {oidc(nil, object{"providerId": "google"}), 422, "This providerId is reserved and cannot be used for an SSO provider"},
		"untrusted issuer":             {oidc(nil, object{"providerId": "x", "issuer": "https://other.example.net"}), 400, `Untrusted OIDC discovery URL: The main discovery endpoint "https://other.example.net/.well-known/openid-configuration" is not trusted by your trusted origins configuration.`},
	} {
		t.Run(name, func(t *testing.T) {
			if r := owner.Post(t, "/sso/register", c.in).Want(t, c.status); r.Message() != c.message {
				t.Errorf("message %q, want %q", r.Message(), c.message)
			}
		})
	}
	if n := s.count[sso.Provider](t); n != 1 {
		t.Errorf("%d providers stored", n)
	}
}

func equalJSON(t *testing.T, got, want any) {
	t.Helper()
	normal := func(v any) string {
		b, err := json.Marshal(v, json.Deterministic(true))
		if err != nil {
			t.Fatal(err)
		}
		var decoded any
		if err := json.Unmarshal(b, &decoded); err != nil {
			t.Fatal(err)
		}
		b, _ = json.Marshal(decoded, json.Deterministic(true))
		return string(b)
	}
	if g, w := normal(got), normal(want); g != w {
		t.Errorf("got\n%s\nwant\n%s", g, w)
	}
}

func TestRegisterWithoutDiscovery(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{UpdateUserInfo: true})
	config := object{
		"skipDiscovery": true, "authorizationEndpoint": issuer + "/a", "tokenEndpoint": issuer + "/t", "jwksEndpoint": issuer + "/j",
		"pkce": false, "tokenEndpointAuthentication": "client_secret_post",
	}
	got := s.SignIn(t).Post(t, "/sso/register", oidc(config, nil)).Want(t, 200).Decode[object](t)
	equalJSON(t, got["oidcConfig"], object{
		"issuer": issuer, "clientId": "corp-client", "clientSecret": "corp-secret", "pkce": false, "overrideUserInfo": true,
		"authorizationEndpoint": issuer + "/a", "tokenEndpoint": issuer + "/t", "jwksEndpoint": issuer + "/j",
		"discoveryEndpoint": issuer + "/.well-known/openid-configuration", "tokenEndpointAuthentication": "client_secret_post",
	})
	if n := len(s.Network.Requests("idp.example.com")); n != 0 {
		t.Errorf("%d requests to the provider", n)
	}
}

// TestRegisterEndpoints covers endpoints that this server must not be made to
// call.
func TestRegisterEndpoints(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{}, func(b *betterauth.Config) { b.TrustedOrigins = append(b.TrustedOrigins, "http://10.0.0.5:8080") })
	owner := s.SignIn(t)
	complete := object{
		"skipDiscovery": true, "authorizationEndpoint": "https://public.example.org/a", "tokenEndpoint": "https://public.example.org/t",
		"userInfoEndpoint": "https://public.example.org/u", "jwksEndpoint": "https://public.example.org/j",
	}
	for name, c := range map[string]struct {
		change object
		code   string
	}{
		"public":                                {},
		"private":                               {object{"tokenEndpoint": "http://192.168.1.1/token"}, "discovery_private_host"},
		"cloud metadata address":                {object{"userInfoEndpoint": "http://169.254.169.254/latest/meta-data"}, "discovery_private_host"},
		"cloud metadata name":                   {object{"userInfoEndpoint": "http://metadata.google.internal/x"}, "discovery_private_host"},
		"loopback":                              {object{"jwksEndpoint": "http://127.0.0.1:9999/jwks"}, "discovery_private_host"},
		"localhost":                             {object{"jwksEndpoint": "http://localhost:9999/jwks"}, "discovery_private_host"},
		"loopback in another notation":          {object{"jwksEndpoint": "http://0x7f.1/jwks"}, "discovery_private_host"},
		"IPv6 loopback":                         {object{"tokenEndpoint": "http://[::1]/token"}, "discovery_private_host"},
		"IPv4 in IPv6":                          {object{"tokenEndpoint": "http://[::ffff:10.0.0.1]/token"}, "discovery_private_host"},
		"authorization endpoint":                {object{"authorizationEndpoint": "http://10.0.0.1/a"}, "discovery_private_host"},
		"discovery endpoint":                    {object{"discoveryEndpoint": "http://10.0.0.1/d"}, "discovery_private_host"},
		"private, but discovery is not skipped": {object{"skipDiscovery": nil, "tokenEndpoint": "http://10.0.0.1/t"}, "discovery_private_host"},
		"private, but trusted by the application":  {object{"tokenEndpoint": "http://10.0.0.5:8080/token"}, ""},
		"private on another port than the trusted": {object{"tokenEndpoint": "http://10.0.0.5:9090/token"}, "discovery_private_host"},
		"no URL":                                 {object{"tokenEndpoint": "not a url"}, "VALIDATION_ERROR"},
		"file":                                   {object{"tokenEndpoint": "file:///etc/passwd"}, "discovery_invalid_url"},
		"other scheme":                           {object{"tokenEndpoint": "ftp://public.example.org/t"}, "discovery_invalid_url"},
		"other scheme of the discovery endpoint": {object{"skipDiscovery": nil, "discoveryEndpoint": "ftp://public.example.org/d"}, "discovery_invalid_url"},
	} {
		t.Run(name, func(t *testing.T) {
			// Every registration is undone, since the number is limited.
			r := owner.Post(t, "/sso/register", oidc(merge(complete, c.change), object{"providerId": "x"}))
			if c.code == "" {
				r.Want(t, 200)
				owner.Post(t, "/sso/delete-provider", object{"providerId": "x"}).Want(t, 200)
				return
			}
			if r.Want(t, 400).Code() != c.code {
				t.Errorf("code %q: %s", r.Code(), r.Message())
			}
		})
	}

	owner.Post(t, "/sso/register", oidc(complete, nil)).Want(t, 200)
	for name, c := range map[string]struct{ endpoint, code string }{
		"link-local": {"http://169.254.169.254/token", "discovery_private_host"},
		"no URL":     {"nope", "VALIDATION_ERROR"},
		"trusted":    {"http://10.0.0.5:8080/token", ""},
	} {
		t.Run("update: "+name, func(t *testing.T) {
			r := owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "oidcConfig": object{"tokenEndpoint": c.endpoint}})
			if r.Code() != c.code || (r.Status == 200) != (c.code == "") {
				t.Errorf("status %d, code %q: %s", r.Status, r.Code(), r.Message())
			}
		})
	}
}

func TestRegisterSAML(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{MaxProviders: 100})
	owner := s.SignIn(t)
	cert := samltest.IDPKey().Certificate
	manual := func(changes object) object {
		return s.samlInput(merge(object{"cert": cert, "idpMetadata": object{"entityID": s.saml.EntityID}, "mapping": nil, "callbackUrl": nil}, changes), nil)
	}
	got := owner.Post(t, "/sso/register", manual(object{"cert": []string{cert}, "wantAssertionsSigned": false, "audience": ""})).Want(t, 200).Decode[object](t)
	equalJSON(t, got["samlConfig"], object{
		"issuer": entityID, "entryPoint": s.saml.SignOnURL, "cert": []string{cert}, "idpMetadata": object{"entityID": s.saml.EntityID}, "wantAssertionsSigned": false, "audience": "",
	})
	if got["oidcConfig"] != nil {
		t.Errorf("OpenID Connect configuration %v", got["oidcConfig"])
	}

	spMetadata := func(attributes, content string) object {
		return object{"spMetadata": object{"metadata": `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + entityID + `"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" ` + attributes + `>` + content + `</md:SPSSODescriptor></md:EntityDescriptor>`}}
	}
	consumer := `<md:AssertionConsumerService index="0" Binding="` + samltest.Post + `" Location="` + home + `/acs"/>`
	signed, large := object{"wantAssertionsSigned": true}, strings.Repeat("x", 100<<10+1)
	for name, c := range map[string]struct {
		in            object
		status        int
		code, message string
	}{
		"no certificate":                        {in: manual(object{"cert": nil}), status: 400, code: "CERT_SOURCE_MISSING"},
		"empty list of certificates":            {in: manual(object{"cert": []string{}}), status: 400, code: "VALIDATION_ERROR"},
		"no entity id":                          {in: manual(object{"idpMetadata": object{"cert": cert}}), status: 400, message: "[body.samlConfig.idpMetadata] idpMetadata.entityID is required when IdP metadata XML is not provided"},
		"empty entry point":                     {in: manual(object{"entryPoint": ""}), status: 400, message: "[body.samlConfig.entryPoint] Invalid URL"},
		"no entry point":                        {in: manual(object{"entryPoint": nil}), status: 400, code: "VALIDATION_ERROR"},
		"mapping of the subject":                {in: manual(object{"mapping": object{"id": "email"}}), status: 400, message: `[body.samlConfig.mapping] Unrecognized key: "id"`},
		"only extra fields":                     {in: manual(object{"mapping": object{"extraFields": object{"department": "dept"}}}), status: 200},
		"large metadata of the IdP":             {in: s.samlInput(object{"idpMetadata": object{"metadata": large}}, nil), status: 400, message: "IdP metadata exceeds maximum allowed size (102400 bytes)"},
		"large metadata of the SP":              {in: manual(object{"spMetadata": object{"metadata": large}}), status: 400, message: "SP metadata exceeds maximum allowed size (102400 bytes)"},
		"unknown algorithm":                     {in: manual(object{"signatureAlgorithm": "rsa-md5"}), status: 400, code: "SAML_UNKNOWN_ALGORITHM"},
		"short algorithm names":                 {in: manual(object{"signatureAlgorithm": "sha256", "digestAlgorithm": "sha512"}), status: 200},
		"callback with a fragment":              {in: manual(object{"callbackUrl": "/x#y"}), status: 400, message: "[body.samlConfig.callbackUrl] callbackUrl must not contain a fragment"},
		"callback, relative":                    {in: manual(object{"idpInitiatedCallbackUrl": "/x"}), status: 200},
		"callback, absolute":                    {in: manual(object{"idpInitiatedCallbackUrl": "https://app.example.com/x"}), status: 200},
		"callback, no URL":                      {in: manual(object{"idpInitiatedCallbackUrl": "x"}), status: 400, message: "[body.samlConfig.idpInitiatedCallbackUrl] Expected an absolute URL or a relative path starting with /"},
		"callback, two slashes":                 {in: manual(object{"idpInitiatedCallbackUrl": "//evil.example.com"}), status: 400, code: "VALIDATION_ERROR"},
		"callback, encoded slash":               {in: manual(object{"idpInitiatedCallbackUrl": "/%2Fevil.example.com"}), status: 400, code: "VALIDATION_ERROR"},
		"callback, backslash":                   {in: manual(object{"idpInitiatedCallbackUrl": `/\evil.example.com`}), status: 400, code: "VALIDATION_ERROR"},
		"SP metadata":                           {in: manual(merge(spMetadata(`WantAssertionsSigned="true"`, consumer), signed)), status: 200},
		"SP metadata, number as bool":           {in: manual(merge(spMetadata(`WantAssertionsSigned="1"`, consumer), signed)), status: 200},
		"SP metadata, zero as bool":             {in: manual(merge(spMetadata(`WantAssertionsSigned="0"`, consumer), object{"wantAssertionsSigned": false})), status: 200},
		"SP metadata, unsigned":                 {in: manual(merge(spMetadata(``, consumer), signed)), status: 400, code: "SAML_SP_METADATA_ASSERTION_SIGNATURE_MISMATCH"},
		"SP metadata, no bool":                  {in: manual(spMetadata(`WantAssertionsSigned="yes"`, consumer)), status: 400, code: "SAML_INVALID_SP_METADATA"},
		"SP metadata, no consumer":              {in: manual(spMetadata(``, "")), status: 400, code: "SAML_INVALID_SP_METADATA"},
		"SP metadata, only a redirect consumer": {in: manual(spMetadata(``, strings.Replace(consumer, samltest.Post, samltest.Redirect, 1))), status: 400, code: "SAML_INVALID_SP_METADATA"},
		"SP metadata, broken":                   {in: manual(object{"spMetadata": object{"metadata": "<broken"}}), status: 400, code: "SAML_INVALID_SP_METADATA"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.in["providerId"] = strings.NewReplacer(" ", "-", ",", "").Replace(name)
			r := owner.Post(t, "/sso/register", c.in).Want(t, c.status)
			if c.code != "" && r.Code() != c.code || c.message != "" && r.Message() != c.message {
				t.Errorf("code %q, message %q", r.Code(), r.Message())
			}
		})
	}
}

// TestInvalidServiceProviderMetadata covers metadata that neither creates a
// provider nor changes one, and that the guard does not see.
func TestInvalidServiceProviderMetadata(t *testing.T) {
	t.Parallel()
	calls := 0
	s := start(t, sso.Config{GuardMutation: func(context.Context, sso.Mutation) error { calls++; return nil }})
	owner := s.register(t, s.samlInput(nil, nil))
	before := s.provider(t, "saml")
	consumer := func(prefix, binding, url string) string {
		return `<` + prefix + `:AssertionConsumerService index="0" Binding="` + binding + `" Location="` + url + `"/>`
	}
	role := func(prefix, attributes, content string) string {
		return `<` + prefix + `:SPSSODescriptor` + attributes + ` protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` + content + `</` + prefix + `:SPSSODescriptor>`
	}
	entity := func(prefix, attributes, content string) string {
		return `<` + prefix + `:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:x="urn:example"` + attributes + `>` + content + `</` + prefix + `:EntityDescriptor>`
	}
	const id, signed, unsigned = ` entityID="` + entityID + `"`, ` WantAssertionsSigned="true"`, ` WantAssertionsSigned="false"`
	post, evil := consumer("md", samltest.Post, home+"/acs"), consumer("x", samltest.Post, "https://evil.example.com/acs")
	for name, metadata := range map[string]string{
		"malformed":                       "<EntityDescriptor><SPSSODescriptor>",
		"no entity id":                    entity("md", "", role("md", signed, post)),
		"only a redirect consumer":        entity("md", id, role("md", signed, consumer("md", samltest.Redirect, home+"/acs"))),
		"no boolean":                      entity("md", id, role("md", ` WantAssertionsSigned="TRUE"`, post)),
		"no namespace":                    strings.ReplaceAll(entity("md", id, role("md", signed, post)), "md:", ""),
		"foreign root":                    entity("x", id, entity("md", id, role("md", signed, post))),
		"foreign role":                    entity("md", id, role("x", signed, post)),
		"foreign role after a valid one":  entity("md", id, role("md", unsigned, post)+role("x", signed, evil)),
		"foreign consumer before a valid": entity("md", id, role("md", unsigned, evil+post)),
		"foreign format before a valid":   entity("md", id, role("md", unsigned, "<x:NameIDFormat>urn:x</x:NameIDFormat><md:NameIDFormat>urn:a</md:NameIDFormat>"+post)),
	} {
		t.Run(name, func(t *testing.T) {
			change := object{"wantAssertionsSigned": false, "spMetadata": object{"metadata": metadata}}
			for path, in := range map[string]object{
				"/sso/register":        s.samlInput(change, object{"providerId": "other"}),
				"/sso/update-provider": {"providerId": "saml", "samlConfig": change},
			} {
				if r := owner.Post(t, path, in).Want(t, 400); r.Code() != "SAML_INVALID_SP_METADATA" || r.Message() != "Invalid SAML service provider metadata" {
					t.Errorf("%s: code %q, message %q", path, r.Code(), r.Message())
				}
			}
			if s.count[sso.Provider](t) != 1 || !reflect.DeepEqual(s.provider(t, "saml"), before) || calls != 0 {
				t.Errorf("something was stored, or the guard asked %d times", calls)
			}
		})
	}
	owner.Post(t, "/sso/update-provider", object{"providerId": "saml", "samlConfig": object{"wantAssertionsSigned": false, "spMetadata": object{"metadata": entity("md", id, role("md", unsigned, post))}}}).Want(t, 200)
	if calls != 1 {
		t.Errorf("the guard was asked %d times about valid metadata", calls)
	}
}

func TestReservedProviderIDs(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{Providers: []sso.ConfiguredProvider{{ID: "in-code", Domain: "code.example.com", OIDC: &sso.OIDCConfig{Issuer: issuer}}}},
		func(b *betterauth.Config) { b.Account.Linking.TrustedProviders = []string{"trusted"} })
	owner := s.SignIn(t)
	for _, id := range []string{
		"in-code", "trusted", "github", "credential", "siwe",
		// Some databases take these for the same.
		"GitHub", "github ", "g\u00ecthub", "gi\u0300thub", "git\u200bhub", "\uff47ithub", "Credential", "TRUSTED", "In-Code",
	} {
		if r := owner.Post(t, "/sso/register", oidc(nil, object{"providerId": id})).Want(t, 422); r.Message() != "This providerId is reserved and cannot be used for an SSO provider" {
			t.Errorf("%s: %s", id, r.Message())
		}
	}
	for _, id := range []string{"free", "github-corp", "\u0433ithub"} {
		owner.Post(t, "/sso/register", oidc(nil, object{"providerId": id})).Want(t, 200)
	}
}

func TestProviderLimit(t *testing.T) {
	t.Parallel()
	const reached, off = "You have reached the maximum number of SSO providers", "SSO provider registration is disabled"
	for name, c := range map[string]struct {
		config  sso.Config
		allowed int
		message string
	}{
		"by default":    {sso.Config{}, 10, reached},
		"number":        {sso.Config{MaxProviders: 2}, 2, reached},
		"function":      {sso.Config{MaxProvidersFunc: func(_ context.Context, u *betterauth.User) (int, error) { return len(u.Name) - 8, nil }}, 1, reached},
		"function of 0": {sso.Config{MaxProvidersFunc: func(context.Context, *betterauth.User) (int, error) { return 0, nil }}, 0, off},
		"disabled":      {sso.Config{DisableRegistration: true}, 0, off},
		"many":          {sso.Config{MaxProviders: 120}, 120, reached},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, c.config)
			owner := s.SignIn(t)
			u, err := s.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email)
			if err != nil {
				t.Fatal(err)
			}
			for i := range c.allowed - 1 {
				p := &sso.Provider{ProviderID: fmt.Sprint("p", i), Issuer: issuer, Domain: "example.com", UserID: u.ID}
				if err := s.DB().Insert(t.Context(), p); err != nil {
					t.Fatal(err)
				}
			}
			if c.allowed > 0 {
				owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 200)
			}
			if r := owner.Post(t, "/sso/register", oidc(nil, object{"providerId": "last"})).Want(t, 403); r.Message() != c.message {
				t.Errorf("message %q", r.Message())
			}
		})
	}
}

func TestNoProviderLimit(t *testing.T) {
	t.Parallel()
	for _, c := range []sso.Config{{MaxProviders: -1}, {MaxProvidersFunc: func(context.Context, *betterauth.User) (int, error) { return -1, nil }}} {
		s := start(t, c)
		owner := s.SignIn(t)
		for i := range 12 {
			owner.Post(t, "/sso/register", oidc(nil, object{"providerId": fmt.Sprint("p", i)})).Want(t, 200)
		}
	}
}

// TestReadProviders covers what the owner sees.
func TestReadProviders(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	if r := s.Client().Get(t, "/sso/providers"); r.Status != 401 {
		t.Errorf("list without a session: %d", r.Status)
	}
	if r := s.Client().Get(t, "/sso/get-provider?providerId=corp"); r.Status != 401 {
		t.Errorf("get without a session: %d", r.Status)
	}
	owner := s.SignIn(t)
	if r := owner.Get(t, "/sso/providers").Want(t, 200); string(r.Body) != `{"providers":[]}` {
		t.Errorf("no providers: %s", r.Body)
	}
	if r := owner.Get(t, "/sso/get-provider?providerId=corp").Want(t, 404); r.Message() != "Provider not found" {
		t.Errorf("message %q", r.Message())
	}
	old := samltest.OtherKey()
	owner.Post(t, "/sso/register", oidc(nil, nil)).Want(t, 200)
	owner.Post(t, "/sso/register", oidc(object{"clientId": "abc"}, object{"providerId": "short"})).Want(t, 200)
	owner.Post(t, "/sso/register", s.samlInput(object{
		"cert": "ignored", "privateKey": "secret-key", "spMetadata": object{"privateKey": "secret-key", "encPrivateKeyPass": "secret-pass"},
		"idpMetadata": object{"entityID": "x", "cert": []string{samltest.IDPKey().Certificate, old.Body(), "nonsense"}},
	}, nil)).Want(t, 200)

	r := owner.Get(t, "/sso/get-provider?providerId=corp").Want(t, 200)
	equalJSON(t, jsontext.Value(r.Body), object{
		"providerId": "corp", "type": "oidc", "issuer": issuer, "domain": "example.com", "organizationId": nil, "domainVerified": false,
		"spMetadataUrl": home + "/api/auth/sso/saml2/sp/metadata?providerId=corp",
		"oidcConfig": object{
			"discoveryEndpoint": issuer + "/.well-known/openid-configuration", "clientIdLastFour": "****ient", "pkce": true,
			"authorizationEndpoint": issuer + "/authorize", "tokenEndpoint": issuer + "/token", "userInfoEndpoint": issuer + "/userinfo",
			"jwksEndpoint": issuer + "/jwks", "tokenEndpointAuthentication": "client_secret_basic",
		},
	})
	if strings.Contains(string(r.Body), "corp-secret") {
		t.Error("the secret is shown")
	}
	masked := owner.Get(t, "/sso/get-provider?providerId=short").Decode[sso.ProviderInfo](t)
	if masked.OIDC.ClientIDLastFour != "****" {
		t.Errorf("short client id %q", masked.OIDC.ClientIDLastFour)
	}

	r = owner.Get(t, "/sso/get-provider?providerId=saml").Want(t, 200)
	info := r.Decode[sso.ProviderInfo](t)
	if info.Type != "saml" || info.OIDC != nil || *info.SAML.EntryPoint != s.saml.SignOnURL || *info.SAML.CallbackURL != "/from-config" {
		t.Errorf("SAML provider %s", r.Body)
	}
	if strings.Contains(string(r.Body), "secret-") || strings.Contains(string(r.Body), "BEGIN CERTIFICATE") {
		t.Errorf("secrets or certificates are shown: %s", r.Body)
	}
	certs := info.SAML.Certificates
	if len(certs) != 3 || certs[2] != (sso.CertificateInfo{Error: "Failed to parse certificate"}) {
		t.Fatalf("certificates %+v", certs)
	}
	for _, c := range certs[:2] {
		if len(c.FingerprintSHA256) != 95 || c.PublicKeyAlgorithm != "RSA" || c.NotBefore != "Jan  2 03:04:05 2020 GMT" || c.NotAfter != "Jan  2 03:04:05 2021 GMT" {
			t.Errorf("certificate %+v", c)
		}
	}
	if certs[0].FingerprintSHA256 == certs[1].FingerprintSHA256 {
		t.Error("both certificates have the same fingerprint")
	}

	// The certificates in a metadata document are not listed.
	owner.Post(t, "/sso/delete-provider", object{"providerId": "saml"}).Want(t, 200)
	owner.Post(t, "/sso/register", s.samlInput(nil, nil)).Want(t, 200)
	if strings.Contains(string(owner.Get(t, "/sso/get-provider?providerId=saml").Body), "certificate") {
		t.Error("certificates of the metadata")
	}

	eve := s.user(t, "eve@example.com")
	if r := eve.Get(t, "/sso/get-provider?providerId=corp").Want(t, 403); r.Message() != "You don't have access to this provider" {
		t.Errorf("message %q", r.Message())
	}
	if l := eve.Get(t, "/sso/providers").Decode[sso.ProviderList](t); len(l.Providers) != 0 {
		t.Errorf("another user sees %+v", l)
	}
	if l := owner.Get(t, "/sso/providers").Decode[sso.ProviderList](t); len(l.Providers) != 3 {
		t.Errorf("the owner sees %d providers", len(l.Providers))
	}
}

// TestBrokenConfig makes sure that a provider that cannot be used can still be
// found and deleted.
func TestBrokenConfig(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	owner := s.register(t, oidc(nil, nil))
	s.change(t, "corp", db.Patch{"oidcConfig": "{broken"})
	info := owner.Get(t, "/sso/get-provider?providerId=corp").Want(t, 200).Decode[sso.ProviderInfo](t)
	if info.OIDC != nil {
		t.Errorf("configuration %+v", info.OIDC)
	}
	s.Client().Post(t, "/sign-in/sso", object{"providerId": "corp", "callbackURL": "/"}).Want(t, 500)
	if r := owner.Post(t, "/sso/update-provider", object{"providerId": "corp", "oidcConfig": object{"clientId": "x"}}).Want(t, 400); r.Message() != "Cannot update OIDC config for a provider that doesn't have OIDC configured" {
		t.Errorf("message %q", r.Message())
	}
	owner.Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 200)
}

func TestOrganizationAccess(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{}, withOrganizations)
	owner := s.SignIn(t)
	id := s.organization(t, owner, "acme")
	roles := map[string]string{"admin": "admin", "several": "member, admin ,billing", "member": "member", "similar": "administrator"}
	browsers := map[string]*betterauthtest.Client{"owner": owner}
	for name, role := range roles {
		browsers[name] = s.user(t, name+"@example.com")
		s.join(t, id, name+"@example.com", role)
	}
	stranger := s.user(t, "stranger@example.com")

	in := oidc(nil, object{"organizationId": id})
	if r := browsers["member"].Post(t, "/sso/register", in).Want(t, 403); r.Message() != "You must be an organization owner or admin to register SSO providers" {
		t.Errorf("message %q", r.Message())
	}
	if r := stranger.Post(t, "/sso/register", in).Want(t, 400); r.Message() != "You are not a member of the organization" {
		t.Errorf("message %q", r.Message())
	}
	// The user who registers it has no special rights.
	browsers["admin"].Post(t, "/sso/register", in).Want(t, 200)
	s.join(t, id, "stranger@example.com", "member")

	browsers["stranger"] = stranger
	for name, browser := range browsers {
		allowed := name == "owner" || name == "admin" || name == "several"
		status, seen := 403, 0
		if allowed {
			status, seen = 200, 1
		}
		browser.Get(t, "/sso/get-provider?providerId=corp").Want(t, status)
		if l := browser.Get(t, "/sso/providers").Want(t, 200).Decode[sso.ProviderList](t); len(l.Providers) != seen {
			t.Errorf("%s sees %d providers", name, len(l.Providers))
		} else if seen == 1 && *l.Providers[0].OrganizationID != id {
			t.Errorf("organization %v", l.Providers[0].OrganizationID)
		}
		browser.Post(t, "/sso/update-provider", object{"providerId": "corp", "domain": name + ".example.com"}).Want(t, status)
	}

	// Without a role, also the one who has registered it loses access.
	u, err := s.Users.ByEmail(t.Context(), "admin@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if p := s.provider(t, "corp"); p.UserID != u.ID {
		t.Fatalf("registered by %s", p.UserID)
	}
	if _, err := s.DB().Update[organization.Member](t.Context(), db.Patch{"role": "member"}, db.Eq("userId", u.ID)); err != nil {
		t.Fatal(err)
	}
	browsers["admin"].Get(t, "/sso/get-provider?providerId=corp").Want(t, 403)
	browsers["member"].Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 403)
	browsers["several"].Post(t, "/sso/delete-provider", object{"providerId": "corp"}).Want(t, 200)
}

// TestOrganizationWithoutPlugin covers providers that kept their organization
// after the plugin was removed.
func TestOrganizationWithoutPlugin(t *testing.T) {
	t.Parallel()
	s := start(t, sso.Config{})
	owner := s.register(t, oidc(nil, nil))
	s.change(t, "corp", db.Patch{"organizationId": "org-1"})
	info := owner.Get(t, "/sso/get-provider?providerId=corp").Want(t, 200).Decode[sso.ProviderInfo](t)
	if info.OrganizationID == nil || *info.OrganizationID != "org-1" {
		t.Errorf("organization %v", info.OrganizationID)
	}
	if l := owner.Get(t, "/sso/providers").Decode[sso.ProviderList](t); len(l.Providers) != 1 {
		t.Errorf("%d providers", len(l.Providers))
	}
	s.user(t, "eve@example.com").Get(t, "/sso/get-provider?providerId=corp").Want(t, 403)
}
