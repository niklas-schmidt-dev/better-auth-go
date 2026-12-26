package cimd_test

import (
	"encoding/json/v2"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/cimd"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

type object = map[string]any

func TestIsClientID(t *testing.T) {
	t.Parallel()
	for id, want := range map[string]bool{
		"https://example.com/meta": true, "HTTPS://example.com/meta": true, "HtTpS://example.com/meta": true,
		"https://127.0.0.1/meta": true, "https://localhost/meta": true, "https:example.com": true,
		"http://localhost/meta": false, "http://127.0.0.1:8080/meta": false, "http://[::1]/meta": false, "http://app.localhost/meta": false,
		"http://example.com/meta": false, "my-client-id": false, "ftp://example.com/meta": false, "": false, "https://": false,
	} {
		if got := cimd.IsClientID(id); got != want {
			t.Errorf("%q: %t", id, got)
		}
	}
}

func TestCheckClientID(t *testing.T) {
	t.Parallel()
	const private = "client_id URL must not target a private or reserved address"
	const form = "client_id URL MUST use an explicit HTTPS authority form"
	const path = "client_id URL MUST contain an explicit path component"
	for name, tc := range map[string]struct {
		want string
		ids  []string
	}{
		"valid": {"", []string{
			"https://example.com/client-metadata.json", "https://example.com/", "HTTPS://example.com/client.json", "https://8.8.8.8/meta",
			"https://example.com:8443/client.json", "https://example.com/client.json?v=1", "https://example.com/a.b/..c", "https://[2606:2800:220:1:248:1893:25c8:1946]/x",
		}},
		"no path":          {path, []string{"https://example.com", "https://example.com?version=1"}},
		"unusual form":     {form, []string{"https:example.com/client.json", "https:/example.com/client.json", "https:///example.com/client.json", "https:////example.com/client.json", `https:\\example.com\client.json`, `https://example.com\client.json`, `https://example.com/a\b`}},
		"fragment":         {"client_id URL MUST NOT contain a fragment", []string{"https://example.com/meta#frag", "https://example.com/meta#"}},
		"dot segments":     {"client_id URL MUST NOT contain dot segments", []string{"https://example.com/../meta.json", "https://example.com/./meta.json", "https://example.com/meta/.."}},
		"encoded dots":     {"client_id URL MUST NOT contain dot segments", []string{"https://example.com/%2e%2e/meta", "https://example.com/%2e/meta", "https://example.com/.%2E/meta"}},
		"credentials":      {"client_id URL MUST NOT contain credentials", []string{"https://user:pass@example.com/meta", "https://user@example.com/meta"}},
		"http":             {"client_id URL must use HTTPS", []string{"http://example.com/meta", "http://app.localhost/meta"}},
		"http localhost":   {"client_id URL must use HTTPS", []string{"http://localhost/meta", "http://localhost:8080/meta"}},
		"no URL":           {"client_id is not a valid URL", []string{"client", "https://exa mple.com/"}},
		"network 10":       {private, []string{"https://10.0.0.1/meta"}},
		"network 172.16":   {private, []string{"https://172.16.0.1/meta"}},
		"network 192.168":  {private, []string{"https://192.168.1.1/meta"}},
		"link-local":       {private, []string{"https://169.254.169.254/meta", "https://[fe80::1]/meta"}},
		"loopback":         {private, []string{"https://127.0.0.1/meta", "https://127.0.0.1:8080/meta", "https://[::1]/meta", "https://0x7f.1/meta", "https://2130706433/meta"}},
		"6to4 relay":       {private, []string{"https://192.88.99.1/meta"}},
		"multicast":        {private, []string{"https://224.0.0.1/meta", "https://239.255.255.250/meta"}},
		"reserved":         {private, []string{"https://240.0.0.1/meta", "https://255.255.255.255/meta"}},
		"mapped":           {private, []string{"https://[::ffff:169.254.169.254]/meta", "https://[::ffff:10.0.0.1]/meta", "https://[::ffff:127.0.0.1]/meta"}},
		"cloud metadata":   {private, []string{"https://metadata.google.internal/meta"}},
		"below localhost":  {private, []string{"https://app.localhost/meta", "https://localhost/meta"}},
		"unspecified":      {private, []string{"https://[::]/meta", "https://0.0.0.0/meta"}},
		"trailing dot":     {private, []string{"https://metadata.google.internal./meta"}},
		"other metadata":   {private, []string{"https://metadata.goog/meta", "https://metadata/meta", "https://instance-data/meta", "https://instance-data.ec2.internal/meta"}},
		"tunnels":          {private, []string{"https://[2002:7f00:1::]/meta", "https://[64:ff9b::7f00:1]/meta", "https://[2001:0:0:0:0:0:7f00:1]/meta"}},
		"IPv4-compatible":  {private, []string{"https://[::127.0.0.1]/meta", "https://[::169.254.169.254]/meta", "https://[::10.0.0.1]/meta"}},
		"full-width digit": {private, []string{"https://１27.0.0.1/meta"}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, id := range tc.ids {
				got := ""
				if err := cimd.CheckClientID(id); err != nil {
					got = err.Error()
				}
				if got != tc.want {
					t.Errorf("%s: %q, want %q", id, got, tc.want)
				}
			}
		})
	}
}

const documentURL = "https://example.com/client-metadata.json"

func validDocument(id string) object {
	u, err := url.Parse(id)
	if err != nil {
		panic(err)
	}
	return object{"client_id": id, "client_name": "Example Client", "redirect_uris": []string{"https://" + u.Host + "/callback"}}
}

// parse reads a valid document with changes; nil removes a member.
func parse(tb testing.TB, c cimd.Config, id string, change object) (*oauthprovider.ClientDocument, []string, error) {
	tb.Helper()
	doc := validDocument(id)
	maps.Copy(doc, change)
	maps.DeleteFunc(doc, func(_ string, v any) bool { return v == nil })
	b, err := json.Marshal(doc)
	if err != nil {
		tb.Fatal(err)
	}
	return c.ParseDocument(id, b)
}

func publicKey(change object) object {
	k := object{"kty": "EC", "crv": "P-256", "x": "f83OJ3D2xF4BM-Y5uP1oahSjXdY9tAe3hoTb3QuA7qM", "y": "x_FEzRu9wNL7LMBTlSTd4vP7qB27FjGCFZB-RcIEpV0"}
	maps.Copy(k, change)
	return k
}

func keySet(keys ...any) object { return object{"keys": append([]any{}, keys...)} }

func TestParseDocument(t *testing.T) {
	t.Parallel()
	const redirects = "redirect_uris must be a non-empty array of absolute HTTP(S) or private-use URIs"
	redirect := func(uris ...string) object { return object{"redirect_uris": uris} }
	privateKey := func(keys any) object {
		return object{"token_endpoint_auth_method": "private_key_jwt", "jwks": keys}
	}
	strict := cimd.Config{Profile: cimd.ProfileMCP}
	// An error that starts with "~" only has to contain the rest.
	for name, tc := range map[string]struct {
		config cimd.Config
		change object
		want   string
	}{
		"valid":         {},
		"valid for MCP": {config: strict},
		"other id":      {change: object{"client_id": "https://evil.com/client-metadata.json"}, want: `client_id "https://evil.com/client-metadata.json" does not match the metadata document URL`},
		"space before":  {change: object{"client_id": " " + documentURL}, want: `client_id " ` + documentURL + `" does not match the metadata document URL`},
		"space after":   {change: object{"client_id": documentURL + " "}, want: `client_id "` + documentURL + ` " does not match the metadata document URL`},
		"default port":  {change: object{"client_id": "https://example.com:443/client-metadata.json"}, want: "~does not match"},

		"no name":              {change: object{"client_name": nil}},
		"no name for MCP":      {strict, object{"client_name": nil}, "client_name must be a non-empty string"},
		"empty name for MCP":   {strict, object{"client_name": ""}, "~client_name"},
		"blank name for MCP":   {strict, object{"client_name": "   "}, "~client_name"},
		"no redirects":         {change: object{"redirect_uris": nil, "grant_types": []string{"client_credentials"}}},
		"no redirects for MCP": {strict, object{"redirect_uris": nil}, redirects},
		"empty redirects":      {change: redirect(), want: "~redirect_uris: "},

		"application type": {change: object{"application_type": "desktop"}, want: "~application_type: "},
		"contacts":         {change: object{"contacts": "security@example.com"}, want: "~contacts: "},
		"scope":            {change: object{"scope": []string{"openid"}}, want: "~scope: "},
		"DPoP":             {change: object{"dpop_bound_access_tokens": "true"}, want: "~dpop_bound_access_tokens: "},
		"response type":    {change: object{"response_types": []string{"token"}}, want: "~response_types"},
		"code":             {change: object{"response_types": []string{"code"}}},
		"code grant":       {change: object{"grant_types": []string{"authorization_code"}}},
		"two grants":       {change: object{"grant_types": []string{"authorization_code", "refresh_token"}}},
		"machine grant":    {change: object{"grant_types": []string{"client_credentials"}, "token_endpoint_auth_method": "private_key_jwt", "jwks": keySet(publicKey(nil))}},

		"client_secret":                       {change: object{"client_secret": "test-secret"}, want: `metadata document MUST NOT contain "client_secret"`},
		"client_secret_expires_at":            {change: object{"client_secret_expires_at": 0}, want: `metadata document MUST NOT contain "client_secret_expires_at"`},
		"backchannel_logout_uri":              {change: object{"backchannel_logout_uri": "https://client.example.com/backchannel"}, want: `metadata document MUST NOT contain "backchannel_logout_uri"`},
		"backchannel_logout_session_required": {change: object{"backchannel_logout_session_required": true}, want: `metadata document MUST NOT contain "backchannel_logout_session_required"`},

		"auth none":           {change: object{"token_endpoint_auth_method": "none"}},
		"client_secret_post":  {change: object{"token_endpoint_auth_method": "client_secret_post"}, want: `symmetric auth method "client_secret_post" is prohibited for Client ID Metadata Document clients`},
		"client_secret_basic": {change: object{"token_endpoint_auth_method": "client_secret_basic"}, want: `symmetric auth method "client_secret_basic" is prohibited for Client ID Metadata Document clients`},
		"client_secret_jwt":   {change: object{"token_endpoint_auth_method": "client_secret_jwt"}, want: `symmetric auth method "client_secret_jwt" is prohibited for Client ID Metadata Document clients`},
		"unknown auth":        {change: object{"token_endpoint_auth_method": "custom_method"}, want: `token_endpoint_auth_method must be "none" or "private_key_jwt" for Client ID Metadata Document clients`},

		"key":                  {change: privateKey(keySet(publicKey(nil)))},
		"no key":               {change: object{"token_endpoint_auth_method": "private_key_jwt"}, want: "private_key_jwt requires either jwks or jwks_uri in the metadata document"},
		"list of keys":         {change: privateKey([]any{object{"kty": "RSA", "n": "modulus", "e": "AQAB"}}), want: "~jwks: "},
		"no keys":              {change: privateKey(keySet()), want: "~jwks"},
		"symmetric key":        {change: privateKey(keySet(object{"kty": "oct", "k": "secret"})), want: "jwks must contain only structurally valid public keys"},
		"private EC key":       {change: privateKey(keySet(publicKey(object{"d": "private"}))), want: "~jwks"},
		"private OKP key":      {change: privateKey(keySet(object{"kty": "OKP", "crv": "Ed25519", "x": "x", "d": "private"})), want: "~jwks"},
		"incomplete key":       {change: privateKey(keySet(object{"kty": "EC"})), want: "~jwks"},
		"HMAC algorithm":       {change: privateKey(keySet(object{"kty": "RSA", "n": "n", "e": "AQAB", "alg": "HS256"})), want: "~jwks"},
		"algorithm of RSA":     {change: privateKey(keySet(publicKey(object{"alg": "RS256"}))), want: "~jwks"},
		"algorithm of P-384":   {change: privateKey(keySet(publicKey(object{"alg": "ES384"}))), want: "~jwks"},
		"unknown curve":        {change: privateKey(keySet(object{"kty": "OKP", "crv": "Ed448", "x": "x", "alg": "EdDSA"})), want: "~jwks"},
		"key URL":              {change: object{"token_endpoint_auth_method": "private_key_jwt", "jwks_uri": "https://example.com/.well-known/jwks.json"}},
		"key URL credentials":  {change: object{"jwks_uri": "https://user:password@example.com/.well-known/jwks.json"}, want: "jwks_uri must not contain credentials"},
		"key URL fragment":     {change: object{"jwks_uri": "https://example.com/.well-known/jwks.json#keys"}, want: "jwks_uri must not contain a fragment"},
		"key URL that is none": {change: object{"jwks_uri": "keys"}, want: "jwks_uri must be a valid URL"},

		"redirect elsewhere":       {change: redirect("https://other-domain.com/callback")},
		"redirect to localhost":    {change: redirect("http://localhost:3000/callback", "http://127.0.0.1:3000/callback")},
		"redirect to an app":       {change: redirect("com.example.app:/callback")},
		"redirect to an app host":  {change: redirect("com.example.app://host/callback")},
		"redirect to Cursor":       {change: redirect("cursor://anysphere.cursor-mcp/oauth/callback")},
		"redirect to ftp":          {change: redirect("ftp://example.com/callback"), want: redirects},
		"redirect without slash":   {change: redirect("com.example.app:callback"), want: redirects},
		"redirect with 3 slashes":  {change: redirect("com.example.app:///callback"), want: redirects},
		"redirect with two dots":   {change: redirect("com..example:/callback"), want: redirects},
		"redirect with a hyphen":   {change: redirect("com.-example:/callback"), want: redirects},
		"redirect with a hyphen 2": {change: redirect("com.example-:/callback"), want: redirects},
		"one wrong redirect":       {change: redirect("https://example.com/callback", "ftp://example.com/"), want: redirects},

		"public pages":              {change: object{"client_uri": "https://example.com/about", "logo_uri": "https://cdn.example.com/logo.png"}},
		"home page elsewhere":       {change: object{"client_uri": "https://other-domain.com/about"}},
		"home page at localhost":    {change: object{"client_uri": "http://localhost:3000/about"}, want: "client_uri must not point to a private or reserved address"},
		"home page at the cloud":    {change: object{"client_uri": "http://169.254.169.254/latest/meta-data/"}, want: "client_uri must not point to a private or reserved address"},
		"home page on ftp":          {change: object{"client_uri": "ftp://example.com/about"}, want: "client_uri must use HTTP(S)"},
		"logo in the network":       {change: object{"logo_uri": "http://10.0.0.1/internal-logo.png"}, want: "logo_uri must not point to a private or reserved address"},
		"logo at an IPv6 address":   {change: object{"logo_uri": "https://[::169.254.169.254]/logo.png"}, want: "logo_uri must not point to a private or reserved address"},
		"logo at no URL":            {change: object{"logo_uri": "not a url"}, want: "logo_uri is not a valid URL"},
		"terms with a script":       {change: object{"tos_uri": "javascript:alert(1)"}, want: "~tos_uri"},
		"terms at loopback":         {change: object{"tos_uri": "https://127.0.0.1/resource"}, want: "~tos_uri"},
		"policy with a script":      {change: object{"policy_uri": "javascript:alert(1)"}, want: "~policy_uri"},
		"policy at loopback":        {change: object{"policy_uri": "https://127.0.0.1/resource"}, want: "~policy_uri"},
		"credentials in client_uri": {change: object{"client_uri": "https://user:password@example.com/resource"}, want: "client_uri must not contain credentials"},
		"credentials in logo_uri":   {change: object{"logo_uri": "https://user:password@example.com/resource"}, want: "logo_uri must not contain credentials"},
		"credentials in tos_uri":    {change: object{"tos_uri": "https://user:password@example.com/resource"}, want: "tos_uri must not contain credentials"},
		"credentials in policy_uri": {change: object{"policy_uri": "https://user:password@example.com/resource"}, want: "policy_uri must not contain credentials"},

		"logout elsewhere":          {change: object{"post_logout_redirect_uris": []string{"https://other-domain.com/logout"}}, want: `post_logout_redirect_uris value "https://other-domain.com/logout" must have the same origin as client_id (https://example.com)`},
		"logout to localhost":       {change: object{"post_logout_redirect_uris": []string{"http://localhost:3000/logout"}}},
		"logout to an app":          {change: object{"post_logout_redirect_uris": []string{"com.example.app:/logout"}}},
		"logout to app localhost":   {change: object{"post_logout_redirect_uris": []string{"cursor://localhost/logout"}}, want: "~must have the same origin"},
		"logout to an app host":     {change: object{"post_logout_redirect_uris": []string{"cursor://anysphere.cursor-mcp/oauth/callback"}}, want: "~must have the same origin"},
		"bound logo":                {cimd.Config{OriginBound: []string{"logo_uri"}}, object{"logo_uri": "https://evil.com/logo.png"}, `logo_uri value "https://evil.com/logo.png" must have the same origin as client_id (https://example.com)`},
		"bound redirects only":      {config: cimd.Config{OriginBound: []string{"redirect_uris"}}, change: object{"client_uri": "https://other.com/about", "post_logout_redirect_uris": []string{"https://other.com/logout"}}},
		"bound redirect elsewhere":  {cimd.Config{OriginBound: []string{"redirect_uris"}}, redirect("https://other.com/callback"), "~must have the same origin"},
		"bound redirect to an app":  {config: cimd.Config{OriginBound: []string{"redirect_uris"}}, change: redirect("cursor://anysphere.cursor-mcp/callback", "http://127.0.0.1/callback")},
		"nothing bound":             {config: cimd.Config{OriginBound: []string{}}, change: object{"post_logout_redirect_uris": []string{"https://other.com/logout"}}},
		"bound member with no URL":  {cimd.Config{OriginBound: []string{"client_name"}}, nil, `client_name contains an invalid URL: "Example Client"`},
		"bound member with objects": {cimd.Config{OriginBound: []string{"jwks"}}, object{"jwks": keySet(publicKey(nil))}, "jwks must be a string or an array of strings"},
		"bound custom scheme":       {cimd.Config{OriginBound: []string{"software_id"}}, object{"software_id": "urn:x"}, "all values for software_id must use HTTP(S) or a private-use scheme"},
		"bound further member":      {cimd.Config{OriginBound: []string{"help_uri"}}, object{"help_uri": "https://other.com"}, "~must have the same origin"},
		"further member":            {change: object{"help_uri": "https://other.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			doc, _, err := parse(t, tc.config, documentURL, tc.change)
			got := ""
			if err != nil {
				got = err.Error()
			}
			part, partly := strings.CutPrefix(tc.want, "~")
			if partly && !strings.Contains(got, part) || !partly && got != tc.want {
				t.Fatalf("error %q, want %q", got, tc.want)
			}
			if (doc == nil) != (err != nil) {
				t.Errorf("document %+v with error %v", doc, err)
			}
		})
	}
}

func TestParseDocumentServerFields(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"disabled", "skip_consent", "enable_end_session", "require_pkce", "reference_id", "user_id", "client_id_issued_at", "resources",
		"skipConsent", "enableEndSession", "requirePKCE", "clientSecret", "referenceId", "userId", "clientId", "applicationType",
		"tokenEndpointAuthMethod", "redirectUris", "postLogoutRedirectUris", "grantTypes", "responseTypes", "scopes", "expiresAt",
		"createdAt", "updatedAt", "softwareId", "softwareVersion", "softwareStatement", "backchannelLogoutUri",
		"backchannelLogoutSessionRequired", "jwksUri", "dpopBoundAccessTokens", "subjectType",
	} {
		want := `metadata document MUST NOT contain "` + name + `"`
		if _, _, err := parse(t, cimd.Config{}, documentURL, object{name: true}); err == nil || err.Error() != want {
			t.Errorf("error %v, want %s", err, want)
		}
	}
	// The first one in the document is named.
	_, _, err := (&cimd.Config{}).ParseDocument(documentURL, []byte(`{"require_pkce":1,"disabled":1}`))
	if err == nil || !strings.Contains(err.Error(), "require_pkce") {
		t.Errorf("error %v", err)
	}
}

func TestParseDocumentResult(t *testing.T) {
	t.Parallel()
	doc, warnings, err := parse(t, cimd.Config{}, documentURL, object{
		"client_name": "  Display Name  ", "name": "Internal alias", "uri": "https://ignored.example.com", "icon": "x", "tos": "x", "policy": "x",
		"metadata": object{"privileged": true}, "clientCredentialsScopes": []string{"admin"}, "client_credentials_scopes": []string{"admin"},
		"public": true, "type": "web", "https://example.com/oauth/custom": object{"display_mode": "compact"},
	})
	if err != nil || len(warnings) != 0 {
		t.Fatalf("error %v, warnings %q", err, warnings)
	}
	if *doc.Name != "  Display Name  " || *doc.AuthMethod != "none" || doc.URI != nil || doc.Extra["uri"] != "https://ignored.example.com" {
		t.Errorf("document %+v", doc)
	}
	for id, want := range map[string][]string{
		"https://example.com/client-metadata.json?v=1": {"client_id URL SHOULD NOT contain a query string (§3)"},
		"https://example.com/":                         {"client_id URL path / is NOT RECOMMENDED (§3)"},
	} {
		if _, warnings, err := parse(t, cimd.Config{}, id, nil); err != nil || !slices.Equal(warnings, want) {
			t.Errorf("%s: error %v, warnings %q", id, err, warnings)
		}
	}
	const none = "metadata document is not a JSON object"
	for text, want := range map[string]string{
		"null": none, `"string"`: none, "42": none, "true": none, "[]": "metadata document: Invalid input: expected object, received array",
		"": "Metadata document is not valid JSON", "{": "Metadata document is not valid JSON", "{} x": "Metadata document is not valid JSON",
		"\ufeff{\"client_id\":\"" + documentURL + `","redirect_uris":["https://example.com/callback"]}`: "",
	} {
		_, _, err := (&cimd.Config{}).ParseDocument(documentURL, []byte(text))
		got := ""
		if err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%s: error %q, want %q", text, got, want)
		}
	}
}
