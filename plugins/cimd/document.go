package cimd

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// IsClientID reports whether a client id has the form of a URL that may lead to
// a metadata document. [CheckClientID] finds out whether it is a valid one.
func IsClientID(id string) bool {
	u, err := netx.ParseURL(id)
	return err == nil && u.Scheme == "https"
}

var (
	dotSegment = regexp.MustCompile(`(?i)/(?:\.|%2e)(?:\.|%2e)?(?:/|$|#|\?)`)
	authority  = regexp.MustCompile(`(?i)^https://[^/?#]+`)
)

// CheckClientID applies the rules for the URL of a metadata document. It must be
// written in the usual form, because clients are told apart by the text of the
// URL, and must not lead to a host that only this server can reach.
func CheckClientID(id string) error {
	if dotSegment.MatchString(id) {
		return errors.New("client_id URL MUST NOT contain dot segments")
	}
	if strings.Contains(id, "#") {
		return errors.New("client_id URL MUST NOT contain a fragment")
	}
	u, err := netx.ParseURL(id)
	if err != nil {
		return errors.New("client_id is not a valid URL")
	}
	host := authority.FindString(id)
	switch {
	case u.Scheme != "https":
		return errors.New("client_id URL must use HTTPS")
	case host == "" || strings.Contains(id, `\`):
		return errors.New("client_id URL MUST use an explicit HTTPS authority form")
	case !strings.HasPrefix(id[len(host):], "/"):
		return errors.New("client_id URL MUST contain an explicit path component")
	case u.Username != "" || u.Password != "":
		return errors.New("client_id URL MUST NOT contain credentials")
	case !netx.IsPublicHost(u.Hostname):
		return errors.New("client_id URL must not target a private or reserved address")
	}
	return nil
}

var documentPlan = bind.MustFor[oauthprovider.ClientDocument]()

var (
	defaultOriginBound = []string{"post_logout_redirect_uris"}
	informative        = []string{"client_uri", "logo_uri", "tos_uri", "policy_uri"}
	sharedSecret       = []string{string(oauth.AuthPost), string(oauth.AuthBasic), "client_secret_jwt"}
)

var byteOrderMark = []byte("\ufeff")

var errNotJSON = errors.New("Metadata document is not valid JSON")

// ParseDocument reads the metadata document that was found at the URL clientID
// and checks it with the Profile and OriginBound of c. Members that are not known
// are dropped. The error is meant for the publisher of the document, as are the
// warnings about a valid one.
func (c *Config) ParseDocument(clientID string, data []byte) (doc *oauthprovider.ClientDocument, warnings []string, err error) {
	data = bytes.TrimPrefix(data, byteOrderMark)
	ordered, err := jsonx.Parse(data)
	if err != nil {
		return nil, nil, errNotJSON
	}
	raw, err := jsonx.Decode(data)
	if err != nil {
		return nil, nil, errNotJSON
	}
	switch v := ordered.(type) {
	case *jsonx.Object:
		// A document must not try to set what only the server decides, even though
		// other unknown members are ignored.
		for name := range v.All() {
			if oauthprovider.IsServerField(name) {
				return nil, nil, forbidden(name)
			}
		}
	case []any:
	default:
		return nil, nil, errors.New("metadata document is not a JSON object")
	}
	if doc, err = documentPlan.DecodeValue(raw); err != nil {
		if invalid, ok := errors.AsType[*bind.Error](err); ok && len(invalid.Issues) > 0 {
			path := invalid.Issues[0].Path.String()
			if path == "" {
				path = "metadata document"
			}
			return nil, nil, fmt.Errorf("%s: %s", path, invalid.Issues[0].Message)
		}
		return nil, nil, err
	}
	members, _ := raw.(map[string]any)
	if err := c.checkDocument(clientID, doc, members); err != nil {
		return nil, nil, err
	}
	doc.Extra = nil
	if doc.AuthMethod == nil {
		none := "none"
		doc.AuthMethod = &none
	}
	if u, err := netx.ParseURL(clientID); err == nil {
		if u.Path == "/" {
			warnings = append(warnings, "client_id URL path / is NOT RECOMMENDED (§3)")
		}
		if u.Search() != "" {
			warnings = append(warnings, "client_id URL SHOULD NOT contain a query string (§3)")
		}
	}
	return doc, warnings, nil
}

func forbidden(member string) error {
	return fmt.Errorf("metadata document MUST NOT contain %q", member)
}

func (c *Config) checkDocument(clientID string, doc *oauthprovider.ClientDocument, members map[string]any) error {
	mcp := c.Profile == ProfileMCP
	switch {
	case doc.ClientID != clientID:
		return fmt.Errorf(`client_id "%s" does not match the metadata document URL`, doc.ClientID)
	case mcp && (doc.Name == nil || js.TrimSpace(*doc.Name) == ""):
		return errors.New("client_name must be a non-empty string")
	case doc.BackchannelLogoutURI != nil:
		return forbidden("backchannel_logout_uri")
	case doc.BackchannelLogoutSessionRequired != nil:
		return forbidden("backchannel_logout_session_required")
	}
	if err := checkAuthentication(doc, members); err != nil {
		return err
	}
	if mcp && doc.RedirectURIs == nil || slices.ContainsFunc(doc.RedirectURIs, isNotRedirect) {
		return errors.New("redirect_uris must be a non-empty array of absolute HTTP(S) or private-use URIs")
	}
	for i, uri := range []*string{doc.URI, doc.LogoURI, doc.TermsURI, doc.PolicyURI} {
		if uri == nil {
			continue
		}
		if err := checkInformative(informative[i], *uri); err != nil {
			return err
		}
	}
	return c.checkOrigins(clientID, doc, members)
}

func isNotRedirect(uri string) bool {
	u, err := netx.ParseURL(uri)
	return err != nil || u.Scheme != "http" && u.Scheme != "https" && !netx.IsNativeAppURI(u)
}

// checkAuthentication allows only methods without a shared secret, since the
// document is public.
func checkAuthentication(doc *oauthprovider.ClientDocument, members map[string]any) error {
	if doc.AuthMethod != nil {
		switch method := *doc.AuthMethod; {
		case slices.Contains(sharedSecret, method):
			return fmt.Errorf("symmetric auth method %q is prohibited for Client ID Metadata Document clients", method)
		case method != string(oauth.AuthNone) && method != string(oauth.AuthPrivateKeyJWT):
			return errors.New(`token_endpoint_auth_method must be "none" or "private_key_jwt" for Client ID Metadata Document clients`)
		case method == string(oauth.AuthPrivateKeyJWT) && doc.Keys == nil && (doc.KeysURI == nil || *doc.KeysURI == ""):
			return errors.New("private_key_jwt requires either jwks or jwks_uri in the metadata document")
		}
	}
	if doc.Keys != nil && oauthprovider.CheckClientKeys(members["jwks"]) != nil {
		return errors.New("jwks must contain only structurally valid public keys")
	}
	if doc.KeysURI == nil || *doc.KeysURI == "" {
		return nil
	}
	switch u, err := netx.ParseURL(*doc.KeysURI); {
	case err != nil:
		return errors.New("jwks_uri must be a valid URL")
	case u.Username != "" || u.Password != "":
		return errors.New("jwks_uri must not contain credentials")
	case strings.Contains(*doc.KeysURI, "#"):
		return errors.New("jwks_uri must not contain a fragment")
	}
	return nil
}

// checkInformative checks a URL that is shown to users. A browser or a proxy for
// images may load it.
func checkInformative(name, uri string) error {
	u, err := netx.ParseURL(uri)
	switch {
	case err != nil:
		return errors.New(name + " is not a valid URL")
	case u.Scheme != "https" && u.Scheme != "http":
		return errors.New(name + " must use HTTP(S)")
	case u.Username != "" || u.Password != "":
		return errors.New(name + " must not contain credentials")
	case !netx.IsPublicHost(u.Hostname):
		return errors.New(name + " must not point to a private or reserved address")
	}
	return nil
}

func (c *Config) checkOrigins(clientID string, doc *oauthprovider.ClientDocument, members map[string]any) error {
	id, err := netx.ParseURL(clientID)
	if err != nil {
		return errors.New("client_id is not a valid URL")
	}
	bound := c.OriginBound
	if bound == nil {
		bound = defaultOriginBound
	}
	for _, name := range bound {
		v, given := members[name]
		if _, unknown := doc.Extra[name]; unknown || !given {
			continue
		}
		var uris []any
		switch v := v.(type) {
		case string:
			uris = []any{v}
		case []any:
			uris = v
		default:
			uris = []any{nil}
		}
		for _, v := range uris {
			uri, ok := v.(string)
			if !ok {
				return errors.New(name + " must be a string or an array of strings")
			}
			if err := checkOrigin(name, uri, id.Origin()); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkOrigin(name, uri, origin string) error {
	u, err := netx.ParseURL(uri)
	if err != nil {
		return fmt.Errorf(`%s contains an invalid URL: "%s"`, name, uri)
	}
	web := u.Scheme == "https" || u.Scheme == "http"
	redirect := name == "redirect_uris" || name == "post_logout_redirect_uris"
	native := redirect && netx.IsNativeAppURI(u)
	switch {
	case !web && !native:
		return fmt.Errorf("all values for %s must use HTTP(S) or a private-use scheme", name)
	case native && (name == "redirect_uris" || netx.IsReverseDomainURI(u)):
		return nil // an app has no origin
	case web && redirect && netx.IsLoopbackHost(u.Hostname):
		return nil // an app that listens on the device (RFC 8252)
	case u.Origin() != origin:
		return fmt.Errorf(`%s value "%s" must have the same origin as client_id (%s)`, name, uri, origin)
	}
	return nil
}
