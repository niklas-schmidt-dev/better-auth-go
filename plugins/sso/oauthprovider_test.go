package sso_test

import (
	"net/url"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
)

// TestResumeAuthorization covers a user who comes from an application that uses
// this server as its identity provider, and signs in with single sign-on on the
// way.
func TestResumeAuthorization(t *testing.T) {
	t.Parallel()
	provider := oauthprovider.New(oauthprovider.Config{LoginPage: "/login", ConsentPage: "/consent"})
	s := start(t, sso.Config{}, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, jwt.New(jwt.Config{}), provider) })
	owner := s.register(t, oidc(nil, nil))
	owner.Post(t, "/sso/register", s.samlInput(nil, nil)).Want(t, 200)
	const app = "http://localhost:5000/callback"
	for _, protocol := range []string{"corp", "saml"} {
		for _, skip := range []bool{true, false} {
			in := oauthprovider.AdminCreateClientInput{ClientMetadata: oauthprovider.ClientMetadata{
				RedirectURIs: []string{app}, ApplicationType: new(oauthprovider.ApplicationNative),
			}, SkipConsent: new(skip)}
			client, err := provider.API.AdminCreateClient.Call(t.Context(), in, betterauth.WithHeader(owner.Header()))
			if err != nil {
				t.Fatal(err)
			}
			browser := s.Client()
			query := url.Values{
				"client_id": {client.ClientID}, "response_type": {"code"}, "redirect_uri": {app}, "scope": {"openid"}, "state": {"client-state"},
				"code_challenge": {oauth.CodeChallenge(strings.Repeat("v", 43))}, "code_challenge_method": {"S256"},
			}
			page, err := url.Parse(browser.Open(t, "/oauth2/authorize?"+query.Encode()).Want(t, 302).Location())
			if err != nil || page.Path != "/login" {
				t.Fatalf("sent to %v, error %v", page, err)
			}
			target := ""
			if signInInput := (object{"providerId": protocol, "oauth_query": page.RawQuery}); protocol == "corp" {
				target = browser.Follow(t, signIn(t, browser, signInInput)).Location()
			} else {
				f := s.begin(t, signInInput)
				a := f.answer()
				a.NameID = "grace@example.com" // the address of the other user is taken
				_, r := f.post(t, a)
				target = r.Location()
			}
			got, err := url.Parse(target)
			if err != nil {
				t.Fatal(err)
			}
			q := got.Query()
			if skip && (!strings.HasPrefix(target, app+"?") || q.Get("code") == "" || q.Get("state") != "client-state") {
				t.Errorf("%s: sent to %s", protocol, target)
			}
			if !skip && (got.Path != "/consent" || q.Get("client_id") != client.ClientID || q.Get("sig") == "") {
				t.Errorf("%s: sent to %s", protocol, target)
			}
		}
	}
}
