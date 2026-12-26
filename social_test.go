package betterauth_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

func TestSignInSocialRequest(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)

	t.Run("answer", func(t *testing.T) {
		t.Parallel()
		r := srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "callbackURL": "/callback", "newUserCallbackURL": "/welcome"}).Want(t, http.StatusOK)
		got := r.Decode[oauthStart](t)
		if !got.Redirect || !strings.HasPrefix(got.URL, "https://accounts.google.com/") || r.Header.Get("Location") != got.URL {
			t.Errorf("reply %s, location %s", r.Body, r.Header.Get("Location"))
		}
		q := got.query(t)
		if q.Get("redirect_uri") != "http://localhost:3000/api/auth/callback/google" || q.Get("code_challenge_method") != "S256" || len(q.Get("state")) != 32 || q.Has("nonce") {
			t.Errorf("parameters %v", q)
		}
	})
	t.Run("disabled redirect", func(t *testing.T) {
		t.Parallel()
		r := srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "disableRedirect": true}).Want(t, http.StatusOK)
		if got := r.Decode[oauthStart](t); got.Redirect || got.URL == "" || r.Header.Get("Location") != "" {
			t.Errorf("reply %s, location %s", r.Body, r.Header.Get("Location"))
		}
	})
	t.Run("options", func(t *testing.T) {
		t.Parallel()
		q := oauthBegin(t, srv.Client(), "/sign-in/social", "google", map[string]any{
			"scopes": []string{"calendar"}, "loginHint": "ada@example.com", "additionalParams": map[string]any{"access_type": "offline", "hd": "example.com"},
		}).query(t)
		if q.Get("scope") != "email profile openid calendar" || q.Get("login_hint") != "ada@example.com" || q.Get("access_type") != "offline" || q.Get("hd") != "example.com" {
			t.Errorf("parameters %v", q)
		}
	})
	t.Run("granted scopes", func(t *testing.T) {
		t.Parallel()
		without := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) { c.ExcludeGrantedScopes = true }))
		for _, tt := range []struct {
			srv       *betterauthtest.Instance
			extra     map[string]any
			parameter string
		}{
			{srv, nil, "true"}, {srv, map[string]any{"include_granted_scopes": "false"}, "false"},
			{without, nil, ""}, {without, map[string]any{"include_granted_scopes": "true"}, "true"},
		} {
			more := map[string]any{}
			if tt.extra != nil {
				more["additionalParams"] = tt.extra
			}
			if got := oauthBegin(t, tt.srv.Client(), "/sign-in/social", "google", more).query(t).Get("include_granted_scopes"); got != tt.parameter {
				t.Errorf("%v: include_granted_scopes=%q, want %q", tt.extra, got, tt.parameter)
			}
		}
	})
	t.Run("reserved parameters", func(t *testing.T) {
		t.Parallel()
		for _, path := range []string{"/sign-in/social", "/link-social"} {
			r := srv.SignIn(t).Post(t, path, map[string]any{"provider": "google", "additionalParams": map[string]any{"redirect_uri": "https://attacker.example/callback"}})
			want := "[body.additionalParams] additionalParams cannot include reserved OAuth parameters: " +
				"state, client_id, redirect_uri, response_type, code_challenge, code_challenge_method, nonce, scope"
			if r.WantError(t, http.StatusBadRequest, betterauth.ErrValidationError); r.Message() != want {
				t.Errorf("%s: message %q", path, r.Message())
			}
		}
	})
	t.Run("bad input", func(t *testing.T) {
		t.Parallel()
		browser := srv.Client()
		browser.Post(t, "/sign-in/social", map[string]any{"provider": "unknown"}).WantError(t, http.StatusNotFound, betterauth.ErrProviderNotFound)
		if r := browser.Post(t, "/sign-in/social", map[string]any{}).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError); r.Message() != "[body.provider] Invalid input" {
			t.Errorf("message %q", r.Message())
		}
		for field, want := range map[string]*betterauth.Error{
			"callbackURL": betterauth.ErrInvalidCallbackURL, "errorCallbackURL": betterauth.ErrInvalidErrorCallbackURL, "newUserCallbackURL": betterauth.ErrInvalidNewUserCallbackURL,
		} {
			browser.Post(t, "/sign-in/social", map[string]any{"provider": "google", field: "https://evil.com/callback"}).WantError(t, http.StatusForbidden, want)
		}
	})
	t.Run("from Go", func(t *testing.T) {
		t.Parallel()
		var header http.Header
		res, err := srv.API.SignInSocial.Call(t.Context(), betterauth.SignInSocialInput{Provider: "google", DisableRedirect: true}, betterauth.WithResponseHeader(&header))
		if err != nil || res.URL == "" || res.Redirect || len(header["Set-Cookie"]) != 1 {
			t.Errorf("result %+v, %v, header %v", res, err, header)
		}
	})
	t.Run("redirect URI", func(t *testing.T) {
		t.Parallel()
		custom := betterauthtest.New(t, func(c *betterauth.Config) { c.BasePath = "/custom/path" })
		if got := oauthBegin(t, custom.Client(), "/sign-in/social", "google", nil).query(t).Get("redirect_uri"); got != "http://localhost:3000/custom/path/callback/google" {
			t.Errorf("redirect_uri %s", got)
		}
		fixed := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) { c.RedirectURI = "https://test.com/callback" }))
		if got := oauthBegin(t, fixed.Client(), "/sign-in/social", "google", nil).query(t).Get("redirect_uri"); got != "https://test.com/callback" {
			t.Errorf("redirect_uri %s", got)
		}
	})
	t.Run("several client ids", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) {
			with := func(id string) social.Config {
				return social.Config{ClientID: id, AdditionalClientIDs: []string{"other"}, ClientSecret: "secret", HTTPClient: c.HTTPClient}
			}
			c.Social = []oauth.Provider{
				social.Google(social.GoogleConfig{Config: with("web")}), social.Kakao(with("web")),
				social.Apple(social.AppleConfig{Config: with("web")}), social.Facebook(social.FacebookConfig{Config: with("web")}),
				social.Cognito(social.CognitoConfig{Config: with("web"), Domain: "test.auth.us-east-1.amazoncognito.com", Region: "us-east-1", UserPoolID: "us-east-1_pool"}),
			}
		})
		for _, id := range []string{"google", "kakao", "apple", "facebook", "cognito"} {
			if got := oauthBegin(t, srv.Client(), "/sign-in/social", id, nil).query(t).Get("client_id"); got != "web" {
				t.Errorf("%s: client_id %q", id, got)
			}
		}
		// Without a client id nobody can be sent anywhere.
		srv = betterauthtest.New(t, func(c *betterauth.Config) {
			none := social.Config{ClientSecret: "secret"}
			c.Social = []oauth.Provider{
				social.Google(social.GoogleConfig{Config: none}), social.Apple(social.AppleConfig{Config: none}), social.Facebook(social.FacebookConfig{Config: none}),
				social.Cognito(social.CognitoConfig{Config: none, Domain: "test.auth.us-east-1.amazoncognito.com", Region: "us-east-1", UserPoolID: "us-east-1_pool"}),
			}
		})
		for _, id := range []string{"google", "apple", "facebook", "cognito"} {
			srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": id}).Want(t, http.StatusInternalServerError)
		}
	})
}

func TestSignInSocial(t *testing.T) {
	t.Parallel()

	t.Run("new and returning user", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		first := srv.Client()
		r := oauthWant(t, oauthSignIn(t, srv, first, "google", map[string]any{"newUserCallbackURL": "/welcome"}), "/welcome")
		if !oauthSignedIn(r) {
			t.Error("no session cookie")
		}
		u := oauthUser(t, first)
		if u.Name != "Google User" || u.Email != "google-user@example.com" || !u.EmailVerified || oauthText(u.Image) != "https://lh3.googleusercontent.com/photo.jpg" {
			t.Errorf("user %+v", u)
		}
		accounts := oauthAccounts(t, srv, u.ID, "google")
		if len(accounts) != 1 {
			t.Fatalf("accounts %+v", accounts)
		}
		acc := accounts[0]
		if acc.AccountID != "google-1234567890" || oauthText(acc.Scope) != "email,profile,openid" || acc.AccessToken == nil || acc.RefreshToken == nil || acc.IDToken == nil ||
			acc.RefreshTokenExpiresAt != nil || acc.AccessTokenExpiresAt == nil || time.Until(*acc.AccessTokenExpiresAt) < 59*time.Minute {
			t.Errorf("account %+v", acc)
		}

		srv.Google.SetUser(googleUser("google-1234567890", "google-user@example.com", map[string]any{"name": "Changed"}))
		second := srv.Client()
		r = oauthWant(t, oauthSignIn(t, srv, second, "google", map[string]any{"newUserCallbackURL": "/welcome"}), "/done")
		if !oauthSignedIn(r) {
			t.Error("no session cookie")
		}
		if again := oauthUser(t, second); again.ID != u.ID || again.Name != "Google User" {
			t.Errorf("returning user %+v", again)
		}
		// The new tokens replace the old ones.
		if now := oauthAccounts(t, srv, u.ID, "google"); len(now) != 1 || *now[0].AccessToken == *acc.AccessToken {
			t.Errorf("accounts %+v", now)
		}
	})
	t.Run("default target", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", map[string]any{"callbackURL": nil}), "http://localhost:3000")
	})
	t.Run("tokens are kept", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Account.DisableUpdateOnSignIn = true })
		browser := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		acc := oauthAccounts(t, srv, oauthUser(t, browser).ID, "google")[0]
		if _, err := srv.Accounts.Update(t.Context(), acc.ID, db.Patch{"accessToken": "new-access-token"}); err != nil {
			t.Fatal(err)
		}
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		if now := oauthAccounts(t, srv, acc.UserID, "google")[0]; oauthText(now.AccessToken) != "new-access-token" {
			t.Errorf("access token %s", oauthText(now.AccessToken))
		}
	})
	t.Run("mapped fields", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) {
			c.MapProfile = func(_ context.Context, p *oauth.Profile) error {
				p.Extra["firstName"], p.Extra["isOAuth"], p.Extra["unknown"] = p.Raw["given_name"], true, "x"
				return nil
			}
		}), func(c *betterauth.Config) {
			c.User.Table.Extra = []*db.Column{{Name: "firstName", Kind: db.KindString, Nullable: true}, {Name: "isOAuth", Kind: db.KindBool, Nullable: true}}
		})
		srv.Google.SetUser(googleUser("1", "a@example.com", map[string]any{"given_name": "First"}))
		browser := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		if u := oauthUser(t, browser); u.Extra["firstName"] != "First" || u.Extra["isOAuth"] != true || u.Extra["unknown"] != nil {
			t.Errorf("user %+v", u)
		}
	})
	t.Run("provider fails", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		browser := srv.Client()
		start := oauthBegin(t, browser, "/sign-in/social", "google", nil)
		callback := func(params ...string) string {
			q := url.Values{"state": {start.query(t).Get("state")}}
			for i := 0; i < len(params); i += 2 {
				q.Set(params[i], params[i+1])
			}
			return "/callback/google?" + q.Encode()
		}
		oauthWant(t, browser.Clone().Open(t, callback("error", "access_denied", "error_description", "The user said no")), "/failed?error=access_denied&error_description=The+user+said+no")
		start = oauthBegin(t, browser, "/sign-in/social", "google", nil)
		oauthWant(t, browser.Clone().Open(t, callback()), "/failed?error=no_code")
		start = oauthBegin(t, browser, "/sign-in/social", "google", nil)
		oauthWant(t, browser.Clone().Open(t, callback("code", "wrong")), "/failed?error=invalid_code")
		start = oauthBegin(t, browser, "/sign-in/social", "google", nil)
		oauthWant(t, browser.Clone().Open(t, strings.Replace(callback("code", "x"), "/google", "/unknown", 1)), "/failed?error=oauth_provider_not_found")
	})
	t.Run("no usable profile", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		srv.GitHub.EditUserInfo = func(claims map[string]any) { delete(claims, "id") }
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "github", nil), "/failed?error=unable_to_get_user_info")
	})
	t.Run("no address", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t)
		srv.Google.SetUser(map[string]any{"sub": "phone-only", "name": "Phone Only"})
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/failed?error=email_not_found")
	})
	t.Run("placeholder address", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) {
			c.MapProfile = func(_ context.Context, p *oauth.Profile) (err error) {
				p.Subject = "mapped-profile-id" // Not the mapper's to decide.
				p.Email, err = netx.PlaceholderEmail(p.Raw["sub"].(string), "google")
				return err
			}
		}))
		srv.Google.SetUser(map[string]any{"sub": "920138789012345000", "name": "Phone Only"})
		browser := srv.Client()
		oauthWant(t, oauthSignIn(t, srv, browser, "google", nil), "/done")
		u := oauthUser(t, browser)
		if u.Email != "920138789012345000@google.placeholder.invalid" {
			t.Errorf("email %s", u.Email)
		}
		if acc := oauthAccounts(t, srv, u.ID, "google"); len(acc) != 1 || acc[0].AccountID != "920138789012345000" {
			t.Errorf("accounts %+v", acc)
		}
	})
	t.Run("failing mapper", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) {
			c.MapProfile = func(context.Context, *oauth.Profile) error { return errors.New("boom") }
		}))
		oauthSignIn(t, srv, srv.Client(), "google", nil).Want(t, http.StatusInternalServerError)
	})
}

// TestBuiltInProviders signs in through providers whose requests and profiles
// differ from the standard.
func TestBuiltInProviders(t *testing.T) {
	t.Parallel()
	const tenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
	for name, tt := range map[string]struct {
		build    func(social.Config) oauth.Provider
		userInfo func(map[string]any) map[string]any // the answer in the provider's format
		idToken  map[string]any
		subject  string
		email    string
	}{
		"vercel":  {func(c social.Config) oauth.Provider { return social.Vercel(social.VercelConfig{Config: c}) }, nil, nil, "sub-1", "user@example.com"},
		"railway": {social.Railway, nil, nil, "sub-1", "user@example.com"},
		"cloudflare": {func(c social.Config) oauth.Provider { return social.Cloudflare(social.CloudflareConfig{Config: c}) }, func(u map[string]any) map[string]any {
			return map[string]any{"success": true, "result": map[string]any{"id": "cf-1", "email": u["email"], "first_name": "Test", "last_name": "User"}}
		}, nil, "cf-1", "user@example.com"},
		"discord": {func(c social.Config) oauth.Provider { return social.Discord(social.DiscordConfig{Config: c}) }, func(u map[string]any) map[string]any {
			return map[string]any{"id": "80351110224678912", "username": "test", "global_name": "Test User", "discriminator": "0", "email": u["email"], "verified": true}
		}, nil, "80351110224678912", "user@example.com"},
		"reddit": {func(c social.Config) oauth.Provider { return social.Reddit(social.RedditConfig{Config: c}) }, func(map[string]any) map[string]any {
			return map[string]any{"id": "t2abc", "name": "Test User", "oauth_client_id": "test", "has_verified_email": true}
		}, nil, "t2abc", "t2abc@reddit.placeholder.invalid"},
		"microsoft": {func(c social.Config) oauth.Provider { return social.Microsoft(social.MicrosoftConfig{Config: c}) }, nil, map[string]any{
			"oid": "oid-1", "tid": tenant, "iss": "https://login.microsoftonline.com/" + tenant + "/v2.0",
		}, "oid-1", "user@example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			idp := betterauthtest.NewIdentityProvider("https://idp.example")
			idp.ClientID, idp.ClientSecret = "test", "test"
			idp.SetUser(map[string]any{"sub": "sub-1", "name": "Test User", "email": "user@example.com", "email_verified": true})
			idp.EditIDToken = func(claims map[string]any) { maps.Copy(claims, tt.idToken) }
			srv := betterauthtest.New(t, func(c *betterauth.Config) {
				c.Social = []oauth.Provider{tt.build(social.Config{ClientID: "test", ClientSecret: "test", Endpoints: idp.Endpoints, HTTPClient: c.HTTPClient})}
			})
			if tt.userInfo != nil {
				idp.Handle("/userinfo", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer access-") {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_ = json.MarshalWrite(w, tt.userInfo(map[string]any{"email": "user@example.com"}))
				}))
			}
			srv.Network.Add(idp)
			var id string
			for _, want := range []string{"/welcome", "/done"} {
				browser := srv.Client()
				callback, err := idp.Authorize(oauthBegin(t, browser, "/sign-in/social", name, map[string]any{"newUserCallbackURL": "/welcome"}).URL)
				if err != nil {
					t.Fatal(err)
				}
				oauthWant(t, browser.Open(t, callback), want)
				u := oauthUser(t, browser)
				if u.Email != tt.email || u.Name != "Test User" || id != "" && u.ID != id {
					t.Errorf("user %+v", u)
				}
				id = u.ID
			}
			if acc := oauthAccounts(t, srv, id, name); len(acc) != 1 || acc[0].AccountID != tt.subject {
				t.Errorf("accounts %+v", acc)
			}
			if name != "microsoft" {
				return
			}
			token, err := idp.IDToken(nil)
			if err != nil {
				t.Fatal(err)
			}
			body := map[string]any{"provider": name, "idToken": map[string]any{"token": token}}
			if got := srv.Client().Post(t, "/sign-in/social", body).Want(t, http.StatusOK).Decode[signInReply](t); got.User["id"] != id {
				t.Errorf("user %v", got.User)
			}
			idp.EditIDToken = func(claims map[string]any) { maps.Copy(claims, tt.idToken); delete(claims, "oid") }
			if token, err = idp.IDToken(nil); err != nil {
				t.Fatal(err)
			}
			body["idToken"] = map[string]any{"token": token}
			srv.Client().Post(t, "/sign-in/social", body).WantError(t, http.StatusUnauthorized, betterauth.ErrFailedToGetUserInfo)
			// Public clients have no secret.
			public := betterauthtest.New(t, func(c *betterauth.Config) {
				c.Social = []oauth.Provider{social.Microsoft(social.MicrosoftConfig{ClientID: "public"})}
			})
			if q := oauthBegin(t, public.Client(), "/sign-in/social", name, nil).query(t); q.Get("client_id") != "public" || q.Get("code_challenge") == "" {
				t.Errorf("parameters %v", q)
			}
		})
	}
}

func TestSignUpRestrictions(t *testing.T) {
	t.Parallel()
	idToken := func(t *testing.T, srv *betterauthtest.Instance) map[string]any {
		token, err := srv.Google.IDToken(nil)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"token": token}
	}
	for name, tt := range map[string]struct {
		configure            func(*social.GoogleConfig)
		plain, onRequest     bool // whether new users get in, without and with requestSignUp
		errorPageOfTheServer bool
	}{
		"open":               {nil, true, true, false},
		"implicit disabled":  {func(c *social.GoogleConfig) { c.DisableImplicitSignUp = true }, false, true, false},
		"disabled":           {func(c *social.GoogleConfig) { c.DisableSignUp = true }, false, false, false},
		"default error page": {func(c *social.GoogleConfig) { c.DisableSignUp = true }, false, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, request := range []bool{false, true} {
				allowed := tt.plain
				if request {
					allowed = tt.onRequest
				}
				srv := betterauthtest.New(t, oauthGoogle(tt.configure))
				more := map[string]any{"requestSignUp": request, "newUserCallbackURL": "/welcome"}
				want := "/failed?error=signup_disabled"
				if tt.errorPageOfTheServer {
					more["errorCallbackURL"], want = nil, "http://localhost:3000/api/auth/error?error=signup_disabled"
				}
				if allowed {
					want = "/welcome"
				}
				r := oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", more), want)
				if u := oauthStoredUser(t, srv, "google-user@example.com"); (u != nil) != allowed || oauthSignedIn(r) != allowed {
					t.Errorf("requested %t: user %+v, cookies %v", request, u, r.Cookies())
				}

				srv = betterauthtest.New(t, oauthGoogle(tt.configure))
				r = srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "requestSignUp": request, "idToken": idToken(t, srv)})
				if allowed {
					r.Want(t, http.StatusOK)
				} else if r.Want(t, http.StatusUnauthorized); r.Code() != "OAUTH_LINK_ERROR" || r.Message() != "signup disabled" {
					t.Errorf("id token: %s", r.Body)
				}
				if u := oauthStoredUser(t, srv, "google-user@example.com"); (u != nil) != allowed {
					t.Errorf("id token, requested %t: user %+v", request, u)
				}
			}
		})
	}
	t.Run("existing users get in", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) { c.DisableSignUp = true }))
		user := &betterauth.User{Name: "Known", Email: "google-user@example.com", EmailVerified: true}
		if err := srv.Users.CreateWithAccount(t.Context(), user, &betterauth.Account{ProviderID: "google", AccountID: "google-1234567890"}, betterauth.ProvisioningSource{Method: "test"}); err != nil {
			t.Fatal(err)
		}
		oauthWant(t, oauthSignIn(t, srv, srv.Client(), "google", nil), "/done")
		srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "idToken": idToken(t, srv)}).Want(t, http.StatusOK)
	})
}

func TestSignInWithIDToken(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) { c.AdditionalClientIDs = []string{"ios"} }))
	post := func(t *testing.T, claims, more map[string]any) *betterauthtest.Reply {
		t.Helper()
		token, err := srv.Google.IDToken(claims)
		if err != nil {
			t.Fatal(err)
		}
		in := map[string]any{"token": token}
		for name, v := range more {
			in[name] = v
		}
		return srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "idToken": in})
	}
	type result struct {
		Redirect *bool          `json:"redirect"`
		Token    string         `json:"token"`
		User     map[string]any `json:"user"`
	}

	t.Run("signs in", func(t *testing.T) {
		t.Parallel()
		r := post(t, googleUser("mobile", "Mobile@Example.com", nil), map[string]any{"accessToken": "native-access", "refreshToken": "native-refresh", "expiresAt": 4102444800}).Want(t, http.StatusOK)
		got := r.Decode[result](t)
		if got.Redirect == nil || *got.Redirect || got.Token == "" || got.User["email"] != "mobile@example.com" || !oauthSignedIn(r) || strings.Contains(string(r.Body), `"url"`) {
			t.Errorf("reply %s", r.Body)
		}
		acc := oauthAccounts(t, srv, got.User["id"].(string), "google")
		if len(acc) != 1 || oauthText(acc[0].AccessToken) != "native-access" || acc[0].IDToken == nil || acc[0].RefreshToken != nil || acc[0].Scope != nil || acc[0].AccessTokenExpiresAt != nil {
			t.Errorf("accounts %+v", acc)
		}
	})
	t.Run("additional audience", func(t *testing.T) {
		t.Parallel()
		post(t, googleUser("ios", "ios@example.com", map[string]any{"aud": "ios"}), nil).Want(t, http.StatusOK)
		post(t, googleUser("ios", "ios@example.com", map[string]any{"aud": "unknown"}), nil).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken)
	})
	t.Run("nonce", func(t *testing.T) {
		t.Parallel()
		claims := googleUser("nonce", "nonce@example.com", map[string]any{"nonce": "n1"})
		post(t, claims, map[string]any{"nonce": "n1"}).Want(t, http.StatusOK)
		post(t, claims, map[string]any{"nonce": "n2"}).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken)
	})
	t.Run("forged", func(t *testing.T) {
		t.Parallel()
		forged := betterauthtest.ForgedIDToken(googleUser("forged", "forged@example.com", map[string]any{"iss": "https://accounts.google.com", "aud": "test"}))
		srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "idToken": map[string]any{"token": forged}}).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken)
	})
	t.Run("no address", func(t *testing.T) {
		t.Parallel()
		post(t, googleUser("x", "", map[string]any{"email": nil}), nil).WantError(t, http.StatusUnauthorized, betterauth.ErrUserEmailNotFound)
	})
	t.Run("not supported", func(t *testing.T) {
		t.Parallel()
		body := map[string]any{"provider": "github", "idToken": map[string]any{"token": "x"}}
		both := betterauthtest.New(t)
		both.Client().Post(t, "/sign-in/social", body).WantError(t, http.StatusNotFound, betterauth.ErrIDTokenNotSupported)
		both.SignIn(t).Post(t, "/link-social", body).WantError(t, http.StatusNotFound, betterauth.ErrIDTokenNotSupported)
		off := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) { c.DisableIDTokenSignIn = true }))
		body["provider"] = "google"
		off.Client().Post(t, "/sign-in/social", body).WantError(t, http.StatusNotFound, betterauth.ErrIDTokenNotSupported)
	})
	t.Run("hosted domain", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) { c.HostedDomain = "example.com" }))
		for domain, status := range map[any]int{"example.com": http.StatusOK, "other.com": http.StatusUnauthorized, nil: http.StatusUnauthorized} {
			token, err := srv.Google.IDToken(googleUser("hd", "hd@example.com", map[string]any{"hd": domain}))
			if err != nil {
				t.Fatal(err)
			}
			srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}).Want(t, status)
		}
	})
	t.Run("custom check sees the request", func(t *testing.T) {
		t.Parallel()
		srv := betterauthtest.New(t, oauthGoogle(func(c *social.GoogleConfig) {
			c.VerifyIDToken = func(ctx context.Context, _, _ string) error {
				if r, ok := betterauth.RequestFrom(ctx); !ok || r.Header.Get("X-Platform") != "ios" {
					return errors.New("wrong platform")
				}
				return nil
			}
		}))
		token, err := srv.Google.IDToken(googleUser("ctx", betterauthtest.TestUser().Email, nil))
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"provider": "google", "idToken": map[string]any{"token": token}}
		android, ios := betterauthtest.WithHeader("X-Platform", "android"), betterauthtest.WithHeader("X-Platform", "ios")
		browser := srv.SignIn(t)
		browser.Post(t, "/link-social", body, android).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken)
		browser.Post(t, "/link-social", body, ios).Want(t, http.StatusOK)
		srv.Client().Post(t, "/sign-in/social", body, android).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken)
		srv.Client().Post(t, "/sign-in/social", body, ios).Want(t, http.StatusOK)
	})
	t.Run("Kakao", func(t *testing.T) {
		t.Parallel()
		for _, trusted := range []bool{false, true} {
			idp := betterauthtest.NewIdentityProvider("https://kauth.kakao.com")
			srv := betterauthtest.New(t, func(c *betterauth.Config) {
				c.Social = []oauth.Provider{social.Kakao(social.Config{ClientID: "rest", AdditionalClientIDs: []string{"native"}, ClientSecret: "s", HTTPClient: c.HTTPClient})}
				if trusted {
					c.Account.Linking.TrustedProviders = []string{"kakao"}
				}
			})
			idp.Endpoints.KeysURL = "https://kauth.kakao.com/.well-known/jwks.json"
			srv.Network.Add(idp)
			signIn := func(email string) *betterauthtest.Reply {
				token, err := idp.IDToken(map[string]any{"aud": "native", "sub": "4012345678", "nickname": "Kakao User", "name": nil, "email": email, "email_verified": nil})
				if err != nil {
					t.Fatal(err)
				}
				return srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "kakao", "idToken": map[string]any{"token": token}})
			}
			_, local := oauthLocalUser(t, srv, "local@example.com", true)
			if trusted {
				if got := signIn("local@example.com").Want(t, http.StatusOK).Decode[result](t); got.User["id"] != local.ID {
					t.Errorf("user %v", got.User)
				}
				continue
			}
			if r := signIn("local@example.com").Want(t, http.StatusUnauthorized); r.Code() != "OAUTH_LINK_ERROR" || r.Message() != "account not linked" {
				t.Errorf("reply %s", r.Body)
			}
			got := signIn("kakao@example.com").Want(t, http.StatusOK).Decode[result](t)
			if got.User["email"] != "kakao@example.com" || got.User["emailVerified"] != false {
				t.Errorf("user %v", got.User)
			}
			if acc := oauthAccounts(t, srv, got.User["id"].(string), "kakao"); len(acc) != 1 || acc[0].AccountID != "4012345678" {
				t.Errorf("accounts %+v", acc)
			}
		}
	})
}

func TestSignInWithApple(t *testing.T) {
	t.Parallel()
	idp := betterauthtest.NewIdentityProvider("https://appleid.apple.com")
	idp.Endpoints = oauth.Endpoints{
		AuthorizationURL: "https://appleid.apple.com/auth/authorize", TokenURL: "https://appleid.apple.com/auth/token", KeysURL: "https://appleid.apple.com/auth/keys",
	}
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Social = []oauth.Provider{social.Apple(social.AppleConfig{ClientID: "test", ClientSecret: "test", HTTPClient: c.HTTPClient})}
	})
	srv.Network.Add(idp)
	name := map[string]any{"name": map[string]any{"firstName": "Better", "lastName": "Auth"}, "email": "relay@privaterelay.appleid.com"}

	// signIn posts the callback like Apple: from its own site, so that the
	// browser leaves out the cookies.
	signIn := func(t *testing.T, sub string, user map[string]any) *betterauth.User {
		t.Helper()
		browser := srv.Client()
		start := oauthBegin(t, browser, "/sign-in/social", "apple", nil)
		if q := start.query(t); q.Get("response_mode") != "form_post" {
			t.Errorf("parameters %v", q)
		}
		tokens := func(w http.ResponseWriter, r *http.Request) {
			token, err := idp.IDToken(map[string]any{"aud": "test", "sub": sub, "email": sub + "@privaterelay.appleid.com", "email_verified": true, "name": nil})
			if err != nil {
				t.Error(err)
			}
			_ = json.MarshalWrite(w, map[string]any{"access_token": "a", "id_token": token, "expires_in": 3600})
		}
		idp.Handle("/auth/token", http.HandlerFunc(tokens))
		form := url.Values{"state": {start.query(t).Get("state")}, "code": {"c & d"}, "id_token": {"dropped"}}
		if user != nil {
			text, _ := json.Marshal(user)
			form.Set("user", string(text))
		}
		posted := srv.Client().Post(t, "/callback/apple", form, betterauthtest.WithHeader("Origin", "https://appleid.apple.com"), betterauthtest.WithHeader("Sec-Fetch-Site", "cross-site")).Want(t, http.StatusFound)
		if to := posted.Location(); !strings.HasPrefix(to, "http://localhost:3000/api/auth/callback/apple?code=c+%26+d&state=") || strings.Contains(to, "id_token") {
			t.Fatalf("redirect to %s", to)
		}
		oauthWant(t, browser.Open(t, posted.Location()), "/done")
		return oauthUser(t, browser)
	}
	if u := signIn(t, "with-name", name); u.Name != "Better Auth" {
		t.Errorf("name %q", u.Name)
	}
	if u := signIn(t, "without-name", nil); u.Name != "" {
		t.Errorf("name %q", u.Name)
	}
	for i, user := range []map[string]any{name, nil} {
		token, err := idp.IDToken(map[string]any{"aud": "test", "sub": "native" + string(rune('a'+i)), "email": "native" + string(rune('a'+i)) + "@example.com", "name": nil})
		if err != nil {
			t.Fatal(err)
		}
		in := map[string]any{"token": token}
		want := ""
		if user != nil {
			in["user"], want = user, "Better Auth"
		}
		got := srv.Client().Post(t, "/sign-in/social", map[string]any{"provider": "apple", "idToken": in}).Want(t, http.StatusOK).Decode[signInReply](t)
		if got.User["name"] != want {
			t.Errorf("name %v, want %q", got.User["name"], want)
		}
	}
}

func TestCallbackForm(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	browser := srv.Client()
	const target = "http://localhost:3000/api/auth/callback/google?"
	// The query wins, the order is fixed and unknown members are dropped.
	oauthWant(t, browser.Post(t, "/callback/google?state=q&iss=i", url.Values{"state": {"b"}, "error_description": {"d"}, "error": {"e"}, "x": {"y"}, "device_id": {"dev"}}),
		target+"error=e&device_id=dev&error_description=d&state=q&iss=i")
	oauthWant(t, browser.Post(t, "/callback/google", map[string]any{"code": "x"}), target+"code=x")
	oauthWant(t, browser.Post(t, "/callback/google", nil), target)
	browser.Post(t, "/callback/google", map[string]any{"code": 1}).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
	browser.Open(t, "/callback/google?code=a&code=b").WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
}

// oauthStub is a provider whose answers a test decides.
type oauthStub struct {
	id      string
	policy  oauth.Policy
	profile oauth.Profile

	codes   betterauthtest.Recorder[oauth.CodeExchange]
	hints   betterauthtest.Recorder[oauth.ProfileHint]
	refresh func(ctx context.Context, token string) (*oauth.Tokens, error)
}

func (p *oauthStub) ID() string           { return p.id }
func (p *oauthStub) Name() string         { return p.id }
func (p *oauthStub) Policy() oauth.Policy { return p.policy }

func (p *oauthStub) AuthorizationURL(ctx context.Context, req oauth.AuthorizationRequest) (*url.URL, error) {
	return url.Parse("https://idp.example/authorize?state=" + req.State)
}

func (p *oauthStub) Exchange(ctx context.Context, req oauth.CodeExchange) (*oauth.Tokens, error) {
	return &oauth.Tokens{AccessToken: "access"}, p.codes.Record(ctx, req)
}

func (p *oauthStub) Profile(ctx context.Context, _ *oauth.Tokens, hint oauth.ProfileHint) (*oauth.Profile, error) {
	profile := p.profile
	return &profile, p.hints.Record(ctx, hint)
}

func (p *oauthStub) VerifyIDToken(context.Context, string, string) error { return nil }

func (p *oauthStub) Refresh(ctx context.Context, token string) (*oauth.Tokens, error) {
	return p.refresh(ctx, token)
}

func TestProviderPolicy(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, policy oauth.Policy) (*betterauthtest.Instance, *oauthStub) {
		p := &oauthStub{id: "corp", policy: policy, profile: oauth.Profile{Subject: "s1", Email: "corp@example.com", EmailVerified: true, Name: "Corp"}}
		return betterauthtest.New(t, func(c *betterauth.Config) { c.Social = append(c.Social, p) }), p
	}
	t.Run("issuer", func(t *testing.T) {
		t.Parallel()
		srv, _ := setup(t, oauth.Policy{Issuer: "https://corp.example"})
		for issuer, want := range map[string]string{
			"&iss=https%3A%2F%2Fcorp.example": "/done", "&iss=https%3A%2F%2Fevil.example": "/failed?error=issuer_mismatch", "": "/done",
		} {
			browser := srv.Client()
			state := oauthBegin(t, browser, "/sign-in/social", "corp", nil).query(t).Get("state")
			oauthWant(t, browser.Open(t, "/callback/corp?code=c&state="+state+issuer), want)
		}
	})
	t.Run("nonce", func(t *testing.T) {
		t.Parallel()
		srv, p := setup(t, oauth.Policy{RequireNonce: true})
		browser := srv.SignIn(t)
		for _, path := range []string{"/sign-in/social", "/link-social"} {
			state := oauthBegin(t, browser, path, "corp", nil).query(t).Get("state")
			var st betterauth.OAuthState
			v, err := srv.Verifications.Get(t.Context(), "auth-state:"+state)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(v.Value), &st); err != nil || len(st.Nonce) != 32 {
				t.Fatalf("nonce %q, %v", st.Nonce, err)
			}
			if path == "/sign-in/social" {
				oauthWant(t, browser.Open(t, "/callback/corp?code=c&state="+state), "/done")
				if h := p.hints.Last(t); h.Nonce != st.Nonce {
					t.Errorf("hint %+v", h)
				}
			}
		}
		// A flow from before the provider required it.
		state := oauthBegin(t, browser, "/sign-in/social", "corp", nil).query(t).Get("state")
		var st betterauth.OAuthState
		v, err := srv.Verifications.Get(t.Context(), "auth-state:"+state)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(v.Value), &st); err != nil {
			t.Fatal(err)
		}
		st.Nonce = ""
		value, _ := json.Marshal(&st)
		if _, err := srv.Verifications.Update(t.Context(), "auth-state:"+state, db.Patch{"value": string(value)}); err != nil {
			t.Fatal(err)
		}
		oauthWant(t, browser.Open(t, "/callback/corp?code=c&state="+state), "/failed?error=nonce_binding_missing")
	})
	t.Run("started by the provider", func(t *testing.T) {
		t.Parallel()
		srv, p := setup(t, oauth.Policy{AllowIDPInitiated: true, RequireNonce: true})
		browser := srv.Client()
		r := browser.Open(t, "/callback/corp?code=foreign").Want(t, http.StatusFound)
		if !strings.HasPrefix(r.Location(), "https://idp.example/authorize?state=") || p.codes.Len() != 0 {
			t.Fatalf("redirect to %s, %d codes exchanged", r.Location(), p.codes.Len())
		}
		_, state, _ := strings.Cut(r.Location(), "state=")
		oauthWant(t, browser.Open(t, "/callback/corp?code=own&state="+state), "http://localhost:3000")
		if c := p.codes.Last(t); c.Code != "own" || c.CodeVerifier == "" || c.RedirectURI != "http://localhost:3000/api/auth/callback/corp" {
			t.Errorf("exchange %+v", c)
		}
		// An empty state is a mistake, not a visit from the portal.
		oauthWant(t, browser.Open(t, "/callback/corp?code=x&state="), "http://localhost:3000/api/auth/error?error=state_not_found")
		oauthWant(t, browser.Open(t, "/callback/google?code=x"), "http://localhost:3000/api/auth/error?error=state_not_found")
	})
	t.Run("callback path", func(t *testing.T) {
		t.Parallel()
		srv, p := setup(t, oauth.Policy{CallbackPath: "portal/callback"})
		browser := srv.Client()
		state := oauthBegin(t, browser, "/sign-in/social", "corp", nil).query(t).Get("state")
		oauthWant(t, browser.Open(t, "/callback/corp?code=c&device_id=d&state="+state), "/done")
		if c := p.codes.Last(t); c.RedirectURI != "http://localhost:3000/api/auth/portal/callback" || c.DeviceID != "d" {
			t.Errorf("exchange %+v", c)
		}
	})
	t.Run("invalid subject", func(t *testing.T) {
		t.Parallel()
		srv, p := setup(t, oauth.Policy{})
		body := map[string]any{"provider": "corp", "idToken": map[string]any{"token": "x"}}
		signedIn := srv.SignIn(t)
		for _, subject := range []string{"", "  ", "undefined", "null"} {
			p.profile.Subject = subject
			browser := srv.Client()
			state := oauthBegin(t, browser, "/sign-in/social", "corp", nil).query(t).Get("state")
			oauthWant(t, browser.Open(t, "/callback/corp?code=c&state="+state), "/failed?error=unable_to_get_user_info")
			srv.Client().Post(t, "/sign-in/social", body).WantError(t, http.StatusUnauthorized, betterauth.ErrFailedToGetUserInfo)
			signedIn.Post(t, "/link-social", body).WantError(t, http.StatusUnauthorized, betterauth.ErrFailedToGetUserInfo)
		}
		p.profile.Email = "" // Reported first.
		signedIn.Post(t, "/link-social", body).WantError(t, http.StatusUnauthorized, betterauth.ErrUserEmailNotFound)
		if u := oauthStoredUser(t, srv, "corp@example.com"); u != nil {
			t.Errorf("user %+v", u)
		}
	})
}
