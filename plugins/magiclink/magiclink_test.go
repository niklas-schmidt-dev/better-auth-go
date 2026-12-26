package magiclink_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/magiclink"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthpopup"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

type object = map[string]any

var testUser = betterauthtest.TestUser()

type server struct {
	*betterauthtest.Instance
	plugin *magiclink.Plugin
	mails  *betterauthtest.Recorder[magiclink.Mail]
}

func newServer(t *testing.T, c magiclink.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	return newServerWith(t, betterauthtest.Options{}, c, configure...)
}

func newServerWith(t *testing.T, o betterauthtest.Options, c magiclink.Config, configure ...func(*betterauth.Config)) *server {
	t.Helper()
	s := &server{mails: &betterauthtest.Recorder[magiclink.Mail]{}}
	if c.Send == nil {
		c.Send = s.mails.Record
	}
	s.plugin = magiclink.New(c)
	s.Instance = o.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, s.plugin)
	}}, configure...)...)
	return s
}

// send asks for a link and returns the mail.
func (s *server) send(t *testing.T, email string, more ...string) magiclink.Mail {
	t.Helper()
	body := object{"email": email}
	for i := 0; i < len(more); i += 2 {
		body[more[i]] = more[i+1]
	}
	n := s.mails.Len()
	if res := s.Client().Post(t, "/sign-in/magic-link", body).Want(t, 200).Decode[betterauth.StatusResult](t); !res.Status || s.mails.Len() != n+1 {
		t.Fatalf("status %v, %d mails", res.Status, s.mails.Len()-n)
	}
	return s.mails.Last(t)
}

type result struct {
	Token   string             `json:"token"`
	User    betterauth.User    `json:"user"`
	Session betterauth.Session `json:"session"`
}

// verify spends a token without a callback URL, which answers with JSON.
func verify(t *testing.T, browser *betterauthtest.Client, token string) *betterauthtest.Reply {
	t.Helper()
	return browser.Get(t, "/magic-link/verify?token="+url.QueryEscape(token))
}

func wantRefused(t *testing.T, reply *betterauthtest.Reply, code string) {
	t.Helper()
	u, err := url.Parse(reply.Want(t, 302).Location())
	if err != nil || u.Query().Get("error") != code {
		t.Errorf("redirect to %q, want the error %s", reply.Location(), code)
	}
	for _, c := range reply.Cookies() {
		if c.Value != "" {
			t.Errorf("a refused link sets the cookie %s", c.Name)
		}
	}
}

func signedIn(t *testing.T, browser *betterauthtest.Client) *result {
	t.Helper()
	return browser.Get(t, "/get-session").Want(t, 200).Decode[*result](t)
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	s := newServer(t, magiclink.Config{})
	mail := s.send(t, testUser.Email)
	if mail.Email != testUser.Email || mail.Metadata != nil || !regexp.MustCompile(`^[a-zA-Z]{32}$`).MatchString(mail.Token) ||
		mail.URL != s.BaseURL+"/magic-link/verify?token="+mail.Token+"&callbackURL=%2F" {
		t.Errorf("mail %+v", mail)
	}
	browser := s.Client()
	res := verify(t, browser, mail.Token).Want(t, 200).Decode[result](t)
	now := signedIn(t, browser)
	if now == nil || res.Token == "" || res.Session.Token != res.Token || now.Session.Token != res.Token || now.User.Email != testUser.Email {
		t.Errorf("result %+v, session %+v", res, now)
	}
	wantRefused(t, verify(t, s.Client(), mail.Token), "INVALID_TOKEN") // used

	t.Run("metadata", func(t *testing.T) {
		s.Client().Post(t, "/sign-in/magic-link", object{"email": testUser.Email, "metadata": object{"inviteId": "123"}}).Want(t, 200)
		if m := s.mails.Last(t).Metadata; len(m) != 1 || m["inviteId"] != "123" {
			t.Errorf("metadata %v", m)
		}
	})
	t.Run("last of several", func(t *testing.T) {
		first := s.send(t, testUser.Email)
		last := s.send(t, testUser.Email)
		verify(t, s.Client(), last.Token).Want(t, 200)
		verify(t, s.Client(), first.Token).Want(t, 200)
	})
	t.Run("from Go", func(t *testing.T) {
		header := betterauth.WithHeader(http.Header{})
		if _, err := s.plugin.API.SignIn.Call(t.Context(), magiclink.SignInInput{Email: testUser.Email}, header); err != nil {
			t.Fatal(err)
		}
		res, err := s.plugin.API.Verify.Call(t.Context(), magiclink.VerifyInput{Token: s.mails.Last(t).Token}, header)
		if err != nil || res.User.Email != testUser.Email {
			t.Errorf("Verify = %+v, %v", res, err)
		}
		// Without headers there is nobody to sign in.
		if _, err := s.plugin.API.Verify.Call(t.Context(), magiclink.VerifyInput{Token: "x"}); !errors.Is(err, betterauth.ErrValidationError) {
			t.Errorf("Verify without headers: %v", err)
		}
	})
	t.Run("failing mail", func(t *testing.T) {
		s.mails.Fail(errors.New("mail server down"))
		defer s.mails.Reset()
		if reply := s.Client().Post(t, "/sign-in/magic-link", object{"email": testUser.Email}).Want(t, 500); len(reply.Body) != 0 {
			t.Errorf("body %s", reply.Body)
		}
	})
}

func TestExpiry(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		config magiclink.Config
		valid  time.Duration
	}{
		"default": {magiclink.Config{}, 5 * time.Minute},
		"short":   {magiclink.Config{ExpiresIn: time.Minute}, time.Minute},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := newServer(t, test.config)
				mail := s.send(t, testUser.Email)
				time.Sleep(test.valid - time.Second)
				verify(t, s.Client(), mail.Token).Want(t, 200)
				mail = s.send(t, testUser.Email)
				time.Sleep(test.valid + time.Millisecond)
				reply := s.Client().Get(t, "/magic-link/verify?token="+mail.Token+"&callbackURL=/callback")
				wantRefused(t, reply, "INVALID_TOKEN")
				if want := betterauthtest.BaseURL + "/callback?error=INVALID_TOKEN"; reply.Location() != want {
					t.Errorf("redirect to %q, want %q", reply.Location(), want)
				}
			})
		})
	}
}

func TestSignUp(t *testing.T) {
	t.Parallel()
	s := newServer(t, magiclink.Config{}, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "foo", Kind: db.KindString, Nullable: true}}
	})
	browser := s.Client()
	res := verify(t, browser, s.send(t, "New@Example.com", "name", "2025-01-01T00:00:00Z").Token).Want(t, 200).Decode[result](t)
	if u := res.User; u.Email != "new@example.com" || u.Name != "2025-01-01T00:00:00Z" || !u.EmailVerified {
		t.Errorf("user %+v", u)
	}
	if v, ok := res.User.Extra["foo"]; !ok || v != nil {
		t.Errorf("additional column %v, %v", v, ok)
	}
	browser.Post(t, "/update-user", object{"foo": "bar"}).Want(t, 200)
	res = verify(t, browser, s.send(t, "new@example.com", "name", "Other").Token).Want(t, 200).Decode[result](t)
	if res.User.Extra["foo"] != "bar" || res.User.Name == "Other" {
		t.Errorf("known user %+v", res.User)
	}
	if res := verify(t, s.Client(), s.send(t, "nameless@example.com").Token).Want(t, 200).Decode[result](t); res.User.Name != "" {
		t.Errorf("name %q", res.User.Name)
	}

	t.Run("disabled", func(t *testing.T) {
		s := newServer(t, magiclink.Config{DisableSignUp: true})
		mail := s.send(t, "new@example.com")
		wantRefused(t, verify(t, s.Client(), mail.Token), "new_user_signup_disabled")
		wantRefused(t, verify(t, s.Client(), mail.Token), "INVALID_TOKEN") // spent
		verify(t, s.Client(), s.send(t, testUser.Email).Token).Want(t, 200)
	})
	t.Run("policy", func(t *testing.T) {
		s := newServer(t, magiclink.Config{}, func(c *betterauth.Config) {
			c.User.Validate = func(_ context.Context, src betterauth.Provisioning) error {
				if src.Method != "magic-link" {
					return nil
				}
				return &betterauth.Rejection{Reason: "magic_link_blocked", Description: "Magic link sign-up is not allowed"}
			}
		})
		reply := verify(t, s.Client(), s.send(t, "new@example.com").Token)
		wantRefused(t, reply, "magic_link_blocked")
		if !strings.Contains(reply.Location(), "error_description=Magic+link+sign-up+is+not+allowed") {
			t.Errorf("redirect to %q", reply.Location())
		}
	})
}

// What hooks refuse ends on the error page, too.
func TestHooks(t *testing.T) {
	t.Parallel()
	refuse := ""
	veto := func(what string) error {
		if refuse == what {
			return betterauth.ErrCancelWrite
		}
		return nil
	}
	s := newServer(t, magiclink.Config{}, func(c *betterauth.Config) {
		h := &c.DatabaseHooks
		h.User.BeforeCreate = func(context.Context, *betterauth.User) error { return veto("user") }
		h.User.BeforeUpdate = func(context.Context, *betterauth.Update[betterauth.User]) error { return veto("update") }
		h.Session.BeforeCreate = func(context.Context, *betterauth.Session) error { return veto("session") }
		h.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return veto("verification") }
	})
	for what, code := range map[string]string{"user": "failed_to_create_user", "session": "failed_to_create_session", "update": "user_not_found"} {
		refuse = ""
		email := what + "@example.com"
		if what == "update" {
			email = testUser.Email // not verified yet
		}
		mail := s.send(t, email)
		refuse = what
		wantRefused(t, verify(t, s.Client(), mail.Token), code)
	}
	refuse = "verification"
	s.mails.Reset()
	s.Client().Post(t, "/sign-in/magic-link", object{"email": testUser.Email}).WantError(t, 500, betterauth.ErrFailedToCreateVerification)
	if s.mails.Len() != 0 {
		t.Error("a link was mailed that is not stored")
	}
}

// Whoever registered an address without proving it loses access when the owner
// signs in.
func TestUnverifiedUser(t *testing.T) {
	t.Parallel()
	for name, ids := range map[string]db.IDs{"random ids": db.RandomIDs, "uuids": db.UUIDs, "serial ids": db.SerialIDs, "custom ids": db.CustomIDs(func(string) string { return secret.RandomStringFrom(24, "0123456789abcdef") })} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, magiclink.Config{}, func(c *betterauth.Config) { c.Advanced.IDs = ids })
			squatter := s.SignIn(t)
			id := signedIn(t, squatter).User.ID
			err := s.Accounts.Create(t.Context(), &betterauth.Account{UserID: id, ProviderID: "google", AccountID: "attacker"})
			if err != nil {
				t.Fatal(err)
			}
			browser := s.Client()
			res := verify(t, browser, s.send(t, testUser.Email).Token).Want(t, 200).Decode[result](t)
			if now := signedIn(t, browser); !res.User.EmailVerified || now == nil || !now.User.EmailVerified || now.User.ID != id {
				t.Errorf("result %+v, session %+v", res, now)
			}
			if u, err := s.Users.Get(t.Context(), id); err != nil || !u.EmailVerified {
				t.Errorf("stored user %+v, %v", u, err)
			}
			if accounts, err := s.Accounts.ByUser(t.Context(), id); len(accounts) != 0 || err != nil {
				t.Errorf("accounts %+v, %v", accounts, err)
			}
			if signedIn(t, squatter) != nil {
				t.Error("the old session goes on")
			}
			s.Client().Post(t, "/sign-in/email", object{"email": testUser.Email, "password": testUser.Password}).Want(t, 401)
		})
	}
}

func TestSingleUse(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"memory", "sqlite", "postgres", "secondary"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			o := betterauthtest.Options{Database: betterauthtest.Database(name)}
			var configure func(*betterauth.Config)
			if name == "secondary" {
				o.Database, configure = "", func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }
			}
			s := newServerWith(t, o, magiclink.Config{}, configure)
			for range 3 {
				mail := s.send(t, testUser.Email)
				var sessions, refused atomic.Int64
				var wg sync.WaitGroup
				for range 16 {
					wg.Go(func() {
						switch reply := verify(t, s.Client(), mail.Token); {
						case reply.Status == 200:
							sessions.Add(1)
						case strings.Contains(reply.Location(), "error=INVALID_TOKEN"):
							refused.Add(1)
						default:
							t.Errorf("status %d: %s %s", reply.Status, reply.Location(), reply.Body)
						}
					})
				}
				wg.Wait()
				if sessions.Load() != 1 || refused.Load() != 15 {
					t.Errorf("%d sessions, %d refused", sessions.Load(), refused.Load())
				}
			}
		})
	}
}

func TestSecondaryStorage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		kv := db.NewMemoryKV()
		s := newServer(t, magiclink.Config{}, func(c *betterauth.Config) { c.SecondaryStorage = kv })
		for _, email := range []string{testUser.Email, "new@example.com"} {
			mail := s.send(t, email)
			if _, ok, err := kv.Get(t.Context(), "verification:magic-link:"+mail.Token); !ok || err != nil {
				t.Errorf("no value in secondary storage, %v", err)
			}
			if u := verify(t, s.Client(), mail.Token).Want(t, 200).Decode[result](t).User; u.Email != email || !u.EmailVerified {
				t.Errorf("user %+v", u)
			}
			for range 3 {
				wantRefused(t, verify(t, s.Client(), mail.Token), "INVALID_TOKEN")
			}
		}
		mail := s.send(t, testUser.Email)
		time.Sleep(6 * time.Minute)
		wantRefused(t, verify(t, s.Client(), mail.Token), "INVALID_TOKEN")
		if _, ok, err := kv.Get(t.Context(), "verification:magic-link:"+mail.Token); ok || err != nil {
			t.Errorf("the expired value is still there, %v", err)
		}
	})
}

func TestToken(t *testing.T) {
	t.Parallel()
	hash := func(_ context.Context, token string) (string, error) { return token + "hashed", nil }
	for _, test := range []struct {
		name   string
		config magiclink.Config
		stored func(token string) string
	}{
		{"plain", magiclink.Config{}, func(s string) string { return s }},
		{"hashed", magiclink.Config{Storage: secret.Hashed}, secret.HashBase64URL},
		{"custom hash", magiclink.Config{Storage: secret.HashedBy(hash)}, func(s string) string { return s + "hashed" }},
		{"generated", magiclink.Config{GenerateToken: func(_ context.Context, email string) (string, error) { return "custom&" + email, nil }},
			func(string) string { return "custom&" + testUser.Email }},
	} {
		for _, hashed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, hashed identifiers %v", test.name, hashed), func(t *testing.T) {
				t.Parallel()
				s := newServer(t, test.config, func(c *betterauth.Config) {
					if hashed {
						c.Verification.Identifiers = map[string]secret.Storage{"": secret.Hashed}
					}
				})
				mail := s.send(t, testUser.Email)
				v, err := s.Verifications.Get(t.Context(), "magic-link:"+test.stored(mail.Token))
				if err != nil {
					t.Fatal(err)
				}
				if want := `{"type":"magic-link","email":"test@test.com"}`; v.Value != want {
					t.Errorf("stored value %s, want %s", v.Value, want)
				}
				if _, err := s.Verifications.Get(t.Context(), test.stored(mail.Token)); !errors.Is(err, db.ErrNotFound) {
					t.Errorf("value without the prefix: %v", err)
				}
				browser := s.Client()
				browser.Open(t, mail.URL).Want(t, 302)
				if signedIn(t, browser) == nil {
					t.Error("not signed in")
				}
			})
		}
	}

	t.Run("an empty token is refused", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, magiclink.Config{GenerateToken: func(context.Context, string) (string, error) { return "", nil }})
		s.Client().Post(t, "/sign-in/magic-link", object{"email": testUser.Email}).Want(t, 500)
		wantRefused(t, verify(t, s.Client(), ""), "INVALID_TOKEN")
	})
}

// Only values of links sign in, whatever else is stored under the same key.
func TestForeignValues(t *testing.T) {
	t.Parallel()
	t.Run("value", func(t *testing.T) {
		t.Parallel()
		s := newServer(t, magiclink.Config{})
		for i, value := range []string{
			"invalid JSON", `null`, `{"email":"test@test.com"}`, `{"type":"other","email":"test@test.com"}`,
			`{"type":"magic-link","email":"test@test.com","callbackURL":"/dashboard"}`, `{"type":"magic-link","email":"bad"}`,
			`{"type":"magic-link","email":"test@test.com","name":null}`,
		} {
			token := fmt.Sprint("token", i)
			err := s.Verifications.Create(t.Context(), &betterauth.Verification{
				Identifier: "magic-link:" + token, Value: value, ExpiresAt: time.Now().Add(time.Minute),
			})
			if err != nil {
				t.Fatal(err)
			}
			wantRefused(t, verify(t, s.Client(), token), "INVALID_TOKEN")
			if _, err := s.Verifications.Get(t.Context(), "magic-link:"+token); err != nil {
				t.Errorf("%s was spent: %v", value, err)
			}
		}
	})
	t.Run("value that changes before it is taken", func(t *testing.T) {
		t.Parallel()
		// The value is checked again after it was taken, so exchanging it between
		// the two does not help.
		var s *server
		exchange := false
		s = newServerWith(t, betterauthtest.Options{Database: "memory"}, magiclink.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeDelete = func(ctx context.Context, v *betterauth.Verification) error {
				if !exchange {
					return nil
				}
				exchange = false
				_, err := s.DB().Update[betterauth.Verification](ctx, db.Patch{"value": `{"email":"test@test.com"}`}, db.Eq("id", v.ID))
				return err
			}
		})
		mail := s.send(t, testUser.Email)
		exchange = true
		wantRefused(t, verify(t, s.Client(), mail.Token), "INVALID_TOKEN")
		if exchange {
			t.Error("the value was not exchanged")
		}
	})
	t.Run("identifier without the prefix", func(t *testing.T) {
		t.Parallel()
		for name, identifiers := range map[string]map[string]secret.Storage{
			"plain": nil, "hashed": {"": secret.Hashed}, "hashed by prefix": {"magic-link:": secret.Hashed},
		} {
			s := newServer(t, magiclink.Config{}, func(c *betterauth.Config) { c.Verification.Identifiers = identifiers })
			err := s.Verifications.Create(t.Context(), &betterauth.Verification{
				Identifier: "legacy", Value: `{"type":"magic-link","email":"test@test.com"}`, ExpiresAt: time.Now().Add(time.Minute),
			})
			if err != nil {
				t.Fatal(err)
			}
			wantRefused(t, verify(t, s.Client(), "legacy"), "INVALID_TOKEN")
			if _, err := s.Verifications.Get(t.Context(), "legacy"); err != nil {
				t.Errorf("%s: the value was spent: %v", name, err)
			}
		}
	})
	t.Run("OAuth state", func(t *testing.T) {
		t.Parallel()
		collapse := func(_ context.Context, id string) (string, error) {
			return strings.TrimPrefix(strings.TrimPrefix(id, "magic-link:"), "auth-state:"), nil
		}
		for name, storage := range map[string]map[string]secret.Storage{
			"plain": nil, "hashed": {"": secret.Hashed}, "hashed by prefix": {"magic-link:": secret.Hashed, "auth-state:": secret.Hashed},
			"prefixes removed": {"": secret.HashedBy(collapse)},
		} {
			for _, kv := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, secondary storage %v", name, kv), func(t *testing.T) {
					t.Parallel()
					s := newServer(t, magiclink.Config{}, func(c *betterauth.Config) {
						c.Verification.Identifiers = storage
						if kv {
							c.SecondaryStorage = db.NewMemoryKV()
						}
					})
					browser := s.SignIn(t)
					for _, path := range []string{"/sign-in/social", "/link-social"} {
						reply := browser.Post(t, path, object{
							"provider": "github", "disableRedirect": true, "callbackURL": "/x",
							"additionalData": object{"type": "magic-link", "email": testUser.Email},
						}).Want(t, 200)
						u, err := url.Parse(reply.Decode[object](t)["url"].(string))
						if err != nil {
							t.Fatal(err)
						}
						state := u.Query().Get("state")
						if _, err := s.Verifications.Get(t.Context(), "auth-state:"+state); err != nil {
							t.Fatalf("state %q: %v", state, err)
						}
						wantRefused(t, verify(t, s.Client(), state), "INVALID_TOKEN")
						if _, err := s.Verifications.Get(t.Context(), "auth-state:"+state); err != nil {
							t.Errorf("the state was spent: %v", err)
						}
					}
					verify(t, s.Client(), s.send(t, testUser.Email).Token).Want(t, 200)
				})
			}
		}
	})
}

// A popup starts its flow at another endpoint, but stores the same kind of state.
func TestPopupState(t *testing.T) {
	t.Parallel()
	s := newServer(t, magiclink.Config{}, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, oauthpopup.New(oauthpopup.Config{})) })
	reply := s.Client().Open(t, "/oauth-popup/start?provider=github&popupOrigin="+url.QueryEscape(betterauthtest.BaseURL)).Want(t, 302)
	u, err := url.Parse(reply.Location())
	if err != nil {
		t.Fatal(err)
	}
	state := u.Query().Get("state")
	wantRefused(t, verify(t, s.Client(), state), "INVALID_TOKEN")
	if _, err := s.Verifications.Get(t.Context(), "auth-state:"+state); err != nil {
		t.Errorf("state %q: %v", state, err)
	}
}

func TestCallbackURLs(t *testing.T) {
	t.Parallel()
	const search = "sig=a%2Bb&returnTo=https%3A%2F%2Fexample.com%2Fresume%3Fstate%3Dabc%26step%3D2"
	s := newServer(t, magiclink.Config{})
	open := func(link string) string {
		t.Helper()
		return s.Client().Open(t, link).Want(t, 302).Location()
	}
	page := betterauthtest.BaseURL + "/cb?" + search
	if got := open(s.send(t, testUser.Email, "callbackURL", page).URL); got != page {
		t.Errorf("known user goes to %q", got)
	}
	if got := open(s.send(t, "new@example.com", "callbackURL", "/cb", "newUserCallbackURL", page).URL); got != page {
		t.Errorf("new user goes to %q", got)
	}
	if got := open(s.send(t, "new2@example.com", "callbackURL", "/cb").URL); got != betterauthtest.BaseURL+"/cb" {
		t.Errorf("new user goes to %q without a page of their own", got)
	}

	link, err := url.Parse(s.send(t, testUser.Email, "callbackURL", "/cb", "errorCallbackURL", betterauthtest.BaseURL+"/error?"+search).URL)
	if err != nil {
		t.Fatal(err)
	}
	q := link.Query()
	q.Set("token", "invalid-token")
	link.RawQuery = q.Encode()
	failed, err := url.Parse(open(link.String()))
	if err != nil {
		t.Fatal(err)
	}
	q = failed.Query()
	if failed.Path != "/error" || len(q) != 3 || q.Get("sig") != "a+b" || q.Get("error") != "INVALID_TOKEN" ||
		q.Get("returnTo") != "https://example.com/resume?state=abc&step=2" {
		t.Errorf("a failure goes to %q", failed)
	}
}

func TestOrigins(t *testing.T) {
	t.Parallel()
	s := newServer(t, magiclink.Config{})
	mail := s.send(t, testUser.Email)
	for _, name := range []string{"callbackURL", "newUserCallbackURL", "errorCallbackURL"} {
		reply := s.Client().Get(t, "/magic-link/verify?token="+mail.Token+"&"+name+"=http://malicious.com").WantError(t, 403, betterauth.ErrInvalidCallbackURL)
		if reply.Message() != "Invalid callbackURL" {
			t.Errorf("message %q", reply.Message())
		}
		s.Client().Post(t, "/sign-in/magic-link", object{"email": testUser.Email, name: "http://malicious.com"}).Want(t, 403)
	}
	verify(t, s.Client(), mail.Token).Want(t, 200) // the link was not spent

	s.mails.Reset()
	header := betterauthtest.WithHeader
	body := object{"email": "attacker@evil.com"}
	s.Client().Post(t, "/sign-in/magic-link", body, header("Origin", "https://evil.com"),
		header("Sec-Fetch-Site", "cross-site"), header("Sec-Fetch-Mode", "navigate"), header("Sec-Fetch-Dest", "document")).
		WantError(t, 403, betterauth.ErrCrossSiteNavigationLoginBlocked)
	none := []betterauthtest.RequestOption{header("Sec-Fetch-Site", ""), header("Sec-Fetch-Mode", ""), header("Sec-Fetch-Dest", "")}
	s.Client().Post(t, "/sign-in/magic-link", body, append(none, header("Origin", "https://evil.com"))...).WantError(t, 403, betterauth.ErrInvalidOrigin)
	if s.mails.Len() != 0 {
		t.Error("another site has sent a mail")
	}
	s.Client().Post(t, "/sign-in/magic-link", body, append(none, header("Origin", ""))...).Want(t, 200)
	if s.mails.Len() != 1 {
		t.Errorf("%d mails", s.mails.Len())
	}
}

func TestRateLimit(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		config magiclink.Config
		max    int
		window time.Duration
	}{
		"default": {magiclink.Config{}, 5, time.Minute},
		"custom":  {magiclink.Config{RateLimit: betterauth.RateLimitRule{Max: 2, Window: 10 * time.Second}}, 2, 10 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				s := newServer(t, test.config, func(c *betterauth.Config) {
					c.RateLimit.Enabled = betterauth.On
					c.Advanced.Development = true // for a client address
				})
				browser := s.Client()
				for i := range test.max + 1 {
					want := 302
					if i == test.max {
						want = 429
					}
					verify(t, browser, "x").Want(t, want)
				}
				time.Sleep(test.window + time.Second)
				verify(t, browser, "x").Want(t, 302)
			})
		})
	}
}

func TestSendIsRequired(t *testing.T) {
	t.Parallel()
	_, err := betterauth.New(t.Context(), betterauth.Config{
		Secret: betterauthtest.Secret, BaseURL: betterauthtest.BaseURL,
		Plugins: []betterauth.Plugin{magiclink.New(magiclink.Config{})},
	})
	if err == nil || !strings.Contains(err.Error(), "Send") {
		t.Errorf("New without Send: %v", err)
	}
}
