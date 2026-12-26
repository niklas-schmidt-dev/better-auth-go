package username_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/bearer"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/username"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

type object = map[string]any

const password = "correct-password"

func newServer(t *testing.T, c username.Config, configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *username.Plugin) {
	t.Helper()
	p := username.New(c)
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, p)
	}}, configure...)...), p
}

// signUp returns a browser and the reply to a sign-up with the names.
func signUp(t *testing.T, srv *betterauthtest.Instance, email string, names object) (*betterauthtest.Client, *betterauthtest.Reply) {
	t.Helper()
	body := object{"email": email, "password": password, "name": "Somebody"}
	for k, v := range names {
		body[k] = v
	}
	browser := srv.Client()
	return browser, browser.Post(t, "/sign-up/email", body)
}

// names returns the names in the session of a browser; nil for null.
func names(t *testing.T, browser *betterauthtest.Client) object {
	t.Helper()
	s := browser.Get(t, "/get-session").Want(t, 200).Decode[struct {
		User object `json:"user"`
	}](t)
	out := object{}
	for _, k := range []string{"username", "displayUsername"} {
		if v, ok := s.User[k]; ok {
			out[k] = v
		}
	}
	return out
}

func wantNames(t *testing.T, browser *betterauthtest.Client, name, display any) {
	t.Helper()
	if got := names(t, browser); len(got) != 2 || got["username"] != name || got["displayUsername"] != display {
		t.Errorf("names %v, want %v and %v", got, name, display)
	}
}

func signIn(t *testing.T, srv *betterauthtest.Instance, name, password string) *betterauthtest.Reply {
	t.Helper()
	return srv.Client().Post(t, "/sign-in/username", object{"username": name, "password": password})
}

func TestSignUp(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, username.Config{MinLength: 4})
	signUp(t, srv, "first@example.com", object{"username": "taken_name"})
	for _, test := range []struct {
		name          string
		names         object
		user, display any
		err           *betterauth.Error
	}{
		{"username", object{"username": "new_username"}, "new_username", "new_username", nil},
		{"keeps the spelling for display", object{"username": "Custom_User"}, "custom_user", "Custom_User", nil},
		{"both", object{"username": "both_names", "displayUsername": "Fancy Display Name"}, "both_names", "Fancy Display Name", nil},
		{"display name that is a username", object{"displayUsername": "Test_Username"}, "test_username", "Test_Username", nil},
		{"display name that is none", object{"displayUsername": "Invalid Username"}, nil, "Invalid Username", nil},
		{"neither", object{}, nil, nil, nil},
		{"null", object{"username": nil}, nil, nil, nil},
		{"invalid", object{"username": "new username"}, nil, nil, username.ErrInvalid},
		{"line break", object{"username": "username\n"}, nil, nil, username.ErrInvalid},
		{"too short", object{"username": "new"}, nil, nil, username.ErrTooShort},
		{"too long", object{"username": strings.Repeat("a", 31)}, nil, nil, username.ErrTooLong},
		{"empty", object{"username": ""}, nil, nil, username.ErrTooShort},
		{"empty with a display name", object{"username": "", "displayUsername": "valid_username"}, nil, nil, username.ErrTooShort},
		{"taken", object{"username": "Taken_Name"}, nil, nil, username.ErrTaken},
	} {
		t.Run(test.name, func(t *testing.T) {
			browser, reply := signUp(t, srv, strings.ReplaceAll(test.name, " ", "-")+"@example.com", test.names)
			if test.err != nil {
				reply.WantError(t, 400, test.err)
				return
			}
			reply.Want(t, 200)
			wantNames(t, browser, test.user, test.display)
		})
	}

	t.Run("no body", func(t *testing.T) {
		for _, path := range []string{"/sign-up/email", "/update-user"} {
			for _, body := range []any{nil, betterauthtest.Raw{ContentType: "application/json", Data: "null"}} {
				srv.Client().Post(t, path, body).Want(t, 400)
			}
		}
	})
}

func TestSignIn(t *testing.T) {
	t.Parallel()
	srv, p := newServer(t, username.Config{})
	_, reply := signUp(t, srv, "ada@example.com", object{"username": "Ada_L"})
	id := reply.Want(t, 200).Decode[struct {
		User betterauth.User `json:"user"`
	}](t).User.ID
	type result struct {
		Redirect bool    `json:"redirect"`
		Token    string  `json:"token"`
		URL      *string `json:"url"`
		User     object  `json:"user"`
	}

	t.Run("any case", func(t *testing.T) {
		browser := srv.Client()
		res := browser.Post(t, "/sign-in/username", object{"username": "ADA_l", "password": password}).Want(t, 200).Decode[result](t)
		if res.Token == "" || res.Redirect || res.URL != nil || res.User["username"] != "ada_l" || res.User["displayUsername"] != "Ada_L" {
			t.Errorf("result %+v", res)
		}
		wantNames(t, browser, "ada_l", "Ada_L")
	})
	t.Run("from Go", func(t *testing.T) {
		res, err := p.API.SignIn.Call(t.Context(), username.SignInInput{Username: "ada_l", Password: password})
		if err != nil || username.Username(&res.User.User) != "ada_l" || username.DisplayUsername(&res.User.User) != "Ada_L" {
			t.Errorf("SignIn = %+v, %v", res, err)
		}
	})
	t.Run("callback URL", func(t *testing.T) {
		reply := srv.Client().Post(t, "/sign-in/username", object{"username": "ada_l", "password": password, "callbackURL": "/dashboard"}).Want(t, 200)
		res := reply.Decode[result](t)
		if !res.Redirect || res.URL == nil || *res.URL != "/dashboard" || reply.Location() != "/dashboard" {
			t.Errorf("result %+v, location %q", res, reply.Location())
		}
	})
	t.Run("not remembered", func(t *testing.T) {
		reply := srv.Client().Post(t, "/sign-in/username", object{"username": "ada_l", "password": password, "rememberMe": false}).Want(t, 200)
		if c, _ := reply.Cookie("better-auth.session_token"); c.Value == "" || c.MaxAge != 0 {
			t.Errorf("cookie %+v", c)
		}
	})
	for _, test := range []struct {
		name, user, password string
		status               int
		err                  *betterauth.Error
	}{
		{"wrong password", "ada_l", "wrong password", 401, username.ErrInvalidUsernameOrPassword},
		{"unknown", "nobody", password, 401, username.ErrInvalidUsernameOrPassword},
		{"no username", "", password, 401, username.ErrInvalidUsernameOrPassword},
		{"no password", "ada_l", "", 401, username.ErrInvalidUsernameOrPassword},
		{"too short", "ab", password, 422, username.ErrTooShort},
		{"invalid", "ada l", password, 422, username.ErrInvalid},
	} {
		t.Run(test.name, func(t *testing.T) { signIn(t, srv, test.user, test.password).WantError(t, test.status, test.err) })
	}

	t.Run("only the account of the user counts", func(t *testing.T) {
		hash, err := srv.Hasher().Hash(t.Context(), "decoy-password")
		if err != nil {
			t.Fatal(err)
		}
		err = srv.Accounts.Create(t.Context(), &betterauth.Account{
			UserID: id, ProviderID: betterauth.CredentialProvider, AccountID: "decoy", Password: &hash,
		})
		if err != nil {
			t.Fatal(err)
		}
		signIn(t, srv, "ada_l", password).Want(t, 200)
		signIn(t, srv, "ada_l", "decoy-password").WantError(t, 401, username.ErrInvalidUsernameOrPassword)
	})
}

// countingHasher records how often a password is processed.
type countingHasher struct {
	betterauthtest.Hasher
	hashed, verified atomic.Int64
}

func (h *countingHasher) Hash(ctx context.Context, p string) (string, error) {
	h.hashed.Add(1)
	return h.Hasher.Hash(ctx, p)
}

func (h *countingHasher) Verify(ctx context.Context, hash, p string) (bool, error) {
	h.verified.Add(1)
	return h.Hasher.Verify(ctx, hash, p)
}

func TestSignInWork(t *testing.T) {
	t.Parallel()
	hasher := &countingHasher{}
	srv, _ := newServer(t, username.Config{}, func(c *betterauth.Config) { c.EmailPassword.Hasher = hasher })
	signUp(t, srv, "ada@example.com", object{"username": "ada"})
	work := func(name, password string, status int) (hashed, verified int64) {
		hasher.hashed.Store(0)
		hasher.verified.Store(0)
		signIn(t, srv, name, password).Want(t, status)
		return hasher.hashed.Load(), hasher.verified.Load()
	}
	if h, v := work("ada", strings.Repeat("x", 129), 400); h+v != 0 {
		t.Errorf("a password that is too long was hashed %d times", h+v)
	}
	if h, v := work("nobody", password, 401); h+v != 1 {
		t.Errorf("an unknown user takes %d hashes, a known one takes 1", h+v)
	}
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, username.Config{MinLength: 4})
	signUp(t, srv, "bob@example.com", object{"username": "bob_name"})
	browser, _ := signUp(t, srv, "ada@example.com", object{"username": "ada_name"})
	update := func(b *betterauthtest.Client, names object) *betterauthtest.Reply {
		t.Helper()
		return b.Post(t, "/update-user", names)
	}

	update(browser, object{"username": "new_username_2.1"}).Want(t, 200)
	wantNames(t, browser, "new_username_2.1", "ada_name")
	update(browser, object{"username": "New_username_2.1"}).Want(t, 200) // the user's own
	wantNames(t, browser, "new_username_2.1", "ada_name")
	update(browser, object{"username": "priority_user", "displayUsername": "Priority Display Name"}).Want(t, 200)
	wantNames(t, browser, "priority_user", "Priority Display Name")
	update(browser, object{"username": "bob_name"}).WantError(t, 400, username.ErrTaken)
	update(browser, object{"username": "Bob_Name"}).WantError(t, 400, username.ErrTaken)
	update(browser, object{"username": "a b c d"}).WantError(t, 400, username.ErrInvalid)
	update(browser, object{"username": 5}).WantError(t, 400, betterauth.ErrValidationError)
	wantNames(t, browser, "priority_user", "Priority Display Name")

	// Who has a name is nothing for a caller without a session.
	update(srv.Client(), object{"username": "bob_name"}).Want(t, 401)
	update(srv.Client(), object{"username": "abc"}).WantError(t, 400, username.ErrTooShort)

	update(browser, object{"username": nil}).Want(t, 200)
	wantNames(t, browser, nil, "Priority Display Name")
	other, _ := signUp(t, srv, "eve@example.com", object{"username": "priority_user"})
	wantNames(t, other, "priority_user", "priority_user")
}

// Of concurrent sign-ups with the same name only one may get it.
func TestConcurrentSignUp(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, username.Config{})
	var wg sync.WaitGroup
	var created atomic.Int64
	for i := range 8 {
		wg.Go(func() {
			if _, reply := signUp(t, srv, fmt.Sprint(i, "@example.com"), object{"username": "wanted"}); reply.Status == 200 {
				created.Add(1)
			}
		})
	}
	wg.Wait()
	n, err := srv.DB().Count[betterauth.User](t.Context(), db.Eq("username", "wanted"))
	if created.Load() != 1 || n != 1 || err != nil {
		t.Errorf("%d sign-ups succeeded and %d users have the name, %v", created.Load(), n, err)
	}
}

func TestIsAvailable(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, username.Config{MinLength: 4})
	signUp(t, srv, "ada@example.com", object{"username": "priority_user"})
	for _, test := range []struct {
		name      string
		available bool
		err       *betterauth.Error
	}{
		{"priority_user", false, nil},
		{"PRIORITY_USER", false, nil},
		{"new_username_2.2", true, nil},
		{"invalid username!", false, username.ErrInvalid},
		{"abc", false, username.ErrTooShort},
		{strings.Repeat("a", 31), false, username.ErrTooLong},
		{"", false, username.ErrInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			reply := srv.Client().Post(t, "/is-username-available", object{"username": test.name})
			if test.err != nil {
				reply.WantError(t, 422, test.err)
				return
			}
			if got := reply.Want(t, 200).Decode[username.AvailableResult](t); got.Available != test.available {
				t.Errorf("available: %v", got.Available)
			}
		})
	}
}

func TestNormalize(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, username.Config{
		MinLength:        4,
		Normalize:        func(s string) string { return strings.ToLower(strings.NewReplacer("0", "o", "4", "a").Replace(s)) },
		NormalizeDisplay: strings.ToLower,
	})
	browser, reply := signUp(t, srv, "ada@example.com", object{"username": "H4XX0R", "displayUsername": "Test Username"})
	reply.Want(t, 200)
	wantNames(t, browser, "haxxor", "test username")
	_, reply = signUp(t, srv, "bob@example.com", object{"username": "haxxor"})
	reply.WantError(t, 400, username.ErrTaken)
	signIn(t, srv, "hAxx0r", password).Want(t, 200)

	sensitive, _ := newServer(t, username.Config{CaseSensitive: true})
	if name := sensitive.DB().Driver().Name(); name == "mysql" || name == "mssql" {
		return // their default collations are not case-sensitive
	}
	for i, name := range []string{"Ada", "ada"} {
		browser, reply := signUp(t, sensitive, fmt.Sprint(i, "@example.com"), object{"username": name})
		reply.Want(t, 200)
		wantNames(t, browser, name, name)
	}
}

func TestValidateDisplay(t *testing.T) {
	t.Parallel()
	valid := regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	srv, _ := newServer(t, username.Config{
		ValidateDisplay: func(_ context.Context, s string) (bool, error) { return valid.MatchString(s), nil },
	})
	browser, reply := signUp(t, srv, "a@example.com", object{"displayUsername": "Valid_Display-123"})
	reply.Want(t, 200)
	wantNames(t, browser, nil, "Valid_Display-123")
	_, reply = signUp(t, srv, "b@example.com", object{"username": "invalid_display", "displayUsername": "Invalid Display!"})
	reply.WantError(t, 400, username.ErrInvalidDisplay)
	// A display name that is only derived from the username is not checked.
	browser, reply = signUp(t, srv, "c@example.com", object{"username": "valid.username"})
	reply.Want(t, 200)
	wantNames(t, browser, "valid.username", "valid.username")

	browser, _ = signUp(t, srv, "d@example.com", object{"username": "initial_name", "displayUsername": "Initial_Name"})
	wantNames(t, browser, "initial_name", "Initial_Name")
	browser.Post(t, "/update-user", object{"displayUsername": "Updated_Name-123"}).Want(t, 200)
	wantNames(t, browser, "initial_name", "Updated_Name-123")
	browser.Post(t, "/update-user", object{"displayUsername": "Invalid Display!"}).WantError(t, 400, username.ErrInvalidDisplay)
}

func TestValidate(t *testing.T) {
	t.Parallel()
	down := errors.New("the list of reserved names is not available")
	srv, _ := newServer(t, username.Config{Validate: func(_ context.Context, s string) (bool, error) {
		if s == "user_down" {
			return false, down
		}
		return strings.HasPrefix(s, "user_"), nil
	}})
	available := func(name string) *betterauthtest.Reply {
		return srv.Client().Post(t, "/is-username-available", object{"username": name})
	}
	available("user_valid123").Want(t, 200)
	available("invalid_user").WantError(t, 422, username.ErrInvalid)
	_, reply := signUp(t, srv, "a@example.com", object{"username": "invalid_user"})
	reply.WantError(t, 400, username.ErrInvalid)
	signIn(t, srv, "invalid_user", password).WantError(t, 422, username.ErrInvalid)
	if reply := available("user_down").Want(t, 500); len(reply.Body) != 0 {
		t.Errorf("the failure of the check reached the client: %s", reply.Body)
	}
}

func TestValidateNormalized(t *testing.T) {
	t.Parallel()
	short := func(s string) string { return strings.ToLower(strings.ReplaceAll(s, " ", "")) }
	for _, test := range []struct {
		name       string
		normalized bool
		user       string
		err        *betterauth.Error
	}{
		{"normalized, valid", true, "Test User", nil},
		{"typed, valid", false, "TestUser", nil},
		{"normalized, too short", true, "a b", username.ErrTooShort},
		{"typed, invalid", false, "Test User", username.ErrInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			srv, _ := newServer(t, username.Config{Normalize: short, ValidateNormalized: test.normalized})
			available := func() *betterauthtest.Reply {
				return srv.Client().Post(t, "/is-username-available", object{"username": test.user})
			}
			if test.err != nil {
				available().WantError(t, 422, test.err)
				signIn(t, srv, test.user, password).WantError(t, 422, test.err)
				return
			}
			if !available().Want(t, 200).Decode[username.AvailableResult](t).Available {
				t.Error("not available")
			}
			signUp(t, srv, "ada@example.com", object{"username": "TestUser"})
			signIn(t, srv, test.user, password).Want(t, 200)
		})
	}

	t.Run("display name from the username", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, username.Config{
			Normalize:          func(s string) string { return strings.ToLower(strings.ReplaceAll(s, " ", "_")) },
			ValidateNormalized: true, ValidateNormalizedDisplay: true,
		})
		browser, reply := signUp(t, srv, "ada@example.com", object{"username": "Test Username"})
		reply.Want(t, 200)
		wantNames(t, browser, "test_username", "Test Username")
	})
	t.Run("display name", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, username.Config{
			NormalizeDisplay: strings.ToLower, ValidateNormalizedDisplay: true,
			ValidateDisplay: func(_ context.Context, s string) (bool, error) { return s == strings.ToLower(s), nil },
		})
		browser, reply := signUp(t, srv, "ada@example.com", object{"username": "ada", "displayUsername": "ADA"})
		reply.Want(t, 200)
		wantNames(t, browser, "ada", "ada")
	})
}

func TestEmailVerification(t *testing.T) {
	t.Parallel()
	var mails betterauthtest.Recorder[betterauth.VerificationMail]
	srv, _ := newServer(t, username.Config{}, func(c *betterauth.Config) {
		c.EmailPassword.RequireEmailVerification = true
		c.EmailVerification.Send = mails.Record
		c.EmailVerification.SendOnSignIn = true
	})
	signUp(t, srv, "ada@example.com", object{"username": "ada"})
	mails.Reset()
	signIn(t, srv, "ada", "wrong password").WantError(t, 401, username.ErrInvalidUsernameOrPassword)
	if mails.Len() != 0 {
		t.Error("a wrong password sent a mail")
	}
	const callbackURL = "/welcome?ref=username&plan=pro"
	srv.Client().Post(t, "/sign-in/username", object{"username": "ada", "password": password, "callbackURL": callbackURL}).
		WantError(t, 403, betterauth.ErrEmailNotVerified)
	u, err := url.Parse(mails.Last(t).URL)
	if err != nil || u.Query().Get("callbackURL") != callbackURL {
		t.Errorf("link %v, %v", u, err)
	}
}

func TestImmutable(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, username.Config{Immutable: true})
	browser, reply := signUp(t, srv, "ada@example.com", object{"username": "immutable_user", "displayUsername": "Original Display"})
	reply.Want(t, 200)
	browser.Post(t, "/update-user", object{"username": "another"}).WantError(t, 400, username.ErrImmutable)
	browser.Post(t, "/update-user", object{"username": "Immutable_User"}).Want(t, 200)
	browser.Post(t, "/update-user", object{"displayUsername": "Updated Display Name"}).Want(t, 200)
	wantNames(t, browser, "immutable_user", "Updated Display Name")

	unset, _ := signUp(t, srv, "bob@example.com", nil)
	unset.Post(t, "/update-user", object{"username": "previously_unset"}).Want(t, 200)
	wantNames(t, unset, "previously_unset", nil)

	t.Run("a name that normalizes to nothing", func(t *testing.T) {
		srv, _ := newServer(t, username.Config{
			Immutable: true, Normalize: func(s string) string { return strings.ToLower(strings.ReplaceAll(s, "_", "")) },
		})
		browser, _ := signUp(t, srv, "ada@example.com", object{"username": "immutable_user"})
		browser.Post(t, "/update-user", object{"username": "___"}).WantError(t, 400, username.ErrImmutable)
		if got := names(t, browser); got["username"] != "immutableuser" {
			t.Errorf("names %v", got)
		}
	})
}

// The rule has to hold however the session is presented, and whichever plugin
// comes first.
func TestImmutableWithBearerToken(t *testing.T) {
	t.Parallel()
	for _, first := range []string{"bearer", "username"} {
		t.Run(first+" first", func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.New(t, func(c *betterauth.Config) {
				c.Plugins = []betterauth.Plugin{bearer.New(bearer.Config{}), username.New(username.Config{Immutable: true})}
				if first == "username" {
					slices.Reverse(c.Plugins)
				}
			})
			browser, reply := signUp(t, srv, "ada@example.com", object{"username": "first_name"})
			token := betterauthtest.WithHeader("Authorization", "Bearer "+reply.Want(t, 200).Header.Get("set-auth-token"))
			update := func(b *betterauthtest.Client, name string, opts ...betterauthtest.RequestOption) *betterauthtest.Reply {
				return b.Post(t, "/update-user", object{"username": name}, opts...)
			}
			update(srv.Client(), "first_name", token).Want(t, 200)
			update(browser, "second_name").WantError(t, 400, username.ErrImmutable)
			update(srv.Client(), "second_name", token).WantError(t, 400, username.ErrImmutable)
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			token(req)
			_, err := srv.API.UpdateUser.Call(t.Context(), betterauth.UpdateUserInput{Extra: object{"username": "third_name"}}, betterauth.WithHeader(req.Header))
			if !errors.Is(err, username.ErrImmutable) {
				t.Errorf("from Go: %v", err)
			}
			wantNames(t, browser, "first_name", "first_name")
		})
	}
}

func TestDisableDisplayUsername(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, username.Config{
		DisableDisplayUsername: true, ValidateDisplay: func(context.Context, string) (bool, error) { return false, nil },
	})
	browser, reply := signUp(t, srv, "ada@example.com", object{"username": "No_Display", "displayUsername": "Invalid Display!"})
	reply.Want(t, 200)
	if got := names(t, browser); len(got) != 1 || got["username"] != "no_display" {
		t.Errorf("names %v", got)
	}
	browser.Post(t, "/update-user", object{"username": "Updated_No_Display"}).Want(t, 200)
	if got := names(t, browser); len(got) != 1 || got["username"] != "updated_no_display" {
		t.Errorf("names %v", got)
	}
}

// Names that do not come from the user's own requests are checked when they are
// written.
func TestOtherSources(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, username.Config{}, func(c *betterauth.Config) {
		c.Social = []oauth.Provider{social.Google(social.GoogleConfig{
			ClientID: "test", ClientSecret: "test",
			MapProfile: func(_ context.Context, p *oauth.Profile) error {
				p.Extra = object{"username": "Social_User"}
				return nil
			},
		})}
	})
	ctx := t.Context()

	t.Run("social profile", func(t *testing.T) {
		browser := srv.Client()
		if reply := browser.SignInSocial(t, "google", "/dashboard"); reply.Location() != "/dashboard" {
			t.Fatalf("redirect to %q", reply.Location())
		}
		if got := names(t, browser); got["username"] != "social_user" {
			t.Errorf("names %v", got)
		}
	})
	create := func(email string, extra db.Values) (*betterauth.User, error) {
		u := &betterauth.User{Name: "X", Email: email, Extra: extra}
		return u, srv.Users.Create(ctx, u, betterauth.ProvisioningSource{Method: "test"})
	}
	t.Run("application", func(t *testing.T) {
		u, err := create("a@example.com", db.Values{"username": "From_App"})
		if err != nil || username.Username(u) != "from_app" || username.DisplayUsername(u) != "From_App" {
			t.Errorf("created %+v, %v", u, err)
		}
		if _, err := create("b@example.com", db.Values{"username": "from_app"}); !errors.Is(err, username.ErrTaken) {
			t.Errorf("a taken name: %v", err)
		}
		if _, err := create("c@example.com", db.Values{"username": "from app"}); !errors.Is(err, username.ErrInvalid) {
			t.Errorf("an invalid name: %v", err)
		}
		if _, err := srv.Users.Update(ctx, u.ID, db.Patch{"username": "x"}); !errors.Is(err, username.ErrTooShort) {
			t.Errorf("an update with a short name: %v", err)
		}
		u, err = srv.Users.Update(ctx, u.ID, db.Patch{"username": "Changed", "displayUsername": "Shown"})
		if err != nil || username.Username(u) != "changed" || username.DisplayUsername(u) != "Shown" {
			t.Errorf("updated %+v, %v", u, err)
		}
	})
}

// An administrator changes the name of the user in the request, not their own.
func TestAdmin(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, username.Config{Immutable: true}, func(c *betterauth.Config) {
		c.Advanced.IDs = db.SerialIDs
		c.Plugins = append(c.Plugins, admin.New(admin.Config{AdminUserIDs: []string{"1"}}))
	})
	root := srv.SignIn(t) // the first user
	browser, _ := signUp(t, srv, "ada@example.com", object{"username": "ada"})
	signUp(t, srv, "bob@example.com", object{"username": "bob"})
	update := func(id any, name string) *betterauthtest.Reply {
		return root.Post(t, "/admin/update-user", object{"userId": id, "data": object{"username": name}})
	}
	update("2", "ADA").Want(t, 200)
	update(2, "ada").Want(t, 200)
	update("2", "bob").WantError(t, 400, username.ErrTaken)
	update("2", "a b").WantError(t, 400, username.ErrInvalid)
	update("2", "Countess").Want(t, 200)
	wantNames(t, browser, "countess", "ada")
}

func TestConfig(t *testing.T) {
	t.Parallel()
	_, err := betterauth.New(t.Context(), betterauth.Config{
		Secret: betterauthtest.Secret, BaseURL: betterauthtest.BaseURL,
		Plugins: []betterauth.Plugin{username.New(username.Config{MinLength: 31})},
	})
	if err == nil {
		t.Error("a minimum above the maximum is accepted")
	}
	if u := (&betterauth.User{}); username.Username(u) != "" || username.DisplayUsername(u) != "" {
		t.Error("a user without names has some")
	}
}
