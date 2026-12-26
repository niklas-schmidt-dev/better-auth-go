package admin_test

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/admin"
)

const password = "password1234"

// user is the JSON of a user as clients see it.
type user struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Email         string  `json:"email"`
	EmailVerified bool    `json:"emailVerified"`
	Role          string  `json:"role"`
	Banned        bool    `json:"banned"`
	BanReason     *string `json:"banReason"`
	BanExpires    *string `json:"banExpires"`
	PhoneNumber   string  `json:"phoneNumber"`
	Username      string  `json:"username"`
	Display       string  `json:"displayUsername"`
}

// site is a server with an administrator, a user and a browser for each.
type site struct {
	*betterauthtest.Instance
	admins        *admin.Plugin
	root, bob     *betterauthtest.Client
	rootID, bobID string
}

func newSite(t *testing.T, c admin.Config, configure ...func(*betterauth.Config)) *site {
	t.Helper()
	s := &site{admins: admin.New(c)}
	configure = append([]func(*betterauth.Config){func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{s.admins} }}, configure...)
	s.Instance = betterauthtest.New(t, configure...)
	s.rootID = s.id(t, betterauthtest.TestUser().Email)
	if _, err := s.Users.Update(t.Context(), s.rootID, db.Patch{"role": "admin"}); err != nil {
		t.Fatal(err)
	}
	s.root = s.SignIn(t)
	s.bob, s.bobID = s.join(t, "Bob")
	return s
}

func (s *site) id(t *testing.T, email string) string {
	t.Helper()
	u, err := s.Users.ByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// join signs up <name>@example.com, with a role if one is given.
func (s *site) join(t *testing.T, name string, role ...string) (*betterauthtest.Client, string) {
	t.Helper()
	c := s.Client()
	email := strings.ToLower(name) + "@example.com"
	c.SignUp(t, betterauthtest.Credentials{Name: name, Email: email, Password: password})
	id := s.id(t, email)
	for _, r := range role {
		if _, err := s.Users.Update(t.Context(), id, db.Patch{"role": r}); err != nil {
			t.Fatal(err)
		}
	}
	return c, id
}

func (s *site) signIn(t *testing.T, email, password string) *betterauthtest.Reply {
	t.Helper()
	return s.Client().Post(t, "/sign-in/email", map[string]any{"email": email, "password": password})
}

type body = map[string]any

func userOf(t *testing.T, r *betterauthtest.Reply) user {
	t.Helper()
	return r.Want(t, 200).Decode[struct {
		User user `json:"user"`
	}](t).User
}

func TestCreateUser(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	create := func(t *testing.T, data body) *betterauthtest.Reply {
		b := body{"name": "New", "email": "new@example.com", "password": password}
		for name, v := range data {
			b[name] = v
			if v == nil {
				delete(b, name)
			}
		}
		return s.root.Post(t, "/admin/create-user", b)
	}
	if u := userOf(t, create(t, body{"role": "user", "email": "First@example.com"})); u.Role != "user" || u.Email != "first@example.com" {
		t.Errorf("%+v", u)
	}
	s.signIn(t, "first@example.com", password).Want(t, 200)

	if u := userOf(t, create(t, body{"email": "several@example.com", "role": []string{"user", "admin"}})); u.Role != "user,admin" {
		t.Errorf("roles %q", u.Role)
	}
	// A user without a password cannot sign in with one.
	if u := userOf(t, create(t, body{"email": "none@example.com", "password": nil})); u.Role != "user" {
		t.Errorf("default role %q", u.Role)
	}
	s.signIn(t, "none@example.com", "anything").WantError(t, 401, betterauth.ErrInvalidEmailOrPassword)

	if u := userOf(t, create(t, body{"email": "data@example.com", "data": body{"emailVerified": true, "banned": true, "banReason": "why", "unknown": 1}})); !u.EmailVerified || !u.Banned || *u.BanReason != "why" {
		t.Errorf("%+v", u)
	}
	create(t, body{"email": "first@example.com"}).WantError(t, 400, betterauth.ErrUserAlreadyExistsUseAnotherEmail)
	create(t, body{"email": "nonsense"}).WantError(t, 400, betterauth.ErrInvalidEmail)
	create(t, body{"data": body{"role": 5}}).WantError(t, 400, admin.ErrInvalidRoleType)
	create(t, body{"data": body{"emailVerified": "maybe"}}).WantError(t, 400, betterauth.ErrValidationError)
}

func TestCreateUserFromGo(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	res, err := s.admins.API.CreateUser.Call(t.Context(), admin.CreateUserInput{Email: "go@example.com", Name: "Go", Password: password})
	if err != nil || res.User.Email != "go@example.com" || !slices.Equal(admin.Roles(&res.User.User), []string{"user"}) {
		t.Fatalf("%+v, %v", res, err)
	}
	res, err = s.admins.API.CreateUser.Call(t.Context(), admin.CreateUserInput{Email: "root2@example.com", Name: "Go", Role: []string{"admin", "user"}})
	if err != nil || !slices.Equal(admin.Roles(&res.User.User), []string{"admin", "user"}) {
		t.Fatalf("%+v, %v", res, err)
	}
	// With headers it is a call on behalf of somebody.
	for header, status := range map[*http.Header]int{{}: 401, new(s.bob.Header()): 403} {
		_, err = s.admins.API.CreateUser.Call(t.Context(), admin.CreateUserInput{Email: "x@example.com", Name: "X"}, betterauth.WithHeader(*header))
		if e, ok := errors.AsType[*betterauth.Error](err); !ok || e.Status != status {
			t.Errorf("got %v, want status %d", err, status)
		}
	}
}

// hasher refuses one password and counts.
type hasher struct {
	betterauthtest.Hasher
	calls atomic.Int32
}

var errHasher = errors.New("rejected by hasher")

func (h *hasher) Hash(ctx context.Context, password string) (string, error) {
	h.calls.Add(1)
	if password == "rejected-password" {
		return "", errHasher
	}
	return h.Hasher.Hash(ctx, password)
}

func TestCreateUserFails(t *testing.T) {
	t.Parallel()
	h := &hasher{}
	errAccount := errors.New("rejected by account hook")
	failAccount := true
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) {
		c.EmailPassword.Hasher = h
		c.DatabaseHooks.Account.BeforeCreate = func(ctx context.Context, a *betterauth.Account) error {
			if r, ok := betterauth.RequestFrom(ctx); ok && r.Path == "/admin/create-user" && failAccount {
				return errAccount
			}
			return nil
		}
	})
	create := func(email, password string) error {
		_, err := s.admins.API.CreateUser.Call(t.Context(), admin.CreateUserInput{Email: email, Name: "X", Password: password})
		return err
	}
	before := h.calls.Load()
	if err := create("long@example.com", strings.Repeat("x", 129)); !errors.Is(err, betterauth.ErrPasswordTooLong) {
		t.Error(err)
	}
	if h.calls.Load() != before {
		t.Error("a password that is too long was hashed")
	}
	if err := create("hash@example.com", "rejected-password"); !errors.Is(err, errHasher) {
		t.Error(err)
	}
	if err := create("account@example.com", password); !errors.Is(err, errAccount) {
		t.Error(err)
	}
	failAccount = false
	for _, email := range []string{"hash@example.com", "account@example.com"} {
		if err := create(email, password); err != nil {
			t.Errorf("%s was left behind: %v", email, err)
		}
	}
}

func TestCreateUserValidation(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) {
		c.User.Validate = func(ctx context.Context, src betterauth.Provisioning) error {
			u := src.User
			if src.Method == "admin" && (src.Action != betterauth.ActionCreateUser || db.InTransaction(ctx)) {
				t.Errorf("action %q, in a transaction: %t", src.Action, db.InTransaction(ctx))
			}
			if src.Method == "admin" && strings.HasSuffix(u.Email, "@blocked.com") {
				return &betterauth.Rejection{Reason: "admin_create_blocked", Description: "This email domain is not allowed"}
			}
			return nil
		}
	})
	r := s.root.Post(t, "/admin/create-user", body{"name": "X", "email": "new@blocked.com", "password": password}).Want(t, 403)
	if r.Code() != "admin_create_blocked" {
		t.Errorf("code %q", r.Code())
	}
	s.root.Post(t, "/admin/create-user", body{"name": "X", "email": "ok@allowed.com", "password": password}).Want(t, 200)
}

func TestGetUser(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	if u := s.root.Get(t, "/admin/get-user?id="+s.bobID).Want(t, 200).Decode[user](t); u.Email != "bob@example.com" {
		t.Errorf("%+v", u)
	}
	s.root.Get(t, "/admin/get-user?id=unknown").WantError(t, 404, betterauth.ErrUserNotFound)
}

type page struct {
	Users  []user `json:"users"`
	Total  int    `json:"total"`
	Limit  *int   `json:"limit"`
	Offset *int   `json:"offset"`
}

func (p page) names() string {
	var names []string
	for _, u := range p.Users {
		names = append(names, u.Name)
	}
	return strings.Join(names, " ")
}

func TestListUsers(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	_, carol := s.join(t, "Carol", "admin,user")
	s.join(t, "Dan")
	s.root.Post(t, "/admin/ban-user", body{"userId": carol}).Want(t, 200)
	const root = "test user"

	for query, want := range map[string]struct {
		names string
		total int
	}{
		"sortBy=name":                                                                    {"Bob Carol Dan " + root, 4},
		"sortBy=name&sortDirection=desc":                                                 {root + " Dan Carol Bob", 4},
		"sortBy=name&limit=2":                                                            {"Bob Carol", 4},
		"sortBy=name&limit=1&offset=1":                                                   {"Carol", 4},
		"searchField=name&searchValue=aro":                                               {"Carol", 1},
		"searchField=name&searchOperator=starts_with&searchValue=D":                      {"Dan", 1},
		"searchValue=.com&searchOperator=ends_with&sortBy=name&limit=1":                  {"Bob", 4},
		"filterField=role&filterValue=admin":                                             {root, 1},
		"filterField=role&filterValue=admin&filterOperator=contains&sortBy=name":         {"Carol " + root, 2},
		"filterField=role&filterValue=user&filterOperator=ne&sortBy=name":                {"Carol " + root, 2},
		"filterField=banned&filterValue=false&sortBy=name":                               {"Bob Dan " + root, 3},
		"filterField=banned&filterValue=true":                                            {"Carol", 1},
		"filterField=name&filterOperator=in&filterValue=Bob&filterValue=Dan&sortBy=name": {"Bob Dan", 2},
		"filterField=name&filterOperator=not_in&filterValue=Bob&sortBy=name":             {"Carol Dan " + root, 3},
		"sortBy=name&filterField=id&filterOperator=ne&filterValue=" + s.bobID:            {"Carol Dan " + root, 3},
		"sortBy=name&filterField=_id&filterOperator=ne&filterValue=" + s.bobID:           {"Carol Dan " + root, 3},
		"searchValue=test&filterField=role&filterValue=admin":                            {root, 1},
		"filterField=unknown&filterValue=x":                                              {"", 0},
		"filterField=name&filterOperator=in&filterValue=Bob":                             {"", 0},
		"sortBy=unknown": {"", 0},
	} {
		got := s.root.Get(t, "/admin/list-users?"+query).Want(t, 200).Decode[page](t)
		if got.names() != want.names || got.Total != want.total {
			t.Errorf("%s: %q of %d, want %q of %d", query, got.names(), got.Total, want.names, want.total)
		}
	}
	if p := s.root.Get(t, "/admin/list-users?limit=2&offset=x").Decode[page](t); p.Limit == nil || *p.Limit != 2 || p.Offset != nil || len(p.Users) != 2 {
		t.Errorf("%+v", p)
	}
	s.root.Get(t, "/admin/list-users?filterOperator=like").Want(t, 400)

	res, err := s.admins.API.ListUsers.Call(t.Context(), admin.ListUsersInput{FilterField: "banned", FilterValue: false, Limit: 2}, betterauth.WithHeader(s.root.Header()))
	if err != nil || len(res.Users) != 2 || res.Total != 3 {
		t.Errorf("%+v, %v", res, err)
	}
}

// What is in a hidden column shows neither in the answer nor in which users it has.
func TestListUsersByHiddenColumn(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{
			{Name: "note", Kind: db.KindString, Nullable: true, Hidden: true, DBName: "internal_note"},
			{Name: "city", Kind: db.KindString, Nullable: true},
		}
	})
	if _, err := s.Users.Update(t.Context(), s.bobID, db.Patch{"note": "vip", "city": "Bern"}); err != nil {
		t.Fatal(err)
	}
	for query, want := range map[string]int{
		"filterField=city&filterValue=Bern":                         1,
		"sortBy=city":                                               2,
		"filterField=note&filterValue=vip":                          0,
		"filterField=internal_note&filterValue=vip":                 0,
		"filterField=note&filterOperator=starts_with&filterValue=v": 0,
		"filterField=note&filterOperator=ne&filterValue=other":      0,
		"sortBy=note":          0,
		"sortBy=internal_note": 0,
	} {
		if got := s.root.Get(t, "/admin/list-users?"+query).Want(t, 200).Decode[page](t); got.Total != want || len(got.Users) != want {
			t.Errorf("%s: %q of %d, want %d", query, got.names(), got.Total, want)
		}
	}
}

// A user must not be able to store a value that breaks the list for everybody.
func TestListUsersWithDeepValue(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "settings", Kind: db.KindJSON, Nullable: true}}
	})
	for _, depth := range []int{9_999, 9_899} {
		nested := strings.Repeat("[", depth) + strings.Repeat("]", depth)
		s.bob.Post(t, "/update-user", jsontext.Value(`{"settings":`+nested+`}`))
		s.root.Get(t, "/admin/list-users").Want(t, 200)
	}
	if name := s.DB().Driver().Name(); name == "mssql" || name == "mysql" {
		return // they refuse it: columns of 8000 bytes, JSON with 100 levels
	}
	if u, err := s.Users.Get(t.Context(), s.bobID); err != nil || u.Extra["settings"] == nil {
		t.Errorf("nothing was stored: %v", err)
	}
}

func TestSetRole(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	set := func(id string, role any) *betterauthtest.Reply {
		return s.root.Post(t, "/admin/set-role", body{"userId": id, "role": role})
	}
	if u := userOf(t, set(s.bobID, "admin")); u.Role != "admin" {
		t.Errorf("role %q", u.Role)
	}
	s.bob.Get(t, "/admin/list-users").Want(t, 200)
	if u := userOf(t, set(s.bobID, []string{"user", "admin"})); u.Role != "user,admin" {
		t.Errorf("role %q", u.Role)
	}
	s.bob.Get(t, "/admin/list-users").Want(t, 200)
	userOf(t, set(s.bobID, "user"))
	s.bob.Get(t, "/admin/list-users").Want(t, 403)
	set("unknown", "admin").WantError(t, 404, betterauth.ErrUserNotFound)
}

func TestUpdateUser(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	update := func(id string, data body) *betterauthtest.Reply {
		return s.root.Post(t, "/admin/update-user", body{"userId": id, "data": data})
	}
	u := update(s.bobID, body{"name": "Robert", "custom": "dropped", "role": []string{"member", "user"}}).Want(t, 200).Decode[user](t)
	if u.Name != "Robert" || u.Role != "member,user" {
		t.Errorf("%+v", u)
	}
	u = update(s.bobID, body{"email": "Bob2@Example.com", "emailVerified": true}).Want(t, 200).Decode[user](t)
	if u.Email != "bob2@example.com" || !u.EmailVerified {
		t.Errorf("%+v", u)
	}
	// Setting the address a user already has is not a conflict.
	update(s.bobID, body{"email": "bob2@example.com"}).Want(t, 200)
	update(s.bobID, body{"email": betterauthtest.TestUser().Email}).WantError(t, 400, betterauth.ErrUserAlreadyExistsUseAnotherEmail)
	update(s.bobID, body{"email": "nonsense"}).WantError(t, 400, betterauth.ErrInvalidEmail)
	update(s.bobID, body{}).WantError(t, 400, admin.ErrNoDataToUpdate)
	update(s.bobID, body{"password": "x"}).WantError(t, 400, admin.ErrPasswordCannotBeUpdated)
	update(s.bobID, body{"id": "x"}).WantError(t, 400, admin.ErrUserIDCannotBeUpdated)
	update(s.bobID, body{"role": []any{"user", 1}}).WantError(t, 400, admin.ErrInvalidRoleType)
	update("unknown", body{"name": "X"}).WantError(t, 404, betterauth.ErrUserNotFound)
	if _, err := s.Users.Get(t.Context(), s.bobID); err != nil {
		t.Error(err)
	}
}

func TestUpdateUserBans(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	update := func(id string, data body) *betterauthtest.Reply {
		return s.root.Post(t, "/admin/update-user", body{"userId": id, "data": data})
	}
	for _, yes := range []any{true, "true"} {
		update(s.rootID, body{"banned": yes}).WantError(t, 400, admin.ErrCannotBanYourself)
		s.bob.SignIn(t, "bob@example.com", password)
		if u := update(s.bobID, body{"banned": yes, "banReason": "Violation"}).Want(t, 200).Decode[user](t); !u.Banned {
			t.Errorf("%+v", u)
		}
		if sessions, err := s.Sessions.AllByUser(t.Context(), s.bobID); err != nil || len(sessions) != 0 {
			t.Errorf("%d sessions after the ban, %v", len(sessions), err)
		}
		update(s.bobID, body{"banned": false}).Want(t, 200)
	}
}

func TestBan(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newSite(t, admin.Config{BannedMessageFunc: func(_ context.Context, u *betterauth.User) (string, error) {
			return "Banned: " + admin.BanReason(u), nil
		}})
		ban := func(data body) user {
			t.Helper()
			data["userId"] = s.bobID
			return userOf(t, s.root.Post(t, "/admin/ban-user", data))
		}
		s.bob.Get(t, "/list-sessions").Want(t, 200)
		if u := ban(body{}); !u.Banned || *u.BanReason != "No reason" || u.BanExpires != nil {
			t.Errorf("%+v", u)
		}
		s.bob.Get(t, "/list-sessions").Want(t, 401)

		if u := ban(body{"banReason": "Test reason", "banExpiresIn": 24 * 60 * 60}); *u.BanReason != "Test reason" || u.BanExpires == nil {
			t.Errorf("%+v", u)
		}
		if r := s.signIn(t, "bob@example.com", password).WantError(t, 403, admin.ErrBannedUser); r.Message() != "Banned: Test reason" {
			t.Errorf("message %q", r.Message())
		}
		time.Sleep(24*time.Hour + time.Second)
		s.signIn(t, "bob@example.com", password).Want(t, 200)
		if u, err := s.Users.Get(t.Context(), s.bobID); err != nil || admin.Banned(u) || admin.BanReason(u) != "" || admin.BanExpires(u) != nil {
			t.Errorf("an expired ban stays: %+v, %v", u, err)
		}

		// A ban without a duration does not keep the end of an earlier one.
		s.root.SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)
		ban(body{"banExpiresIn": 60 * 60})
		time.Sleep(2 * time.Hour)
		if u := ban(body{}); u.BanExpires != nil {
			t.Errorf("%+v", u)
		}
		s.signIn(t, "bob@example.com", password).WantError(t, 403, admin.ErrBannedUser)

		// It also holds outside of a request.
		if _, err := s.Sessions.Create(t.Context(), betterauth.SessionParams{UserID: s.bobID}); !errors.Is(err, admin.ErrBannedUser) {
			t.Error(err)
		}
		u := userOf(t, s.root.Post(t, "/admin/unban-user", body{"userId": s.bobID}))
		if u.Banned || u.BanReason != nil || u.BanExpires != nil {
			t.Errorf("%+v", u)
		}
		s.signIn(t, "bob@example.com", password).Want(t, 200)
		s.root.Post(t, "/admin/ban-user", body{"userId": s.rootID}).WantError(t, 400, admin.ErrCannotBanYourself)
		for _, path := range []string{"/admin/ban-user", "/admin/unban-user"} {
			s.root.Post(t, path, body{"userId": "unknown"}).WantError(t, 404, betterauth.ErrUserNotFound)
		}
	})
}

// A sign-in lifts a ban that has ended, but not one that was added a moment ago.
func TestBanDuringSignIn(t *testing.T) {
	t.Parallel()
	var again func()
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) {
		c.DatabaseHooks.User.BeforeUpdate = func(_ context.Context, u *betterauth.Update[betterauth.User]) error {
			set := u.Set

			if f := again; f != nil && set["banned"] == false {
				again = nil
				f()
			}
			return nil
		}
	})
	if _, err := s.Users.Update(t.Context(), s.bobID, db.Patch{"banned": true, "banExpires": time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	again = func() { s.root.Post(t, "/admin/ban-user", body{"userId": s.bobID}).Want(t, 200) }
	s.signIn(t, "bob@example.com", password).WantError(t, 403, admin.ErrBannedUser)
	if u, err := s.Users.Get(t.Context(), s.bobID); err != nil || !admin.Banned(u) || admin.BanExpires(u) != nil {
		t.Errorf("%+v, %v", u, err)
	}
}

func TestBanDefaults(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{DefaultBanReason: "Spam", DefaultBanExpiresIn: time.Hour, BannedMessage: "Go away"})
	u := userOf(t, s.root.Post(t, "/admin/ban-user", body{"userId": s.bobID}))
	if *u.BanReason != "Spam" || u.BanExpires == nil {
		t.Errorf("%+v", u)
	}
	if r := s.signIn(t, "bob@example.com", password); r.Message() != "Go away" {
		t.Errorf("message %q", r.Message())
	}
}

func TestBannedSocialSignIn(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{BannedMessage: "Banned: Test reason"}, func(c *betterauth.Config) {
		c.TrustedOrigins = []string{"https://frontend.example.com"}
	})
	s.Google.SetUser(map[string]any{"sub": "bob", "email": "bob@example.com", "email_verified": true, "name": "Bob"})
	if _, err := s.Users.Update(t.Context(), s.bobID, db.Patch{"emailVerified": true, "banned": true}); err != nil {
		t.Fatal(err)
	}
	flow := func(errorCallbackURL string) *url.URL {
		c := s.Client()
		in := body{"provider": "google", "callbackURL": "/x"}
		if errorCallbackURL != "" {
			in["errorCallbackURL"] = errorCallbackURL
		}
		r := c.Post(t, "/sign-in/social", in).Want(t, 200)
		u, err := url.Parse(c.Follow(t, r.Decode[map[string]any](t)["url"].(string)).Location())
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if u := flow(""); u.Query().Get("error") != "BANNED_USER" {
		t.Errorf("redirected to %s", u)
	}
	u := flow("https://frontend.example.com/auth-error")
	if u.Host != "frontend.example.com" || u.Path != "/auth-error" || u.Query().Get("error") != "BANNED_USER" || u.Query().Get("error_description") != "Banned: Test reason" {
		t.Errorf("redirected to %s", u)
	}
}

func TestBannedIDTokenSignIn(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{BannedMessage: "Custom message"}, func(c *betterauth.Config) {
		c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error {
			u.Extra["banned"] = u.Email == "banned@example.com"
			return nil
		}
	})
	token, err := s.Google.IDToken(map[string]any{"sub": "banned", "email": "banned@example.com", "email_verified": true, "name": "Banned"})
	if err != nil {
		t.Fatal(err)
	}
	r := s.Client().Post(t, "/sign-in/social", body{"provider": "google", "idToken": body{"token": token}}).WantError(t, 403, admin.ErrBannedUser)
	if r.Message() != "Custom message" {
		t.Errorf("message %q", r.Message())
	}
}

func TestImpersonate(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	type state struct {
		Session *struct {
			UserID         string  `json:"userId"`
			ImpersonatedBy *string `json:"impersonatedBy"`
		} `json:"session"`
		User user `json:"user"`
	}
	before := s.root.Cookie("better-auth.session_token")
	r := s.root.Post(t, "/admin/impersonate-user", body{"userId": s.bobID}).Want(t, 200)
	if got := r.Decode[state](t); got.User.ID != s.bobID || got.Session.UserID != s.bobID || got.Session.ImpersonatedBy == nil || *got.Session.ImpersonatedBy != s.rootID {
		t.Errorf("%s", r.Body)
	}
	if got := s.root.Get(t, "/get-session").Decode[state](t); got.User.ID != s.bobID {
		t.Errorf("signed in as %+v", got.User)
	}
	s.root.Get(t, "/admin/list-users").Want(t, 403)

	// Bob does not see the session, administrators do.
	if got := s.bob.Get(t, "/list-sessions").Want(t, 200).Decode[[]any](t); len(got) != 1 {
		t.Errorf("%d sessions", len(got))
	}
	if sessions, err := s.Sessions.AllByUser(t.Context(), s.bobID); err != nil || len(sessions) != 2 {
		t.Errorf("%d sessions, %v", len(sessions), err)
	}

	r = s.root.Post(t, "/admin/stop-impersonating", nil).Want(t, 200)
	if got := r.Decode[state](t); got.User.ID != s.rootID {
		t.Errorf("%s", r.Body)
	}
	if s.root.Cookie("better-auth.session_token") != before || s.root.Cookie("better-auth.admin_session") != "" {
		t.Errorf("cookies %v", s.root.CookieNames())
	}
	s.root.Get(t, "/admin/list-users").Want(t, 200)
	if sessions, err := s.Sessions.AllByUser(t.Context(), s.bobID); err != nil || len(sessions) != 1 {
		t.Errorf("%d sessions, %v", len(sessions), err)
	}
	s.root.Post(t, "/admin/stop-impersonating", nil).Want(t, 400)
	s.Client().Post(t, "/admin/stop-impersonating", nil).Want(t, 401)
	s.root.Post(t, "/admin/impersonate-user", body{"userId": "unknown"}).WantError(t, 404, betterauth.ErrUserNotFound)

	// The way back needs the signed cookie of the same administrator.
	s.root.Post(t, "/admin/impersonate-user", body{"userId": s.bobID}).Want(t, 200)
	forged := s.root.Clone()
	token, _, _ := strings.Cut(before, ".")
	forged.SetCookie("better-auth.admin_session", token+":.c2lnbmF0dXJl")
	forged.Post(t, "/admin/stop-impersonating", nil).Want(t, 500)
	forged.SetCookie("better-auth.admin_session", "")
	forged.Post(t, "/admin/stop-impersonating", nil).Want(t, 500)
}

func TestImpersonationExpiresIn(t *testing.T) {
	t.Parallel()
	for want, c := range map[time.Duration]admin.Config{time.Hour: {}, 30 * 24 * time.Hour: {ImpersonationExpiresIn: 30 * 24 * time.Hour}} {
		synctest.Test(t, func(t *testing.T) {
			s := newSite(t, c, func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() })
			s.root.Post(t, "/admin/impersonate-user", body{"userId": s.bobID}).Want(t, 200)
			stolen := s.root.Clone()
			time.Sleep(want - time.Minute)
			if got := s.root.Get(t, "/get-session").Want(t, 200); string(got.Body) == "null" {
				t.Errorf("%v: ended early", want)
			}
			if err := s.Sessions.DeleteByUser(t.Context(), s.bobID); err != nil {
				t.Fatal(err)
			}
			if got := stolen.Get(t, "/get-session").Want(t, 200); string(got.Body) != "null" {
				t.Errorf("%v: still valid after all sessions were revoked", want)
			}
			s.root.SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)
			s.root.Post(t, "/admin/impersonate-user", body{"userId": s.bobID}).Want(t, 200)
			time.Sleep(want + time.Second)
			if got := s.root.Get(t, "/get-session").Want(t, 200); string(got.Body) != "null" {
				t.Errorf("%v: still valid", want)
			}
		})
	}
}

func TestImpersonateAdmins(t *testing.T) {
	t.Parallel()
	roles := access.Roles{
		"super-admin": access.NewRole(admin.Statements()),
		"admin":       admin.AdminRole(),
		"user":        access.NewRole(),
	}
	t.Run("default", func(t *testing.T) {
		t.Parallel()
		s := newSite(t, admin.Config{})
		_, other := s.join(t, "Other", "user,admin")
		s.root.Post(t, "/admin/impersonate-user", body{"userId": other}).WantError(t, 403, admin.ErrCannotImpersonateAdmins)
	})
	t.Run("with the permission", func(t *testing.T) {
		t.Parallel()
		s := newSite(t, admin.Config{Roles: roles})
		_, other := s.join(t, "Other", "admin")
		super, _ := s.join(t, "Super", "super-admin")
		super.Post(t, "/admin/impersonate-user", body{"userId": other}).Want(t, 200)
		s.root.Post(t, "/admin/impersonate-user", body{"userId": other}).WantError(t, 403, admin.ErrCannotImpersonateAdmins)
	})
	t.Run("allowed for all", func(t *testing.T) {
		t.Parallel()
		s := newSite(t, admin.Config{AllowImpersonatingAdmins: true})
		_, other := s.join(t, "Other", "admin")
		s.root.Post(t, "/admin/impersonate-user", body{"userId": other}).Want(t, 200)
	})
	t.Run("by user id", func(t *testing.T) {
		t.Parallel()
		c := admin.Config{AdminUserIDs: []string{"chosen"}}
		s := newSite(t, c, func(c *betterauth.Config) {
			c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error {
				if u.Name == "Chosen" {
					u.ID = "chosen"
				}
				return nil
			}
		})
		chosen, id := s.join(t, "Chosen")
		if id != "chosen" {
			t.Fatalf("id %q", id)
		}
		s.root.Post(t, "/admin/impersonate-user", body{"userId": id}).WantError(t, 403, admin.ErrCannotImpersonateAdmins)
		chosen.Post(t, "/admin/impersonate-user", body{"userId": s.rootID}).Want(t, 200)
	})
}

func TestUserSessions(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	s.signIn(t, "bob@example.com", password).Want(t, 200)
	list := func() []string {
		t.Helper()
		var tokens []string
		res := s.root.Post(t, "/admin/list-user-sessions", body{"userId": s.bobID}).Want(t, 200).Decode[admin.ListUserSessionsResult](t)
		for _, v := range res.Sessions {
			tokens = append(tokens, v.Token)
		}
		return tokens
	}
	tokens := list()
	if len(tokens) != 2 {
		t.Fatalf("%d sessions", len(tokens))
	}
	success := func(r *betterauthtest.Reply) bool { return r.Want(t, 200).Decode[betterauth.SuccessResult](t).Success }
	if !success(s.root.Post(t, "/admin/revoke-user-session", body{"sessionToken": tokens[0]})) {
		t.Error("no success")
	}
	if left := list(); !slices.Equal(left, tokens[1:]) {
		t.Errorf("left %v", left)
	}
	if !success(s.root.Post(t, "/admin/revoke-user-sessions", body{"userId": s.bobID})) || len(list()) != 0 {
		t.Error("sessions are left")
	}
}

func TestVetoedDeletions(t *testing.T) {
	t.Parallel()
	veto := func(context.Context) error { return betterauth.ErrCancelWrite }
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) {
		c.DatabaseHooks.Session.BeforeDelete = func(ctx context.Context, _ *betterauth.Session) error { return veto(ctx) }
		c.DatabaseHooks.User.BeforeDelete = func(ctx context.Context, _ *betterauth.User) error { return veto(ctx) }
	})
	sessions, err := s.Sessions.AllByUser(t.Context(), s.bobID)
	if err != nil || len(sessions) != 1 {
		t.Fatal(sessions, err)
	}
	r := s.root.Post(t, "/admin/revoke-user-session", body{"sessionToken": sessions[0].Token}).Want(t, 200)
	if string(r.Body) != `{"success":false}` {
		t.Errorf("%s", r.Body)
	}
	s.root.Post(t, "/admin/remove-user", body{"userId": s.bobID}).WantError(t, 400, betterauth.ErrFailedToDeleteUser)
	s.bob.Get(t, "/list-sessions").Want(t, 200)
}

func TestSetUserPassword(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	set := func(id, password string) *betterauthtest.Reply {
		return s.root.Post(t, "/admin/set-user-password", body{"userId": id, "newPassword": password})
	}
	if r := set(s.bobID, "new password").Want(t, 200); string(r.Body) != `{"status":true}` {
		t.Errorf("%s", r.Body)
	}
	s.signIn(t, "bob@example.com", "new password").Want(t, 200)
	s.signIn(t, "bob@example.com", password).Want(t, 401)

	res, err := s.admins.API.CreateUser.Call(t.Context(), admin.CreateUserInput{Email: "none@example.com", Name: "None"})
	if err != nil {
		t.Fatal(err)
	}
	set(res.User.ID, "new password").Want(t, 200)
	s.signIn(t, "none@example.com", "new password").Want(t, 200)
	if a, err := s.Accounts.Credential(t.Context(), res.User.ID); err != nil || a.AccountID != res.User.ID {
		t.Errorf("%+v, %v", a, err)
	}

	set("", "new password").WantError(t, 400, betterauth.ErrValidationError)
	set(s.bobID, "").WantError(t, 400, betterauth.ErrValidationError)
	set(s.bobID, "1234567").WantError(t, 400, betterauth.ErrPasswordTooShort)
	set(s.bobID, strings.Repeat("a", 129)).WantError(t, 400, betterauth.ErrPasswordTooLong)
	set("unknown", "new password").WantError(t, 404, betterauth.ErrUserNotFound)
}

func TestRemoveUser(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	s.root.Post(t, "/admin/remove-user", body{"userId": s.rootID}).WantError(t, 400, admin.ErrCannotRemoveYourself)
	if r := s.root.Post(t, "/admin/remove-user", body{"userId": s.bobID}).Want(t, 200); string(r.Body) != `{"success":true}` {
		t.Errorf("%s", r.Body)
	}
	s.bob.Get(t, "/list-sessions").Want(t, 401)
	s.root.Post(t, "/admin/remove-user", body{"userId": s.bobID}).WantError(t, 404, betterauth.ErrUserNotFound)
}

func TestRemoveUserFromSecondaryStorage(t *testing.T) {
	t.Parallel()
	kv := db.NewMemoryKV()
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) { c.SecondaryStorage = kv })
	token := s.bob.Get(t, "/get-session").Want(t, 200).Decode[betterauth.GetSessionResult](t).Session.Token
	if _, ok, err := kv.Get(t.Context(), token); !ok || err != nil {
		t.Fatal("the session is not in the storage", err)
	}
	s.root.Post(t, "/admin/remove-user", body{"userId": s.bobID}).Want(t, 200)
	if _, ok, err := kv.Get(t.Context(), token); ok || err != nil {
		t.Error("the session is still in the storage", err)
	}
	if r := s.bob.Get(t, "/get-session").Want(t, 200); string(r.Body) != "null" {
		t.Errorf("session %s", r.Body)
	}
}

func TestWithoutPermission(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{})
	for path, tc := range map[string]struct {
		data body
		want *betterauth.Error
	}{
		"/admin/get-user?id=" + s.bobID: {nil, admin.ErrNotAllowedToGetUser},
		"/admin/list-users?limit=2":     {nil, admin.ErrNotAllowedToListUsers},
		"/admin/create-user":            {body{"name": "X", "email": "x@example.com"}, admin.ErrNotAllowedToCreateUsers},
		"/admin/update-user":            {body{"data": body{"name": "X"}}, admin.ErrNotAllowedToUpdateUsers},
		"/admin/set-role":               {body{"role": "admin"}, admin.ErrNotAllowedToChangeRole},
		"/admin/ban-user":               {body{}, admin.ErrNotAllowedToBanUsers},
		"/admin/unban-user":             {body{}, admin.ErrNotAllowedToBanUsers},
		"/admin/impersonate-user":       {body{}, admin.ErrNotAllowedToImpersonateUsers},
		"/admin/list-user-sessions":     {body{}, admin.ErrNotAllowedToListSessions},
		"/admin/revoke-user-session":    {body{"sessionToken": "x"}, admin.ErrNotAllowedToRevokeSessions},
		"/admin/revoke-user-sessions":   {body{}, admin.ErrNotAllowedToRevokeSessions},
		"/admin/set-user-password":      {body{"newPassword": "new password"}, admin.ErrNotAllowedToSetPassword},
		"/admin/remove-user":            {body{}, admin.ErrNotAllowedToDeleteUsers},
	} {
		t.Run(strings.TrimPrefix(strings.SplitN(path, "?", 2)[0], "/admin/"), func(t *testing.T) {
			t.Parallel()
			method, data := http.MethodGet, any(nil)
			if tc.data != nil {
				tc.data["userId"] = s.bobID
				method, data = http.MethodPost, tc.data
			}
			s.bob.Do(t, method, path, data).WantError(t, 403, tc.want)
			if r := s.Client().Do(t, method, path, data).Want(t, 401); len(r.Body) != 0 {
				t.Errorf("body %s", r.Body)
			}
		})
	}
}

// Custom roles.

const orderCreate, orderUpdateMany access.Permission = "order:create", "order:update-many"

func customRoles() access.Roles {
	control := access.New(admin.Statements(), orderCreate, orderUpdateMany)
	return access.Roles{
		"admin":   control.MustRole(admin.AdminRole(), orderCreate),
		"user":    control.MustRole(),
		"support": control.MustRole(admin.UserUpdate),
		"creator": control.MustRole(admin.UserCreate),
	}
}

func TestCustomRoles(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{Roles: customRoles()})
	support, supportID := s.join(t, "Support", "support")
	creator, _ := s.join(t, "Creator", "creator")

	update := func(c *betterauthtest.Client, data body) *betterauthtest.Reply {
		return c.Post(t, "/admin/update-user", body{"userId": supportID, "data": data})
	}
	if u := update(support, body{"name": "Renamed"}).Want(t, 200).Decode[user](t); u.Name != "Renamed" {
		t.Errorf("%+v", u)
	}
	update(support, body{"role": "admin"}).WantError(t, 403, admin.ErrNotAllowedToChangeRole)
	update(support, body{"banned": true, "banReason": "x"}).WantError(t, 403, admin.ErrNotAllowedToBanUsers)
	update(support, body{"banExpires": nil}).WantError(t, 403, admin.ErrNotAllowedToBanUsers)
	update(support, body{"email": "new@example.com", "emailVerified": true}).WantError(t, 403, admin.ErrNotAllowedToSetEmail)
	update(support, body{"emailVerified": true}).WantError(t, 403, admin.ErrNotAllowedToSetEmail)
	update(support, body{"phoneNumber": "+15550000001"}).WantError(t, 403, admin.ErrNotAllowedToSetPhoneNumber)
	update(support, body{"phoneNumberVerified": true}).WantError(t, 403, admin.ErrNotAllowedToSetPhoneNumber)
	update(s.root, body{"role": "unknown"}).WantError(t, 400, admin.ErrUnknownRole)
	if u := update(s.root, body{"role": "creator"}).Want(t, 200).Decode[user](t); u.Role != "creator" {
		t.Errorf("%+v", u)
	}

	create := func(c *betterauthtest.Client, email string, data body) *betterauthtest.Reply {
		data["name"], data["email"] = "New", email
		return c.Post(t, "/admin/create-user", data)
	}
	if u := userOf(t, create(creator, "a@example.com", body{})); u.Role != "user" {
		t.Errorf("%+v", u)
	}
	create(creator, "b@example.com", body{"role": "admin"}).WantError(t, 403, admin.ErrNotAllowedToChangeRole)
	create(creator, "b@example.com", body{"data": body{"role": "admin"}}).WantError(t, 403, admin.ErrNotAllowedToChangeRole)
	create(creator, "b@example.com", body{"data": body{"banned": true}}).WantError(t, 403, admin.ErrNotAllowedToBanUsers)
	create(s.root, "b@example.com", body{"data": body{"role": "unknown"}}).WantError(t, 400, admin.ErrUnknownRole)
	create(s.root, "b@example.com", body{"role": "unknown"}).WantError(t, 400, admin.ErrUnknownRole)
	if u := userOf(t, create(s.root, "b@example.com", body{"data": body{"role": "support"}})); u.Role != "support" {
		t.Errorf("%+v", u)
	}
	if u := userOf(t, create(s.root, "c@example.com", body{"role": "support"})); u.Role != "support" {
		t.Errorf("%+v", u)
	}
	for _, role := range []any{"unknown", []string{"user", "unknown"}} {
		s.root.Post(t, "/admin/set-role", body{"userId": supportID, "role": role}).WantError(t, 400, admin.ErrUnknownRole)
	}
	support.Get(t, "/admin/list-users").Want(t, 403)
}

func TestHasPermission(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{Roles: customRoles()})
	if _, err := s.Users.Update(t.Context(), s.bobID, db.Patch{"banned": true}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		in   admin.HasPermissionInput
		want bool
	}{
		{"user", admin.HasPermissionInput{UserID: s.rootID, Requested: access.Request(admin.UserCreate)}, true},
		{"user, several", admin.HasPermissionInput{UserID: s.rootID, Requested: access.Request(admin.UserCreate, orderCreate)}, true},
		{"user, not granted", admin.HasPermissionInput{UserID: s.rootID, Requested: access.Request(orderUpdateMany)}, false},
		{"user, one not granted", admin.HasPermissionInput{UserID: s.rootID, Requested: access.Request(admin.UserCreate, orderUpdateMany)}, false},
		{"role", admin.HasPermissionInput{Role: "admin", Requested: access.Request(admin.UserCreate, orderCreate)}, true},
		{"other role", admin.HasPermissionInput{Role: "user", Requested: access.Request(orderCreate)}, false},
		{"several roles", admin.HasPermissionInput{Role: "user,admin", Requested: access.Request(orderCreate)}, true},
		{"role before user", admin.HasPermissionInput{UserID: s.bobID, Role: "admin", Requested: access.Request(admin.UserCreate)}, true},
		{"lesser role before user", admin.HasPermissionInput{UserID: s.rootID, Role: "user", Requested: access.Request(admin.UserCreate)}, false},
		{"banned user", admin.HasPermissionInput{UserID: s.bobID, Requested: access.Request(admin.UserCreate)}, false},
		{"nothing", admin.HasPermissionInput{Role: "admin", Requested: access.Request()}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := s.admins.API.HasPermission.Call(t.Context(), tc.in)
			if err != nil || res.Success != tc.want {
				t.Errorf("%+v, %v, want %t", res, err, tc.want)
			}
		})
	}
	r := s.root.Post(t, "/admin/has-permission", body{"role": "user", "permissions": body{"user": []string{"create"}}}).Want(t, 200)
	if string(r.Body) != `{"error":null,"success":true}` {
		t.Errorf("a session counts more than the role: %s", r.Body)
	}
	s.Client().Post(t, "/admin/has-permission", body{"role": "admin", "permissions": body{"user": []string{"create"}}}).Want(t, 401)
	s.root.Post(t, "/admin/has-permission", body{"permission": body{"user": []string{"create"}}}).Want(t, 400)

	root, err := s.Users.Get(t.Context(), s.rootID)
	if err != nil {
		t.Fatal(err)
	}
	if !s.admins.Allows(root, admin.UserBan, orderCreate) || s.admins.Allows(root, orderUpdateMany) || s.admins.Allows(root) {
		t.Error("Allows differs from the endpoint")
	}
	if !s.admins.Allows(root, access.Any(orderUpdateMany, orderCreate)) {
		t.Error("Allows takes no rules")
	}
}

func TestHasPermissionWithSerialIDs(t *testing.T) {
	t.Parallel()
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs })
	s.root.Post(t, "/admin/has-permission", body{"role": "admin", "permissions": body{"user": []string{"create"}}}).Want(t, 200)
	in := admin.HasPermissionInput{Requested: access.Request(admin.UserList)}
	for id, want := range map[string]string{"": "user id or role is required", "NaN": "user not found"} {
		in.UserID = id
		if _, err := s.admins.API.HasPermission.Call(t.Context(), in); err == nil || err.Error() != want {
			t.Errorf("%q: %v", id, err)
		}
	}
}

func TestRevocationWithCookieCache(t *testing.T) {
	t.Parallel()
	loadsCache := func(ctx context.Context, r *betterauth.Request) error {
		if strings.HasPrefix(r.Path, "/admin/") {
			_, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
			return err
		}
		return nil
	}
	s := newSite(t, admin.Config{}, func(c *betterauth.Config) {
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, ExpiresIn: 5 * time.Minute}
		c.Hooks.Before = loadsCache
	})
	demoted, demotedID := s.join(t, "Demoted", "admin")
	demoted.SignIn(t, "demoted@example.com", password)
	userOf(t, s.root.Post(t, "/admin/set-role", body{"userId": demotedID, "role": "user"}))
	if u := userOf(t, demoted.Get(t, "/get-session")); u.Role != "admin" {
		t.Fatalf("the cached role is %q, so this test shows nothing", u.Role)
	}
	demoted.Post(t, "/admin/set-role", body{"userId": demotedID, "role": "admin"}).Want(t, 403)
	demoted.Post(t, "/admin/impersonate-user", body{"userId": s.bobID}).Want(t, 403)
	if r := demoted.Post(t, "/admin/has-permission", body{"permissions": body{"user": []string{"set-role"}}}).Want(t, 200); !strings.Contains(string(r.Body), `"success":false`) {
		t.Errorf("%s", r.Body)
	}
	if u := userOf(t, demoted.Get(t, "/get-session?disableCookieCache=true")); u.Role != "user" {
		t.Errorf("role %q", u.Role)
	}

	banned, bannedID := s.join(t, "Banned", "admin")
	banned.SignIn(t, "banned@example.com", password)
	userOf(t, s.root.Post(t, "/admin/ban-user", body{"userId": bannedID}))
	banned.Get(t, "/admin/list-users").Want(t, 401)
}

func TestConfig(t *testing.T) {
	t.Parallel()
	for want, c := range map[string]admin.Config{
		"invalid admin roles: other": {AdminRoles: []string{"Admin", "other"}},
		"must not be negative":       {ImpersonationExpiresIn: -1},
	} {
		_, err := betterauth.New(t.Context(), betterauth.Config{Secret: betterauthtest.Secret, BaseURL: betterauthtest.BaseURL, Plugins: []betterauth.Plugin{admin.New(c)}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %s", err, want)
		}
	}
	s := newSite(t, admin.Config{DefaultRole: "admin"})
	if _, err := s.Users.Update(t.Context(), s.bobID, db.Patch{"role": nil}); err != nil {
		t.Fatal(err)
	}
	s.bob.Get(t, "/admin/list-users").Want(t, 200)
}
