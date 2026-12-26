package apikey_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

type body = map[string]any

// site is a server with the plugin and the test user signed in.
type site struct {
	*betterauthtest.Instance
	keys   *apikey.Plugin
	user   *betterauthtest.Client
	userID string
}

func newSite(t *testing.T, c apikey.Config, configure ...func(*betterauth.Config)) *site {
	t.Helper()
	s := &site{keys: apikey.New(c)}
	configure = append([]func(*betterauth.Config){func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{s.keys} }}, configure...)
	s.Instance = betterauthtest.New(t, configure...)
	u, err := s.Users.ByEmail(t.Context(), betterauthtest.TestUser().Email)
	if err != nil {
		t.Fatal(err)
	}
	s.userID = u.ID
	s.user = s.SignIn(t)
	return s
}

// create makes a key from Go for the test user.
func (s *site) create(t *testing.T, in apikey.CreateInput) *apikey.CreatedKey {
	t.Helper()
	if in.UserID == "" {
		in.UserID = s.userID
	}
	k, err := s.keys.API.Create.Call(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return &k
}

// post creates a key like a client does.
func (s *site) post(t *testing.T, in body) *betterauthtest.Reply {
	t.Helper()
	return s.user.Post(t, "/api-key/create", in)
}

func (s *site) verify(t *testing.T, key string) (*apikey.Key, error) {
	t.Helper()
	return s.keys.Verify(t.Context(), apikey.VerifyInput{Key: key})
}

func (s *site) mustVerify(t *testing.T, key string) *apikey.Key {
	t.Helper()
	k, err := s.verify(t, key)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// stored returns the key as its owner sees it.
func (s *site) stored(t *testing.T, id string) *apikey.Key {
	t.Helper()
	k := s.user.Get(t, "/api-key/get?id="+id).Want(t, 200).Decode[apikey.Key](t)
	return &k
}

func wantError(t *testing.T, err error, status int, want *betterauth.Error) {
	t.Helper()
	e, ok := errors.AsType[*betterauth.Error](err)
	if !ok || !errors.Is(err, want) || e.Status != status {
		t.Fatalf("got %v, want %d %s", err, status, want.Code)
	}
}

func TestCreate(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{EnableMetadata: true})
	k := s.post(t, body{}).Want(t, 200).Decode[struct {
		apikey.Key
		Secret string `json:"key"`
	}](t)
	if !regexp.MustCompile(`^[a-zA-Z]{64}$`).MatchString(k.Secret) {
		t.Errorf("key %q", k.Secret)
	}
	if k.ReferenceID != s.userID || k.ConfigID != "default" || k.Name != nil || k.Prefix != nil || k.Start == nil || *k.Start != k.Secret[:6] ||
		!k.Enabled || !k.RateLimitEnabled || *k.RateLimitMax != 10 || *k.RateLimitTimeWindow != 86_400_000 || k.ExpiresAt != nil ||
		k.Remaining != nil || k.Metadata != nil || k.Permissions != nil {
		t.Errorf("%+v", k)
	}
	row, err := s.DB().First[apikey.Key](t.Context(), db.Eq("id", k.ID))
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256([]byte(k.Secret)); row.Hash != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Errorf("stored %q", row.Hash)
	}

	s.post(t, body{"name": "ci", "prefix": "ci_", "expiresIn": 86_400, "metadata": body{"a": []any{1.0}}}).Want(t, 200)
	s.Client().Post(t, "/api-key/create", body{}).WantError(t, 401, apikey.ErrUnauthorizedSession)
	s.post(t, body{"userId": s.userID}).WantError(t, 401, apikey.ErrUnauthorizedSession)
	s.post(t, body{"prefix": "with space"}).WantError(t, 400, betterauth.ErrValidationError)
	for name, v := range map[string]any{
		"refillAmount": 1, "refillInterval": 1, "rateLimitMax": 15, "rateLimitTimeWindow": 1001, "rateLimitEnabled": false, "remaining": 10,
		"permissions": body{"files": []string{"read"}},
	} {
		s.post(t, body{name: v}).WantError(t, 400, apikey.ErrServerOnlyProperty)
	}
}

func TestCreateFromGo(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{EnableMetadata: true, Permissions: access.Statements{"files": {"read"}}})
	call := func(in apikey.CreateInput, opts ...betterauth.CallOption) error {
		_, err := s.keys.API.Create.Call(t.Context(), in, opts...)
		return err
	}
	wantError(t, call(apikey.CreateInput{}), 401, apikey.ErrUnauthorizedSession)
	if err := call(apikey.CreateInput{}, betterauth.WithHeader(s.user.Header())); err != nil {
		t.Error(err)
	}
	wantError(t, call(apikey.CreateInput{Remaining: new(int64(1))}, betterauth.WithHeader(s.user.Header())), 400, apikey.ErrServerOnlyProperty)

	if k := s.create(t, apikey.CreateInput{}); k.ReferenceID != s.userID || !k.RateLimitEnabled || !reflect.DeepEqual(k.Permissions, apikey.Permissions{"files": {"read"}}) {
		t.Errorf("%+v", k)
	}
	k := s.create(t, apikey.CreateInput{
		Name: "all", Prefix: "all_", RateLimitEnabled: new(false), RateLimitMax: new(int64(15)), RateLimitTimeWindow: new(int64(1000)),
		Remaining: new(int64(10)), RefillAmount: new(int64(100)), RefillInterval: new(int64(5000)),
		Permissions: access.Statements{"files": {"read", "write"}, "users": {"read"}}, Metadata: map[string]any{"test": "test"}, ExpiresIn: 7 * 86_400,
	})
	if *k.Name != "all" || !strings.HasPrefix(k.Secret, "all_") || *k.Prefix != "all_" || *k.Start != k.Secret[:6] || k.RateLimitEnabled || *k.RateLimitMax != 15 ||
		*k.RateLimitTimeWindow != 1000 || *k.Remaining != 10 || *k.RefillAmount != 100 || *k.RefillInterval != 5000 || k.LastRefillAt != nil {
		t.Errorf("%+v", k)
	}
	if d := time.Until(*k.ExpiresAt); d < 7*24*time.Hour-time.Minute || d > 7*24*time.Hour {
		t.Errorf("expires in %v", d)
	}
	stored := s.stored(t, k.ID)
	k.Key.Hash, k.Extra, stored.Extra = "", nil, nil
	if !reflect.DeepEqual(stored, &k.Key) {
		t.Errorf("stored %+v\nwant   %+v", stored, k.Key)
	}

	// A refill does not make up for an explicit or missing number of uses.
	for want, in := range map[*int64]apikey.CreateInput{
		nil:             {RefillAmount: new(int64(10)), RefillInterval: new(int64(1000))},
		new(int64(0)):   {Remaining: new(int64(0)), RefillAmount: new(int64(10)), RefillInterval: new(int64(1000))},
		new(int64(100)): {Remaining: new(int64(100))},
	} {
		if got := s.create(t, in).Remaining; !reflect.DeepEqual(got, want) {
			t.Errorf("remaining %v, want %v", got, want)
		}
	}
	wantError(t, call(apikey.CreateInput{UserID: s.userID, RefillAmount: new(int64(10))}), 400, apikey.ErrRefillIntervalRequired)
	wantError(t, call(apikey.CreateInput{UserID: s.userID, RefillInterval: new(int64(10))}), 400, apikey.ErrRefillAmountRequired)
}

func TestCreateRules(t *testing.T) {
	t.Parallel()
	const day = 86_400
	for name, tc := range map[string]struct {
		config apikey.Config
		in     body
		want   *betterauth.Error // nil is success
	}{
		"name required":                 {apikey.Config{RequireName: true}, body{}, apikey.ErrNameRequired},
		"empty name required":           {apikey.Config{RequireName: true}, body{"name": ""}, apikey.ErrNameRequired},
		"name given":                    {apikey.Config{RequireName: true}, body{"name": "x"}, nil},
		"name too short":                {apikey.Config{MinNameLength: 5}, body{"name": "test"}, apikey.ErrInvalidNameLength},
		"name too long":                 {apikey.Config{}, body{"name": strings.Repeat("x", 33)}, apikey.ErrInvalidNameLength},
		"prefix too short":              {apikey.Config{MinPrefixLength: 5}, body{"prefix": "test"}, apikey.ErrInvalidPrefixLength},
		"prefix too long":               {apikey.Config{}, body{"prefix": strings.Repeat("x", 33)}, apikey.ErrInvalidPrefixLength},
		"expires too soon":              {apikey.Config{}, body{"expiresIn": day / 2}, apikey.ErrExpiresInTooSmall},
		"expires too late":              {apikey.Config{}, body{"expiresIn": 366 * day}, apikey.ErrExpiresInTooLarge},
		"expires soon if configured":    {apikey.Config{MinExpiresIn: time.Minute}, body{"expiresIn": 60}, nil},
		"custom expiry disabled":        {apikey.Config{DisableCustomExpiry: true}, body{"expiresIn": 10_000}, apikey.ErrCustomExpirationDisabled},
		"metadata disabled":             {apikey.Config{}, body{"metadata": body{"a": 1}}, apikey.ErrMetadataDisabled},
		"metadata is text":              {apikey.Config{EnableMetadata: true}, body{"metadata": "invalid"}, apikey.ErrInvalidMetadata},
		"metadata is null":              {apikey.Config{}, body{"metadata": nil}, nil},
		"unknown configuration":         {apikey.Config{}, body{"configId": "unknown"}, nil},
		"unknown without a default one": {apikey.Config{ID: "public"}, body{"configId": "unknown"}, apikey.ErrNoDefaultConfiguration},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newSite(t, tc.config).post(t, tc.in)
			if tc.want == nil {
				r.Want(t, 200)
			} else {
				r.WantError(t, 400, tc.want)
			}
		})
	}
}

func TestCreateDefaults(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{
		Prefix: "app_", KeyLength: 20, StartLength: 3, ExpiresIn: time.Hour, RateLimit: betterauth.RateLimitRule{Max: -1, Window: time.Second},
		PermissionsFunc: func(_ context.Context, owner string) (access.Statements, error) {
			return access.Statements{"user": {owner}}, nil
		},
	})
	k := s.create(t, apikey.CreateInput{})
	if len(k.Secret) != 24 || *k.Prefix != "app_" || *k.Start != "app" || k.RateLimitEnabled || *k.RateLimitMax != 10 || *k.RateLimitTimeWindow != 1000 ||
		time.Until(*k.ExpiresAt) > time.Hour || !k.Allows(access.Statements{"user": {s.userID}}) {
		t.Errorf("%+v", k)
	}
	if k := s.create(t, apikey.CreateInput{Prefix: "own-"}); *k.Prefix != "own-" || !strings.HasPrefix(k.Secret, "own-") {
		t.Errorf("%+v", k)
	}

	s = newSite(t, apikey.Config{StartLength: -1, Storage: secret.Plain, GenerateKey: func(_ context.Context, prefix string) (string, error) {
		return prefix + "generated-" + strings.Repeat("x", 64), nil
	}})
	k = s.create(t, apikey.CreateInput{Prefix: "p_"})
	if k.Start != nil || k.Secret != "p_generated-"+strings.Repeat("x", 64) {
		t.Errorf("%+v", k)
	}
	if row, err := s.DB().First[apikey.Key](t.Context()); err != nil || row.Hash != k.Secret {
		t.Errorf("stored %+v, %v", row, err)
	}
	s.mustVerify(t, k.Secret)
}

func TestCreateNeedsLiveSession(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{}, func(c *betterauth.Config) {
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, ExpiresIn: 5 * time.Minute}
	})
	id := s.post(t, body{}).Want(t, 200).Decode[apikey.Key](t).ID
	if err := s.Sessions.DeleteByUser(t.Context(), s.userID); err != nil {
		t.Fatal(err)
	}
	if s.user.Cookie("better-auth.session_data") == "" {
		t.Fatal("no cached session, so this test shows nothing")
	}
	s.user.Clone().Post(t, "/api-key/create", body{}).WantError(t, 401, apikey.ErrUnauthorizedSession)
	s.user.Clone().Post(t, "/api-key/update", body{"keyId": id, "name": "x"}).WantError(t, 401, apikey.ErrUnauthorizedSession)
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{EnableMetadata: true})
	k := s.create(t, apikey.CreateInput{Name: "before", Metadata: body{"a": 1.0}})
	update := func(in body) *betterauthtest.Reply {
		in["keyId"] = k.ID
		return s.user.Post(t, "/api-key/update", in)
	}
	if got := update(body{"name": "after"}).Want(t, 200).Decode[apikey.Key](t); *got.Name != "after" || !reflect.DeepEqual(got.Metadata, body{"a": 1.0}) {
		t.Errorf("%+v", got)
	}
	if r := update(body{"enabled": false, "expiresIn": 7 * 86_400, "metadata": body{"test": "test-123"}}).Want(t, 200); strings.Contains(string(r.Body), `"key"`) {
		t.Errorf("the hash is in %s", r.Body)
	}
	got := s.stored(t, k.ID)
	if got.Enabled || got.ExpiresAt == nil || !reflect.DeepEqual(got.Metadata, body{"test": "test-123"}) || got.LastRequest != nil {
		t.Errorf("%+v", got)
	}
	_, err := s.verify(t, k.Secret)
	wantError(t, err, 401, apikey.ErrKeyDisabled)
	if got := update(body{"expiresIn": nil, "metadata": nil, "enabled": true}).Want(t, 200).Decode[apikey.Key](t); got.ExpiresAt != nil || got.Metadata != nil {
		t.Errorf("%+v", got)
	}

	update(body{}).WantError(t, 400, apikey.ErrNoValuesToUpdate)
	update(body{"name": ""}).WantError(t, 400, apikey.ErrInvalidNameLength)
	update(body{"name": strings.Repeat("x", 33)}).WantError(t, 400, apikey.ErrInvalidNameLength)
	update(body{"metadata": "invalid"}).WantError(t, 400, apikey.ErrInvalidMetadata)
	update(body{"expiresIn": 100}).WantError(t, 400, apikey.ErrExpiresInTooSmall)
	update(body{"expiresIn": 400 * 86_400}).WantError(t, 400, apikey.ErrExpiresInTooLarge)
	update(body{"remaining": 5}).WantError(t, 400, apikey.ErrServerOnlyProperty)
	update(body{"permissions": nil}).WantError(t, 400, apikey.ErrServerOnlyProperty)
	update(body{"userId": "other", "name": "x"}).WantError(t, 401, apikey.ErrUnauthorizedSession)
	s.Client().Post(t, "/api-key/update", body{"keyId": k.ID, "name": "x"}).WantError(t, 401, apikey.ErrUnauthorizedSession)
	s.user.Post(t, "/api-key/update", body{"keyId": "unknown", "name": "x"}).WantError(t, 404, apikey.ErrKeyNotFound)
}

func TestUpdateFromGo(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{})
	k := s.create(t, apikey.CreateInput{Remaining: new(int64(100))})
	update := func(in apikey.UpdateInput) (apikey.Key, error) {
		in.KeyID, in.UserID = k.ID, s.userID
		return s.keys.API.Update.Call(t.Context(), in)
	}
	must := func(in apikey.UpdateInput) *apikey.Key {
		t.Helper()
		k, err := update(in)
		if err != nil {
			t.Fatal(err)
		}
		return &k
	}
	if got := must(apikey.UpdateInput{Name: new("renamed")}); *got.Remaining != 100 || got.LastRequest != nil || *got.Name != "renamed" {
		t.Errorf("a rename counts as a use: %+v", got)
	}
	got := must(apikey.UpdateInput{Remaining: new(int64(50)), RefillAmount: new(int64(10)), RefillInterval: new(int64(1000)), Permissions: opt.Of(access.Statements{"files": {"read"}})})
	if *got.Remaining != 50 || *got.RefillAmount != 10 || *got.RefillInterval != 1000 || !got.Allows(access.Permission("files:read")) || got.Allows() {
		t.Errorf("%+v", got)
	}
	if got := must(apikey.UpdateInput{Permissions: opt.Null[access.Statements](), RateLimitMax: new(int64(3)), RateLimitTimeWindow: new(int64(4)), RateLimitEnabled: new(false)}); got.Permissions != nil ||
		*got.RateLimitMax != 3 || *got.RateLimitTimeWindow != 4 || got.RateLimitEnabled {
		t.Errorf("%+v", got)
	}
	_, err := update(apikey.UpdateInput{RefillInterval: new(int64(1000))})
	wantError(t, err, 400, apikey.ErrRefillAmountRequired)
	_, err = update(apikey.UpdateInput{RefillAmount: new(int64(1000))})
	wantError(t, err, 400, apikey.ErrRefillIntervalRequired)
	_, err = s.keys.API.Update.Call(t.Context(), apikey.UpdateInput{KeyID: k.ID, Name: new("x")})
	wantError(t, err, 401, apikey.ErrUnauthorizedSession)

	s = newSite(t, apikey.Config{DisableCustomExpiry: true})
	k = s.create(t, apikey.CreateInput{})
	_, err = update(apikey.UpdateInput{ExpiresIn: opt.Of(1000.0)})
	wantError(t, err, 400, apikey.ErrCustomExpirationDisabled)
}

func TestGetAndDelete(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{EnableMetadata: true})
	k := s.create(t, apikey.CreateInput{Metadata: struct {
		Plan string `json:"plan"`
	}{"pro"}, Permissions: access.Statements{"files": {"read"}}})
	r := s.user.Get(t, "/api-key/get?id="+k.ID).Want(t, 200)
	got := r.Decode[apikey.Key](t)
	if got.ID != k.ID || !reflect.DeepEqual(got.Permissions, k.Permissions) || strings.Contains(string(r.Body), `"key"`) {
		t.Errorf("%s", r.Body)
	}
	if m, err := got.DecodeMetadata[struct {
		Plan string `json:"plan"`
	}](); err != nil || m.Plan != "pro" {
		t.Errorf("metadata %+v, %v", m, err)
	}
	other := s.Client()
	other.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@example.com", Password: "password1234"})
	other.Get(t, "/api-key/get?id="+k.ID).WantError(t, 404, apikey.ErrKeyNotFound)
	other.Post(t, "/api-key/delete", body{"keyId": k.ID}).WantError(t, 404, apikey.ErrKeyNotFound)
	other.Post(t, "/api-key/update", body{"keyId": k.ID, "name": "mine"}).WantError(t, 404, apikey.ErrKeyNotFound)
	s.user.Get(t, "/api-key/get?id=unknown").WantError(t, 404, apikey.ErrKeyNotFound)

	s.Client().Post(t, "/api-key/delete", body{"keyId": k.ID}).Want(t, 401)
	if _, err := s.keys.API.Delete.Call(t.Context(), apikey.DeleteInput{KeyID: k.ID}); err == nil {
		t.Error("deleted without a session")
	}
	if r := s.user.Post(t, "/api-key/delete", body{"keyId": k.ID}).Want(t, 200); string(r.Body) != `{"success":true}` {
		t.Errorf("%s", r.Body)
	}
	s.user.Post(t, "/api-key/delete", body{"keyId": k.ID}).WantError(t, 404, apikey.ErrKeyNotFound)
	_, err := s.verify(t, k.Secret)
	wantError(t, err, 401, apikey.ErrInvalidKey)
}

func TestDeleteBannedUser(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{}, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "banned", Kind: db.KindBool, Nullable: true}}
	})
	k := s.create(t, apikey.CreateInput{})
	if _, err := s.Users.Update(t.Context(), s.userID, db.Patch{"banned": true}); err != nil {
		t.Fatal(err)
	}
	s.user.Post(t, "/api-key/delete", body{"keyId": k.ID}).WantError(t, 401, apikey.ErrUserBanned)
}

func TestList(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]apikey.Config{"database": {}, "secondary storage": {Location: apikey.InSecondaryStorage, SecondaryStorage: db.NewMemoryKV()}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c.EnableMetadata = true
				s := newSite(t, c)
				for _, name := range []string{"b", "d", "a", "c"} {
					s.create(t, apikey.CreateInput{Name: name, Metadata: body{"n": name}})
					time.Sleep(time.Second)
				}
				s.create(t, apikey.CreateInput{UserID: "somebody else"})
				list := func(query string) (names string, res apikey.ListResult) {
					t.Helper()
					res = s.user.Get(t, "/api-key/list?"+query).Want(t, 200).Decode[apikey.ListResult](t)
					for _, k := range res.Keys {
						if !reflect.DeepEqual(k.Metadata, body{"n": *k.Name}) || k.ReferenceID != s.userID {
							t.Errorf("%+v", k)
						}
						names += *k.Name
					}
					return names, res
				}
				for query, want := range map[string]string{
					"sortBy=createdAt":                            "bdac",
					"sortBy=createdAt&sortDirection=desc":         "cadb",
					"sortBy=name":                                 "abcd",
					"sortBy=name&sortDirection=desc":              "dcba",
					"sortBy=name&limit=2":                         "ab",
					"sortBy=name&limit=2&offset=2":                "cd",
					"sortBy=name&offset=1":                        "bcd",
					"sortBy=name&offset=100":                      "",
					"sortBy=name&limit=0":                         "",
					"sortBy=createdAt&sortDirection=desc&limit=3": "cad",
				} {
					names, res := list(query)
					if names != want || res.Total != 4 || (res.Limit != nil) != strings.Contains(query, "limit") || (res.Offset != nil) != strings.Contains(query, "offset") {
						t.Errorf("%s: %q of %d, want %q", query, names, res.Total, want)
					}
				}
				s.user.Get(t, "/api-key/list?limit=x").WantError(t, 400, betterauth.ErrValidationError)
				s.user.Get(t, "/api-key/list?limit=-1").WantError(t, 400, betterauth.ErrValidationError)
				s.Client().Get(t, "/api-key/list").Want(t, 401)
				if _, err := s.keys.API.List.Call(t.Context(), apikey.ListInput{}); err == nil {
					t.Error("listed without a session")
				}
				if res, err := s.keys.API.List.Call(t.Context(), apikey.ListInput{Limit: new(1)}, betterauth.WithHeader(s.user.Header())); err != nil || len(res.Keys) != 1 {
					t.Errorf("%+v, %v", res, err)
				}
			})
		})
	}
}

func TestSerialIDs(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{}, func(c *betterauth.Config) { c.Advanced.IDs = db.SerialIDs })
	id := s.post(t, body{}).Want(t, 200).Decode[apikey.Key](t).ID
	res := s.user.Get(t, "/api-key/list").Want(t, 200).Decode[apikey.ListResult](t)
	if res.Total != 1 || res.Keys[0].ID != id {
		t.Errorf("%+v", res)
	}
}

func TestLegacyMetadata(t *testing.T) {
	t.Parallel()
	for name, read := range map[string]func(t *testing.T, s *site, k *apikey.CreatedKey) any{
		"get": func(t *testing.T, s *site, k *apikey.CreatedKey) any { return s.stored(t, k.ID).Metadata },
		"list": func(t *testing.T, s *site, k *apikey.CreatedKey) any {
			return s.user.Get(t, "/api-key/list").Want(t, 200).Decode[apikey.ListResult](t).Keys[0].Metadata
		},
		"update": func(t *testing.T, s *site, k *apikey.CreatedKey) any {
			return s.user.Post(t, "/api-key/update", body{"keyId": k.ID, "name": "x"}).Want(t, 200).Decode[apikey.Key](t).Metadata
		},
		"verify": func(t *testing.T, s *site, k *apikey.CreatedKey) any { return s.mustVerify(t, k.Secret).Metadata },
	} {
		for _, storage := range []apikey.Location{apikey.InDatabase, apikey.InBoth} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				kv := db.NewMemoryKV()
				s := newSite(t, apikey.Config{EnableMetadata: true, Location: storage, SecondaryStorage: kv})
				k := s.create(t, apikey.CreateInput{Metadata: body{"scope": "read"}})
				if err := kv.Delete(t.Context(), "api-key:"+hashOf(k.Secret)); err != nil {
					t.Fatal(err)
				}
				if err := kv.Delete(t.Context(), "api-key:by-id:"+k.ID); err != nil {
					t.Fatal(err)
				}
				// Text is encoded once more, like the old version did.
				if _, err := s.DB().UpdateAll[apikey.Key](t.Context(), db.Patch{"metadata": `{"scope":"legacy"}`}, db.Eq("id", k.ID)); err != nil {
					t.Fatal(err)
				}
				want := body{"scope": "legacy"}
				if got := read(t, s, k); !reflect.DeepEqual(got, want) {
					t.Errorf("read %v", got)
				}
				if row, err := s.DB().First[apikey.Key](t.Context(), db.Eq("id", k.ID)); err != nil || !reflect.DeepEqual(row.Metadata, want) {
					t.Errorf("stored %+v, %v", row.Metadata, err)
				}
			})
		}
	}
}

func hashOf(key string) string {
	sum := sha256.Sum256([]byte(key))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestDeleteExpired(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := newSite(t, apikey.Config{MinExpiresIn: time.Second})
		s.create(t, apikey.CreateInput{ExpiresIn: 60})
		s.create(t, apikey.CreateInput{ExpiresIn: 120})
		s.create(t, apikey.CreateInput{})
		count := func() int {
			t.Helper()
			n, err := s.DB().Count[apikey.Key](t.Context())
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		time.Sleep(61 * time.Second)
		if n, err := s.keys.DeleteExpired(t.Context()); n != 1 || err != nil {
			t.Errorf("deleted %d, %v", n, err)
		}
		time.Sleep(60 * time.Second)
		// Managing keys also cleans up, but not every time.
		s.user.Get(t, "/api-key/list").Want(t, 200)
		if n := count(); n != 1 {
			t.Errorf("%d keys are left", n)
		}
		if res, err := s.keys.API.DeleteExpired.Call(t.Context(), betterauth.None{}); err != nil || !res.Success || res.Error != nil {
			t.Errorf("%+v, %v", res, err)
		}
	})
}

func TestConfigurations(t *testing.T) {
	t.Parallel()
	refuse := func(context.Context, string) (bool, error) { return false, nil }
	s := newSite(t, apikey.Config{Prefix: "def_", RateLimit: betterauth.RateLimitRule{Max: -1}, Additional: []apikey.Kind{
		{ID: "public", Prefix: "pub_", RateLimit: betterauth.RateLimitRule{Max: 1, Window: time.Minute}},
		{ID: "internal", Prefix: "int_", RateLimit: betterauth.RateLimitRule{Max: 1000, Window: time.Minute}},
		{ID: "guarded", Validate: refuse},
	}})
	public, internal, standard, guarded := s.create(t, apikey.CreateInput{ConfigID: "public"}), s.create(t, apikey.CreateInput{ConfigID: "internal"}),
		s.create(t, apikey.CreateInput{}), s.create(t, apikey.CreateInput{ConfigID: "guarded"})
	if public.ConfigID != "public" || *public.Prefix != "pub_" || *public.RateLimitMax != 1 || *internal.RateLimitMax != 1000 || standard.ConfigID != "default" || *standard.Prefix != "def_" {
		t.Errorf("%+v %+v %+v", public, internal, standard)
	}
	verify := func(key, configID string) error {
		k, err := s.keys.Verify(t.Context(), apikey.VerifyInput{Key: key, ConfigID: configID})
		if err == nil && k.Name != nil {
			t.Errorf("%+v", k)
		}
		return err
	}
	wantError(t, verify(public.Secret, "internal"), 401, apikey.ErrInvalidKey)
	wantError(t, verify(public.Secret, "unknown"), 401, apikey.ErrInvalidKey)
	for _, configID := range []string{"", "internal"} {
		if err := verify(internal.Secret, configID); err != nil {
			t.Errorf("%q: %v", configID, err)
		}
	}
	for _, configID := range []string{"", "default"} {
		if err := verify(standard.Secret, configID); err != nil {
			t.Errorf("%q: %v", configID, err)
		}
	}
	// Without a configuration the rules of the key's own one apply.
	if err := verify(public.Secret, ""); err != nil {
		t.Error(err)
	}
	wantError(t, verify(public.Secret, ""), 429, apikey.ErrRateLimited)
	for _, configID := range []string{"", "guarded"} {
		wantError(t, verify(guarded.Secret, configID), 401, apikey.ErrKeyNotFound)
	}

	list := func(query string) (ids []string) {
		for _, k := range s.user.Get(t, "/api-key/list"+query).Want(t, 200).Decode[apikey.ListResult](t).Keys {
			ids = append(ids, k.ConfigID)
		}
		return ids
	}
	if all := list(""); len(all) != 4 {
		t.Errorf("listed %v", all)
	}
	if ids := list("?configId=public"); !reflect.DeepEqual(ids, []string{"public"}) {
		t.Errorf("listed %v", ids)
	}
	if ids := list("?configId=default"); !reflect.DeepEqual(ids, []string{"default"}) {
		t.Errorf("listed %v", ids)
	}
	s.user.Get(t, "/api-key/get?id="+internal.ID).WantError(t, 404, apikey.ErrKeyNotFound)
	s.user.Get(t, "/api-key/get?configId=internal&id="+internal.ID).Want(t, 200)
	if k := s.user.Post(t, "/api-key/update", body{"keyId": public.ID, "configId": "public", "name": "x"}).Want(t, 200).Decode[apikey.Key](t); k.ConfigID != "public" || *k.Name != "x" {
		t.Errorf("%+v", k)
	}
	s.user.Post(t, "/api-key/delete", body{"keyId": internal.ID}).WantError(t, 404, apikey.ErrKeyNotFound)
	s.user.Post(t, "/api-key/delete", body{"keyId": internal.ID, "configId": "internal"}).Want(t, 200)
	s.user.Get(t, "/api-key/get?configId=internal&id="+internal.ID).WantError(t, 404, apikey.ErrKeyNotFound)
}

// The validator of the default configuration says nothing about other keys.
func TestDefaultValidatorDoesNotApply(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{
		Validate:   func(context.Context, string) (bool, error) { return false, nil },
		Additional: []apikey.Kind{{ID: "open"}},
	})
	s.mustVerify(t, s.create(t, apikey.CreateInput{ConfigID: "open"}).Secret)
	_, err := s.verify(t, s.create(t, apikey.CreateInput{}).Secret)
	wantError(t, err, 401, apikey.ErrKeyNotFound)
}

func TestConfigErrors(t *testing.T) {
	t.Parallel()
	for want, c := range map[string]apikey.Config{
		"needs an ID":               {ID: "a", Additional: []apikey.Kind{{}}},
		`"a" is used twice`:         {ID: "a", Additional: []apikey.Kind{{ID: "a"}}},
		`"default" is used twice`:   {Additional: []apikey.Kind{{ID: "default"}}},
		"greater than its maximum":  {MinNameLength: 40},
		"must not be negative":      {ExpiresIn: -1},
		"Func is not supported":     {RateLimit: betterauth.RateLimitRule{Func: func(_ context.Context, r betterauth.RateLimitRule) (betterauth.RateLimitRule, error) { return r, nil }}},
		"keys are looked up":        {Storage: secret.Encrypted},
		"keeps keys in secondary s": {Location: apikey.InSecondaryStorage},
	} {
		_, err := betterauth.New(t.Context(), betterauth.Config{Secret: betterauthtest.Secret, BaseURL: betterauthtest.BaseURL, Plugins: []betterauth.Plugin{apikey.New(c)}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %s", err, want)
		}
	}
}

func TestTableOptions(t *testing.T) {
	t.Parallel()
	s := newSite(t, apikey.Config{Table: db.TableOptions{
		Name: "api_keys", Columns: map[string]string{"referenceId": "owner"},
		Extra: []*db.Column{{Name: "note", Kind: db.KindString, Nullable: true, Default: func() any { return "none" }}, {Name: "secret", Kind: db.KindString, Nullable: true, Hidden: true, Default: func() any { return "x" }}},
	}})
	k := s.create(t, apikey.CreateInput{})
	got := s.stored(t, k.ID)
	if _, leaked := got.Extra["secret"]; got.Extra["note"] != "none" || leaked {
		t.Errorf("%+v", got.Extra)
	}
	if table := s.Schema().Table("apikey"); table.Name != "api_keys" || table.Column("referenceId").Physical() != "owner" {
		t.Errorf("%+v", table)
	}
}
