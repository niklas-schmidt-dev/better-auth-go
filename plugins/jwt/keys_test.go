package jwt_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sync/errgroup"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/jose"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/jwt"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

type stored struct {
	key     jwt.Key
	private jose.JWK
}

// storedKey returns an unencrypted key that was not made by the plugin.
func storedKey(t *testing.T, alg jose.Algorithm) stored {
	t.Helper()
	key, err := jose.GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicJWK()
	if err != nil {
		t.Fatal(err)
	}
	private, err := key.PrivateJWK()
	if err != nil {
		t.Fatal(err)
	}
	public.Algorithm, private.Algorithm = "", ""
	text := func(j jose.JWK) string {
		b, err := jsonx.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return stored{jwt.Key{PublicKey: text(public), PrivateKey: text(private), Algorithm: alg, CreatedAt: time.Now().UTC()}, private}
}

// insert stores a key for alg that is age old. A legacy one has no algorithm.
func insert(t *testing.T, srv *betterauthtest.Instance, alg jose.Algorithm, legacy bool, age time.Duration) jwt.Key {
	t.Helper()
	k := storedKey(t, alg).key
	if legacy {
		k.Algorithm = ""
	}
	k.CreatedAt = k.CreatedAt.Add(-age)
	if err := srv.DB().Insert(t.Context(), &k); err != nil {
		t.Fatal(err)
	}
	return k
}

func expire(t *testing.T, srv *betterauthtest.Instance, id string, ago time.Duration) {
	t.Helper()
	if _, err := srv.DB().Update[jwt.Key](t.Context(), db.Patch{"expiresAt": time.Now().Add(-ago)}, db.Eq("id", id)); err != nil {
		t.Fatal(err)
	}
}

func plaintext(alg jose.Algorithm, additional ...jose.Algorithm) jwt.Config {
	keys := only(alg)
	keys.Storage = secret.Plain
	for _, a := range additional {
		keys.Additional = append(keys.Additional, jwt.KeyPair{Algorithm: a})
	}
	return jwt.Config{Keys: keys}
}

func storedAlgorithms(t *testing.T, srv *betterauthtest.Instance) string {
	t.Helper()
	rows, err := srv.DB().Find[jwt.Key](t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, string(r.Algorithm))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestKeySelection(t *testing.T) {
	t.Parallel()
	type key struct {
		alg     jose.Algorithm
		legacy  bool
		age     time.Duration
		expired bool
	}
	for name, test := range map[string]struct {
		config jose.Algorithm // default algorithm
		more   []jose.Algorithm
		keys   []key
		id     int // selects this key by id if positive, an unknown one if negative
		alg    jose.Algorithm
		want   int    // number of the expected key, 0 for a new one
		signs  string // with this algorithm
		err    string
	}{
		"newest":                        {keys: []key{{alg: jose.EdDSA, age: 2}, {alg: jose.EdDSA, age: 1}}, want: 2, signs: "EdDSA"},
		"by id":                         {keys: []key{{alg: jose.ES256, age: 2}, {alg: jose.EdDSA, age: 1}}, id: 1, want: 1, signs: "ES256"},
		"by id and algorithm":           {keys: []key{{alg: jose.EdDSA}}, id: 1, alg: jose.EdDSA, want: 1, signs: "EdDSA"},
		"by id and another algorithm":   {keys: []key{{alg: jose.EdDSA}}, id: 1, alg: jose.ES256, err: `has the algorithm "EdDSA", but "ES256" was asked for`},
		"by unknown id":                 {keys: []key{{alg: jose.EdDSA}}, id: -1, err: "signing key not found"},
		"by id of an expired key":       {keys: []key{{alg: jose.EdDSA, expired: true}}, id: 1, err: "has expired"},
		"newest with the algorithm":     {keys: []key{{alg: jose.EdDSA, age: 3}, {alg: jose.EdDSA, age: 2}, {alg: jose.ES256, age: 1}}, alg: jose.EdDSA, want: 2, signs: "EdDSA"},
		"stored but not configured":     {keys: []key{{alg: jose.ES256}}, alg: jose.ES256, want: 1, signs: "ES256"},
		"algorithm that is not there":   {keys: []key{{alg: jose.EdDSA}}, alg: jose.ES256, err: `none has the algorithm "ES256"`},
		"message with other algorithms": {more: []jose.Algorithm{jose.RS256}, alg: jose.ES256, err: `Keys.Algorithm ("EdDSA") and Keys.Additional (RS256). Add "ES256"`},
		"message without others":        {alg: jose.ES256, err: "Keys.Additional (none)"},
		"only an expired one matches":   {keys: []key{{alg: jose.ES256, expired: true}}, alg: jose.ES256, err: "signing key not found"},

		"default algorithm of an empty store": {config: jose.ES256, alg: jose.ES256, signs: "ES256"},
		"additional algorithm":                {more: []jose.Algorithm{jose.ES256}, alg: jose.ES256, signs: "ES256"},

		"legacy key":                          {keys: []key{{alg: jose.EdDSA, legacy: true}}, alg: jose.EdDSA, want: 1, signs: "EdDSA"},
		"legacy key of the default algorithm": {config: jose.ES256, keys: []key{{alg: jose.ES256, legacy: true}}, alg: jose.ES256, want: 1, signs: "ES256"},
		"legacy key and other algorithm":      {keys: []key{{alg: jose.EdDSA, legacy: true}}, alg: jose.ES256, err: "signing key not found"},
		"legacy key by id":                    {keys: []key{{alg: jose.EdDSA, legacy: true}}, id: 1, alg: jose.EdDSA, want: 1, signs: "EdDSA"},
		"legacy key by id with a mismatch":    {keys: []key{{alg: jose.EdDSA, legacy: true}}, id: 1, alg: jose.ES256, err: `has the algorithm "EdDSA"`},
		"newer key before a legacy one":       {keys: []key{{alg: jose.EdDSA, legacy: true, age: 2}, {alg: jose.EdDSA, age: 1}}, want: 2, signs: "EdDSA"},

		"expired key that is newer":                 {keys: []key{{alg: jose.EdDSA, age: 2}, {alg: jose.EdDSA, age: 1, expired: true}}, want: 1, signs: "EdDSA"},
		"expired key that is newer, with algorithm": {keys: []key{{alg: jose.EdDSA, age: 2}, {alg: jose.EdDSA, age: 1, expired: true}}, alg: jose.EdDSA, want: 1, signs: "EdDSA"},

		"after a change from EdDSA to ES256":     {config: jose.ES256, keys: []key{{alg: jose.EdDSA, legacy: true}}, want: 1, signs: "EdDSA"},
		"after a change from ES256 to EdDSA":     {keys: []key{{alg: jose.ES256, legacy: true}}, want: 1, signs: "ES256"},
		"legacy RSA key with PS256":              {config: jose.PS256, keys: []key{{alg: jose.RS256, legacy: true}}, want: 1, signs: "PS256"},
		"legacy RSA key after a change to EdDSA": {keys: []key{{alg: jose.RS256, legacy: true}}, want: 1, signs: "RS256"},
		"legacy RSA key after a change to ES256": {config: jose.ES256, keys: []key{{alg: jose.RS256, legacy: true}}, want: 1, signs: "RS256"},
		"legacy RSA key after a change to ES512": {config: jose.ES512, keys: []key{{alg: jose.RS256, legacy: true}}, want: 1, signs: "RS256"},
		"key of an algorithm not configured":     {config: jose.RS256, more: []jose.Algorithm{jose.EdDSA}, keys: []key{{alg: jose.ES256}}, want: 1, signs: "ES256"},
		"key created for a caller":               {config: jose.ES256, more: []jose.Algorithm{jose.EdDSA}, keys: []key{{alg: jose.EdDSA}}, signs: "ES256"},
	} {
		t.Run(strings.ReplaceAll(name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			p, srv := start(t, plaintext(test.config, test.more...))
			var rows []jwt.Key
			for _, k := range test.keys {
				row := insert(t, srv, k.alg, k.legacy, k.age*time.Minute)
				if k.expired {
					expire(t, srv, row.ID, time.Second)
				}
				rows = append(rows, row)
			}
			sel := jwt.KeySelector{Algorithm: test.alg}
			if test.id > 0 {
				sel.ID = rows[test.id-1].ID
			} else if test.id < 0 {
				sel.ID = "unknown"
			}
			got, err := p.Sign(t.Context(), map[string]any{"sub": "u1"}, jwt.SignOptions{KeySelector: sel})
			if test.err != "" {
				if err == nil || !strings.Contains(err.Error(), test.err) {
					t.Fatalf("error %v, want %q", err, test.err)
				}
				if strings.Contains(test.err, "not found") && !errors.Is(err, jwt.ErrKeyNotFound) {
					t.Error("the error is not ErrKeyNotFound")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			h := header(t, got)
			if string(h.Algorithm) != test.signs {
				t.Errorf("signed with %s, want %s", h.Algorithm, test.signs)
			}
			i := slices.IndexFunc(rows, func(k jwt.Key) bool { return k.ID == h.KeyID }) + 1
			if i != test.want {
				t.Errorf("signed with key %d, want %d", i, test.want)
			}
			// Everybody can verify it, and the next token has the same key.
			verify(t, srv, "/jwks", got)
			if _, err := p.Verify[jose.Claims](t.Context(), got, jose.Expect{}); err != nil {
				t.Error(err)
			}
			if again := sign(t, p, sel); header(t, again).KeyID != h.KeyID {
				t.Error("the next token has another key")
			}
			if n, _ := srv.DB().Count[jwt.Key](t.Context()); test.want == 0 && n != len(rows)+1 || test.want > 0 && n != len(rows) {
				t.Errorf("%d keys are stored", n)
			}
		})
	}
}

// A token whose algorithm a caller asks for must not change that of others.
func TestDefaultAlgorithmIsStable(t *testing.T) {
	t.Parallel()
	for _, pinnedFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("pinned_first=%t", pinnedFirst), func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p, srv := start(t, plaintext(jose.EdDSA, jose.ES256))
				if !pinnedFirst {
					sign(t, p, jwt.KeySelector{})
				}
				time.Sleep(time.Second)
				if h := header(t, sign(t, p, jwt.KeySelector{Algorithm: jose.ES256})); h.Algorithm != jose.ES256 {
					t.Errorf("header %+v", h)
				}
				time.Sleep(time.Second)
				first, second := header(t, sign(t, p, jwt.KeySelector{})), header(t, sign(t, p, jwt.KeySelector{}))
				if first.Algorithm != jose.EdDSA || first.KeyID != second.KeyID {
					t.Errorf("headers %+v and %+v", first, second)
				}
				if got := storedAlgorithms(t, srv); got != "ES256 EdDSA" {
					t.Errorf("stored keys: %s", got)
				}
				key, err := p.SigningKey(t.Context(), jwt.KeySelector{})
				if err != nil || key.ID() != first.KeyID || key.Algorithm() != jose.EdDSA {
					t.Errorf("SigningKey = %v, %v", key, err)
				}
			})
		})
	}
}

func TestRotation(t *testing.T) {
	t.Parallel()
	for name, store := range map[string]jwt.KeyStore{"table": nil, "store": &memoryStore{}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				p, srv := start(t, jwt.Config{Keys: jwt.Keys{RotationInterval: time.Minute, GracePeriod: time.Minute, Store: store}})
				ids := func() (out []string) {
					for _, k := range srv.Client().Get(t, "/jwks").Want(t, 200).Decode[jose.KeySet](t).Keys {
						out = append(out, k.ID)
					}
					return out
				}
				first := header(t, sign(t, p, jwt.KeySelector{})).KeyID
				time.Sleep(59 * time.Second)
				if got := header(t, sign(t, p, jwt.KeySelector{})).KeyID; got != first {
					t.Error("the key changed too early")
				}
				time.Sleep(2 * time.Second)
				second := header(t, sign(t, p, jwt.KeySelector{})).KeyID
				if second == first {
					t.Fatal("the key did not change")
				}
				if got := ids(); !slices.Equal(got, []string{first, second}) {
					t.Errorf("published %v, want %s and %s", got, first, second)
				}
				time.Sleep(59 * time.Second)
				if got := ids(); !slices.Equal(got, []string{second}) {
					t.Errorf("published %v, want %s", got, second)
				}
			})
		})
	}
}

// A key from before the column alg existed keeps its algorithm until it expires.
func TestLegacyKeyExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		c := plaintext(jose.EdDSA)
		c.Keys.GracePeriod = time.Hour
		c.ExpiresIn = 24 * time.Hour
		p, srv := start(t, c)
		legacy := insert(t, srv, jose.RS256, true, 0)
		old := sign(t, p, jwt.KeySelector{})
		if header(t, old).KeyID != legacy.ID {
			t.Fatal("the stored key is not used")
		}

		expire(t, srv, legacy.ID, time.Second)
		time.Sleep(10 * time.Second) // until the change is noticed
		current := header(t, sign(t, p, jwt.KeySelector{}))
		if current.Algorithm != jose.EdDSA || current.KeyID == legacy.ID {
			t.Errorf("header %+v", current)
		}
		if _, err := p.Verify[jose.Claims](t.Context(), old, jose.Expect{}); err != nil {
			t.Errorf("a token of the old key: %v", err)
		}
		set, err := p.KeySet(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if k, ok := set.Find(legacy.ID); !ok || k.Algorithm != jose.RS256 || len(set.Keys) != 2 {
			t.Errorf("published %+v", set)
		}

		expire(t, srv, legacy.ID, time.Hour+time.Second)
		if set, err = p.KeySet(t.Context()); err != nil || len(set.Keys) != 1 || set.Keys[0].ID != current.KeyID {
			t.Errorf("published %+v, %v", set, err)
		}
	})
}

func TestConcurrentFirstUse(t *testing.T) {
	t.Parallel()
	p, srv := start(t, jwt.Config{Keys: jwt.Keys{Additional: []jwt.KeyPair{{Algorithm: jose.ES256}}}})
	var g errgroup.Group
	for i := range 40 {
		g.Go(func() error {
			var sel jwt.KeySelector
			if i%2 == 0 {
				sel.Algorithm = jose.ES256
			}
			s, err := p.Sign(t.Context(), map[string]any{"sub": "u1"}, jwt.SignOptions{KeySelector: sel})
			if err != nil {
				return err
			}
			_, err = p.Verify[jose.Claims](t.Context(), s, jose.Expect{})
			return err
		})
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
	if got := storedAlgorithms(t, srv); got != "ES256 EdDSA" {
		t.Errorf("stored keys: %s", got)
	}
}

// The transaction holds the only connection of the test database.
func TestCreateInTransaction(t *testing.T) {
	t.Parallel()
	p, srv := start(t, jwt.Config{})
	failure := errors.New("failure")
	var lost, kept string
	err := srv.DB().InTx(t.Context(), func(ctx context.Context) (err error) {
		if lost, err = p.Sign(ctx, map[string]any{"sub": "u1"}, jwt.SignOptions{}); err != nil {
			return err
		}
		return failure
	})
	if err != failure {
		t.Fatal(err)
	}
	// The key was rolled back, so nobody may sign with it.
	err = srv.DB().InTx(t.Context(), func(ctx context.Context) (err error) {
		kept, err = p.Sign(ctx, map[string]any{"sub": "u1"}, jwt.SignOptions{})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if header(t, kept).KeyID == header(t, lost).KeyID {
		t.Error("a key that was rolled back is still in use")
	}
	verify(t, srv, "/jwks", kept)
	if got := sign(t, p, jwt.KeySelector{}); header(t, got).KeyID != header(t, kept).KeyID {
		t.Error("the committed key is not used")
	}
}

// keyring is a store that cannot create keys.
type keyring []jwt.Key

func (k keyring) Keys(context.Context) ([]jwt.Key, error) { return k, nil }

type memoryStore struct {
	mu   sync.Mutex
	keys []jwt.Key
}

func (s *memoryStore) Keys(context.Context) ([]jwt.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.keys), nil
}

func (s *memoryStore) CreateKey(_ context.Context, k *jwt.Key) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k.ID = fmt.Sprintf("key-%d", len(s.keys))
	s.keys = append(s.keys, *k)
	return nil
}

func TestStore(t *testing.T) {
	t.Parallel()
	t.Run("creates", func(t *testing.T) {
		t.Parallel()
		store := &memoryStore{}
		p, srv := start(t, jwt.Config{Keys: jwt.Keys{Store: store}})
		if got := header(t, sign(t, p, jwt.KeySelector{})); got.KeyID != "key-0" {
			t.Errorf("header %+v", got)
		}
		verify(t, srv, "/jwks", sign(t, p, jwt.KeySelector{}))
		if n, _ := srv.DB().Count[jwt.Key](t.Context()); len(store.keys) != 1 || n != 0 {
			t.Errorf("%d keys in the store, %d in the database", len(store.keys), n)
		}
	})
	t.Run("read_only", func(t *testing.T) {
		t.Parallel()
		k := storedKey(t, jose.EdDSA).key
		k.ID = "keyring-eddsa"
		c := plaintext(jose.RS256, jose.EdDSA)
		c.Keys.Store = keyring{k}
		p, srv := start(t, c)
		for range 2 {
			if h := header(t, sign(t, p, jwt.KeySelector{})); h.KeyID != k.ID || h.Algorithm != jose.EdDSA {
				t.Errorf("header %+v", h)
			}
		}
		if n, _ := srv.DB().Count[jwt.Key](t.Context()); n != 0 {
			t.Errorf("%d keys were created", n)
		}
	})
	t.Run("empty_and_read_only", func(t *testing.T) {
		t.Parallel()
		p, srv := start(t, jwt.Config{Keys: jwt.Keys{Store: keyring{}}})
		if _, err := p.SigningKey(t.Context(), jwt.KeySelector{}); !errors.Is(err, jwt.ErrKeyNotFound) {
			t.Errorf("error %v", err)
		}
		srv.Client().Get(t, "/jwks").Want(t, 500)
	})
}

func TestUnreadablePrivateKey(t *testing.T) {
	t.Parallel()
	p, srv := start(t, jwt.Config{}) // expects encrypted keys
	insert(t, srv, jose.EdDSA, false, 0)
	_, err := p.Sign(t.Context(), map[string]any{}, jwt.SignOptions{})
	if err == nil || !strings.Contains(err.Error(), "is not encrypted") || strings.Contains(err.Error(), `"d"`) {
		t.Errorf("error %v", err)
	}
	other := srv.Keys().Derive("other").Encrypt("{}")
	if _, err := srv.DB().UpdateAll[jwt.Key](t.Context(), db.Patch{"privateKey": `"` + other + `"`}, db.Ne("id", "")); err != nil {
		t.Fatal(err)
	}
	fresh, srv2 := start(t, jwt.Config{})
	k := storedKey(t, jose.EdDSA).key
	k.PrivateKey = `"` + other + `"`
	if err := srv2.DB().Insert(t.Context(), &k); err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Sign(t.Context(), map[string]any{}, jwt.SignOptions{}); err == nil || !strings.Contains(err.Error(), "another secret") {
		t.Errorf("error %v", err)
	}
}

func BenchmarkSessionToken(b *testing.B) {
	p := jwt.New(jwt.Config{})
	srv := betterauthtest.New(b, func(c *betterauth.Config) { c.Plugins = append(c.Plugins, p) })
	r, err := srv.API.GetSession.Call(b.Context(), betterauth.GetSessionInput{}, betterauth.WithHeader(srv.SignIn(b).Header()))
	if err != nil {
		b.Fatal(err)
	}
	s := &betterauth.SessionUser{Session: r.Session.Session, User: r.User.User}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := p.SessionToken(b.Context(), s); err != nil {
			b.Fatal(err)
		}
	}
}
