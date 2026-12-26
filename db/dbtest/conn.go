package dbtest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Role is a string type of its own, like models have them.
type Role string

// Address is stored as JSON.
type Address struct {
	City string   `json:"city"`
	Tags []string `json:"tags"`
}

// Person covers every kind of field.
type Person struct {
	ID        string         `db:"id"`
	Name      string         `db:"name,sortable"`
	Email     string         `db:"email,unique,sortable"`
	Verified  bool           `db:"verified,default=false"`
	Role      Role           `db:"role,default=member"`
	Image     *string        `db:"image"`
	Logins    int            `db:"logins,default=0"`
	Quota     *int64         `db:"quota,bigint"`
	Score     *float64       `db:"score"`
	Aliases   []string       `db:"aliases,null"`
	Numbers   []int64        `db:"numbers,null"`
	Address   *Address       `db:"address,json"`
	Settings  map[string]any `db:"settings,json,null"`
	LastSeen  *time.Time     `db:"lastSeen"`
	CreatedAt time.Time      `db:"createdAt,default=now"`
	UpdatedAt time.Time      `db:"updatedAt,default=now,onupdate=now"`
	Extra     db.Values      `db:",extra"`
}

// TableKey implements db.Model.
func (Person) TableKey() string { return "person" }

// Login belongs to a Person.
type Login struct {
	ID        string    `db:"id"`
	Token     string    `db:"token,unique,sortable"`
	PersonID  string    `db:"personId,index,ref=person.id"`
	ParentID  *string   `db:"parentId,ref=login.id,ondelete=noaction"`
	Uses      int       `db:"uses,default=0"`
	ExpiresAt time.Time `db:"expiresAt"`
}

// TableKey implements db.Model.
func (Login) TableKey() string { return "login" }

// Badge is what a Person has at most one of.
type Badge struct {
	ID       string `db:"id"`
	PersonID string `db:"personId,unique,ref=person.id"`
	Label    string `db:"label"`
}

// TableKey implements db.Model.
func (Badge) TableKey() string { return "badge" }

// Contact has only some columns of a Person.
type Contact struct {
	_     struct{} `db:",partial"`
	Name  string   `db:"name"`
	Email string   `db:"email"`
}

// TableKey implements db.Model.
func (Contact) TableKey() string { return "person" }

// Ticket has only some columns of a Login.
type Ticket struct {
	_        struct{} `db:",partial"`
	Token    string   `db:"token"`
	PersonID string   `db:"personId"`
}

// TableKey implements db.Model.
func (Ticket) TableKey() string { return "login" }

// ConnSchema is the resolved schema of the models. It has custom table and
// column names and columns without a struct field.
func ConnSchema(ids db.IDs) db.Schema {
	schema, err := db.ResolveSchema(db.SchemaOptions{
		IDs: ids,
		Tables: map[string]db.TableOptions{
			"person": {
				Name:    "app_people",
				Columns: map[string]string{"email": "email_address", "createdAt": "created_at"},
				Extra: []*db.Column{
					{Name: "nickname", DBName: "nick_name", Kind: db.KindString, Nullable: true, Sortable: true},
					{Name: "plan", Kind: db.KindString, Default: func() any { return "free" }, DefaultConst: true, Sortable: true},
					{Name: "seats", Kind: db.KindInt, Nullable: true},
					{Name: "trialEnd", Kind: db.KindTime, Nullable: true},
					{Name: "invitedBy", Kind: db.KindString, Nullable: true, Ref: &db.Reference{Table: "person", Column: "id", OnDelete: db.NoAction}},
					{Name: "slug", Kind: db.KindString, Nullable: true, Encode: lower, Sortable: true},
				},
			},
		},
	}, db.TableOf[Person](), db.TableOf[Login](), db.TableOf[Badge]())
	if err != nil {
		panic(err)
	}
	return schema
}

func lower(v any) (any, error) {
	s, ok := v.(string)
	if !ok {
		return v, nil
	}
	return strings.ToLower(s), nil
}

// TestConn runs a [db.Conn] on the driver, with random, UUID and serial ids.
func TestConn(t *testing.T, open func(t *testing.T, schema db.Schema, ids db.IDs) db.Driver) {
	for name, ids := range map[string]db.IDs{"RandomIDs": db.RandomIDs, "UUIDs": db.UUIDs, "SerialIDs": db.SerialIDs} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			schema := ConnSchema(ids)
			conn, err := db.NewConn(open(t, schema, ids), schema, db.ConnOptions{IDs: ids, Models: []db.Model{Person{}, Login{}, Badge{}, Contact{}, Ticket{}}})
			if err != nil {
				t.Fatal(err)
			}
			for _, tt := range []struct {
				name string
				run  func(*testing.T, *connSuite)
			}{
				{"InsertAndLoad", connInsert},
				{"Defaults", connDefaults},
				{"InsertWithID", connInsertWithID},
				{"MalformedID", connMalformedID},
				{"Unique", connUnique},
				{"Find", connFind},
				{"All", connAll},
				{"Conditions", connConditions},
				{"Join", connJoin},
				{"FindJoin", connFindJoin},
				{"Related", connRelated},
				{"PartialModels", connPartialModels},
				{"Update", connUpdate},
				{"GuardedUpdate", connGuardedUpdate},
				{"UpdateAll", connUpdateAll},
				{"Delete", connDelete},
				{"Take", connTake},
				{"TxCommit", connTxCommit},
				{"TxRollback", connTxRollback},
				{"TxShared", connTxShared},
				{"TxTakeConcurrent", connTxTakeConcurrent},
				{"TxCounterConcurrent", connTxCounterConcurrent},
				{"TxLockConcurrent", connTxLockConcurrent},
			} {
				t.Run(tt.name, func(t *testing.T) {
					t.Parallel()
					tt.run(t, &connSuite{Conn: conn, ids: ids, scope: newID()})
				})
			}
		})
	}
}

// connSuite separates the rows of parallel tests by the person's plan.
type connSuite struct {
	*db.Conn
	ids   db.IDs
	scope string
}

func (s *connSuite) mine() db.Query { return db.Eq("plan", s.scope) }

func (s *connSuite) person(t *testing.T, name string) *Person {
	t.Helper()
	p := &Person{Name: name, Email: newID() + "@example.com", Extra: db.Values{"plan": s.scope}}
	if err := s.Insert(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	return p
}

func (s *connSuite) login(t *testing.T, p *Person) *Login {
	t.Helper()
	l := &Login{Token: newID(), PersonID: p.ID, ExpiresAt: base}
	if err := s.Insert(t.Context(), l); err != nil {
		t.Fatal(err)
	}
	return l
}

func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: got %v, want %v", what, err, want)
	}
}

// missing returns an id that no row has.
func (s *connSuite) missing() string {
	switch {
	case s.ids.Serial():
		return "987654321"
	case s.ids.UUID():
		return uuid.NewV4().String()
	}
	return newID()
}

func names(people []Person) string {
	var out []string
	for _, p := range people {
		out = append(out, p.Name)
	}
	return strings.Join(out, " ")
}

func connInsert(t *testing.T, s *connSuite) {
	inviter := s.person(t, "inviter")
	seen := time.Date(2024, 5, 6, 7, 8, 9, 987_654_321, time.FixedZone("CET", 3600))
	image, quota, score := "https://example.com/a.png", int64(1)<<40, 0.5
	p := &Person{
		ID: "ignored", Name: "Ada", Email: newID() + "@Example.com", Verified: true, Role: "admin", Image: &image,
		Logins: 3, Quota: &quota, Score: &score, Aliases: []string{"a", "b,c"}, Numbers: []int64{},
		Address:  &Address{City: "Köln", Tags: []string{"home"}},
		Settings: map[string]any{"theme": "dark", "nested": []any{1.0, nil, true}},
		LastSeen: &seen, CreatedAt: seen,
		Extra: db.Values{"plan": s.scope, "nickname": "Countess", "seats": 4, "trialEnd": "2024-06-01T00:00:00.5Z", "invitedBy": inviter.ID, "slug": "ADA-L"},
	}
	if err := s.Insert(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if p.ID == "" || p.ID == "ignored" {
		t.Fatalf("id = %q", p.ID)
	}
	wantSeen := time.Date(2024, 5, 6, 6, 8, 9, 987_000_000, time.UTC)
	if !p.CreatedAt.Equal(wantSeen) || p.CreatedAt.Location() != time.UTC || !p.LastSeen.Equal(wantSeen) {
		t.Errorf("times were not brought to the stored precision: %v, %v", p.CreatedAt, p.LastSeen)
	}
	equal(t, "extra", p.Extra, db.Values{
		"plan": s.scope, "nickname": "Countess", "seats": int64(4), "trialEnd": time.Date(2024, 6, 1, 0, 0, 0, 500_000_000, time.UTC),
		"invitedBy": inviter.ID, "slug": "ada-l",
	})
	// What Insert reports is what the database holds.
	got := must(s.First[Person](t.Context(), db.Eq("id", p.ID)))(t)
	equal(t, "loaded", got, p)
}

func connDefaults(t *testing.T, s *connSuite) {
	before := time.Now().Add(-time.Second)
	p := &Person{Name: "Bob", Email: newID()}
	if err := s.Insert(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if p.Role != "member" || p.Extra["plan"] != "free" || p.CreatedAt.Before(before) || p.UpdatedAt.Before(before) {
		t.Errorf("defaults missing: %+v", p)
	}
	got := must(s.First[Person](t.Context(), db.Eq("email", p.Email)))(t)
	equal(t, "loaded", got, p)
	if got.Image != nil || got.Quota != nil || got.Aliases != nil || got.Address != nil || got.Settings != nil || got.LastSeen != nil {
		t.Errorf("NULL columns were loaded as %+v", got)
	}
	for _, name := range []string{"nickname", "seats", "trialEnd", "invitedBy", "slug"} {
		if v, ok := got.Extra[name]; !ok || v != nil {
			t.Errorf("extra %s = %v, %t, want nil", name, v, ok)
		}
	}

	wantErr(t, "unknown extra column", s.Insert(t.Context(), &Person{Name: "x", Email: newID(), Extra: db.Values{"nope": 1}}), db.ErrUnknownColumn)
	wantErr(t, "missing time", s.Insert(t.Context(), &Login{Token: newID(), PersonID: p.ID}), db.ErrNull)
	bad := &Person{Name: "x", Email: newID(), Extra: db.Values{"seats": "many"}}
	wantErr(t, "wrong type", s.Insert(t.Context(), bad), db.ErrInvalidValue)
	if bad.ID != "" {
		t.Errorf("a failed insert changed the model: %+v", bad)
	}
}

func connInsertWithID(t *testing.T, s *connSuite) {
	digest := []byte(newID())
	id := must(s.DeterministicID[Person](digest))(t)
	first := &Person{ID: id, Name: "a", Email: newID()}
	if err := s.InsertWithID(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	second := &Person{ID: id, Name: "b", Email: newID()}
	err := s.InsertWithID(t.Context(), second)
	if s.ids.Serial() {
		// The database replaces ids that are not numbers, but keeps numbers.
		if err != nil || first.ID == id || second.ID == first.ID {
			t.Errorf("serial: ids %q and %q, %v", first.ID, second.ID, err)
		}
		forced := &Person{ID: "700001", Name: "c", Email: newID()}
		if err := s.InsertWithID(t.Context(), forced); err != nil || forced.ID != "700001" {
			t.Errorf("forced id = %q, %v", forced.ID, err)
		}
	} else {
		equal(t, "kept id", first.ID, id)
		wantErr(t, "same id again", err, db.ErrUnique)
	}
	generated := &Person{Name: "d", Email: newID()}
	if err := s.InsertWithID(t.Context(), generated); err != nil || generated.ID == "" {
		t.Errorf("empty id: %q, %v", generated.ID, err)
	}
	if s.ids.UUID() {
		odd := &Person{ID: "not-a-uuid", Name: "e", Email: newID()}
		if err := s.InsertWithID(t.Context(), odd); err != nil || odd.ID == "not-a-uuid" {
			t.Errorf("malformed id: %q, %v", odd.ID, err)
		}
	}
}

func connMalformedID(t *testing.T, s *connSuite) {
	p := s.person(t, "a")
	for _, id := range []string{"", "nope", p.ID + "x", "1.5"} {
		_, err := s.First[Person](t.Context(), db.Eq("id", id))
		wantErr(t, "first "+id, err, db.ErrNotFound)
		_, err = s.Take[Person](t.Context(), db.Eq("id", id))
		wantErr(t, "take "+id, err, db.ErrNotFound)
		equal(t, "in "+id, must(s.Count[Person](t.Context(), s.mine(), db.In("id", []string{id, p.ID})))(t), 1)
		equal(t, "ne "+id, must(s.Count[Person](t.Context(), s.mine(), db.Ne("id", id)))(t), 1)
	}
	_, err := s.First[Person](t.Context(), db.Eq("id", s.missing()))
	wantErr(t, "missing", err, db.ErrNotFound)
}

func connUnique(t *testing.T, s *connSuite) {
	p, q := s.person(t, "a"), s.person(t, "b")
	err := s.Insert(t.Context(), &Person{Name: "c", Email: p.Email})
	wantErr(t, "insert", err, db.ErrUnique)
	_, err = s.Update[Person](t.Context(), db.Patch{"email": p.Email}, db.Eq("id", q.ID))
	wantErr(t, "update", err, db.ErrUnique)
	equal(t, "rows", must(s.Count[Person](t.Context(), s.mine()))(t), 2)
}

func connFind(t *testing.T, s *connSuite) {
	for _, n := range []string{"c", "a", "d", "b"} {
		s.person(t, n)
	}
	for _, tt := range []struct {
		name string
		q    []db.Query
		want string
	}{
		{"ascending", []db.Query{db.OrderBy("name")}, "a b c d"},
		{"descending", []db.Query{db.OrderByDesc("name")}, "d c b a"},
		{"limit", []db.Query{db.OrderBy("name"), db.Limit(2)}, "a b"},
		{"offset", []db.Query{db.OrderBy("name"), db.Offset(1), db.Limit(2)}, "b c"},
		{"limit zero", []db.Query{db.Limit(0)}, ""},
		{"no limit", []db.Query{db.NoLimit(), db.OrderBy("name")}, "a b c d"},
		{"no match", []db.Query{db.Eq("name", "z")}, ""},
	} {
		got, err := s.Find[Person](t.Context(), append(tt.q, s.mine())...)
		if err != nil || got == nil || names(got) != tt.want {
			t.Errorf("%s: got %q, %v, want %q", tt.name, names(got), err, tt.want)
		}
	}
	up, down := must(s.Find[Person](t.Context(), s.mine(), db.OrderBy("id")))(t), must(s.Find[Person](t.Context(), s.mine(), db.OrderByDesc("id")))(t)
	slices.Reverse(down)
	equal(t, "ids in both directions", names(up), names(down))
	first := must(s.First[Person](t.Context(), s.mine(), db.OrderByDesc("name")))(t)
	equal(t, "first by order", first.Name, "d")
	_, err := s.Find[Person](t.Context(), db.Eq("nope", 1))
	wantErr(t, "unknown column", err, db.ErrUnknownColumn)
}

func connAll(t *testing.T, s *connSuite) {
	for i := range 5 {
		s.person(t, fmt.Sprint(i))
	}
	read := func(ctx context.Context, stop int, q ...db.Query) (out string) {
		t.Helper()
		for p, err := range s.All[Person](ctx, append(q, s.mine(), db.OrderBy("name"))...) {
			if err != nil {
				t.Fatal(err)
			}
			// The connection is free for other calls in a loop.
			if n := must(s.Count[Person](ctx, db.Eq("id", p.ID)))(t); n != 1 {
				t.Errorf("count = %d", n)
			}
			if out += p.Name; len(out) == stop {
				break
			}
		}
		return out
	}
	equal(t, "all", read(t.Context(), 0), "01234")
	equal(t, "stopped", read(t.Context(), 2), "01")
	equal(t, "limited", read(t.Context(), 0, db.Limit(3)), "012")
	equal(t, "limited to one", read(t.Context(), 0, db.Limit(1)), "0")
	err := s.InTx(t.Context(), func(ctx context.Context) error {
		equal(t, "in a transaction", read(ctx, 0), "01234")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func connConditions(t *testing.T, s *connSuite) {
	image := "keep.png"
	for i, n := range []string{"alice", "bob", "carol"} {
		p := &Person{Name: n, Email: n + "." + s.scope + "@Example.com", Logins: i, Verified: i == 1, Extra: db.Values{"plan": s.scope, "seats": i * 10}}
		if i < 2 {
			p.Image = &image
		}
		if err := s.Insert(t.Context(), p); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name string
		q    db.Query
		want string
	}{
		{"named string type", db.Eq("role", Role("member")), "alice bob carol"},
		{"pointer", db.Eq("image", &image), "alice bob"},
		{"nil", db.Eq("image", nil), "carol"},
		{"nil pointer", db.Eq("image", (*string)(nil)), "carol"},
		{"not nil", db.Ne("image", nil), "alice bob"},
		{"ne skips null", db.Ne("image", "x"), "alice bob"},
		{"text for bool", db.Eq("verified", "true"), "bob"},
		{"text for int", db.Gte("logins", "1"), "bob carol"},
		{"int for int", db.Lt("logins", 1), "alice"},
		{"extra column", db.Gt("seats", 5), "bob carol"},
		{"in strings", db.In("name", []string{"alice", "carol"}), "alice carol"},
		{"in texts for ints", db.In("logins", []string{"0", "2"}), "alice carol"},
		{"not in", db.NotIn("name", []string{"alice"}), "bob carol"},
		{"in nothing", db.In("name", []string{}), ""},
		{"fold", db.Fold(db.Eq("email", strings.ToUpper("bob."+s.scope+"@example.com"))), "bob"},
		{"fold group", db.Fold(db.Or(db.Eq("name", "ALICE"), db.HasPrefix("name", "CA"))), "alice carol"},
		{"contains", db.Contains("name", "o"), "bob carol"},
		{"suffix", db.HasSuffix("name", "ice"), "alice"},
		{"or", db.Or(db.Eq("name", "alice"), db.Eq("logins", 2)), "alice carol"},
		{"nested", db.Or(db.And(db.Eq("image", image), db.Eq("logins", 0)), db.Eq("name", "carol")), "alice carol"},
		{"empty and", db.And(), "alice bob carol"},
		{"empty or", db.Or(), ""},
		{"alternative that is always true", db.Or(db.Eq("name", "x"), db.And()), "alice bob carol"},
	} {
		got, err := s.Find[Person](t.Context(), s.mine(), tt.q, db.OrderBy("name"))
		if err != nil || names(got) != tt.want {
			t.Errorf("%s: got %q, %v, want %q", tt.name, names(got), err, tt.want)
		}
		if n, err := s.Count[Person](t.Context(), s.mine(), tt.q); err != nil || n != len(got) {
			t.Errorf("%s: count = %d, %v, want %d", tt.name, n, err, len(got))
		}
	}
}

func connJoin(t *testing.T, s *connSuite) {
	ada, bob := s.person(t, "ada"), s.person(t, "bob")
	l, other := s.login(t, ada), s.login(t, bob)
	child := &Login{Token: newID(), PersonID: bob.ID, ParentID: &l.ID, ExpiresAt: base}
	if err := s.Insert(t.Context(), child); err != nil {
		t.Fatal(err)
	}
	on := db.On{Left: "personId", Right: "id"}
	gotL, gotP, err := s.FirstJoin[Login, Person](t.Context(), on, db.Eq("token", l.Token))
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "login", gotL, l)
	equal(t, "person", gotP, ada)

	gotL, _, err = s.FirstJoin[Login, Person](t.Context(), on, db.Joined(db.Eq("name", "bob"), s.mine()), db.Eq("parentId", nil))
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "joined condition", gotL.ID, other.ID)
	_, _, err = s.FirstJoin[Login, Person](t.Context(), on, db.Eq("token", l.Token), db.Joined(db.Eq("name", "bob")))
	wantErr(t, "joined row does not match", err, db.ErrNotFound)
	_, _, err = s.FirstJoin[Person, Login](t.Context(), db.On{Left: "id", Right: "personId"})
	wantErr(t, "ambiguous join", err, db.ErrInvalidQuery)

	// A unique column other than the id, looked up through an extra column.
	must(s.Update[Person](t.Context(), db.Patch{"nickname": l.Token}, db.Eq("id", bob.ID)))(t)
	gotP, gotL, err = s.FirstJoin[Person, Login](t.Context(), db.On{Left: "nickname", Right: "token"}, db.Eq("id", bob.ID))
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "person by unique column", gotP.ID, bob.ID)
	equal(t, "login by unique column", gotL, l)
	_, _, err = s.FirstJoin[Person, Login](t.Context(), db.On{Left: "nickname", Right: "token"}, db.Eq("id", s.missing()))
	wantErr(t, "no base row", err, db.ErrNotFound)

	// A table joined with itself.
	gotL, parent, err := s.FirstJoin[Login, Login](t.Context(), db.On{Left: "parentId", Right: "id"}, db.Eq("id", child.ID))
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "child", gotL.ID, child.ID)
	equal(t, "parent", parent, l)
}

// connFindJoin loads pairs of rows. One of the logins refers to nothing.
func connFindJoin(t *testing.T, s *connSuite) {
	ada, bob := s.person(t, "ada"), s.person(t, "bob")
	first := s.login(t, ada)
	for i, p := range []*Person{bob, ada, bob} {
		if err := s.Insert(t.Context(), &Login{Token: newID(), PersonID: p.ID, ParentID: &first.ID, Uses: i + 1, ExpiresAt: base}); err != nil {
			t.Fatal(err)
		}
	}
	of, uses := db.In("personId", []string{ada.ID, bob.ID}), db.OrderBy("uses")
	on := db.On{Left: "personId", Right: "id"}
	for _, tt := range []struct {
		name string
		q    []db.Query
		want string
	}{
		{"all", []db.Query{of, uses}, "0ada 1bob 2ada 3bob"},
		{"no limit", []db.Query{of, uses, db.NoLimit()}, "0ada 1bob 2ada 3bob"},
		{"descending", []db.Query{of, db.OrderByDesc("uses"), db.Limit(3)}, "3bob 2ada 1bob"},
		{"limit", []db.Query{of, uses, db.Limit(1)}, "0ada"},
		{"limit and offset", []db.Query{of, uses, db.Limit(2), db.Offset(1)}, "1bob 2ada"},
		{"condition", []db.Query{of, uses, db.Gt("uses", 1)}, "2ada 3bob"},
		{"joined condition", []db.Query{uses, db.Joined(db.Eq("name", "bob"), s.mine())}, "1bob 3bob"},
		{"joined condition and limit", []db.Query{of, uses, db.Joined(db.Eq("name", "bob")), db.Limit(1)}, "1bob"},
		{"nothing", []db.Query{of, db.Joined(db.Eq("name", "eve"))}, ""},
		{"limit of nothing", []db.Query{of, db.Limit(0)}, ""},
	} {
		logins, people, err := s.FindJoin[Login, Person](t.Context(), on, tt.q...)
		if err != nil || logins == nil || people == nil || len(logins) != len(people) {
			t.Fatalf("%s: %d logins and %d people, %v", tt.name, len(logins), len(people), err)
		}
		var got []string
		for i := range logins {
			if logins[i].PersonID != people[i].ID {
				t.Errorf("%s: login of %s joined with %s", tt.name, logins[i].PersonID, people[i].ID)
			}
			got = append(got, fmt.Sprint(logins[i].Uses, people[i].Name))
		}
		equal(t, tt.name, strings.Join(got, " "), tt.want)
	}

	// Every column arrives, and no pair shares memory with another one.
	logins, people, err := s.FindJoin[Login, Person](t.Context(), on, of, uses)
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "login", &logins[0], first)
	equal(t, "person", &people[0], ada)
	equal(t, "person of another pair", &people[2], ada)
	equal(t, "person by partial model", must(func() ([]Contact, error) {
		_, contacts, err := s.FindJoin[Ticket, Contact](t.Context(), on, of, uses, db.Limit(2))
		return contacts, err
	}())(t), []Contact{{Name: "ada", Email: ada.Email}, {Name: "bob", Email: bob.Email}})

	// A row without a counterpart is left out and takes nobody's place.
	children, parents, err := s.FindJoin[Login, Login](t.Context(), db.On{Left: "parentId", Right: "id"}, of, uses, db.Limit(2))
	if err != nil || len(children) != 2 || children[0].Uses != 1 || children[1].Uses != 2 || parents[0].ID != first.ID || parents[1].ID != first.ID {
		t.Errorf("children %+v of %+v, %v", children, parents, err)
	}
	_, _, err = s.FindJoin[Person, Login](t.Context(), db.On{Left: "id", Right: "personId"})
	wantErr(t, "ambiguous join", err, db.ErrInvalidQuery)
	err = s.InTx(t.Context(), func(ctx context.Context) error {
		added := &Login{Token: newID(), PersonID: ada.ID, Uses: 9, ExpiresAt: base}
		if err := s.Insert(ctx, added); err != nil {
			return err
		}
		logins, _, err := s.FindJoin[Login, Person](ctx, on, of, db.Eq("uses", 9))
		if err == nil && (len(logins) != 1 || logins[0].ID != added.ID) {
			t.Errorf("a transaction sees %+v", logins)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// connRelated loads people with their badge and their logins, all of them or a
// page: one query for the people and one more for each kind of related row.
func connRelated(t *testing.T, s *connSuite) {
	badge := func(p *Person) {
		if err := s.Insert(t.Context(), &Badge{PersonID: p.ID, Label: "of " + p.Name}); err != nil {
			t.Fatal(err)
		}
	}
	logins := func(p *Person, n int) {
		for i := range n {
			l := &Login{Token: newID(), PersonID: p.ID, Uses: i, ExpiresAt: base}
			if err := s.Insert(t.Context(), l); err != nil {
				t.Fatal(err)
			}
		}
	}
	everything, onlyBadge, onlyLogins := s.person(t, "a-both"), s.person(t, "b-badge"), s.person(t, "c-logins")
	s.person(t, "d-none")
	badge(everything)
	badge(onlyBadge)
	logins(everything, 3)
	logins(onlyLogins, 2)

	load := func(t *testing.T, opts ...db.Query) string {
		t.Helper()
		people := must(s.Find[Person](t.Context(), append(opts, s.mine())...))(t)
		ids := make([]string, len(people))
		for i, p := range people {
			ids[i] = p.ID
		}
		labels, uses := map[string]string{}, map[string][]int{}
		for _, b := range must(s.Find[Badge](t.Context(), db.In("personId", ids), db.NoLimit()))(t) {
			labels[b.PersonID] += "[" + b.Label + "]"
		}
		for _, l := range must(s.Find[Login](t.Context(), db.In("personId", ids), db.OrderBy("uses"), db.NoLimit()))(t) {
			uses[l.PersonID] = append(uses[l.PersonID], l.Uses)
		}
		var out []string
		for _, p := range people {
			out = append(out, fmt.Sprint(p.Name, labels[p.ID], uses[p.ID]))
		}
		return strings.Join(out, " ")
	}
	const (
		a = "a-both[of a-both][0 1 2]"
		b = "b-badge[of b-badge][]"
		c = "c-logins[0 1]"
		d = "d-none[]"
	)
	for _, tt := range []struct {
		name string
		q    []db.Query
		want string
	}{
		{"everybody", []db.Query{db.OrderBy("name")}, a + " " + b + " " + c + " " + d},
		{"descending", []db.Query{db.OrderByDesc("name")}, d + " " + c + " " + b + " " + a},
		{"limit", []db.Query{db.OrderBy("name"), db.Limit(2)}, a + " " + b},
		{"offset", []db.Query{db.OrderBy("name"), db.Offset(2), db.Limit(100)}, c + " " + d},
		{"condition", []db.Query{db.OrderBy("name"), db.Contains("name", "b")}, a + " " + b},
		{"condition, limit and offset", []db.Query{db.OrderBy("name"), db.Ne("name", "a-both"), db.Offset(1), db.Limit(1)}, c},
		{"one", []db.Query{db.Eq("id", everything.ID)}, a},
		{"nobody", []db.Query{db.Eq("name", "nobody")}, ""},
	} {
		equal(t, tt.name, load(t, tt.q...), tt.want)
	}

	// Some of the related rows, per person.
	for _, tt := range []struct {
		person *Person
		q      []db.Query
		want   []int
	}{
		{everything, []db.Query{db.Limit(2)}, []int{0, 1}},
		{everything, []db.Query{db.Limit(1), db.Gt("uses", 0)}, []int{1}},
		{onlyLogins, []db.Query{db.Limit(1)}, []int{0}},
		{onlyBadge, []db.Query{db.Limit(1)}, nil},
	} {
		var uses []int
		for _, l := range must(s.Find[Login](t.Context(), append(tt.q, db.Eq("personId", tt.person.ID), db.OrderBy("uses"))...))(t) {
			uses = append(uses, l.Uses)
		}
		equal(t, "limited logins of "+tt.person.Name, uses, tt.want)
	}
}

// connPartialModels loads some of the columns with a smaller model.
func connPartialModels(t *testing.T, s *connSuite) {
	ada, bob := s.person(t, "ada"), s.person(t, "bob")
	l := s.login(t, ada)
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	must(s.Update[Person](t.Context(), db.Patch{"updatedAt": old}, db.Eq("id", ada.ID)))(t)
	want := []Contact{{Name: "ada", Email: ada.Email}, {Name: "bob", Email: bob.Email}}
	equal(t, "first", *must(s.First[Contact](t.Context(), db.Eq("id", ada.ID)))(t), want[0])
	equal(t, "find", must(s.Find[Contact](t.Context(), s.mine(), db.OrderBy("name")))(t), want)
	equal(t, "find related", must(s.Find[Ticket](t.Context(), db.In("personId", []string{ada.ID, bob.ID})))(t), []Ticket{{Token: l.Token, PersonID: ada.ID}})
	ticket, contact, err := s.FirstJoin[Ticket, Contact](t.Context(), db.On{Left: "personId", Right: "id"}, db.Eq("token", l.Token))
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "joined ticket", *ticket, Ticket{Token: l.Token, PersonID: ada.ID})
	equal(t, "joined contact", *contact, want[0])
	wantErr(t, "insert", s.Insert(t.Context(), &Contact{Name: "x", Email: newID()}), db.ErrInvalidQuery)
	equal(t, "updated", *must(s.Update[Contact](t.Context(), db.Patch{"name": "eve", "logins": 7}, db.Eq("id", ada.ID)))(t), Contact{Name: "eve", Email: ada.Email})
	if got := must(s.First[Person](t.Context(), db.Eq("id", ada.ID)))(t); !got.UpdatedAt.After(old) || got.Logins != 7 || got.Role != ada.Role {
		t.Errorf("after the update: %+v", got)
	}
	equal(t, "taken", *must(s.Take[Ticket](t.Context(), db.Eq("token", l.Token)))(t), Ticket{Token: l.Token, PersonID: ada.ID})
}

func connUpdate(t *testing.T, s *connSuite) {
	p := s.person(t, "a")
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	set := db.Patch{
		"updatedAt": old, "name": "b", "image": "i.png", "role": Role("admin"), "logins": 7, "aliases": []string{"x"},
		"address": Address{City: "Rom"}, "lastSeen": base, "nickname": "Nick", "slug": "NICK", "seats": int32(2),
	}
	got := must(s.Update[Person](t.Context(), set, db.Eq("id", p.ID)))(t)
	if got.Name != "b" || *got.Image != "i.png" || got.Role != "admin" || got.Logins != 7 || got.Address.City != "Rom" ||
		!got.LastSeen.Equal(base) || got.Extra["nickname"] != "Nick" || got.Extra["slug"] != "nick" || got.Extra["seats"] != int64(2) || !got.UpdatedAt.Equal(old) {
		t.Errorf("updated row = %+v", got)
	}
	equal(t, "stored", must(s.First[Person](t.Context(), db.Eq("id", p.ID)))(t), got)

	got = must(s.Update[Person](t.Context(), db.Patch{"image": nil, "address": nil, "lastSeen": (*time.Time)(nil), "nickname": nil, "aliases": nil}, db.Eq("id", p.ID)))(t)
	if got.Image != nil || got.Address != nil || got.LastSeen != nil || got.Extra["nickname"] != nil || got.Aliases != nil || got.Name != "b" {
		t.Errorf("cleared row = %+v", got)
	}
	if !got.UpdatedAt.After(old) {
		t.Error("OnUpdate did not run")
	}

	_, err := s.Update[Person](t.Context(), db.Patch{"name": "x"}, db.Eq("id", s.missing()))
	wantErr(t, "no row", err, db.ErrNotFound)
	_, err = s.Update[Person](t.Context(), db.Patch{"name": nil}, db.Eq("id", p.ID))
	wantErr(t, "null", err, db.ErrNull)
	_, err = s.Update[Person](t.Context(), db.Patch{"nope": 1}, db.Eq("id", p.ID))
	wantErr(t, "unknown column", err, db.ErrUnknownColumn)
	_, err = s.Update[Person](t.Context(), db.Patch{"name": "x"})
	wantErr(t, "no condition", err, db.ErrEmptyWhere)
}

func connGuardedUpdate(t *testing.T, s *connSuite) {
	p := s.person(t, "a")
	l := s.login(t, p)
	if _, err := s.Update[Login](t.Context(), db.Patch{"uses": 3}, db.Eq("id", l.ID)); err != nil {
		t.Fatal(err)
	}
	won := race(t, 8, func(int) (int, error) {
		got, err := s.Update[Login](t.Context(), db.Patch{"uses": db.Add(-1)}, db.Eq("id", l.ID), db.Gt("uses", 0))
		if errors.Is(err, db.ErrNotFound) {
			return 0, nil
		}
		if err == nil && got.Uses < 0 {
			return 0, fmt.Errorf("uses = %d", got.Uses)
		}
		return 1, err
	})
	total := 0
	for _, n := range won {
		total += n
	}
	equal(t, "winners", total, 3)

	// A relative change alone does not touch OnUpdate columns.
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	must(s.Update[Person](t.Context(), db.Patch{"updatedAt": old}, db.Eq("id", p.ID)))(t)
	got := must(s.Update[Person](t.Context(), db.Patch{"quota": db.Add(int64(5)), "score": db.Add(0.5)}, db.Eq("id", p.ID)))(t)
	if *got.Quota != 5 || *got.Score != 0.5 || !got.UpdatedAt.Equal(old) {
		t.Errorf("row = %+v", got)
	}
	_, err := s.Update[Person](t.Context(), db.Patch{"name": db.Add(1)}, db.Eq("id", p.ID))
	wantErr(t, "add to a string", err, db.ErrInvalidValue)
}

func connUpdateAll(t *testing.T, s *connSuite) {
	for _, n := range []string{"a", "a", "b"} {
		s.person(t, n)
	}
	equal(t, "matching", must(s.UpdateAll[Person](t.Context(), db.Patch{"logins": 5}, s.mine(), db.Eq("name", "a")))(t), 2)
	equal(t, "none", must(s.UpdateAll[Person](t.Context(), db.Patch{"logins": 5}, s.mine(), db.Eq("name", "z")))(t), 0)
	equal(t, "changed", must(s.Count[Person](t.Context(), s.mine(), db.Eq("logins", 5)))(t), 2)
	_, err := s.UpdateAll[Person](t.Context(), db.Patch{"logins": 5})
	wantErr(t, "no condition", err, db.ErrEmptyWhere)
	_, err = s.UpdateAll[Person](t.Context(), db.Patch{"logins": 5}, db.And())
	wantErr(t, "empty condition", err, db.ErrEmptyWhere)
	_, err = s.UpdateAll[Login](t.Context(), db.Patch{}, db.Everything())
	wantErr(t, "nothing to set", err, db.ErrEmptyUpdate)
}

func connDelete(t *testing.T, s *connSuite) {
	for _, n := range []string{"a", "a", "b"} {
		s.person(t, n)
	}
	_, err := s.Delete[Person](t.Context())
	wantErr(t, "no condition", err, db.ErrEmptyWhere)
	equal(t, "deleted", must(s.Delete[Person](t.Context(), s.mine(), db.Eq("name", "a")))(t), 2)
	equal(t, "deleted again", must(s.Delete[Person](t.Context(), s.mine(), db.Eq("name", "a")))(t), 0)
	equal(t, "left", names(must(s.Find[Person](t.Context(), s.mine()))(t)), "b")
}

func connTake(t *testing.T, s *connSuite) {
	p := s.person(t, "a")
	l := s.login(t, p)
	_, err := s.Take[Login](t.Context())
	wantErr(t, "no condition", err, db.ErrEmptyWhere)
	_, err = s.Take[Login](t.Context(), db.Eq("token", l.Token), db.Gt("expiresAt", base))
	wantErr(t, "failed guard", err, db.ErrNotFound)

	won := race(t, 8, func(int) (*Login, error) {
		got, err := s.Take[Login](t.Context(), db.Eq("token", l.Token))
		if errors.Is(err, db.ErrNotFound) {
			err = nil
		}
		return got, err
	})
	won = slices.DeleteFunc(won, func(l *Login) bool { return l == nil })
	if len(won) != 1 || !reflect.DeepEqual(won[0], l) {
		t.Errorf("winners: %v, want exactly %v", won, l)
	}
}

func (s *connSuite) inTx(t *testing.T, fn func(ctx context.Context) error) error {
	t.Helper()
	tx, err := s.Driver().Begin(t.Context())
	if errors.Is(err, db.ErrNoTransactions) {
		t.Skip("driver has no transactions")
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	return s.InTx(t.Context(), fn)
}

func connTxCommit(t *testing.T, s *connSuite) {
	var events []string
	err := s.inTx(t, func(ctx context.Context) error {
		events = nil
		p := &Person{Name: "a", Email: newID(), Extra: db.Values{"plan": s.scope}}
		if err := s.Insert(ctx, p); err != nil {
			return err
		}
		if err := db.AfterCommit(ctx, func(ctx context.Context) error {
			events = append(events, fmt.Sprint("hook sees ", must(s.Count[Person](ctx, s.mine()))(t)))
			return nil
		}); err != nil {
			return err
		}
		// A nested call joins and does not commit.
		return s.InTx(ctx, func(ctx context.Context) error {
			_, err := s.Update[Person](ctx, db.Patch{"name": "b"}, db.Eq("id", p.ID))
			events = append(events, "updated")
			return err
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "events", events, []string{"updated", "hook sees 1"})
	equal(t, "rows", names(must(s.Find[Person](t.Context(), s.mine()))(t)), "b")
}

func connTxRollback(t *testing.T, s *connSuite) {
	keep := s.person(t, "keep")
	boom := errors.New("boom")
	var leaked context.Context
	err := s.inTx(t, func(ctx context.Context) error {
		leaked = ctx
		if err := s.Insert(ctx, &Person{Name: "gone", Email: newID(), Extra: db.Values{"plan": s.scope}}); err != nil {
			return err
		}
		if _, err := s.Take[Person](ctx, db.Eq("id", keep.ID)); err != nil {
			return err
		}
		db.AfterCommit(ctx, func(context.Context) error { t.Error("hook of a failed transaction ran"); return nil })
		return boom
	})
	wantErr(t, "InTx", err, boom)
	equal(t, "rows", names(must(s.Find[Person](t.Context(), s.mine()))(t)), "keep")
	_, err = s.Count[Person](leaked)
	wantErr(t, "use after the end", err, db.ErrTxDone)

	// Failing with a unique violation leaves nothing behind either.
	err = s.InTx(t.Context(), func(ctx context.Context) error {
		if err := s.Insert(ctx, &Person{Name: "gone", Email: newID(), Extra: db.Values{"plan": s.scope}}); err != nil {
			return err
		}
		return s.Insert(ctx, &Person{Name: "dup", Email: keep.Email})
	})
	wantErr(t, "unique violation", err, db.ErrUnique)
	equal(t, "rows after a violation", names(must(s.Find[Person](t.Context(), s.mine()))(t)), "keep")
}

// connTxShared uses one transaction from several goroutines.
func connTxShared(t *testing.T, s *connSuite) {
	err := s.inTx(t, func(ctx context.Context) error {
		// The errors go through InTx, which may have to run this again.
		var wg sync.WaitGroup
		errs := make([]error, 6)
		for i := range errs {
			wg.Go(func() {
				p := &Person{Name: "p", Email: newID(), Extra: db.Values{"plan": s.scope}}
				if errs[i] = s.Insert(ctx, p); errs[i] == nil {
					_, errs[i] = s.First[Person](ctx, db.Eq("id", p.ID))
				}
			})
		}
		wg.Wait()
		return errors.Join(errs...)
	})
	if err != nil {
		t.Fatal(err)
	}
	equal(t, "rows", must(s.Count[Person](t.Context(), s.mine()))(t), 6)
}

// connTxTakeConcurrent consumes a token inside transactions.
func connTxTakeConcurrent(t *testing.T, s *connSuite) {
	p := s.person(t, "a")
	l := s.login(t, p)
	if err := s.inTx(t, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	won := race(t, 6, func(i int) (int, error) {
		err := s.InTx(t.Context(), func(ctx context.Context) error {
			if _, err := s.Take[Login](ctx, db.Eq("token", l.Token)); err != nil {
				return err
			}
			return s.Insert(ctx, &Person{Name: "winner", Email: newID(), Extra: db.Values{"plan": s.scope}})
		})
		if errors.Is(err, db.ErrNotFound) {
			return 0, nil
		}
		return 1, err
	})
	total := 0
	for _, n := range won {
		total += n
	}
	equal(t, "winners", total, 1)
	equal(t, "rows", must(s.Count[Person](t.Context(), s.mine(), db.Eq("name", "winner")))(t), 1)
}

// connTxCounterConcurrent loses no update of a row that all transactions
// write.
func connTxCounterConcurrent(t *testing.T, s *connSuite) {
	p := s.person(t, "a")
	if err := s.inTx(t, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	const n = 6
	race(t, n, func(int) (struct{}, error) {
		return struct{}{}, s.InTx(t.Context(), func(ctx context.Context) error {
			_, err := s.Update[Person](ctx, db.Patch{"logins": db.Add(1)}, db.Eq("id", p.ID))
			return err
		})
	})
	equal(t, "logins", must(s.First[Person](t.Context(), db.Eq("id", p.ID)))(t).Logins, n)
}

// connTxLockConcurrent guards a rule about several rows: the last login stays.
// Each transaction deletes another row, so only the update that changes nothing
// brings them in conflict.
func connTxLockConcurrent(t *testing.T, s *connSuite) {
	p := s.person(t, "a")
	if err := s.inTx(t, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	const n = 4
	var logins [n]*Login
	for i := range logins {
		logins[i] = s.login(t, p)
	}
	last := errors.New("last login")
	race(t, n, func(i int) (struct{}, error) {
		err := s.InTx(t.Context(), func(ctx context.Context) error {
			of := db.Eq("personId", p.ID)
			if _, err := s.UpdateAll[Login](ctx, db.Patch{"personId": p.ID}, of); err != nil {
				return err
			}
			if left, err := s.Count[Login](ctx, of); err != nil || left == 1 {
				return errors.Join(err, last)
			}
			_, err := s.Delete[Login](ctx, db.Eq("id", logins[i].ID))
			return err
		})
		if errors.Is(err, last) {
			err = nil
		}
		return struct{}{}, err
	})
	equal(t, "logins", must(s.Count[Login](t.Context(), db.Eq("personId", p.ID)))(t), 1)
}
