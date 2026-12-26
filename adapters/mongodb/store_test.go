package mongodb_test

import (
	"encoding/json/jsontext"
	"errors"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
	"uuid"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/niklas-schmidt-dev/better-auth-go/adapters/mongodb"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/db/dbtest"
)

type account struct {
	ID        string         `db:"id"`
	Name      string         `db:"name"`
	Email     string         `db:"email,unique"`
	Verified  bool           `db:"verified,default=false"`
	Image     *string        `db:"image"`
	Handle    *string        `db:"handle,unique"`
	Count     int64          `db:"count,bigint,default=0"`
	Used      *int64         `db:"used"`
	Score     *float64       `db:"score"`
	Tags      []string       `db:"tags,null"`
	Numbers   []int64        `db:"numbers,null"`
	Meta      jsontext.Value `db:"meta,json,null"`
	OwnerID   *string        `db:"ownerId,ref=account.id"`
	Partner   *string        `db:"partner"`
	CreatedAt *time.Time     `db:"createdAt"`
}

func (account) TableKey() string { return "account" }

func accountSchema(t *testing.T, opts db.SchemaOptions) db.Schema {
	t.Helper()
	schema, err := db.ResolveSchema(opts, db.TableOf[account]())
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

type accounts struct {
	*db.Conn
	docs   *mongo.Collection
	driver db.Driver
}

func newAccounts(t *testing.T, ids db.IDs, opts ...*options.ClientOptions) accounts {
	t.Helper()
	database := newDatabase(t, opts...)
	schema := accountSchema(t, db.SchemaOptions{IDs: ids})
	d := open(t, mongodb.New(database, mongodb.Options{}), schema, ids, nil)
	conn, err := db.NewConn(d, schema, db.ConnOptions{IDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	return accounts{conn, database.Collection("account"), d}
}

func (a accounts) insert(t *testing.T, v *account) *account {
	t.Helper()
	if v.Email == "" {
		v.Email = uuid.NewV4().String()
	}
	if err := a.InsertWithID(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	return v
}

// stored returns the only document.
func (a accounts) stored(t *testing.T, filter bson.D) bson.M {
	t.Helper()
	var doc bson.M
	if err := a.docs.FindOne(t.Context(), filter).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func ptr[T any](v T) *T { return &v }

func check(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", what, got, want)
	}
}

// TestStoredTypes pins the BSON types that @better-auth/mongo-adapter writes.
func TestStoredTypes(t *testing.T) {
	t.Parallel()
	a := newAccounts(t, db.RandomIDs)
	at := time.Date(2024, 2, 29, 1, 2, 3, 456_000_000, time.UTC)
	owner := a.insert(t, &account{Name: "owner"})
	v := a.insert(t, &account{
		Name: "x", Verified: true, Count: 1_709_251_198_123, Used: ptr(int64(-5)), Score: ptr(1.5), Tags: []string{"a"}, Numbers: []int64{1, 1 << 40},
		Meta: jsontext.Value(`{"a":[1,null]}`), OwnerID: &owner.ID, Partner: &owner.ID, CreatedAt: &at,
	})
	doc := a.stored(t, bson.D{{Key: "name", Value: "x"}})
	id, _ := bson.ObjectIDFromHex(v.ID)
	ownerID, _ := bson.ObjectIDFromHex(owner.ID)
	for name, want := range map[string]any{
		"_id": id, "name": "x", "verified": true, "count": float64(1_709_251_198_123), "used": int32(-5), "score": 1.5,
		"tags": bson.A{"a"}, "numbers": bson.A{int32(1), float64(1 << 40)}, "meta": `{"a":[1,null]}`,
		"ownerId":   ownerID,
		"partner":   owner.ID, // not declared as a reference
		"createdAt": bson.NewDateTimeFromTime(at),
	} {
		check(t, name, doc[name], want)
	}
	if doc["id"] != nil {
		t.Error("the id was stored twice")
	}
	got, err := a.First[account](t.Context(), db.Eq("id", v.ID))
	if err != nil {
		t.Fatal(err)
	}
	check(t, "loaded", got, v)

	big := a.insert(t, &account{Name: "big", Count: math.MaxInt64})
	check(t, "stored", a.stored(t, bson.D{{Key: "name", Value: "big"}})["count"], int64(math.MaxInt64))
	if got, err := a.First[account](t.Context(), db.Eq("id", big.ID)); err != nil || got.Count != math.MaxInt64 {
		t.Errorf("count = %d, %v", got.Count, err)
	}
}

func TestStoredIDs(t *testing.T) {
	t.Parallel()
	const hex, id = "65dfd5c1f0a1b2c3d4e5f601", "550e8400-e29b-41d4-a716-446655440000"
	oid, _ := bson.ObjectIDFromHex(hex)
	raw := uuid.MustParse(id)
	binary := bson.Binary{Subtype: bson.TypeBinaryUUID, Data: raw[:]}
	for name, tt := range map[string]struct {
		ids       db.IDs
		id        string
		stored    any
		returned  string
		generated func(any) bool
	}{
		"ObjectId":  {db.RandomIDs, hex, oid, hex, isObjectID},
		"other":     {db.RandomIDs, "Xy7abcdefghijklmnopqrstuvwxyz012", "Xy7abcdefghijklmnopqrstuvwxyz012", "Xy7abcdefghijklmnopqrstuvwxyz012", isObjectID},
		"database":  {db.DatabaseIDs, hex, oid, hex, isObjectID},
		"UUID":      {db.UUIDs, strings.ToUpper(id), binary, id, func(v any) bool { b, ok := v.(bson.Binary); return ok && b.Subtype == 4 && len(b.Data) == 16 }},
		"custom":    {db.CustomIDs(func(string) string { return "custom-" + uuid.NewV4().String() }), hex, hex, hex, func(v any) bool { s, ok := v.(string); return ok && strings.HasPrefix(s, "custom-") }},
		"no custom": {db.CustomIDs(func(string) string { return "" }), hex, hex, hex, isObjectID},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := newAccounts(t, tt.ids)
			a.insert(t, &account{ID: tt.id, Name: "kept", OwnerID: &tt.id})
			doc := a.stored(t, bson.D{{Key: "name", Value: "kept"}})
			check(t, "_id", doc["_id"], tt.stored)
			check(t, "reference", doc["ownerId"], tt.stored)
			for _, by := range []db.Query{db.Eq("id", tt.id), db.In("ownerId", []string{"x", tt.id})} {
				got, err := a.First[account](t.Context(), by)
				if err != nil {
					t.Fatal(err)
				}
				check(t, "id", got.ID, tt.returned)
				check(t, "ownerId", *got.OwnerID, tt.returned)
			}
			// An update keeps the type of a reference.
			if _, err := a.Update[account](t.Context(), db.Patch{"ownerId": tt.id, "name": "updated"}, db.Eq("id", tt.id)); err != nil {
				t.Fatal(err)
			}
			check(t, "updated reference", a.stored(t, bson.D{{Key: "name", Value: "updated"}})["ownerId"], tt.stored)

			v := &account{Name: "generated", Email: "g"}
			if err := a.Insert(t.Context(), v); err != nil {
				t.Fatal(err)
			}
			if stored := a.stored(t, bson.D{{Key: "name", Value: "generated"}})["_id"]; !tt.generated(stored) {
				t.Errorf("generated id = %#v", stored)
			}
			if _, err := a.First[account](t.Context(), db.Eq("email", "g"), db.Eq("name", "generated")); err != nil || v.ID == "" {
				t.Errorf("id %q, %v", v.ID, err)
			}
		})
	}
}

func isObjectID(v any) bool { _, ok := v.(bson.ObjectID); return ok }

// The JavaScript servers store the digest itself, so that a value which was
// used up on one side is used up on the other.
func TestDeterministicID(t *testing.T) {
	t.Parallel()
	a := newAccounts(t, db.RandomIDs)
	digest := []byte("0123456789abcdef0123456789abcdef")
	id, err := a.DeterministicID[account](digest)
	if err != nil || id != "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY" {
		t.Fatalf("id = %q, %v", id, err)
	}
	if _, err := a.docs.InsertOne(t.Context(), bson.D{{Key: "_id", Value: id}, {Key: "email", Value: "js"}}); err != nil {
		t.Fatal(err)
	}
	if err := a.InsertWithID(t.Context(), &account{ID: id, Name: "x", Email: "go"}); !errors.Is(err, db.ErrUnique) {
		t.Errorf("second use: %v", err)
	}
}

// TestForeignDocuments reads what other writers may leave behind.
func TestForeignDocuments(t *testing.T) {
	t.Parallel()
	a := newAccounts(t, db.RandomIDs)
	at := time.Date(2024, 2, 29, 1, 2, 3, 456_000_000, time.UTC)
	base := bson.D{{Key: "email", Value: "x"}, {Key: "verified", Value: false}, {Key: "count", Value: int64(7)}, {Key: "used", Value: 3.0}, {Key: "score", Value: int32(2)}}
	for name, tt := range map[string]struct {
		meta any
		want string
	}{
		"text":           {`{"a":1}`, `{"a":1}`},
		"null":           {nil, ""},
		"encoded null":   {"null", ""},
		"number":         {int32(5), `5`},
		"document":       {bson.D{{Key: "at", Value: bson.A{nil, at}}}, `{"at":[null,"2024-02-29T01:02:03.456Z"]}`},
		"list":           {bson.A{1.5, true, "x", bson.D{}}, `[1.5,true,"x",{}]`},
		"id in document": {bson.D{{Key: "id", Value: bson.ObjectID{1}}}, `{"id":"010000000000000000000000"}`},
	} {
		doc := append(bson.D{{Key: "name", Value: name}, {Key: "meta", Value: tt.meta}, {Key: "handle", Value: name}}, base...)
		doc[3].Value = name // the email is unique
		if _, err := a.docs.InsertOne(t.Context(), doc); err != nil {
			t.Fatal(err)
		}
		got, err := a.First[account](t.Context(), db.Eq("name", name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		check(t, name, string(got.Meta), tt.want)
		if got.Count != 7 || *got.Used != 3 || *got.Score != 2 {
			t.Errorf("%s: numbers %d, %d, %g", name, got.Count, *got.Used, *got.Score)
		}
	}
	if n, err := a.Count[account](t.Context(), db.Eq("meta", nil)); n != 2 || err != nil {
		t.Errorf("null documents = %d, %v", n, err)
	}
	if n, err := a.Count[account](t.Context(), db.Ne("meta", nil)); n != 5 || err != nil {
		t.Errorf("other documents = %d, %v", n, err)
	}

	for name, value := range map[string]any{"count": "secret-1", "verified": "secret-2", "tags": bson.A{1}, "createdAt": "secret-3", "name": 5, "used": 1.5} {
		doc := bson.M{"_id": name, "email": "bad " + name, "handle": "bad " + name, "name": "x", "verified": true, "count": 1, name: value}
		if _, err := a.docs.InsertOne(t.Context(), doc); err != nil {
			t.Fatal(err)
		}
		_, err := a.First[account](t.Context(), db.Eq("id", name))
		if err == nil || !strings.Contains(err.Error(), "column "+name) || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s holding %v: %v", name, value, err)
		}
	}
}

func TestInvalidJSON(t *testing.T) {
	t.Parallel()
	a := newAccounts(t, db.RandomIDs)
	if _, err := a.docs.InsertOne(t.Context(), bson.D{{Key: "meta", Value: "secret"}}); err != nil {
		t.Fatal(err)
	}
	table := a.Schema().Table("account")
	rows, err := a.driver.Select(t.Context(), &db.Select{Table: table, Columns: []*db.Column{table.Column("meta")}})
	if err != nil || !rows.Next() {
		t.Fatal(err, rows.Err())
	}
	defer rows.Close()
	var v any
	if err := rows.Scan(&v); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("Scan = %v", err)
	}
}

// Values that mean something to the server stay values.
func TestNoInjection(t *testing.T) {
	t.Parallel()
	a := newAccounts(t, db.RandomIDs)
	const evil = "$email"
	a.insert(t, &account{Name: evil, Email: "secret"})
	if got, err := a.Update[account](t.Context(), db.Patch{"image": evil, "used": db.Add(int64(1))}, db.Eq("name", evil)); err != nil || *got.Image != evil || *got.Used != 1 {
		t.Errorf("updated %+v, %v", got, err)
	}
	for _, q := range []db.Query{db.Fold(db.Eq("name", ".EMAIL")), db.Fold(db.Eq("name", "$EMAI")), db.Contains("name", "^"), db.Contains("name", "\x00"), db.HasPrefix("name", "\\x24")} {
		if n, err := a.Count[account](t.Context(), q); n != 0 || err != nil {
			t.Errorf("%v matched %d, %v", q, n, err)
		}
	}
	// In a pattern, $ also matches before a final line break.
	a.insert(t, &account{Name: "line\n"})
	for _, q := range []db.Query{db.HasSuffix("name", "line"), db.Fold(db.Eq("name", "LINE"))} {
		if n, err := a.Count[account](t.Context(), q); n != 0 || err != nil {
			t.Errorf("line break ignored: %d, %v", n, err)
		}
	}
	long := strings.Repeat("x", 300)
	a.insert(t, &account{Name: long + "y"})
	if n, err := a.Count[account](t.Context(), db.Fold(db.Eq("name", long+"Z"))); n != 0 || err != nil {
		t.Errorf("a long value was cut: %d, %v", n, err)
	}
	if n, err := a.Count[account](t.Context(), db.Fold(db.Eq("name", long+"Y"))); n != 1 || err != nil {
		t.Errorf("long value: %d, %v", n, err)
	}
}

func TestJoinNullAndTypes(t *testing.T) {
	t.Parallel()
	a := newAccounts(t, db.RandomIDs)
	a.insert(t, &account{Name: "no partner"})
	a.insert(t, &account{Name: "no handle"})
	if _, _, err := a.FirstJoin[account, account](t.Context(), db.On{Left: "partner", Right: "handle"}); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("null joined with null: %v", err)
	}
	_, _, err := a.FirstJoin[account, account](t.Context(), db.On{Left: "partner", Right: "id"})
	if err == nil || !strings.Contains(err.Error(), "cannot join account.partner with account.id") {
		t.Errorf("text joined with an id: %v", err)
	}
}

func TestErrorsHideValues(t *testing.T) {
	t.Parallel()
	a := newAccounts(t, db.RandomIDs)
	a.insert(t, &account{Name: "x", Email: "secret@example.com"})
	err := a.Insert(t.Context(), &account{Name: "y", Email: "secret@example.com"})
	if !errors.Is(err, db.ErrUnique) || strings.Contains(err.Error(), "secret") {
		t.Errorf("duplicate: %v", err)
	}
	validator := bson.D{{Key: "$jsonSchema", Value: bson.D{{Key: "properties", Value: bson.D{{Key: "name", Value: bson.D{{Key: "maxLength", Value: 3}}}}}}}}
	if err := a.docs.Database().RunCommand(t.Context(), bson.D{{Key: "collMod", Value: "account"}, {Key: "validator", Value: validator}}).Err(); err != nil {
		t.Fatal(err)
	}
	err = a.Insert(t.Context(), &account{Name: "secret name", Email: "z"})
	if err == nil || errors.Is(err, db.ErrUnique) || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), "failed validation (121)") {
		t.Errorf("validation: %v", err)
	}
	if server, ok := errors.AsType[mongo.ServerError](err); !ok || !server.HasErrorCode(121) {
		t.Errorf("the cause is lost: %v", err)
	}
}

func TestUnknownTable(t *testing.T) {
	t.Parallel()
	d := open(t, mongodb.New(newDatabase(t), mongodb.Options{}), nil, db.RandomIDs, nil)
	if _, err := d.Count(t.Context(), dbtest.Schema(db.RandomIDs).Table("item"), nil); err == nil {
		t.Error("a table outside the schema was accepted")
	}
}
