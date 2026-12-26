package db_test

import (
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Apply gives a record outside the database what Update gives a row.
func TestApply(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]db.Patch{
		"fields":             {"token": "new", "expiresAt": time.Now().Add(time.Hour)},
		"pointer":            {"uses": 7},
		"null":               {"uses": nil},
		"relative":           {"uses": db.Add(2)},
		"relative and field": {"uses": db.Add(-1), "token": "new"},
		"unknown":            {"unknown": 1},
		"wrong type":         {"token": 5},
		"required":           {"token": nil},
		"no number":          {"token": db.Add(1)},
		"id":                 {"id": "x"},
	} {
		for _, uses := range []*int{nil, new(3)} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
					ctx := t.Context()
					u := &user{Name: "Ada", Email: "ada@example.com"}
					if err := e.Insert(ctx, u); err != nil {
						t.Fatal(err)
					}
					row := &session{Token: "old", UserID: u.ID, ExpiresAt: time.Now(), Uses: uses}
					if err := e.Insert(ctx, row); err != nil {
						t.Fatal(err)
					}
					time.Sleep(time.Second)
					copied := *row
					got := e.Apply(&copied, set)
					updated, want := e.Update[session](ctx, set, db.Eq("id", row.ID))
					if (got == nil) != (want == nil) || got != nil && got.Error() != want.Error() {
						t.Fatalf("Apply: %v, Update: %v", got, want)
					}
					if want != nil {
						updated = row
					}
					if !reflect.DeepEqual(&copied, updated) {
						t.Errorf("Apply: %+v, Update: %+v", copied, updated)
					}
				})
			})
		}
	}
}

func TestApplyExtra(t *testing.T) {
	t.Parallel()
	table := db.TableOf[user]()
	table.Set(&db.Column{Name: "credits", Kind: db.KindInt, Nullable: true})
	e := connect(t, db.SchemaOptions{}, db.ConnOptions{}, table)
	before := db.Values{"credits": int64(1)}
	u := &user{Name: "Ada", Email: "ada@example.com", Extra: before}
	if err := e.Apply(u, db.Patch{"credits": db.Add(2), "name": "Eve"}); err != nil {
		t.Fatal(err)
	}
	if u.Extra["credits"] != int64(3) || u.Name != "Eve" || before["credits"] != int64(1) {
		t.Errorf("user %+v, values before %v", u, before)
	}
	if err := e.Apply(u, db.Patch{"name": "Bob", "credits": "x"}); !errors.Is(err, db.ErrInvalidValue) || u.Name != "Eve" {
		t.Errorf("user %+v, %v", u, err)
	}
}
