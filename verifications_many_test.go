package betterauth_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// TestVerificationsMany covers identifiers with several values.
func TestVerificationsMany(t *testing.T) {
	t.Parallel()
	forVerificationStores(t, func(t *testing.T, store verificationStore) {
		for name, configure := range map[string]func(*betterauth.Config){"plain": nil, "hashed": hashedIdentifiers} {
			t.Run(name, func(t *testing.T) {
				srv, kv := store.server(t, configure)
				ctx := t.Context()
				list := func() (values []string) {
					t.Helper()
					found, err := srv.Verifications.List(ctx, "many")
					if err != nil {
						t.Fatal(err)
					}
					for _, v := range found {
						if v.Identifier != "many" {
							t.Errorf("identifier %q", v.Identifier)
						}
						values = append(values, v.Value)
					}
					return values
				}
				if got := list(); got != nil {
					t.Errorf("got %q before anything is stored", got)
				}
				at := time.Now()
				var stored []*betterauth.Verification
				for i, value := range []string{"a", "b", "c"} {
					v := &betterauth.Verification{Identifier: "many", Value: value, ExpiresAt: at.Add(time.Hour), CreatedAt: at.Add(time.Duration(i) * time.Second)}
					if err := srv.Verifications.Create(ctx, v); err != nil {
						t.Fatal(err)
					}
					v.Identifier = "many"
					stored = append(stored, v)
				}
				want := []string{"c", "b", "a"}
				if !store.stored {
					want = []string{"c"} // only the newest is kept
				}
				if got := list(); !slices.Equal(got, want) {
					t.Fatalf("got %q, want %q", got, want)
				}

				until := at.Add(5 * time.Hour).Truncate(time.Millisecond)
				for i, v := range stored {
					updated, err := srv.Verifications.UpdateOne(ctx, v, db.Patch{"expiresAt": until})
					if !store.stored && i < 2 {
						if !errors.Is(err, db.ErrNotFound) {
							t.Errorf("%s: error %v", v.Value, err)
						}
						continue
					}
					if err != nil || updated.Value != v.Value || !updated.ExpiresAt.Equal(until) || updated.Identifier != "many" {
						t.Errorf("%s: %+v, error %v", v.Value, updated, err)
					}
					if i == 0 {
						others, err := srv.Verifications.List(ctx, "many")
						if err != nil || others[0].ExpiresAt.Equal(until) || !others[2].ExpiresAt.Equal(until) {
							t.Errorf("others %+v, error %v", others, err)
						}
					}
				}
				// The copy in secondary storage follows its original.
				if newest, err := srv.Verifications.Get(ctx, "many"); err != nil || newest.Value != "c" || !newest.ExpiresAt.Equal(until) {
					t.Errorf("newest %+v, error %v", newest, err)
				}

				if store.stored {
					if err := srv.Verifications.DeleteOne(ctx, stored[1]); err != nil {
						t.Fatal(err)
					}
					if got := list(); !slices.Equal(got, []string{"c", "a"}) {
						t.Errorf("got %q", got)
					}
				}
				for range 2 { // a missing one is no error
					if err := srv.Verifications.DeleteOne(ctx, stored[2]); err != nil {
						t.Fatal(err)
					}
				}
				if got := list(); store.stored && !slices.Equal(got, []string{"a"}) || !store.stored && got != nil {
					t.Errorf("got %q", got)
				}
				if kv != nil {
					if v, err := srv.Verifications.Get(ctx, "many"); !store.stored && !errors.Is(err, db.ErrNotFound) || store.stored && (err != nil || v.Value != "a") {
						t.Errorf("got %+v, error %v", v, err)
					}
				}
			})
		}
	})
}

func TestVerificationsManyHooks(t *testing.T) {
	t.Parallel()
	cancel := false
	srv, _ := verificationStores[0].server(t, func(c *betterauth.Config) {
		c.DatabaseHooks.Verification.BeforeDelete = func(context.Context, *betterauth.Verification) error {
			if cancel {
				return betterauth.ErrCancelWrite
			}
			return nil
		}
		c.DatabaseHooks.Verification.BeforeUpdate = func(_ context.Context, u *betterauth.Update[betterauth.Verification]) error {
			set := u.Set
			set["value"] = "changed"
			return nil
		}
	})
	v := addVerification(t, srv, "many", "a", time.Hour)
	v.Identifier = "many"
	if updated, err := srv.Verifications.UpdateOne(t.Context(), v, db.Patch{"value": "b"}); err != nil || updated.Value != "changed" {
		t.Errorf("updated %+v, error %v", updated, err)
	}
	cancel = true
	if err := srv.Verifications.DeleteOne(t.Context(), v); err != nil {
		t.Error(err)
	}
	if got, err := srv.Verifications.List(t.Context(), "many"); err != nil || len(got) != 1 {
		t.Errorf("%+v after a canceled deletion, error %v", got, err)
	}
}

func TestProviderIDs(t *testing.T) {
	t.Parallel()
	srv, _ := verificationStores[0].server(t)
	if got := srv.ProviderIDs(); !slices.Equal(got, []string{"github", "google"}) {
		t.Errorf("ids %q", got)
	}
}
