package apikey_test

import (
	"errors"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/apikey"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// TestEntryNameIsNoKey presents the names of entries in secondary storage as
// keys. Without hashing, "by-id:<id>" leads to an entry that holds a key, and ids
// are no secret: lists show them to everybody who may read the keys.
func TestEntryNameIsNoKey(t *testing.T) {
	t.Parallel()
	for name, storage := range map[string]apikey.Location{"alone": apikey.InSecondaryStorage, "with the database": apikey.InBoth} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSite(t, apikey.Config{Location: storage, SecondaryStorage: db.NewMemoryKV(), Storage: secret.Plain})
			created := s.create(t, apikey.CreateInput{})
			if k, err := s.keys.Verify(t.Context(), apikey.VerifyInput{Key: created.Secret}); err != nil || k.ID != created.ID {
				t.Fatalf("the key itself: %+v, %v", k, err)
			}
			for _, forged := range []string{"by-id:" + created.ID, "by-ref:" + s.userID} {
				if k, err := s.keys.Verify(t.Context(), apikey.VerifyInput{Key: forged}); !errors.Is(err, apikey.ErrInvalidKey) {
					t.Errorf("%s: %+v, %v", forged, k, err)
				}
			}
		})
	}
}
