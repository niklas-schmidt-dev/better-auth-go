package secret_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

func TestStorage(t *testing.T) {
	t.Parallel()
	keys, err := secret.New(strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	broken := errors.New("out of order")
	prefix := func(_ context.Context, v string) (string, error) { return "x:" + v, nil }
	strip := func(_ context.Context, v string) (string, error) { return strings.TrimPrefix(v, "x:"), nil }
	fail := func(context.Context, string) (string, error) { return "", broken }
	for name, tt := range map[string]struct {
		storage    secret.Storage
		sealed     string // "" if it differs every time
		oneWay     bool
		searchable bool
		err        error
	}{
		"plain":          {storage: secret.Plain, sealed: "123456", searchable: true},
		"hashed":         {storage: secret.Hashed, sealed: "jZae727K08KaOmKSgOaGzww_XVqGr_PKEgIMkjrcbJI", oneWay: true, searchable: true},
		"encrypted":      {storage: secret.Encrypted},
		"own hash":       {storage: secret.HashedBy(prefix), sealed: "x:123456", oneWay: true, searchable: true},
		"own encryption": {storage: secret.EncryptedBy(prefix, strip), sealed: "x:123456"},
		"failing hash":   {storage: secret.HashedBy(fail), oneWay: true, searchable: true, err: broken},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			sealed, err := tt.storage.Seal(ctx, keys, "123456")
			if !errors.Is(err, tt.err) || tt.sealed != "" && sealed != tt.sealed {
				t.Fatalf("Seal: %q, %v", sealed, err)
			}
			if got := secret.Searchable(tt.storage); got != tt.searchable {
				t.Errorf("Searchable: %t", got)
			}
			opened, err := tt.storage.Open(ctx, keys, sealed)
			switch {
			case tt.oneWay:
				if !errors.Is(err, secret.ErrOneWay) {
					t.Errorf("Open: %q, %v", opened, err)
				}
			case err != nil || opened != "123456":
				t.Errorf("Open: %q, %v", opened, err)
			}
			for guess, want := range map[string]bool{"123456": tt.err == nil, "123457": false, "": false, sealed: tt.sealed == "123456"} {
				if ok, err := tt.storage.Matches(ctx, keys, sealed, guess); ok != want || !errors.Is(err, tt.err) {
					t.Errorf("Matches(%q): %t, %v", guess, ok, err)
				}
			}
		})
	}

	if ok, err := secret.Encrypted.Matches(t.Context(), keys, "no ciphertext", "no ciphertext"); ok || err == nil {
		t.Errorf("a damaged value: %t, %v", ok, err)
	}
	if _, err := secret.Form(0).Seal(t.Context(), keys, "x"); err == nil {
		t.Error("the zero Form stored a value")
	}
	if _, err := secret.Form(0).Open(t.Context(), keys, "x"); err == nil {
		t.Error("the zero Form opened a value")
	}
	for name, f := range map[string]func(){
		"HashedBy": func() { secret.HashedBy(nil) }, "EncryptedBy": func() { secret.EncryptedBy(prefix, nil) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s accepted nil", name)
				}
			}()
			f()
		}()
	}
}
