package cookie

import (
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"strings"
	"testing"
	"time"
)

type sessionPayload struct {
	Session struct {
		Token string `json:"token"`
	} `json:"session"`
	User struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"user"`
}

func TestCompact(t *testing.T) {
	t.Parallel()
	v := readVectors(t)
	keys := keyring(t, v.Secret)
	for _, c := range v.Compact {
		payload := c.Payload.Clone()
		if err := payload.Compact(); err != nil {
			t.Fatal(err)
		}
		got, expiresAt, ok := OpenCompact[jsontext.Value](keys, c.Value)
		if !ok || expiresAt.UnixMilli() != c.ExpiresAt || string(*got) != string(payload) {
			t.Errorf("OpenCompact = %s, %v, %t", got, expiresAt, ok)
		}
		if sealed, err := SealCompact(keys, payload, expiresAt); err != nil || sealed != c.Value {
			t.Errorf("SealCompact = %s, %v\nwant %s", sealed, err, c.Value)
		}
	}
	t.Run("server cookie", func(t *testing.T) {
		for _, s := range v.SignUps {
			if s.Strategy != "compact" {
				continue
			}
			var got *sessionPayload
			for _, line := range s.SetCookie {
				for _, c := range ParseSetCookie(line) {
					if c.Name == "better-auth.session_data" {
						got, _, _ = OpenCompact[sessionPayload](keys, c.Value)
					}
				}
			}
			if got == nil || got.Session.Token != s.Token || got.User.Email != "test@example.com" || got.User.Name != "Zoë <b> \u2028" {
				t.Errorf("OpenCompact = %+v", got)
			}
		}
	})
}

func TestServerSessionCookie(t *testing.T) {
	t.Parallel()
	v := readVectors(t)
	keys := keyring(t, v.Secret)
	for _, s := range v.SignUps {
		header, _, _ := strings.Cut(s.SetCookie[0], ";")
		if got, ok := Parse(header).GetSigned(keys, "better-auth.session_token"); !ok || got != s.Token {
			t.Errorf("%s: GetSigned = %q, %t; want %q", s.Strategy, got, ok, s.Token)
		}
		want := Scheme{}.New("session_token", 7*24*time.Hour)
		want.Value = Sign(keys, s.Token)
		if got := encode(t, want); got != s.SetCookie[0] {
			t.Errorf("%s: cookie = %s, want %s", s.Strategy, got, s.SetCookie[0])
		}
	}
}

func TestOpenCompactRejects(t *testing.T) {
	t.Parallel()
	keys := keyring(t, "secret")
	sealed, err := SealCompact(keys, map[string]any{"user": map[string]any{"level": nil}, "version": "1"}, time.UnixMilli(1700000000000))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(sealed)
	text := string(raw)
	edit := func(old, new string) string {
		edited := strings.Replace(text, old, new, 1)
		if edited == text {
			t.Fatalf("%q does not occur in %s", old, text)
		}
		return base64.RawURLEncoding.EncodeToString([]byte(edited))
	}
	for name, value := range map[string]string{
		"empty":            "",
		"not base64":       "%%%",
		"not JSON":         base64.RawURLEncoding.EncodeToString([]byte("text")),
		"no signature":     edit(`,"signature"`, `,"sig"`),
		"value":            edit(`"level":null`, `"level":1e999`),
		"whitespace":       edit(`"version":"1"`, `"version": "1"`),
		"expiry":           edit(`1700000000000`, `1800000000000`),
		"expiry spelling":  edit(`1700000000000`, `1.7e12`),
		"extra member":     edit(`{"session"`, `{"x":1,"session"`),
		"duplicate member": edit(`"version":"1"`, `"version":"1","version":"1"`),
		"trailing text":    base64.RawURLEncoding.EncodeToString([]byte(text + " ")),
	} {
		if got, _, ok := OpenCompact[jsontext.Value](keys, value); ok {
			t.Errorf("%s: accepted as %s", name, got)
		}
	}
	if _, _, ok := OpenCompact[jsontext.Value](keyring(t, "other"), sealed); ok {
		t.Error("accepted under another secret")
	}
	if _, _, ok := OpenCompact[[]string](keys, sealed); ok {
		t.Error("decoded into a type that does not fit")
	}
	for _, payload := range []any{nil, "text", []int{1}, map[string]any{}} {
		if got, err := SealCompact(keys, payload, time.Now()); err == nil {
			t.Errorf("SealCompact(%v) = %s", payload, got)
		}
	}
}

func FuzzOpenCompact(f *testing.F) {
	keys := keyring(f, "secret")
	f.Add(`{"session":{"a":1},"expiresAt":1,"signature":"x"}`)
	f.Add(`{"session":{"expiresAt":1,"signature":""},"expiresAt":1,"signature":""}`)
	f.Fuzz(func(t *testing.T, text string) {
		if _, _, ok := OpenCompact[jsontext.Value](keys, base64.RawURLEncoding.EncodeToString([]byte(text))); ok {
			t.Errorf("forged value accepted: %s", text)
		}
		OpenCompact[jsontext.Value](keys, text)
		// Text that imitates the framing inside the payload must not confuse it.
		sealed, err := SealCompact(keys, map[string]string{"text": strings.ToValidUTF8(text, "")}, time.UnixMilli(5))
		if err != nil {
			t.Fatal(err)
		}
		got, expiresAt, ok := OpenCompact[map[string]string](keys, sealed)
		if !ok || (*got)["text"] != strings.ToValidUTF8(text, "") || expiresAt.UnixMilli() != 5 {
			t.Errorf("%q does not round-trip: %v, %v, %t", text, got, expiresAt, ok)
		}
	})
}

// TestWriteVectors writes values for testdata/vectors.mjs to check:
//
//	WRITE_VECTORS=/tmp/go.json go test ./cookie -run TestWriteVectors
//	node cookie/testdata/vectors.mjs check /tmp/go.json
func TestWriteVectors(t *testing.T) {
	path := os.Getenv("WRITE_VECTORS")
	if path == "" {
		t.Skip("WRITE_VECTORS is not set")
	}
	type signed struct {
		Name   string `json:"name"`
		Value  string `json:"value"`
		Header string `json:"header"`
	}
	var out struct {
		Signed  []signed `json:"signed"`
		Compact string   `json:"compact"`
	}
	v := readVectors(t)
	keys := keyring(t, v.Secret)
	for i, value := range []string{"abc", "a.b", "é漢字🍪", "a b;c,d=e\"f\\g%41", "x+/="} {
		name := "cookie-" + string(rune('a'+i))
		out.Signed = append(out.Signed, signed{name, value, encode(t, Cookie{Name: name, Value: Sign(keys, value), Attributes: Attributes{Path: "/"}})})
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	var err error
	out.Compact, err = SealCompact(keys, struct {
		Session   map[string]any `json:"session"`
		User      map[string]any `json:"user"`
		UpdatedAt int64          `json:"updatedAt"`
		Version   string         `json:"version"`
	}{
		map[string]any{"id": "s1", "token": "token", "userId": "u1", "createdAt": now, "updatedAt": now, "expiresAt": now.Add(time.Hour)},
		map[string]any{"id": "u1", "email": "test@example.com", "emailVerified": true, "name": "Zoë <b> \u2028", "createdAt": now, "updatedAt": now, "score": 1.5e21},
		now.UnixMilli(), "1",
	}, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
