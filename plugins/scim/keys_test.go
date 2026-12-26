package scim

import (
	"strings"
	"testing"
)

func TestKeys(t *testing.T) {
	t.Parallel()
	key := func(connection, externalID string) string { return *userExternalKey(connection, externalID) }
	if n := len(key("connection-a", strings.Repeat("external-id", 1000))); n != 43 {
		t.Errorf("a long value has a key of %d characters", n)
	}
	id := key("connection-a", "external-id")
	if id != key("connection-a", "external-id") {
		t.Error("a key changes")
	}
	seen := map[string]string{}
	for name, k := range map[string]string{
		"external id": id, "connection": key("connection-b", "external-id"), "letter case": key("connection-a", "EXTERNAL-ID"),
		"boundary": scopedKey("ab", "c"), "another boundary": scopedKey("a", "bc"), "one part": scopedKey("abc"),
		"group": *groupExternalKey("connection-a", "external-id"),
	} {
		if other, ok := seen[k]; ok {
			t.Errorf("%s and %s have the same key", name, other)
		}
		seen[k] = name
	}
	if userExternalKey("connection-a", "") != nil {
		t.Error("an absent external id has a key")
	}
	if userNameKey("a", "Ada@Example.com") != userNameKey("a", "ada@example.com") {
		t.Error("the case of a user name counts")
	}
}
