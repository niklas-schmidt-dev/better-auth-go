package manifest

import (
	"encoding/json"
	"strings"
	"testing"
)

func parse(t *testing.T, text string) Manifest {
	t.Helper()
	var m Manifest
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDiff(t *testing.T) {
	t.Parallel()
	from := parse(t, `{"version": "1", "core": {
		"endpoints": {"ok": {"methods": ["GET"], "path": "/ok"}, "gone": {"methods": ["GET"], "path": "/gone"},
			"signUp": {"methods": ["POST"], "path": "/sign-up", "body": {"properties": {"email": {"type": "string"}}, "required": ["email"]}}},
		"errorCodes": {"A": "old text"},
		"tables": {"user": {"name": "user", "columns": {"id": {"type": "string"}, "age": {"type": "number"}}}},
		"rateLimits": {"/sign-up": {"max": 3, "window": 10}},
		"cookies": {"http": {"session": {"maxAge": 300}}}},
		"plugins": {"jwt": {"package": "better-auth", "configurations": {"default": {"endpoints": {}}}}},
		"socialProviders": {}}`)
	to := parse(t, `{"version": "2", "core": {
		"endpoints": {"ok": {"methods": ["GET"], "path": "/ok"}, "nonce": {"methods": ["POST"], "path": "/nonce", "body": {"properties": {"b": {}, "a": {}}}},
			"signUp": {"methods": ["POST"], "path": "/sign-up", "body": {"properties": {"email": {"type": "string"}, "name": {"type": "string"}}, "required": ["email", "name"]}}},
		"errorCodes": {"A": "new text"},
		"tables": {"user": {"name": "user", "columns": {"id": {"type": "string", "unique": true}}}},
		"rateLimits": {"/sign-up": {"max": 5, "window": 10}},
		"cookies": {"http": {"session": {"maxAge": 600}}}},
		"plugins": {"jwt": {"package": "better-auth", "configurations": {"default": {"endpoints": {"token": {"methods": ["GET"], "path": null}}}}}, "ciba": {"package": "@better-auth/ciba"}},
		"socialProviders": {"new": {"id": "new"}}}`)
	var b strings.Builder
	if err := WriteMarkdown(&b, Diff(from, to)); err != nil {
		t.Fatal(err)
	}
	want := "**core: endpoints**\n\n" +
		"- removed `gone`: `GET /gone`\n" +
		"- added `nonce`\n  - `POST /nonce`\n  - `body: a, b`\n" +
		"- changed `signUp`\n  - `body.properties.name: added {\"type\":\"string\"}`\n  - `body.required: added name`\n" +
		"\n**core: error codes**\n\n- changed `A`: `\"old text\" → \"new text\"`\n" +
		"\n**core: tables**\n\n- removed `user.age`: `{\"type\":\"number\"}`\n- changed `user.id`: `unique: added true`\n" +
		"\n**core: rate limits**\n\n- changed `/sign-up`: `max: 3 → 5`\n" +
		"\n**core: cookies (http)**\n\n- changed `session`: `maxAge: 300 → 600`\n" +
		"\n**plugins**\n\n- added `ciba`: `\"@better-auth/ciba\"`\n" +
		"\n**jwt: endpoints**\n\n- added `token`: `GET (server only)`\n" +
		"\n**social providers**\n\n- added `new`: `{\"id\":\"new\"}`\n"
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
	if changes := Diff(from, from); len(changes) != 0 {
		t.Errorf("a manifest differs from itself: %v", changes)
	}
}
