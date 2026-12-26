package scim_test

import (
	"context"
	"strconv"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

// checkMembers compares some members of an object. nil means that it must not
// have the member.
func checkMembers(t testing.TB, got, want object) {
	t.Helper()
	for name, w := range want {
		g, ok := got[name]
		if w == nil && ok || w != nil && !equal(g, w) {
			t.Errorf("%s is %v, want %v", name, g, w)
		}
	}
}

// ada is a User with a value for everything.
func ada(members ...object) object {
	return person("ada@example.com", append([]object{{
		"schemas": list{scim.UserSchema, scim.EnterpriseSchema}, "externalId": "ext-ada", "title": "Engineer",
		"name":                object{"givenName": "Ada", "familyName": "Lovelace", "middleName": "King"},
		"emails":              list{object{"value": "ada@example.com", "type": "work", "primary": true}},
		"phoneNumbers":        list{object{"value": "+1", "type": "work", "primary": true}},
		"addresses":           list{object{"type": "work", "locality": "London", "country": "GB"}},
		"roles":               list{object{"value": "engineer", "primary": false}},
		scim.EnterpriseSchema: object{"department": "R&D", "manager": object{"value": "babbage"}},
	}}, members...)...)
}

func email(value, typ string, primary bool) object {
	e := object{"value": value, "primary": primary}
	if typ != "" {
		e["type"] = typ
	}
	return e
}

func TestPatchUser(t *testing.T) {
	t.Parallel()
	const work = `emails[type eq "work"].value`
	home := email("ada@home.example", "home", false)
	twoEmails := object{"emails": list{email("ada@example.com", "work", true), home}}
	for name, c := range map[string]struct {
		before     object // added to ada
		operations []object
		want       object
	}{
		"scalars": {
			operations: []object{add("userType", "Guest"), replace("title", list{"Lady"}), remove("externalId"), replace("active", list{false})},
			want:       object{"userType": "Guest", "title": "Lady", "externalId": nil, "active": false},
		},
		"without operation name": {operations: []object{{"path": "title", "value": "Lady"}}, want: object{"title": "Lady"}},
		"core schema in the path": {
			operations: []object{replace(scim.UserSchema+":title", "Lady"), replace(scim.UserSchema+":Active", "False")},
			want:       object{"title": "Lady", "active": false},
		},
		"nothing": {operations: []object{}, want: object{"title": "Engineer", "active": true}},
		"object without a path": {
			operations: []object{{"op": "replace", "value": object{"displayName": "Lady", "active": false, "emails": list{object{"value": "new@example.com"}}}}, remove("externalId")},
			want:       object{"displayName": "Lady", "active": false, "externalId": nil, "emails": list{email("new@example.com", "", true)}},
		},
		"formatted name stays": {
			before:     object{"name": object{"formatted": "Countess", "givenName": "Ada"}, "displayName": "Lady"},
			operations: []object{replace("name.givenName", "Augusta")},
			want:       object{"displayName": "Lady", "name": object{"formatted": "Countess", "givenName": "Augusta"}},
		},
		"derived display name follows": {
			operations: []object{replace("name.formatted", "Countess")},
			want:       object{"displayName": "Countess", "name": object{"formatted": "Countess", "givenName": "Ada", "familyName": "Lovelace", "middleName": "King"}},
		},

		"all addresses":            {operations: []object{replace("emails.value", "All@example.com")}, before: twoEmails, want: object{"emails": list{email("all@example.com", "work", true), email("all@example.com", "home", false)}}},
		"work address by replace":  {before: object{"emails": list{home}}, operations: []object{replace(work, "new@example.com")}, want: object{"emails": list{email("ada@home.example", "home", true), email("new@example.com", "work", false)}}},
		"work address by add":      {before: object{"emails": list{home}}, operations: []object{add(work, "new@example.com")}, want: object{"emails": list{email("ada@home.example", "home", true), email("new@example.com", "work", false)}}},
		"remove an unknown one":    {operations: []object{remove(`emails[type eq "other"].value`)}, want: object{"emails": list{email("ada@example.com", "work", true)}}},
		"other type, add":          {operations: []object{add(`emails[type eq "other"].value`, "o@example.com")}, want: object{"emails": list{email("ada@example.com", "work", true), email("o@example.com", "other", false)}}},
		"other type, replace":      {before: twoEmails, operations: []object{replace(`emails[type eq "HOME"].value`, "h@example.com")}, want: object{"emails": list{email("ada@example.com", "work", true), email("h@example.com", "home", false)}}},
		"other type, remove":       {before: twoEmails, operations: []object{remove(`emails[type eq "home"].value`)}, want: object{"emails": list{email("ada@example.com", "work", true)}}},
		"append addresses":         {operations: []object{add("emails", list{email("b@example.com", "Other", false), email("ADA@example.com", "Work", false)})}, want: object{"emails": list{email("ada@example.com", "work", true), email("b@example.com", "other", false)}}},
		"append a known address":   {operations: []object{add("emails", list{email("ADA@example.com", "WORK", false)})}, want: object{"emails": list{email("ada@example.com", "work", true)}}},
		"append a primary address": {operations: []object{add("emails", list{email("b@example.com", "other", true)})}, want: object{"emails": list{email("ada@example.com", "work", false), email("b@example.com", "other", true)}}},

		// What Microsoft Entra ID sends.
		"Entra, new phone": {
			before:     object{"phoneNumbers": list{}},
			operations: []object{{"op": "Replace", "path": `phoneNumbers[type eq "work"].value`, "value": "+1-555"}, {"op": "Replace", "path": "name.familyName", "value": "King"}},
			want:       object{"phoneNumbers": list{object{"value": "+1-555", "type": "work"}}, "name": object{"formatted": "Ada Lovelace", "givenName": "Ada", "familyName": "King", "middleName": "King"}},
		},
		"Entra, new address part": {
			operations: []object{replace(`addresses[type eq "home"].postalCode`, "94105")},
			want:       object{"addresses": list{object{"type": "work", "locality": "London", "country": "GB"}, object{"type": "home", "postalCode": "94105"}}},
		},
		"Entra, new role and entitlement": {
			operations: []object{replace(`roles[type eq "work"].value`, "boss"), replace(`entitlements[type eq "work"].value`, "vpn")},
			want:       object{"roles": list{object{"value": "engineer", "primary": false}, object{"value": "boss", "type": "work"}}, "entitlements": list{object{"value": "vpn", "type": "work"}}},
		},
		"Entra, known phone": {
			operations: []object{replace(`phoneNumbers[type eq "work"].value`, "+2")},
			want:       object{"phoneNumbers": list{object{"value": "+2", "type": "work", "primary": true}}},
		},
		"Entra, no primary role": {
			operations: []object{replace("roles[primary eq true].value", "boss")},
			want:       object{"roles": list{object{"value": "engineer", "primary": false}, object{"value": "boss", "primary": true}}},
		},
		"Entra, no primary role, quoted": {
			operations: []object{replace(`roles[primary eq "true"].value`, "boss")},
			want:       object{"roles": list{object{"value": "engineer", "primary": false}, object{"value": "boss", "primary": true}}},
		},
		"Entra, primary role, quoted": {
			before:     object{"roles": list{object{"value": "engineer", "primary": true}}},
			operations: []object{replace(`roles[primary eq "true"].value`, "boss")},
			want:       object{"roles": list{object{"value": "boss", "primary": true}}},
		},
		"Entra, all attributes": {
			before: object{"addresses": list{object{"formatted": "1 Old Way", "locality": "Redmond", "primary": true, "type": "work"}}, "roles": list{object{"value": "engineer", "display": "Engineer", "primary": true}}},
			operations: []object{
				replace("emails[primary eq true].value", "new@example.com"), replace("phoneNumbers[primary eq true].value", "+2"),
				replace("addresses[primary eq true].formatted", "2 New Way"), replace("addresses[primary eq true].locality", "Bellevue"), replace("addresses[primary eq true].postalCode", "98004"),
				replace("roles[primary eq true].value", "senior"), replace("roles[primary eq true].display", "Senior"),
				replace("displayName", list{"New Name"}), replace("title", list{"Senior"}), replace("userType", list{"Employee"}), replace("preferredLanguage", list{"en-US"}),
				replace("locale", list{"en-US"}), replace("timezone", list{"America/Los_Angeles"}), replace(scim.EnterpriseSchema+":employeeNumber", list{"99999"}),
			},
			want: object{
				"displayName": "New Name", "title": "Senior", "userType": "Employee", "preferredLanguage": "en-US", "locale": "en-US", "timezone": "America/Los_Angeles",
				"emails": list{email("new@example.com", "work", true)}, "phoneNumbers": list{object{"value": "+2", "type": "work", "primary": true}},
				"addresses":           list{object{"formatted": "2 New Way", "locality": "Bellevue", "postalCode": "98004", "primary": true, "type": "work"}},
				"roles":               list{object{"value": "senior", "display": "Senior", "primary": true}},
				scim.EnterpriseSchema: object{"department": "R&D", "manager": object{"value": "babbage"}, "employeeNumber": "99999"},
			},
		},
		"Entra, flat names": {
			before:     object{"entitlements": list{object{"value": "vpn", "primary": true}}},
			operations: []object{replace("entitlements[primary eq true].value", "vpn-admin"), {"op": "replace", "value": object{"displayName": "Flat", "name.formatted": "Replaced", "name.givenName": "First", scim.EnterpriseSchema + ":employeeNumber": "9"}}},
			want: object{
				"displayName": "Flat", "name": object{"formatted": "Replaced", "givenName": "First", "familyName": "Lovelace", "middleName": "King"},
				"entitlements": list{object{"value": "vpn-admin", "primary": true}}, scim.EnterpriseSchema: object{"department": "R&D", "manager": object{"value": "babbage"}, "employeeNumber": "9"},
			},
		},

		// The extension.
		"extension without a path": {
			operations: []object{{"op": "add", "value": object{scim.EnterpriseSchema: object{"division": "D", "manager": object{"$ref": "../Users/b"}}}}},
			want:       object{scim.EnterpriseSchema: object{"department": "R&D", "division": "D", "manager": object{"value": "babbage", "$ref": "../Users/b"}}},
		},
		"extension is declared": {
			before:     object{"schemas": list{scim.UserSchema}, scim.EnterpriseSchema: nil},
			operations: []object{replace("manager", object{"value": "m", "displayName": "Read only"})},
			want:       object{"schemas": list{scim.UserSchema, scim.EnterpriseSchema}, scim.EnterpriseSchema: object{"manager": object{"value": "m"}}},
		},
		"last part of the manager": {
			operations: []object{remove(scim.EnterpriseSchema + ":manager.value"), remove(scim.EnterpriseSchema + ":department")},
			want:       object{"schemas": list{scim.UserSchema}, scim.EnterpriseSchema: nil},
		},
		"empty manager": {
			operations: []object{replace(scim.EnterpriseSchema+":manager", ""), remove(scim.EnterpriseSchema + ":department")},
			want:       object{"schemas": list{scim.UserSchema}, scim.EnterpriseSchema: nil},
		},

		// null.
		"null, scalars": {
			operations: []object{replace("title", nil), add("externalId", nil), replace(scim.EnterpriseSchema+":department", nil)},
			want:       object{"title": nil, "externalId": nil, scim.EnterpriseSchema: object{"manager": object{"value": "babbage"}}},
		},
		"null, in complex values": {
			operations: []object{replace("name", object{"familyName": "King", "middleName": nil, "formatted": nil}), replace(scim.EnterpriseSchema+":manager", object{"displayName": nil})},
			want:       object{"name": object{"formatted": "Ada King", "givenName": "Ada", "familyName": "King"}, scim.EnterpriseSchema: object{"department": "R&D", "manager": object{"value": "babbage"}}},
		},
		"null, without a path": {
			operations: []object{{"op": "Replace", "value": object{"title": nil, "name.middleName": nil, "displayName": "Ada L", scim.EnterpriseSchema: object{"department": nil, "manager": nil}}}},
			want:       object{"title": nil, "displayName": "Ada L", "name": object{"formatted": "Ada Lovelace", "givenName": "Ada", "familyName": "Lovelace"}, scim.EnterpriseSchema: nil},
		},
		"null, in lists": {
			before:     object{"addresses": list{object{"type": "work", "locality": "London", "country": "GB"}, object{"type": "home", "locality": "Bath", "region": "Somerset"}}},
			operations: []object{replace(`addresses[type eq "work"].country`, nil), replace(`addresses[type eq "home"]`, object{"locality": "Bristol", "region": nil}), replace("emails", list{object{"value": "ada@example.com", "type": nil, "primary": nil}})},
			want:       object{"addresses": list{object{"type": "work", "locality": "London"}, object{"type": "home", "locality": "Bristol"}}, "emails": list{email("ada@example.com", "", true)}},
		},
		"null, with a changed selector": {
			operations: []object{replace(`addresses[type eq "work"]`, object{"type": "home", "country": nil})},
			want:       object{"addresses": list{object{"type": "home", "locality": "London"}}},
		},
		"null, for a value that does not exist": {
			operations: []object{replace(`addresses[type eq "home"]`, object{"country": nil}), replace("title", "Countess")},
			want:       object{"addresses": list{object{"type": "work", "locality": "London", "country": "GB"}}, "title": "Countess"},
		},
		"null, in a list with one value": {
			operations: []object{replace(`addresses[type eq "work"]`, list{object{"locality": "Bristol", "country": nil}}), replace("manager", list{object{"value": "m2", "displayName": nil}})},
			want:       object{"addresses": list{object{"type": "work", "locality": "Bristol"}}, scim.EnterpriseSchema: object{"department": "R&D", "manager": object{"value": "m2"}}},
		},
		"null, by the alias of the extension": {
			operations: []object{replace("enterprise", object{"department": nil})},
			want:       object{scim.EnterpriseSchema: object{"manager": object{"value": "babbage"}}},
		},

		// Letter case.
		"names in capitals": {
			operations: []object{
				{"op": "REPLACE", "value": object{"Title": "Countess", "ACTIVE": false}}, replace(`addresses[type eq "work"]`, object{"Country": "FR"}),
				replace("Emails", list{object{"Value": "p@example.com", "Primary": "True"}}), replace(scim.EnterpriseSchema, object{"Department": "D", "Manager": object{"Value": "m"}}),
			},
			want: object{
				"title": "Countess", "active": false, "addresses": list{object{"type": "work", "locality": "London", "country": "FR"}},
				"emails": list{email("p@example.com", "", true)}, scim.EnterpriseSchema: object{"department": "D", "manager": object{"value": "m"}},
			},
		},
		"aliases in capitals": {
			operations: []object{{"op": "replace", "value": object{"enterprise": object{"Department": "F"}}}, {"op": "replace", "value": object{"Manager": object{"Value": "m"}}}, {"op": "replace", "value": object{scim.EnterpriseSchema + ":CostCenter": "C", "name.GivenName": "A"}}},
			want:       object{scim.EnterpriseSchema: object{"department": "F", "costCenter": "C", "manager": object{"value": "m"}}, "name": object{"formatted": "Ada Lovelace", "givenName": "A", "familyName": "Lovelace", "middleName": "King"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := start(t, scim.Config{})
			before := ada(c.before)
			if before[scim.EnterpriseSchema] == nil {
				delete(before, scim.EnterpriseSchema)
			}
			path := "/Users/" + f.create(t, "/Users", before)
			got := f.patch(t, path, c.operations...)
			checkMembers(t, got, c.want)
			if stored := f.get(t, path); !equal(stored, got) {
				t.Errorf("GET returns  %v\nPATCH returned %v", stored, got)
			}
			// The user of the application follows.
			user := row[betterauth.User](t, f)
			if user.Name != got["displayName"] || user.Email != row[scim.UserRow](t, f).PrimaryEmail {
				t.Errorf("the user is %s <%s>", user.Name, user.Email)
			}
		})
	}
}

// Each attribute with values has one primary at most, and a new one takes over.
func TestPatchPrimary(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	values := map[string][2]object{
		"phoneNumbers": {{"value": "1"}, {"value": "2"}}, "roles": {{"value": "a"}, {"value": "b"}}, "entitlements": {{"value": "a"}, {"value": "b"}},
		"addresses": {{"country": "GB"}, {"country": "FR"}},
	}
	for name, v := range values {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first, second := with(v[0], object{"type": "a", "primary": true}), with(v[1], object{"type": "b", "primary": "TRUE"})
			path := "/Users/" + f.create(t, "/Users", person(name+"@example.com", object{name: list{first}}))
			demoted, promoted := with(first, object{"primary": false}), with(second, object{"primary": true})
			checkMembers(t, f.patch(t, path, add(name, list{second})), object{name: list{demoted, promoted}})
			checkMembers(t, f.patch(t, path, replace(name+`[type eq "a"].primary`, "True")), object{name: list{first, with(second, object{"primary": false})}})
			checkMembers(t, f.patch(t, path, replace(name+` [ type eq "b" ] . primary`, "true")), object{name: list{demoted, promoted}})
			checkMembers(t, f.patch(t, path, replace(name+`[type eq "a"]`, object{"primary": "true"})), object{name: list{first, with(second, object{"primary": false})}})
			checkMembers(t, f.patch(t, path, replace(name+`[type eq "b"]`, list{object{"primary": true}})), object{name: list{demoted, promoted}})
			checkMembers(t, f.patch(t, path, replace(name, list{first, with(second, object{"primary": true})})), object{name: list{first, with(second, object{"primary": false})}})
		})
	}
}

func TestPatchUserErrors(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	path := "/Users/" + f.create(t, "/Users", ada(object{"active": false, "emails": list{email("ada@example.com", "work", true), email("ada@home.example", "home", false)}}))
	stored := row[scim.UserRow](t, f)
	const duplicateTypes, duplicateValues = "emails cannot contain duplicate defined types", "emails cannot contain duplicate type and value pairs"
	plain := func(value string) object { return object{"value": value} }
	for name, c := range map[string]struct {
		operations  []object
		typ, detail string
	}{
		"same type by add":           {[]object{add("emails", list{email("b@example.com", "Work", false)})}, "invalidValue", duplicateTypes},
		"same type by replace":       {[]object{replace("emails", list{email("a@example.com", "x", false), email("b@example.com", "X", false)})}, "invalidValue", duplicateTypes},
		"same type without a path":   {[]object{{"op": "replace", "value": object{"emails": list{email("a@example.com", "x", false), email("b@example.com", "X", false)}}}}, "invalidValue", duplicateTypes},
		"same value":                 {[]object{replace("emails", list{plain("a@example.com"), plain("A@example.com")})}, "invalidValue", duplicateValues},
		"same value for all":         {[]object{replace("emails", list{email("a@example.com", "", true), email("b@example.com", "", false)}), replace("emails.value", "c@example.com")}, "invalidValue", duplicateValues},
		"two primary addresses":      {[]object{add("emails", list{email("a@example.com", "", true), email("b@example.com", "", true)})}, "invalidValue", "emails cannot contain multiple primary values"},
		"no address":                 {[]object{replace("emails", list{})}, "invalidValue", "emails must contain between 1 and 20 valid emails"},
		"blank in a path":            {[]object{replace("name . givenName", "x")}, "invalidPath", "User PATCH path name . givenName is not supported"},
		"dot at the end":             {[]object{replace("title.", "x")}, "invalidPath", "User PATCH path title. is not supported"},
		"remove without a path":      {[]object{{"op": "remove", "value": object{"displayName": "Ada"}}}, "noTarget", "A remove User PATCH operation requires a path"},
		"read-only after another":    {[]object{replace("title", "x"), replace("id", "x")}, "mutability", "id is read-only"},
		"read-only manager name":     {[]object{replace("manager.displayName", "x")}, "mutability", "manager.displayName is read-only"},
		"null for active":            {[]object{replace("active", nil)}, "invalidValue", "active cannot be null"},
		"null for active, no path":   {[]object{{"op": "replace", "value": object{"title": nil, "active": nil}}}, "invalidValue", "active cannot be null"},
		"null for the user name":     {[]object{replace("userName", nil)}, "mutability", "userName is read-only"},
		"null for the addresses":     {[]object{replace("emails", nil)}, "invalidValue", "emails cannot be removed"},
		"two names in one":           {[]object{{"op": "replace", "value": object{"title": "a", "Title": "b"}}}, "invalidSyntax", "Title"},
		"active as other text":       {[]object{replace("active", "no")}, "invalidValue", "active must be a boolean"},
		"active, then a wrong one":   {[]object{replace("active", "TRUE"), replace("nope", "x")}, "invalidPath", "User PATCH path nope is not supported"},
		"selector for one value":     {[]object{replace(`name[type eq "x"].givenName`, "x")}, "invalidPath", `User PATCH path name[type eq "x"].givenName is not a multi-valued attribute`},
		"wrong type":                 {[]object{replace("title", 5)}, "invalidValue", "title: Invalid input: expected string, received number"},
		"unknown employee attribute": {[]object{replace(scim.EnterpriseSchema, object{"salary": 1})}, "invalidPath", "User PATCH path " + scim.EnterpriseSchema + ":salary is not supported"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if c.detail == "Title" { // which of the two is reported depends on their order
				res := f.send(t, "PATCH", path, patch(c.operations...)).Want(t, 400).Decode[object](t)
				if res["scimType"] != c.typ {
					t.Errorf("got %v", res)
				}
				return
			}
			wantError(t, f.send(t, "PATCH", path, patch(c.operations...)), 400, c.typ, c.detail)
		})
	}
	t.Run("body", func(t *testing.T) {
		t.Parallel()
		const only = "[body.schemas] schemas must contain only the PatchOp schema"
		op := list{replace("title", "x")}
		for name, c := range map[string]struct {
			body   object
			detail string
		}{
			"no schema":      {object{"Operations": op}, "[body.schemas] Invalid input: expected array, received undefined"},
			"empty schemas":  {object{"schemas": list{}, "Operations": op}, only},
			"another schema": {object{"schemas": list{scim.UserSchema}, "Operations": op}, `[body.schemas.0] Invalid input: expected "urn:ietf:params:scim:api:messages:2.0:PatchOp"`},
			"another op":     {patch(object{"op": "move", "path": "title"}), `[body.Operations.0.op] Invalid option: expected one of "replace"|"add"|"remove"`},
			"no operations":  {object{"schemas": list{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}}, "[body.Operations] Invalid input: expected array, received undefined"},
		} {
			t.Run(name, func(t *testing.T) { wantError(t, f.send(t, "PATCH", path, c.body), 400, "invalidValue", c.detail) })
		}
	})
	t.Cleanup(func() {
		rows, err := f.DB().Find[scim.UserRow](context.WithoutCancel(t.Context()))
		if err != nil || len(rows) != 1 || !equal(rows[0], stored) {
			t.Errorf("a refused request has changed the User: %+v, %v", rows, err)
		}
	})
}

// A PATCH that changes nothing leaves the row and its time alone.
func TestPatchWithoutChange(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	path := "/Users/" + f.create(t, "/Users", ada())
	before := row[scim.UserRow](t, f)
	f.patch(t, path)
	f.patch(t, path, replace("title", "Engineer"), add("emails", list{email("ada@example.com", "work", false)}), remove("locale"))
	if after := row[scim.UserRow](t, f); !equal(after, before) {
		t.Errorf("got  %+v\nwant %+v", after, before)
	}
}

// The members of a value apply in the order in which they were sent.
func TestPatchKeepsOrder(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	for i, c := range []struct{ value, display string }{
		{`{"displayName":"Own","name.formatted":"New"}`, "Own"},
		{`{"name.formatted":"New","displayName":"Own"}`, "Own"},
		{`{"name.formatted":"New","name.givenName":"x"}`, "New"},
		{`{"displayName":"New","name.formatted":"New","name.givenName":"x"}`, "New"},
	} {
		path := "/Users/" + f.create(t, "/Users", person("order"+strconv.Itoa(i)+"@example.com", object{"displayName": "Old"}))
		text := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","value":` + c.value + `},{"op":"replace","path":"name.formatted","value":"Last"}]}`
		res := f.client.Do(t, "PATCH", "/scim/v2"+path, rawJSON(text), authorized(token)).Want(t, 200).Decode[object](t)
		want := c.display
		if want == "New" { // still derived from the formatted name
			want = "Last"
		}
		if res["displayName"] != want {
			t.Errorf("%s: displayName is %v, want %s", c.value, res["displayName"], want)
		}
	}
}

// Rows of older versions have no document. They work until a write completes them.
func TestRowsOfOlderVersions(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	path := "/Users/" + f.create(t, "/Users", person("old@example.com", object{"name": object{"givenName": "Old", "familyName": "Row"}}))
	want := f.get(t, path)
	clear := func() {
		t.Helper()
		if _, err := f.DB().UpdateAll[scim.UserRow](t.Context(), db.Patch{"serializedAttributes": nil}, db.Everything()); err != nil {
			t.Fatal(err)
		}
	}
	clear()
	if got := f.get(t, path); !equal(got, want) {
		t.Errorf("GET returns %v, want %v", got, want)
	}
	f.patch(t, path)
	if row[scim.UserRow](t, f).Attributes != nil {
		t.Error("a PATCH without operations has written the row")
	}
	got := f.patch(t, path, replace("title", "Engineer"))
	checkMembers(t, got, object{"title": "Engineer", "name": want["name"], "emails": want["emails"]})
	clear()
	f.send(t, "PUT", path, person("old@example.com", object{"title": "Boss"})).Want(t, 200)
	checkMembers(t, f.get(t, path), object{"title": "Boss"})
	if row[scim.UserRow](t, f).Attributes == nil {
		t.Error("a PUT has not completed the row")
	}
}
