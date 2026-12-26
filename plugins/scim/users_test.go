package scim_test

import (
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/scim"
)

func TestCreateUser(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	res := f.send(t, "POST", "/Users", person("Ada@Example.com", object{
		"externalId": "directory-1", "displayName": "Countess of Lovelace", "name": object{"givenName": "Augusta Ada", "familyName": "King"},
		"emails": list{object{"value": "Ada.Work@Example.com", "type": "Work"}, object{"value": "ada@home.example", "type": "home"}},
	})).Want(t, 201)
	got := res.Decode[object](t)
	id := got["id"].(string)
	location := f.BaseURL + "/scim/v2/Users/" + id
	if res.Header.Get("Location") != location || res.Header.Get("Content-Location") != location || res.Header.Get("Content-Type") != "application/scim+json" {
		t.Errorf("headers %v", res.Header)
	}
	stored := row[scim.UserRow](t, f)
	want := object{
		"schemas": list{scim.UserSchema}, "id": id, "externalId": "directory-1", "userName": "Ada@Example.com", "displayName": "Countess of Lovelace", "active": true,
		"name":   object{"formatted": "Countess of Lovelace", "givenName": "Augusta Ada", "familyName": "King"},
		"emails": list{email("ada.work@example.com", "work", true), email("ada@home.example", "home", false)},
		"meta":   object{"resourceType": "User", "created": stored.CreatedAt, "lastModified": stored.CreatedAt, "location": location},
	}
	if !equal(got, want) || !equal(f.get(t, "/Users/"+id), want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}

	// The user of the application is new, has no account and no verified address.
	user := row[betterauth.User](t, f)
	if user.ID != stored.UserID || user.Email != "ada.work@example.com" || user.Name != "Countess of Lovelace" || user.EmailVerified {
		t.Errorf("the user is %+v", user)
	}
	if n := len(rows[betterauth.Account](t, f)); n != 0 {
		t.Errorf("%d accounts", n)
	}
	if stored.ConnectionID != "workforce" || stored.ProvisioningDomainID != "workforce" {
		t.Errorf("stored as %+v", stored)
	}
	if s := row[scim.SubjectRow](t, f); s.UserID != user.ID || s.ProfileSourceID == nil || *s.ProfileSourceID != id {
		t.Errorf("subject %+v", s)
	}
	if c := row[scim.ConnectionRow](t, f); c.ConnectionID != "workforce" || c.Status != scim.Active {
		t.Errorf("connection %+v", c)
	}
}

func TestReplaceUser(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	path := "/Users/" + f.create(t, "/Users", ada())
	before := f.get(t, path)
	user := row[betterauth.User](t, f)
	res := f.send(t, "PUT", path, person("augusta@example.com", object{
		"displayName": "Augusta", "TITLE": nil, "name": object{"givenName": "Augusta", "middleName": nil},
		scim.EnterpriseSchema: object{"department": nil, "manager": object{"value": nil, "$ref": nil}},
	})).Want(t, 200)
	got := res.Decode[object](t)
	checkMembers(t, got, object{
		"id": before["id"], "userName": "augusta@example.com", "externalId": nil, "title": nil, "phoneNumbers": nil, scim.EnterpriseSchema: nil, "active": true,
		"schemas": list{scim.UserSchema}, "name": object{"formatted": "Augusta", "givenName": "Augusta"}, "emails": list{email("augusta@example.com", "", true)},
	})
	if res.Header.Get("Location") != before["meta"].(object)["location"] || res.Header.Get("Content-Location") != "" {
		t.Errorf("headers %v", res.Header)
	}
	after := row[betterauth.User](t, f)
	if after.ID != user.ID || after.Email != "augusta@example.com" || after.Name != "Augusta" {
		t.Errorf("the user is %+v", after)
	}
	// Active in any letter case deactivates, and null must not activate.
	checkMembers(t, f.send(t, "PUT", path, person("augusta@example.com", object{"Active": false})).Want(t, 200).Decode[object](t), object{"active": false})
	for _, body := range []object{{"active": nil}, {"ACTIVE": nil}} {
		wantError(t, f.send(t, "PUT", path, person("augusta@example.com", body)), 400, "invalidValue", "[body.active] Invalid input: expected boolean, received null")
	}
	if f.send(t, "PUT", path, person("augusta@example.com", object{"active": false, "Active": true})).Want(t, 400).Decode[object](t)["scimType"] != "invalidSyntax" {
		t.Error("two spellings of one attribute were accepted")
	}
	checkMembers(t, f.get(t, path), object{"active": false})
}

func TestNullOnCreate(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	create := func(body object) object {
		t.Helper()
		return f.get(t, "/Users/"+f.create(t, "/Users", body))
	}
	// The request in the documentation of Microsoft Entra ID.
	checkMembers(t, create(person("jyoung@testuser.com", object{
		"externalId": "jyoung", "active": true, "addresses": nil, "displayName": "Joy Young", "emails": list{object{"type": "work", "value": "jyoung@contoso.com", "primary": true}},
		"meta": object{"resourceType": "User"}, "name": object{"familyName": "Young", "givenName": "Joy"}, "phoneNumbers": nil, "preferredLanguage": nil, "title": nil,
	})), object{"userName": "jyoung@testuser.com", "displayName": "Joy Young", "title": nil, "addresses": nil, "phoneNumbers": nil})
	checkMembers(t, create(person("member@example.com", object{
		"schemas": list{scim.UserSchema, scim.EnterpriseSchema}, "name": object{"givenName": "Ada", "middleName": nil}, "emails": list{object{"value": "member@example.com", "type": nil, "primary": nil}},
		"addresses": list{object{"type": "work", "streetAddress": "44 Montgomery St", "country": nil}}, scim.EnterpriseSchema: object{"department": nil, "manager": object{"value": "m", "$ref": nil, "displayName": nil}},
	})), object{
		"name": object{"formatted": "Ada", "givenName": "Ada"}, "emails": list{email("member@example.com", "", true)},
		"addresses": list{object{"type": "work", "streetAddress": "44 Montgomery St"}}, scim.EnterpriseSchema: object{"manager": object{"value": "m"}},
	})
	wantError(t, f.send(t, "POST", "/Users", person("x", object{"userName": nil})), 400, "invalidValue", "[body.userName] Invalid input: expected string, received undefined")
	wantError(t, f.send(t, "POST", "/Users", person("x@example.com", object{"emails": list{nil}})), 400, "invalidValue", "[body.emails.0] Invalid input: expected object, received null")
	wantError(t, f.send(t, "POST", "/Groups", object{"schemas": list{scim.GroupSchema}, "displayName": nil}), 400, "invalidValue", "[body.displayName] Invalid input: expected string, received undefined")
	group := f.get(t, "/Groups/"+f.create(t, "/Groups", with(team("Null"), object{"externalId": nil, "members": nil})))
	checkMembers(t, group, object{"externalId": nil, "members": list{}})
}

func TestAttributeNames(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	got := f.get(t, "/Users/"+f.create(t, "/Users", object{
		"SCHEMAS": list{scim.UserSchema, scim.EnterpriseSchema}, "USERNAME": "ada@example.com", "Name": object{"GivenName": "Ada", "FAMILYNAME": "Lovelace"},
		"Emails": list{object{"Value": "ada@example.com", "TYPE": "work", "Primary": "True"}}, "Addresses": list{object{"Locality": "London"}}, "ACTIVE": "False",
		strings.ToUpper(scim.EnterpriseSchema): object{"Department": "R&D", "Manager": object{"Value": "m"}},
	}))
	checkMembers(t, got, object{
		"userName": "ada@example.com", "name": object{"formatted": "Ada Lovelace", "givenName": "Ada", "familyName": "Lovelace"}, "emails": list{email("ada@example.com", "work", true)},
		"addresses": list{object{"locality": "London"}}, "active": false, scim.EnterpriseSchema: object{"department": "R&D", "manager": object{"value": "m"}},
	})
	id := got["id"].(string)
	group := f.create(t, "/Groups", object{"schemas": list{scim.GroupSchema}, "DisplayName": "Team", "Members": list{object{"Value": id, "Type": "User"}}})
	other := f.create(t, "/Users", person("bob@example.com"))
	if members := f.patch(t, "/Groups/"+group, add("members", list{object{"VALUE": other}}))["members"].(list); len(members) != 2 {
		t.Errorf("members %v", members)
	}
}

// Strings stand for booleans only where Microsoft Entra ID sends them, and only
// if they say exactly that.
func TestBooleansAsText(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	for i, v := range []string{"true", "TRUE", "False", "fAlSe"} {
		name := "text" + strconv.Itoa(i) + "@example.com"
		lists := object{}
		for _, attribute := range []string{"emails", "phoneNumbers", "roles", "entitlements"} {
			lists[attribute] = list{object{"value": name, "primary": v}}
		}
		lists["addresses"] = list{object{"country": "GB", "primary": v}}
		path := "/Users/" + f.create(t, "/Users", person(name, lists, object{"active": v}))
		want := strings.EqualFold(v, "true")
		check := func(got object) {
			t.Helper()
			checkMembers(t, got, object{"active": want, "roles": list{object{"value": name, "primary": want}}, "addresses": list{object{"country": "GB", "primary": want}}, "phoneNumbers": list{object{"value": name, "primary": want}}, "entitlements": list{object{"value": name, "primary": want}}, "emails": list{email(name, "", true)}})
		}
		check(f.get(t, path))
		check(f.send(t, "PUT", path, person(name, lists, object{"active": v})).Want(t, 200).Decode[object](t))
	}
	path := "/Users/" + f.create(t, "/Users", person("near@example.com"))
	for _, v := range []any{" true", "yes", "1", "", 1, 0, list{}, object{}, list{"true"}} {
		for _, body := range []object{{"active": v}, {"roles": list{object{"value": "r", "primary": v}}}} {
			for method, path := range map[string]string{"POST": "/Users", "PUT": path} {
				if res := f.send(t, method, path, person("near2@example.com", body)).Want(t, 400).Decode[object](t); res["scimType"] != "invalidValue" {
					t.Errorf("%s %v: %v", method, body, res)
				}
			}
			f.send(t, "PATCH", path, patch(object{"op": "replace", "value": body})).Want(t, 400)
		}
		if l, ok := v.(list); !ok || len(l) != 1 { // a list with one text is a text, which is not a boolean here
			f.send(t, "PATCH", path, patch(replace("active", v))).Want(t, 400)
		}
	}
	checkMembers(t, f.get(t, path), object{"active": true, "roles": nil})

	// A failure later on undoes what came before.
	f.send(t, "PATCH", path, patch(replace("active", "False"), replace("nope", 1))).Want(t, 400)
	checkMembers(t, f.get(t, path), object{"active": true})
	// Other attributes keep their text.
	checkMembers(t, f.patch(t, path, replace("title", "True")), object{"title": "True"})
}

func TestDeleteUser(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	id := f.create(t, "/Users", person("ada@example.com", object{"externalId": "ext"}))
	first, second := f.create(t, "/Groups", team("First", id)), f.create(t, "/Groups", team("Second", id))
	unrelated := f.create(t, "/Groups", team("Third"))
	stale := db.Patch{"updatedAt": epoch}
	if _, err := f.DB().UpdateAll[scim.GroupRow](t.Context(), stale, db.Everything()); err != nil {
		t.Fatal(err)
	}
	user := row[betterauth.User](t, f)
	f.session(t, user.ID)

	res := f.send(t, "DELETE", "/Users/"+id, nil).Want(t, 204)
	if len(res.Body) != 0 || res.Header.Get("Content-Type") != "application/scim+json" {
		t.Errorf("%v %s", res.Header, res.Body)
	}
	wantError(t, f.send(t, "GET", "/Users/"+id, nil), 404, "", "SCIM User not found")
	wantError(t, f.send(t, "DELETE", "/Users/"+id, nil), 404, "", "SCIM User not found")
	if got := row[betterauth.User](t, f); got.ID != user.ID || got.Email != user.Email {
		t.Errorf("the user is %+v", got)
	}
	if n := len(rows[scim.MemberRow](t, f)) + len(rows[scim.UserRow](t, f)) + len(rows[betterauth.Session](t, f)); n != 0 {
		t.Errorf("%d rows are left", n)
	}
	if s := row[scim.SubjectRow](t, f); s.ProfileSourceID != nil {
		t.Errorf("subject %+v", s)
	}
	for id, changed := range map[string]bool{first: true, second: true, unrelated: false} {
		if g := row[scim.GroupRow](t, f, db.Eq("id", id)); g.UpdatedAt.Equal(epoch) == changed {
			t.Errorf("group %s was updated at %v", g.DisplayName, g.UpdatedAt)
		}
		checkMembers(t, f.get(t, "/Groups/"+id), object{"members": list{}})
	}
}

func names(t testing.TB, res object, attribute string) (names []string) {
	t.Helper()
	for _, r := range res["Resources"].(list) {
		names = append(names, r.(object)[attribute].(string))
	}
	return names
}

func filter(expression string) string { return "?filter=" + url.QueryEscape(expression) }

func TestListUsers(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	for _, name := range []string{"a", "b", "c"} {
		f.create(t, "/Users", person(name+"@example.com", object{"externalId": "ext-" + name, "emails": list{object{"value": name + "@work.example", "type": "work"}, object{"value": name + "@home.example", "type": "home"}}}))
	}
	foreign := f.as(otherToken).create(t, "/Users", person("a@example.com", object{"externalId": "ext-a", "emails": list{object{"value": "foreign@example.com"}}}))

	list := f.get(t, "/Users")
	if got := names(t, list, "userName"); !slices.Equal(got, []string{"a@example.com", "b@example.com", "c@example.com"}) || list["totalResults"] != 3.0 || list["startIndex"] != 1.0 || list["itemsPerPage"] != 3.0 {
		t.Errorf("got %v", list)
	}
	if other := f.as(otherToken).get(t, "/Users"); !slices.Equal(names(t, other, "id"), []string{foreign}) {
		t.Errorf("the other connection sees %v", other)
	}
	for query, want := range map[string][]string{
		"?startIndex=2&count=1":               {"b@example.com"},
		"?startIndex=3&count=5":               {"c@example.com"},
		"?startIndex=9":                       nil,
		"?count=0":                            nil,
		filter(`userName eq "B@example.com"`): {"b@example.com"},
		filter(scim.UserSchema + `:userName eq "b@example.com"`):        {"b@example.com"},
		filter(`externalId eq "ext-c"`):                                 {"c@example.com"},
		filter(`externalId eq "EXT-c"`):                                 nil,
		filter(`emails.value eq "C@home.example"`):                      {"c@example.com"},
		filter(`emails[type eq "work"].value eq "c@work.example"`):      {"c@example.com"},
		filter(`emails[type eq "work"].value eq "c@home.example"`):      nil,
		filter(`userName eq "a@example.com" and externalId eq "ext-a"`): {"a@example.com"},
		filter(`userName eq "a@example.com" and externalId eq "ext-b"`): nil,
		filter(`emails.value eq "foreign@example.com"`):                 nil,
		filter(`id eq "` + foreign + `"`):                               nil,
	} {
		res := f.get(t, "/Users"+query)
		if got := names(t, res, "userName"); !slices.Equal(got, want) || res["itemsPerPage"] != float64(len(want)) {
			t.Errorf("%s: %v", query, res)
		}
		if strings.HasPrefix(query, "?filter") && res["totalResults"] != float64(len(want)) || strings.Contains(query, "count") && res["totalResults"] != 3.0 {
			t.Errorf("%s: %v results", query, res["totalResults"])
		}
	}
	for query, want := range map[string]string{
		"?count=x":        "count must be an integer",
		"?startIndex=1.5": "startIndex must be an integer",
	} {
		wantError(t, f.send(t, "GET", "/Users"+query, nil), 400, "invalidValue", want)
		wantError(t, f.as("").send(t, "GET", "/Users"+query, nil), 401, "", "SCIM bearer token is required")
	}
	wantError(t, f.send(t, "GET", "/Users"+filter(`title eq "x"`), nil), 400, "invalidFilter", "filter attribute title is not supported for User")
}

// Calls from Go take and return typed values.
func TestFromGo(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	ctx, as := t.Context(), credentials(token)
	created, err := f.scim.API.CreateUser.Call(ctx, scim.CreateUserInput{UserBody: scim.UserBody{
		Schemas: []string{scim.UserSchema, scim.EnterpriseSchema}, UserName: "ada@example.com", Name: scim.Name{GivenName: "Ada", FamilyName: "Lovelace"},
		Emails:     []scim.Email{{Value: "ada@example.com", Type: "work"}, {Value: "ada@home.example", Type: "home"}},
		Profile:    scim.Profile{Title: "Analyst", Roles: []scim.Role{{Value: "engineer"}}},
		Enterprise: &scim.Enterprise{Department: "Notes", Manager: &scim.Manager{Value: "babbage"}},
	}}, as)
	if err != nil {
		t.Fatal(err)
	}
	if created.PrimaryEmail() != "ada@example.com" || created.Name.Formatted != "Ada Lovelace" || !created.Active || created.Enterprise.Manager.Value != "babbage" || created.Meta.Created.IsZero() {
		t.Errorf("created %+v", created)
	}
	patched, err := f.scim.API.PatchUser.Call(ctx, scim.PatchUserInput{UserID: created.ID, PatchBody: scim.NewPatch(
		scim.Set("active", false), scim.Unset("title"), scim.Append("phoneNumbers", []scim.PhoneNumber{{Value: "+44", Type: "work"}}),
		scim.Set("name", map[string]any{"givenName": "Augusta"}),
	)}, as)
	if err != nil {
		t.Fatal(err)
	}
	if patched.Active || patched.Title != "" || len(patched.PhoneNumbers) != 1 || patched.PhoneNumbers[0].Value != "+44" || patched.Name.GivenName != "Augusta" {
		t.Errorf("patched %+v", patched)
	}
	page, err := f.scim.API.ListUsers.Call(ctx, scim.ListInput{Filter: `userName eq "ada@example.com"`, StartIndex: 1, Count: new(scim.Integer(10)), Selection: scim.Selection{Attributes: []string{"userName", "emails.value"}}}, as)
	if err != nil {
		t.Fatal(err)
	}
	if u := page.Resources[0]; page.TotalResults != 1 || u.UserName != "ada@example.com" || u.DisplayName != "" || len(u.Emails) != 2 || u.Emails[0].Primary || u.Meta != nil || u.ID != created.ID {
		t.Errorf("selected %+v", u)
	}
	group, err := f.scim.API.CreateGroup.Call(ctx, scim.CreateGroupInput{GroupBody: scim.GroupBody{Schemas: []string{scim.GroupSchema}, DisplayName: "Team", Members: []scim.MemberRef{{Value: created.ID}}}}, as)
	if err != nil || len(group.Members) != 1 || group.Members[0].Display != created.DisplayName {
		t.Errorf("group %+v, %v", group, err)
	}
	if _, err := f.scim.API.DeleteUser.Call(ctx, scim.DeleteUserInput{UserID: created.ID}, as); err != nil {
		t.Error(err)
	}
	_, err = f.scim.API.GetUser.Call(ctx, scim.GetUserInput{UserID: created.ID}, as)
	if e, ok := asSCIM(err); !ok || e.Status != 404 {
		t.Errorf("got %v", err)
	}
	if _, err := f.scim.API.ListUsers.Call(ctx, scim.ListInput{}); !errors.As(err, new(*scim.Error)) {
		t.Errorf("without a credential: %v", err)
	}
}

func TestSelection(t *testing.T) {
	t.Parallel()
	f := start(t, scim.Config{})
	id := f.create(t, "/Users", ada())
	group := f.create(t, "/Groups", with(team("Team", id), object{"externalId": "g"}))
	full := f.get(t, "/Users/"+id)
	meta := full["meta"]
	location := meta.(object)["location"]
	base := object{"schemas": full["schemas"], "id": id}
	without := func(o object, names ...string) object {
		o = with(o)
		for _, name := range names {
			delete(o, name)
		}
		return o
	}
	users := map[string]object{
		"attributes=userName":                                     with(base, object{"userName": "ada@example.com"}),
		"attributes=USERNAME,Name.givenName":                      with(base, object{"userName": "ada@example.com", "name": object{"givenName": "Ada"}}),
		"attributes=emails.value&attributes=title":                with(base, object{"title": "Engineer", "emails": list{object{"value": "ada@example.com"}}}),
		"attributes=emails,emails.value":                          with(base, object{"emails": full["emails"]}),
		"attributes=id,schemas":                                   base,
		"attributes=meta.location":                                with(base, object{"meta": object{"location": location}}),
		"attributes=manager":                                      with(base, object{scim.EnterpriseSchema: object{"manager": object{"value": "babbage"}}}),
		"attributes=manager.value":                                with(base, object{scim.EnterpriseSchema: object{"manager": object{"value": "babbage"}}}),
		"attributes=":                                             full,
		"excludedAttributes=id,schemas,meta":                      without(full, "meta"),
		"excludedAttributes=manager,name":                         with(without(full, "name"), object{scim.EnterpriseSchema: object{"department": "R&D"}}),
		"excludedAttributes=addresses.country,emails.type":        with(full, object{"addresses": list{object{"type": "work", "locality": "London"}}, "emails": list{object{"value": "ada@example.com", "primary": true}}}),
		"attributes=" + scim.UserSchema + ":userName":             with(base, object{"userName": "ada@example.com"}),
		"attributes=" + scim.EnterpriseSchema + ":department":     with(base, object{scim.EnterpriseSchema: object{"department": "R&D"}}),
		"attributes=" + scim.EnterpriseSchema:                     with(base, object{scim.EnterpriseSchema: full[scim.EnterpriseSchema]}),
		"excludedAttributes=" + scim.UserSchema + ":phoneNumbers": without(full, "phoneNumbers"),
	}
	for query, want := range users {
		if got := f.get(t, "/Users/"+id+"?"+query); !equal(got, want) {
			t.Errorf("%s\ngot  %v\nwant %v", query, got, want)
		}
		if got := f.get(t, "/Users?"+query)["Resources"].(list)[0]; !equal(got, want) {
			t.Errorf("in a list, %s\ngot  %v\nwant %v", query, got, want)
		}
	}
	fullGroup := f.get(t, "/Groups/"+group)
	baseGroup := object{"schemas": fullGroup["schemas"], "id": group}
	for query, want := range map[string]object{
		"attributes=" + scim.GroupSchema + ":displayName":        with(baseGroup, object{"displayName": "Team"}),
		"attributes=members.value":                               with(baseGroup, object{"members": list{object{"value": id}}}),
		"excludedAttributes=members":                             without(fullGroup, "members"),
		"excludedAttributes=" + scim.GroupSchema + ":externalId": without(fullGroup, "externalId"),
	} {
		if got := f.get(t, "/Groups/"+group+"?"+query); !equal(got, want) {
			t.Errorf("%s\ngot  %v\nwant %v", query, got, want)
		}
		if got := f.get(t, "/Groups?"+query)["Resources"].(list)[0]; !equal(got, want) {
			t.Errorf("in a list, %s\ngot  %v\nwant %v", query, got, want)
		}
	}
	for query, detail := range map[string]string{
		"attributes=userName&excludedAttributes=emails": "attributes and excludedAttributes cannot be used together",
		"attributes=a,,b":          "attributes must be a comma-separated list of attribute paths",
		"excludedAttributes=a%20b": "excludedAttributes must be a comma-separated list of attribute paths",
	} {
		for _, path := range []string{"/Users", "/Users/" + id, "/Groups", "/Groups/" + group} {
			wantError(t, f.send(t, "GET", path+"?"+query, nil), 400, "invalidValue", detail)
		}
	}

	// Writes answer with a selection, too, and check it before they write.
	created := f.send(t, "POST", "/Users?attributes=userName", person("bob@example.com")).Want(t, 201)
	if got := created.Decode[object](t); len(got) != 3 || !strings.HasSuffix(created.Header.Get("Location"), got["id"].(string)) {
		t.Errorf("created %v at %s", got, created.Header.Get("Location"))
	}
	if got := f.send(t, "PATCH", "/Users/"+id+"?attributes=title", patch(replace("title", "Lady"))).Want(t, 200).Decode[object](t); !equal(got, with(base, object{"title": "Lady"})) {
		t.Errorf("patched %v", got)
	}
	f.send(t, "PATCH", "/Users/"+id+"?attributes=a&excludedAttributes=b", patch(replace("title", "Sir"))).Want(t, 400)
	checkMembers(t, f.get(t, "/Users/"+id), object{"title": "Lady"})
	for method, path := range map[string]string{"POST": "/Groups", "PUT": "/Groups/" + group} {
		got := f.send(t, method, path+"?excludedAttributes=members,meta", team(method, id)).Decode[object](t)
		if len(got) != 3 || got["displayName"] != method {
			t.Errorf("%s: %v", method, got)
		}
	}
	if got := f.send(t, "PATCH", "/Groups/"+group+"?attributes=displayName", patch(remove("members"))).Want(t, 200).Decode[object](t); len(got) != 3 {
		t.Errorf("patched %v", got)
	}
}
