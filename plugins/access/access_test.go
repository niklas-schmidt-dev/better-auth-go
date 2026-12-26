package access_test

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

const (
	projectCreate     access.Permission = "project:create"
	projectUpdate     access.Permission = "project:update"
	projectDelete     access.Permission = "project:delete"
	projectDeleteMany access.Permission = "project:delete-many"
	uiView            access.Permission = "ui:view"
	uiEdit            access.Permission = "ui:edit"
	uiComment         access.Permission = "ui:comment"
	uiHide            access.Permission = "ui:hide"
	auditRead         access.Permission = "audit:read"
)

var (
	control = access.New(projectCreate, projectUpdate, projectDelete, projectDeleteMany, uiView, uiEdit, uiComment, uiHide)
	editor  = control.MustRole(projectCreate, projectUpdate, projectDelete, uiView, uiEdit, uiComment)
)

func TestAuthorize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		rule access.Rule
		err  string // "" is allowed
	}{
		{"one permission", projectCreate, ""},
		{"missing permission", projectDeleteMany, `unauthorized to access resource "project"`},
		{"several resources", access.All(projectCreate, uiView), ""},
		{"several resources, one missing", access.All(projectDeleteMany, uiView), `unauthorized to access resource "project"`},
		{"several actions", access.Statements{"project": {"create", "delete"}, "ui": {"view", "edit"}}, ""},
		{"several actions, one missing", access.Statements{"project": {"create", "delete-many"}, "ui": {"view", "edit"}}, `unauthorized to access resource "project"`},
		{"any resource", access.Any(access.Statements{"project": {"create", "delete-many"}}, access.Statements{"ui": {"view", "edit"}}), ""},
		{"any action of one resource", access.All(access.Any(projectCreate, projectDeleteMany), uiView, uiEdit), ""},
		{"any action, other resource missing", access.All(access.Any(projectCreate, projectDeleteMany), uiView, uiHide), `unauthorized to access resource "ui"`},
		{"no actions", access.Statements{"project": {}}, `unauthorized to access resource "project"`},
		{"any, no actions", access.Any(access.Statements{"project": {}}), "Not authorized"},
		{"any, no actions on several resources", access.Any(access.Statements{"project": {}}, access.Statements{"ui": {}}), "Not authorized"},
		{"no statements", access.Statements{}, "Not authorized"},
		{"empty all", access.All(), "Not authorized"},
		{"empty any", access.Any(), "Not authorized"},
		{"any skips unknown resources", access.Any(auditRead, projectCreate), ""},
		{"any without a match", access.Any(auditRead, projectDeleteMany), "Not authorized"},
		{"unknown resource", access.All(auditRead, projectCreate), "You are not allowed to access resource: audit"},
		{"permission without action", access.Permission("project"), `unauthorized to access resource "project"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := editor.Authorize(tt.rule)
			if editor.Allows(tt.rule) != (err == nil) {
				t.Error("Allows and Authorize disagree")
			}
			got := ""
			if err != nil {
				got = err.Error()
				if !errors.Is(err, access.ErrDenied) {
					t.Errorf("%v is not ErrDenied", err)
				}
			}
			if got != tt.err {
				t.Errorf("got %q, want %q", got, tt.err)
			}
		})
	}
	if editor.Allows() {
		t.Error("Allows() without rules is true")
	}
}

func TestControlRole(t *testing.T) {
	t.Parallel()
	if everything := control.MustRole(control); !everything.Allows(projectDeleteMany, uiHide) {
		t.Error("a role with all permissions lacks one")
	}
	if inherited := control.MustRole(editor, uiHide); !inherited.Allows(projectCreate, uiHide) {
		t.Error("a role does not include the permissions of another")
	}
	for _, unknown := range []access.Set{access.Permission("project:publish"), access.Permission("billing:read"), access.Statements{"billing": {}}} {
		if _, err := control.Role(unknown); err == nil {
			t.Errorf("role with %v was accepted", unknown)
		}
	}
	if want := (access.Statements{"project": {"create", "update"}, "ui": {"view"}}); !reflect.DeepEqual(control.MustRole(projectCreate, projectUpdate, uiView, projectCreate).Statements(), want) {
		t.Error("statements of a role are not exactly the granted ones")
	}
}

func TestDynamicRole(t *testing.T) {
	t.Parallel()
	const stored = `{"project":["create"],"ui":["view"]}`
	var s access.Statements
	if err := json.Unmarshal([]byte(stored), &s); err != nil {
		t.Fatal(err)
	}
	role := access.NewRole(s)
	s["project"][0] = "delete"
	if !role.Allows(projectCreate) || role.Allows(projectDelete) {
		t.Error("role does not match the stored statements")
	}
	b, err := json.Marshal(role.Statements(), json.Deterministic(true))
	if err != nil || string(b) != stored {
		t.Errorf("got %s, %v, want %s", b, err, stored)
	}
	if err := json.Unmarshal([]byte(`{"project":["create",1]}`), &s); err == nil {
		t.Error("an action that is not a string was accepted")
	}
}

func TestRoles(t *testing.T) {
	t.Parallel()
	roles := access.Roles{"editor": editor, "admin": control.MustRole(uiHide)}
	if !roles.Allows([]string{"unknown", "admin"}, uiHide) {
		t.Error("second role is ignored")
	}
	if roles.Allows([]string{"editor", "admin"}, access.All(uiHide, projectCreate)) {
		t.Error("roles are combined, but one role has to satisfy the rule alone")
	}
	if roles.Allows([]string{"editor"}) || roles.Allows([]string{"editor"}, projectCreate, uiHide) {
		t.Error("the rules are not all needed, or none are")
	}
	if roles.Allows([]string{"unknown"}, uiView) || roles.Allows(nil, uiView) {
		t.Error("unknown role allows something")
	}
}

func TestRequest(t *testing.T) {
	t.Parallel()
	b, err := json.Marshal(access.Request(projectCreate, uiView).Permissions, json.Deterministic(true))
	if want := `{"permissions":{"project":["create"],"ui":["view"]}}`; err != nil || string(b) != want {
		t.Errorf("got %s, %v, want %s", b, err, want)
	}
}

func ExampleControl_Role() {
	const (
		create access.Permission = "project:create"
		remove access.Permission = "project:delete"
	)
	control := access.New(create, remove)
	member := control.MustRole(create)
	fmt.Println(member.Allows(create), member.Allows(create, remove), member.Allows(access.Any(create, remove)))
	// Output: true false true
}
