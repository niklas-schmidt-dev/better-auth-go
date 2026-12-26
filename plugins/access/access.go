// Package access defines permissions, roles and the check whether a role may do
// something. The admin, organization and API key plugins build on it.
//
// Declare the permissions of an application as constants, so that a misspelled
// one does not compile:
//
//	const (
//		ProjectCreate access.Permission = "project:create"
//		ProjectDelete access.Permission = "project:delete"
//	)
//
//	var (
//		control = access.New(organization.Statements(), ProjectCreate, ProjectDelete)
//		editor  = control.MustRole(organization.MemberRole(), ProjectCreate)
//		owner   = control.MustRole(control) // everything
//	)
//
//	editor.Allows(ProjectCreate)                              // true
//	editor.Allows(ProjectCreate, ProjectDelete)               // false, needs all
//	editor.Allows(access.Any(ProjectCreate, ProjectDelete))   // true
//
// Roles that are created at run time are [Statements], which encode to JSON as
// {"project":["create","delete"]}. This is the format of the API and of the
// database.
package access

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Permission names one action on one resource as "resource:action".
type Permission string

// Resource returns the part before the first colon.
func (p Permission) Resource() string { resource, _, _ := strings.Cut(string(p), ":"); return resource }

// Action returns the part after the first colon.
func (p Permission) Action() string { _, action, _ := strings.Cut(string(p), ":"); return action }

// Statements maps resources to actions. As a [Rule] it asks for all of them, and
// a resource without actions is always refused.
type Statements map[string][]string

// Set is a group of permissions: a [Permission], [Statements], a [*Role] or a
// [*Control].
type Set interface {
	// addTo appends the permissions to s.
	addTo(s Statements)
}

// Of combines sets into new statements without duplicates. The order of actions
// is kept.
func Of(sets ...Set) Statements {
	s := Statements{}
	for _, set := range sets {
		set.addTo(s)
	}
	return s
}

func (p Permission) addTo(s Statements) { s.add(p.Resource(), p.Action()) }

func (from Statements) addTo(s Statements) {
	for resource, actions := range from {
		s.add(resource, actions...)
	}
}

func (s Statements) add(resource string, actions ...string) {
	have, ok := s[resource]
	if !ok {
		have = make([]string, 0, len(actions))
	}
	for _, a := range actions {
		if !slices.Contains(have, a) {
			have = append(have, a)
		}
	}
	s[resource] = have
}

// Has reports whether the statements contain an action on a resource.
func (s Statements) Has(resource, action string) bool { return slices.Contains(s[resource], action) }

// Resources returns the names of the resources in alphabetical order.
func (s Statements) Resources() []string { return slices.Sorted(maps.Keys(s)) }

// Control knows all permissions of an application. It is immutable.
type Control struct{ all Statements }

// New returns a control for the given permissions.
func New(sets ...Set) *Control { return &Control{Of(sets...)} }

// Statements returns a copy of all permissions.
func (c *Control) Statements() Statements { return Of(c.all) }

// HasResource reports whether any permission is about the resource.
func (c *Control) HasResource(name string) bool { _, ok := c.all[name]; return ok }

// Has reports whether the permission exists.
func (c *Control) Has(resource, action string) bool { return c.all.Has(resource, action) }

func (c *Control) addTo(s Statements) { c.all.addTo(s) }

// Role returns a role with the given permissions. It fails if one of them is
// not known to the control.
func (c *Control) Role(sets ...Set) (*Role, error) {
	r := NewRole(sets...)
	for _, resource := range r.granted.Resources() {
		if !c.HasResource(resource) {
			return nil, fmt.Errorf("access: unknown resource %q", resource)
		}
		for _, action := range r.granted[resource] {
			if !c.Has(resource, action) {
				return nil, fmt.Errorf("access: resource %q has no action %q", resource, action)
			}
		}
	}
	return r, nil
}

// MustRole is like Role and panics on an error. It is meant for package
// variables.
func (c *Control) MustRole(sets ...Set) *Role {
	r, err := c.Role(sets...)
	if err != nil {
		panic(err)
	}
	return r
}

// Role is a set of granted permissions. It is immutable. A nil role allows
// nothing.
type Role struct{ granted Statements }

// NewRole returns a role without checking that the permissions exist, for roles
// loaded from a database. See [Control.Role].
func NewRole(sets ...Set) *Role { return &Role{Of(sets...)} }

// Statements returns a copy of the granted permissions.
func (r *Role) Statements() Statements {
	if r == nil {
		return Statements{}
	}
	return Of(r.granted)
}

func (r *Role) addTo(s Statements) {
	if r != nil {
		r.granted.addTo(s)
	}
}

// Allows reports whether the role satisfies all rules. Without rules it is
// false.
func (r *Role) Allows(rules ...Rule) bool { return r.Authorize(rules...) == nil }

// Authorize is like Allows and returns a [*DeniedError] that tells which
// resource was refused.
func (r *Role) Authorize(rules ...Rule) error {
	var granted Statements
	if r != nil {
		granted = r.granted
	}
	return All(rules...).check(granted)
}

// Roles maps names to roles.
type Roles map[string]*Role

// Allows reports whether one of the named roles satisfies all rules by itself.
// Unknown names are ignored.
func (rs Roles) Allows(names []string, rules ...Rule) bool {
	return slices.ContainsFunc(names, func(name string) bool { return rs[name].Allows(rules...) })
}

// ErrDenied matches every [*DeniedError].
var ErrDenied = errors.New("Not authorized")

// DeniedError reports a refused permission.
type DeniedError struct {
	// Resource is the refused resource. It is empty if none of several
	// alternatives was allowed.
	Resource string
	// Unknown tells that the role has no statement about the resource.
	Unknown bool
}

// Error implements error with the messages of Better Auth.
func (e *DeniedError) Error() string {
	switch {
	case e.Resource == "":
		return ErrDenied.Error()
	case e.Unknown:
		return "You are not allowed to access resource: " + e.Resource
	}
	return fmt.Sprintf("unauthorized to access resource %q", e.Resource)
}

// Is reports that the error is ErrDenied.
func (e *DeniedError) Is(target error) bool { return target == ErrDenied }

// Rule is a condition on the permissions of a role: a [Permission],
// [Statements], or a combination made with [All] and [Any].
type Rule interface {
	check(granted Statements) error
}

type all []Rule

type anyOf []Rule

// All requires every rule. Without rules it refuses.
func All(rules ...Rule) Rule { return all(rules) }

// Any requires one of the rules. Without rules it refuses.
func Any(rules ...Rule) Rule { return anyOf(rules) }

func (rules all) check(granted Statements) error {
	if len(rules) == 0 {
		return &DeniedError{}
	}
	for _, rule := range rules {
		if err := rule.check(granted); err != nil {
			return err
		}
	}
	return nil
}

func (rules anyOf) check(granted Statements) error {
	for _, rule := range rules {
		if rule.check(granted) == nil {
			return nil
		}
	}
	return &DeniedError{}
}

func (p Permission) check(granted Statements) error {
	return granted.allow(p.Resource(), p.Action())
}

func (s Statements) check(granted Statements) error {
	if len(s) == 0 {
		return &DeniedError{}
	}
	for _, resource := range s.Resources() {
		if err := granted.allow(resource, s[resource]...); err != nil {
			return err
		}
	}
	return nil
}

// allow requires all actions on a resource and at least one.
func (s Statements) allow(resource string, actions ...string) error {
	have, ok := s[resource]
	if !ok {
		return &DeniedError{Resource: resource, Unknown: true}
	}
	if len(actions) == 0 || slices.ContainsFunc(actions, func(a string) bool { return !slices.Contains(have, a) }) {
		return &DeniedError{Resource: resource}
	}
	return nil
}

// Requested are the permissions that a client asks about with the has-permission
// endpoint of the admin or organization plugin. [Request] makes one in Go.
type Requested struct {
	_ struct{} `check:"xor"`
	// Legacy is what old clients send. It is never granted.
	Legacy      *LegacyPermissions
	Permissions *RequestedPermissions
}

// RequestedPermissions is the current form of [Requested].
type RequestedPermissions struct {
	Permissions Statements `json:"permissions"`
}

// LegacyPermissions has the member that RequestedPermissions replaced.
type LegacyPermissions struct {
	Permission Statements `json:"permission"`
}

// Request asks for all of the permissions.
func Request(sets ...Set) Requested {
	return Requested{Permissions: &RequestedPermissions{Permissions: Of(sets...)}}
}

// Answer tells a client whether it has the permissions it [Requested].
type Answer struct {
	Error   *string `json:"error"` // always null, but clients expect the member
	Success bool    `json:"success"`
}
