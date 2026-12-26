package scim

import (
	"encoding/json/jsontext"
	"slices"
	"strconv"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Group is a Group resource. Fields a directory has not set, or a [Selection] has
// left out, are zero.
type Group struct {
	Schemas []string `json:"schemas"`
	ID      string   `json:"id"`
	// ExternalID is the identifier of the group in the directory.
	ExternalID  string   `json:"externalId,omitzero"`
	DisplayName string   `json:"displayName"`
	Members     []Member `json:"members"`
	Meta        *Meta    `json:"meta,omitzero"`

	selected *jsonx.Object // set if a Selection applies
}

type plainGroup Group

// MarshalJSONTo implements json.MarshalerTo.
func (g *Group) MarshalJSONTo(enc *jsontext.Encoder) error {
	return writeSelected(enc, g.selected, (*plainGroup)(g))
}

// Member is a User in a Group.
type Member struct {
	Value   string `json:"value"` // the id of the User
	Ref     string `json:"$ref"`
	Display string `json:"display"`
	Type    string `json:"type"` // "User"
}

// GroupBody describes a Group to create, or to put in place of an existing one.
type GroupBody struct {
	Schemas     []string    `json:"schemas" check:"length=1" each:"oneof=urn:ietf:params:scim:schemas:core:2.0:Group" msg.length:"schemas must contain only the core SCIM Group schema"`
	ExternalID  string      `json:"externalId,omitzero" check:"optional,nonempty"`
	DisplayName string      `json:"displayName" check:"trim,nonempty"`
	Members     []MemberRef `json:"members" check:"optional,max=1000"`
}

// MemberRef names a User of the same connection.
type MemberRef struct {
	Value string `json:"value" check:"nonempty"`                                                            // the id of the User
	Type  string `json:"type,omitzero" check:"optional,regex=^[uU][sS][eE][rR]$" msg.regex:"Invalid input"` // "User"
}

// maxMembers limits the Users in a Group.
const maxMembers = 1000

func errMember() error {
	return invalid(InvalidValue, "Group members must reference a SCIM User")
}

// userIDs returns the ids of the members, each once.
func (b *GroupBody) userIDs() ([]string, error) {
	ids := make([]string, len(b.Members))
	for i, m := range b.Members {
		if js.TrimSpace(m.Value) == "" {
			return nil, errMember()
		}
		ids[i] = m.Value
	}
	return unique(ids), nil
}

func checkMemberCount(n int) error {
	if n > maxMembers {
		return invalid(InvalidValue, "Groups cannot contain more than "+strconv.Itoa(maxMembers)+" direct members")
	}
	return nil
}

// readMembers returns the ids in the value of a PATCH operation.
func readMembers(v any) ([]string, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, invalid(InvalidValue, "members must be an array")
	}
	if err := checkMemberCount(len(list)); err != nil {
		return nil, err
	}
	ids := make([]string, len(list))
	for i, item := range list {
		doc, ok := item.(*jsonx.Object)
		if !ok {
			return nil, errMember()
		}
		v, _ := doc.Get("value")
		id, _ := v.(string)
		v, _ = doc.Get("type")
		if typ, ok := v.(string); js.TrimSpace(id) == "" || ok && !equalFold(typ, "user") {
			return nil, errMember()
		}
		ids[i] = id
	}
	return unique(ids), nil
}

// memberSet is a set of ids that keeps their order.
type memberSet struct {
	ids  []string
	have map[string]bool
}

func newMemberSet(ids []string) *memberSet {
	s := &memberSet{have: map[string]bool{}}
	s.add(ids)
	return s
}

func (s *memberSet) add(ids []string) {
	for _, id := range ids {
		if !s.have[id] {
			s.have[id] = true
			s.ids = append(s.ids, id)
		}
	}
}

func (s *memberSet) remove(ids []string) {
	for _, id := range ids {
		delete(s.have, id)
	}
	s.ids = slices.DeleteFunc(s.ids, func(id string) bool { return !s.have[id] })
}

func (s *memberSet) clear() { s.ids, s.have = nil, map[string]bool{} }

// groupState is a Group while operations are applied to it.
type groupState struct {
	id          string
	displayName string
	externalID  string
	members     *memberSet
}

// groupNullRule is the nullRule of a path of a Group.
func groupNullRule(path string) nullRule {
	switch strings.ToLower(groups.unqualified(path)) {
	case "members":
		return nullRule{kind: nullEntries}
	case "schemas", "meta": // also ignored when they have a value
		return nullRule{kind: nullIgnored}
	}
	return nullRule{}
}

// selectedMember returns the id in members[value eq "id"].
func selectedMember(path string) (string, bool) {
	p := parsePath(groups.unqualified(path))
	if p.malformed || p.selector == nil || p.attribute != "" || !equalFold(p.name, "members") {
		return "", false
	}
	id, _ := p.selector.value.value.(string)
	return id, id != "" && p.selector.equals() && equalFold(p.selector.path.String(), "value")
}

// membershipChanges returns what operations do to the members if that is all they
// do. Large Groups are then changed without reading all of their members.
func membershipChanges(list []operation) (changes *memberChanges, ok bool, err error) {
	c := &memberChanges{wanted: map[string]bool{}, checked: map[string]bool{}}
	for _, o := range list {
		if o.path == "" {
			return nil, false, nil
		}
		if equalFold(groups.unqualified(o.path), "members") {
			if o.op == Replace || o.missing() {
				return nil, false, nil
			}
			ids, err := readMembers(o.value)
			if err != nil {
				return nil, false, err
			}
			for _, id := range ids {
				c.set(id, o.op == Add)
			}
			continue
		}
		id, ok := selectedMember(o.path)
		if o.op != Remove || !ok {
			return nil, false, nil
		}
		c.set(id, false)
	}
	return c, true, nil
}

// memberChanges says which Users have to be members afterwards and which must not.
type memberChanges struct {
	ids     []string // in the order of the operations
	wanted  map[string]bool
	added   []string // everybody who was added at some point, to be validated
	checked map[string]bool
}

func (c *memberChanges) set(id string, member bool) {
	if _, known := c.wanted[id]; !known {
		c.ids = append(c.ids, id)
	}
	if member && !c.checked[id] {
		c.checked[id] = true
		c.added = append(c.added, id)
	}
	c.wanted[id] = member
}

// apply changes the Group.
func (g *groupState) apply(list []operation) error {
	for _, o := range list {
		if err := g.applyOne(o); err != nil {
			return err
		}
	}
	return checkMemberCount(len(g.members.ids))
}

func (g *groupState) applyOne(o operation) error {
	if o.path == "" {
		return g.applyObject(o)
	}
	if equalFold(groups.unqualified(o.path), "members") {
		if o.op == Remove && o.missing() {
			g.members.clear()
			return nil
		}
		if o.op == Replace {
			g.members.clear()
		}
		ids, err := readMembers(o.value)
		if err != nil {
			return err
		}
		if o.op == Remove {
			g.members.remove(ids)
		} else {
			g.members.add(ids)
		}
		return nil
	}
	if id, ok := selectedMember(o.path); ok && o.op == Remove {
		g.members.remove([]string{id})
		return nil
	}
	return g.set(o.op, o.path, o.value)
}

// applyObject applies an operation without a path.
func (g *groupState) applyObject(o operation) error {
	if o.op == Remove {
		return invalid(NoTarget, "A pathless remove operation has no target")
	}
	doc, ok := o.value.(*jsonx.Object)
	if !ok {
		return invalid(InvalidValue, "A pathless Group PATCH value must be an object")
	}
	for name, v := range doc.All() {
		switch strings.ToLower(name) {
		case "id":
			if v != any(g.id) {
				return invalid(Mutability, "A Group PATCH cannot change id")
			}
		case "schemas", "meta":
		case "members":
			ids, err := readMembers(v)
			if err != nil {
				return err
			}
			if o.op == Replace {
				g.members.clear()
			}
			g.members.add(ids)
		default:
			if err := g.set(o.op, name, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func (g *groupState) set(op Op, path string, v any) error {
	name := strings.ToLower(groups.unqualified(path))
	switch {
	case isCommonReadOnly(name):
		return isReadOnly(path)
	case name == "displayname":
		if op == Remove {
			return invalid(Mutability, "displayName is required and cannot be removed")
		}
		return readText(&g.displayName, v, "displayName")
	case name == "externalid":
		if op == Remove {
			g.externalID = ""
			return nil
		}
		return readText(&g.externalID, v, "externalId")
	}
	return invalid(InvalidPath, "Unsupported Group PATCH path")
}
