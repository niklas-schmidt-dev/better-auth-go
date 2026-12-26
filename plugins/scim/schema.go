package scim

import (
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

// The schemas of the supported resources.
const (
	UserSchema       = "urn:ietf:params:scim:schemas:core:2.0:User"
	EnterpriseSchema = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	GroupSchema      = "urn:ietf:params:scim:schemas:core:2.0:Group"
)

const (
	schemaSchema       = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	resourceTypeSchema = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	configSchema       = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	listSchema         = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	patchSchema        = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

// Schema describes the attributes of a resource or extension, see RFC 7643,
// section 7. The same description decides which attributes the server accepts.
type Schema struct {
	Schemas     []string    `json:"schemas"`
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Attributes  []Attribute `json:"attributes"`
	Meta        Meta        `json:"meta"`
}

// Attribute describes an attribute.
type Attribute struct {
	Name            string          `json:"name"`
	Type            string          `json:"type"` // "string", "boolean", "reference" or "complex"
	MultiValued     bool            `json:"multiValued"`
	Description     string          `json:"description"`
	Required        bool            `json:"required"`
	CaseExact       opt.Value[bool] `json:"caseExact,omitzero"`
	Mutability      string          `json:"mutability"`
	Returned        string          `json:"returned"`
	Uniqueness      string          `json:"uniqueness,omitzero"`
	CanonicalValues []string        `json:"canonicalValues,omitzero"`
	ReferenceTypes  []string        `json:"referenceTypes,omitzero"`
	SubAttributes   []Attribute     `json:"subAttributes,omitzero"`
}

const (
	readOnly  = "readOnly"
	immutable = "immutable"
)

func (a *Attribute) complex() bool { return a.Type == "complex" }

// sub returns the sub-attribute with a name in any letter case, or nil.
func (a *Attribute) sub(name string) *Attribute { return findAttribute(a.SubAttributes, name) }

func findAttribute(attributes []Attribute, name string) *Attribute {
	for i := range attributes {
		if equalFold(attributes[i].Name, name) {
			return &attributes[i]
		}
	}
	return nil
}

// equalFold compares names, which are ASCII. Unlike strings.EqualFold it knows no
// other letters that look like ASCII ones.
func equalFold(a, b string) bool { return len(a) == len(b) && strings.EqualFold(a, b) }

func text(name, description string) Attribute {
	return Attribute{
		Name: name, Type: "string", Description: description, CaseExact: opt.Of(false),
		Mutability: "readWrite", Returned: "default", Uniqueness: "none",
	}
}

func requiredText(name, description string) Attribute {
	a := text(name, description)
	a.Required = true
	return a
}

func boolean(name, description string) Attribute {
	return Attribute{Name: name, Type: "boolean", Description: description, Mutability: "readWrite", Returned: "default"}
}

func reference(description string) Attribute {
	a := text("$ref", description)
	a.Type, a.ReferenceTypes = "reference", []string{"User"}
	return a
}

func complexAttribute(name, description string, sub ...Attribute) Attribute {
	return Attribute{
		Name: name, Type: "complex", Description: description, SubAttributes: sub,
		Mutability: "readWrite", Returned: "default", Uniqueness: "none",
	}
}

// multiValued describes a list of values that have a type and may be primary.
func multiValued(name, description string, sub ...Attribute) Attribute {
	sub = append(sub, text("type", "A label indicating the attribute's function."), boolean("primary", "Whether this is the primary value for the attribute."))
	a := complexAttribute(name, description, sub...)
	a.MultiValued = true
	return a
}

func (a Attribute) with(mutability, uniqueness string) Attribute {
	a.Mutability, a.Uniqueness = mutability, uniqueness
	return a
}

func newSchema(id, name, description string, attributes ...Attribute) *Schema {
	return &Schema{
		Schemas: []string{schemaSchema}, ID: id, Name: name, Description: description, Attributes: attributes,
		Meta: Meta{ResourceType: "Schema", Location: "/scim/v2/Schemas/" + id},
	}
}

var userSchema = newSchema(UserSchema, "User", "User Account",
	requiredText("userName", "Unique identifier for the User within its provisioning connection.").with("readWrite", "server"),
	text("displayName", "The name of the User, suitable for display to end-users."),
	boolean("active", "A Boolean value indicating the User's administrative status."),
	complexAttribute("name", "The components of the User's real name.",
		text("formatted", "The complete formatted name."),
		text("givenName", "The given name of the User."),
		text("familyName", "The family name of the User."),
		text("middleName", "The middle name of the User."),
		text("honorificPrefix", "The honorific prefix of the User."),
		text("honorificSuffix", "The honorific suffix of the User."),
	),
	multiValued("emails", "Email addresses for the User.", requiredText("value", "Email address for the User.")),
	text("title", "The User's title."),
	text("userType", "The User's relationship to the organization."),
	text("preferredLanguage", "The User's preferred written or spoken language."),
	text("locale", "The User's default location."),
	text("timezone", "The User's time zone."),
	multiValued("phoneNumbers", "Phone numbers for the User.", requiredText("value", "Phone number for the User.")),
	multiValued("addresses", "Postal addresses for the User.",
		text("formatted", "The complete formatted address."),
		text("streetAddress", "The full street address."),
		text("locality", "The city or locality."),
		text("region", "The state or region."),
		text("postalCode", "The postal code."),
		text("country", "The country."),
	),
	multiValued("roles", "Roles for the User.",
		requiredText("value", "The role value."), text("display", "A human-readable role name.")),
	multiValued("entitlements", "Entitlements for the User.",
		requiredText("value", "The entitlement value."), text("display", "A human-readable entitlement name.")),
)

var enterpriseSchema = newSchema(EnterpriseSchema, "EnterpriseUser", "Enterprise User",
	text("employeeNumber", "A number assigned to the User."),
	text("costCenter", "The User's cost center."),
	text("organization", "The User's organization."),
	text("division", "The User's division."),
	text("department", "The User's department."),
	complexAttribute("manager", "The User's manager.",
		text("value", "The manager's identifier."),
		reference("The URI of the manager's SCIM User resource."),
		text("displayName", "The manager's display name.").with(readOnly, "none"),
	),
)

var groupSchema = newSchema(GroupSchema, "Group", "Group",
	requiredText("displayName", "A human-readable name for the Group.").with("readWrite", "server"),
	members(),
)

func members() Attribute {
	kind := text("type", "A label indicating the member resource type.").with(immutable, "none")
	kind.CanonicalValues = []string{"User"}
	a := complexAttribute("members", "A list of members of the Group.",
		requiredText("value", "Identifier of the member of this Group.").with(immutable, "none"),
		reference("The URI corresponding to a SCIM member resource.").with(immutable, "none"),
		text("display", "A human-readable name for the member.").with(readOnly, "none"),
		kind,
	)
	a.MultiValued = true
	return a
}

// ResourceType describes a kind of resource, see RFC 7643, section 6.
type ResourceType struct {
	Schemas          []string          `json:"schemas"`
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Endpoint         string            `json:"endpoint"`
	Description      string            `json:"description"`
	Schema           string            `json:"schema"`
	SchemaExtensions []SchemaExtension `json:"schemaExtensions,omitzero"`
	Meta             Meta              `json:"meta"`
}

// SchemaExtension names an extension of a resource type.
type SchemaExtension struct {
	Schema   string `json:"schema"`
	Required bool   `json:"required"`
}

// resource is what the server knows about a resource type: how it is described,
// and by which names requests may call its attributes.
type resource struct {
	kind      string // "User" or "Group"
	schema    *Schema
	extension *Schema // the only one, or nil
	typ       *ResourceType
	lookups   map[string]lookup
}

func newResource(description string, schema, extension *Schema, lookups map[string]lookup) *resource {
	kind := schema.Name
	t := &ResourceType{
		Schemas: []string{resourceTypeSchema}, ID: kind, Name: kind, Endpoint: "/" + kind + "s",
		Description: description, Schema: schema.ID,
		Meta: Meta{ResourceType: "ResourceType", Location: "/scim/v2/ResourceTypes/" + kind},
	}
	if extension != nil {
		t.SchemaExtensions = []SchemaExtension{{Schema: extension.ID}}
	}
	return &resource{kind: kind, schema: schema, extension: extension, typ: t, lookups: lookups}
}

var (
	users  = newResource("User Account", userSchema, enterpriseSchema, userLookups)
	groups = newResource("Group", groupSchema, nil, groupLookups)

	resources = []*resource{users, groups}
	schemas   = []*Schema{userSchema, enterpriseSchema, groupSchema}
)

// commonAttributes belong to every resource, see RFC 7643, section 3.1.
var commonAttributes = []Attribute{{Name: "schemas"}, {Name: "id"}, {Name: "externalId"}, {Name: "meta"}}

// attribute returns the description of a top-level attribute, or nil.
func (r *resource) attribute(name string) *Attribute {
	if a := findAttribute(commonAttributes, name); a != nil {
		return a
	}
	return findAttribute(r.schema.Attributes, name)
}

// unqualified removes the URI of the core schema from an attribute path.
func (r *resource) unqualified(path string) string {
	if rest, ok := cutPrefixFold(path, r.schema.ID+":"); ok {
		return rest
	}
	return path
}

// managerAlias is an attribute of the extension that Microsoft Entra ID uses
// without the URI.
const managerAlias = "manager"

// extensionPath returns the part of an attribute path below the extension, and
// whether the path leads there. It is empty for the extension itself.
func (r *resource) extensionPath(path string) (string, bool) {
	if r.extension == nil {
		return "", false
	}
	if rest, ok := cutPrefixFold(path, managerAlias); ok && (rest == "" || rest[0] == '.') {
		return managerAlias + rest, true
	}
	rest, ok := cutPrefixFold(path, r.extension.ID)
	switch {
	case !ok:
		return "", false
	case rest == "":
		return "", true
	case rest[0] == ':' && len(rest) > 1:
		return rest[1:], true
	}
	return "", false
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !equalFold(s[:len(prefix)], prefix) {
		return s, false
	}
	return s[len(prefix):], true
}
