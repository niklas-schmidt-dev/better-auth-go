package scim

import (
	"cmp"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// User is a User resource. Fields a directory has not set, or a [Selection] has
// left out, are zero.
type User struct {
	Schemas []string `json:"schemas"`
	ID      string   `json:"id,omitzero"`
	// ExternalID is the identifier of the user in the directory.
	ExternalID  string  `json:"externalId,omitzero"`
	UserName    string  `json:"userName"`
	Name        Name    `json:"name"`
	DisplayName string  `json:"displayName"`
	Emails      []Email `json:"emails"` // one of them is primary
	Profile
	Active     bool        `json:"active"`
	Enterprise *Enterprise `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,omitzero"`
	Meta       *Meta       `json:"meta,omitzero"`

	selected *jsonx.Object // set if a Selection applies
}

type plainUser User

// MarshalJSONTo implements json.MarshalerTo.
func (u *User) MarshalJSONTo(enc *jsontext.Encoder) error {
	return writeSelected(enc, u.selected, (*plainUser)(u))
}

// PrimaryEmail returns the address that is marked as primary.
func (u *User) PrimaryEmail() string { return primaryEmail(u.Emails) }

func primaryEmail(emails []Email) string {
	if i := slices.IndexFunc(emails, func(e Email) bool { return e.Primary }); i >= 0 {
		return emails[i].Value
	}
	return ""
}

// Meta describes a resource itself.
type Meta struct {
	ResourceType string    `json:"resourceType"`
	Created      time.Time `json:"created,omitzero"`
	LastModified time.Time `json:"lastModified,omitzero"`
	Location     string    `json:"location"`
}

// Name holds the parts of a name.
type Name struct {
	Formatted       string `json:"formatted,omitzero" check:"optional,trim,nonempty,max=1024"`
	GivenName       string `json:"givenName,omitzero" check:"optional,trim,nonempty,max=256"`
	FamilyName      string `json:"familyName,omitzero" check:"optional,trim,nonempty,max=256"`
	MiddleName      string `json:"middleName,omitzero" check:"optional,trim,nonempty,max=256"`
	HonorificPrefix string `json:"honorificPrefix,omitzero" check:"optional,trim,nonempty,max=256"`
	HonorificSuffix string `json:"honorificSuffix,omitzero" check:"optional,trim,nonempty,max=256"`
}

// Email is an address of a User.
type Email struct {
	Value   string `json:"value" check:"email,max=254"`
	Primary bool   `json:"primary" check:"optional"`
	Type    string `json:"type,omitzero" check:"optional,trim,nonempty,max=256,lower"`
}

// Profile holds the attributes of a User that the server only stores.
type Profile struct {
	Title             string              `json:"title,omitzero" check:"optional,unwrap,trim,nonempty,max=1024"`
	UserType          string              `json:"userType,omitzero" check:"optional,unwrap,trim,nonempty,max=256"`
	PreferredLanguage string              `json:"preferredLanguage,omitzero" check:"optional,unwrap,trim,nonempty,max=256"`
	Locale            string              `json:"locale,omitzero" check:"optional,unwrap,trim,nonempty,max=256"`
	Timezone          string              `json:"timezone,omitzero" check:"optional,unwrap,trim,nonempty,max=256"`
	PhoneNumbers      Values[PhoneNumber] `json:"phoneNumbers,omitzero" check:"optional,max=10"`
	Addresses         Values[Address]     `json:"addresses,omitzero" check:"optional,max=10"`
	Roles             Values[Role]        `json:"roles,omitzero" check:"optional,max=10"`
	Entitlements      Values[Entitlement] `json:"entitlements,omitzero" check:"optional,max=10"`
}

// PhoneNumber is a telephone number of a User.
type PhoneNumber struct {
	Value   string `json:"value" check:"trim,nonempty,max=1024"`
	Type    string `json:"type,omitzero" check:"optional,trim,nonempty,max=256,lower"`
	Primary *bool  `json:"primary,omitzero"` // nil if the directory does not say
}

// Address is a postal address of a User.
type Address struct {
	Formatted     string `json:"formatted,omitzero" check:"optional,trim,nonempty,max=1024"`
	StreetAddress string `json:"streetAddress,omitzero" check:"optional,trim,nonempty,max=1024"`
	Locality      string `json:"locality,omitzero" check:"optional,trim,nonempty,max=256"`
	Region        string `json:"region,omitzero" check:"optional,trim,nonempty,max=256"`
	PostalCode    string `json:"postalCode,omitzero" check:"optional,trim,nonempty,max=256"`
	Country       string `json:"country,omitzero" check:"optional,trim,nonempty,max=256"`
	Type          string `json:"type,omitzero" check:"optional,trim,nonempty,max=256,lower"`
	Primary       *bool  `json:"primary,omitzero"`
}

// Validate implements bind.Validator.
func (a Address) Validate() error {
	if a.Type, a.Primary = "", nil; a == (Address{}) {
		return errors.New("addresses must contain at least one address value")
	}
	return nil
}

// Role is a role of a User in the directory. It grants nothing in the
// application; see [Projection] for roles that do.
type Role struct {
	Value   string `json:"value" check:"trim,nonempty,max=1024"`
	Display string `json:"display,omitzero" check:"optional,trim,nonempty,max=1024"`
	Type    string `json:"type,omitzero" check:"optional,trim,nonempty,max=256,lower"`
	Primary *bool  `json:"primary,omitzero"`
}

// Entitlement is something a User has a right to, such as a license.
type Entitlement struct {
	Value   string `json:"value" check:"trim,nonempty,max=1024"`
	Display string `json:"display,omitzero" check:"optional,trim,nonempty,max=1024"`
	Type    string `json:"type,omitzero" check:"optional,trim,nonempty,max=256,lower"`
	Primary *bool  `json:"primary,omitzero"`
}

// Values holds the values of an attribute. At most one is primary, and each type
// occurs once.
type Values[T value] []T

type value interface{ about() valueInfo }

type valueInfo struct {
	attribute string // the name of the list
	typ       string
	primary   bool
}

func (v Email) about() valueInfo { return valueInfo{"emails", v.Type, v.Primary} }
func (v PhoneNumber) about() valueInfo {
	return valueInfo{"phoneNumbers", v.Type, isTrue(v.Primary)}
}
func (v Address) about() valueInfo { return valueInfo{"addresses", v.Type, isTrue(v.Primary)} }
func (v Role) about() valueInfo    { return valueInfo{"roles", v.Type, isTrue(v.Primary)} }
func (v Entitlement) about() valueInfo {
	return valueInfo{"entitlements", v.Type, isTrue(v.Primary)}
}

func isTrue(b *bool) bool { return b != nil && *b }

// Validate implements bind.Validator.
func (v Values[T]) Validate() error {
	var errs []error
	primaries, repeated := 0, false
	attribute, types := "", map[string]bool{}
	for _, item := range v {
		about := item.about()
		attribute = about.attribute
		if about.primary {
			primaries++
		}
		if about.typ != "" {
			repeated = repeated || types[about.typ]
			types[about.typ] = true
		}
	}
	if primaries > 1 {
		errs = append(errs, errors.New(attribute+" cannot contain multiple primary values"))
	}
	if emails, ok := any(v).(Values[Email]); ok && repeatsEmail(emails) {
		errs = append(errs, errors.New("emails cannot contain duplicate type and value pairs"))
	}
	if repeated {
		errs = append(errs, errors.New(attribute+" cannot contain duplicate defined types"))
	}
	return errors.Join(errs...)
}

// emailKey identifies an address with its type.
type emailKey struct{ typ, value string }

func keyOf(e Email) emailKey {
	return emailKey{js.ToLower(js.TrimSpace(e.Type)), js.ToLower(js.TrimSpace(e.Value))}
}

func repeatsEmail(emails []Email) bool {
	seen := make(map[emailKey]bool, len(emails))
	for _, e := range emails {
		if seen[keyOf(e)] {
			return true
		}
		seen[keyOf(e)] = true
	}
	return false
}

// Enterprise is the extension for employees of an organization.
type Enterprise struct {
	EmployeeNumber string   `json:"employeeNumber,omitzero" check:"optional,unwrap,trim,nonempty,max=256"`
	CostCenter     string   `json:"costCenter,omitzero" check:"optional,unwrap,trim,nonempty,max=256"`
	Organization   string   `json:"organization,omitzero" check:"optional,unwrap,trim,nonempty,max=1024"`
	Division       string   `json:"division,omitzero" check:"optional,unwrap,trim,nonempty,max=1024"`
	Department     string   `json:"department,omitzero" check:"optional,unwrap,trim,nonempty,max=1024"`
	Manager        *Manager `json:"manager,omitzero"`
}

// Validate implements bind.Validator. It drops a manager without content, which
// directories send for employees who have none.
func (e *Enterprise) Validate() error {
	if e.Manager != nil && *e.Manager == (Manager{}) {
		e.Manager = nil
	}
	return nil
}

// Manager refers to the manager of an employee. The server does not look the
// person up, who may be unknown to it.
type Manager struct {
	Value string `json:"value,omitzero"`
	Ref   string `json:"$ref,omitzero"`
}

// managerForms are the notations directories use for a manager.
type managerForms struct {
	_    struct{} `check:"union"`
	ID   *string  `check:"trim,nonempty,max=256"`
	Ref  *managerRef
	Refs *[]managerRef `check:"length=1"`
}

type managerRef struct {
	Value string `json:"value" check:"optional,trim,nonempty,max=256"`
	Ref   string `json:"$ref" check:"optional,trim,nonempty,max=2048"`
	// DisplayName is read-only, so it is checked and dropped.
	DisplayName string `json:"displayName" check:"optional,trim,nonempty,max=1024"`
}

var managerPlan = bind.MustFor[managerForms]()

// UnmarshalValue implements bind.Unmarshaler. It accepts an identifier, a
// reference and a list with one reference.
func (m *Manager) UnmarshalValue(v any) error {
	in, err := managerPlan.DecodeValue(v)
	if err != nil {
		return err
	}
	switch {
	case in.ID != nil:
		*m = Manager{Value: *in.ID}
	case in.Refs != nil:
		*m = Manager{(*in.Refs)[0].Value, (*in.Refs)[0].Ref}
	default:
		*m = Manager{in.Ref.Value, in.Ref.Ref}
	}
	return nil
}

// JSONSchema implements bind.Schemaer.
func (*Manager) JSONSchema() *bind.Schema { return managerPlan.JSONSchema() }

// UserSchemas lists the schemas of a User. Validation puts them into a fixed order.
type UserSchemas []string

// Validate implements bind.Validator.
func (s *UserSchemas) Validate() error {
	var errs []error
	for i, id := range *s {
		if id != UserSchema && id != EnterpriseSchema {
			errs = append(errs, errors.New("Unsupported SCIM User schema "+id))
		}
		if slices.Contains((*s)[:i], id) || slices.Contains((*s)[i+1:], id) {
			errs = append(errs, errors.New("SCIM User schema "+id+" must not be duplicated"))
		}
	}
	if !slices.Contains(*s, UserSchema) {
		errs = append(errs, errors.New("schemas must contain "+UserSchema))
	}
	if len(errs) == 0 {
		slices.SortFunc(*s, func(a, b string) int { return cmp.Compare(len(a), len(b)) }) // the core schema first
	}
	return errors.Join(errs...)
}

// maxAttributes is the size up to which the attributes of a User are stored.
const maxAttributes = 65535

// UserBody describes a User to create, or to put in place of an existing one.
type UserBody struct {
	// Schemas holds UserSchema, and EnterpriseSchema if Enterprise is set.
	Schemas     UserSchemas   `json:"schemas" check:"nonempty,max=2"`
	UserName    string        `json:"userName" check:"trim,nonempty,max=512"`
	ExternalID  string        `json:"externalId,omitzero" check:"optional,trim,nonempty,max=1024"`
	DisplayName string        `json:"displayName,omitzero" check:"optional,trim,nonempty,max=1024"`
	Name        Name          `json:"name,omitzero" check:"optional"`
	Emails      Values[Email] `json:"emails,omitzero" check:"optional,max=20"`
	Profile
	Active     *bool       `json:"active,omitzero"` // true by default
	Enterprise *Enterprise `json:"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User,omitzero"`
}

// Validate implements bind.Validator.
func (b *UserBody) Validate() error {
	var errs []error
	if len(b.Emails) == 0 && !isAddress(b.UserName) {
		errs = append(errs, bind.Invalid("emails must contain an email when userName is not an email address", "emails"))
	}
	if b.Enterprise != nil && !slices.Contains(b.Schemas, EnterpriseSchema) {
		errs = append(errs, bind.Invalid("The Enterprise User extension requires "+EnterpriseSchema+" in schemas", "schemas"))
	}
	if text, err := jsonx.Marshal(b); err != nil || js.Len(string(text)) > maxAttributes {
		errs = append(errs, errors.New("SCIM User attributes exceed the supported serialized size"))
	}
	return errors.Join(errs...)
}

const maxAddress = 254

func isAddress(s string) bool { return len(s) <= maxAddress && netx.IsEmail(s) }

func (b *UserBody) active() bool { return b.Active == nil || *b.Active }

// record is a User as it is stored: with normalized addresses, exactly one of them
// primary, and names filled in.
type record struct {
	userName    string
	displayName string
	externalID  string
	active      bool
	attributes
}

// attributes is the JSON document in userRow.Attributes. The order of the fields
// is the order of the members, which other servers write as well.
type attributes struct {
	Schemas UserSchemas   `json:"schemas" check:"nonempty,max=2"`
	Name    Name          `json:"name"`
	Emails  Values[Email] `json:"emails" check:"nonempty,max=20"`
	Profile
	Enterprise *Enterprise `json:"enterprise,omitzero"`
}

// Validate implements bind.Validator.
func (a *attributes) Validate() error {
	var errs []error
	if a.Name.Formatted == "" {
		errs = append(errs, bind.Invalid("the formatted name is missing", "name", "formatted"))
	}
	if primaryEmail(a.Emails) == "" {
		errs = append(errs, bind.Invalid("no address is primary", "emails"))
	}
	if a.Enterprise != nil && !slices.Contains(a.Schemas, EnterpriseSchema) {
		errs = append(errs, bind.Invalid("the schema of the extension is missing", "schemas"))
	}
	return errors.Join(errs...)
}

// newRecord normalizes a User.
func newRecord(b *UserBody) *record {
	emails := normalizeEmails(b.UserName, b.Emails)
	composed := strings.TrimSpace(b.Name.GivenName + " " + b.Name.FamilyName)
	name := b.Name
	name.Formatted = cmp.Or(name.Formatted, b.DisplayName, composed, primaryEmail(emails))
	return &record{
		userName: b.UserName, displayName: cmp.Or(b.DisplayName, name.Formatted), externalID: b.ExternalID, active: b.active(),
		attributes: attributes{Schemas: b.Schemas, Name: name, Emails: emails, Profile: b.Profile, Enterprise: b.Enterprise},
	}
}

// normalizeEmails marks one address as primary: the first that says so, else the
// first for work, else the first. Without any, the user name is the address.
func normalizeEmails(userName string, emails []Email) []Email {
	if len(emails) == 0 {
		return []Email{{Value: js.ToLower(userName), Primary: true}}
	}
	out := make([]Email, len(emails))
	for i, e := range emails {
		out[i] = Email{Value: js.ToLower(js.TrimSpace(e.Value)), Type: js.ToLower(js.TrimSpace(e.Type)), Primary: e.Primary}
	}
	primary := slices.IndexFunc(out, func(e Email) bool { return e.Primary })
	if primary < 0 {
		primary = max(0, slices.IndexFunc(out, func(e Email) bool { return e.Type == "work" }))
	}
	for i := range out {
		out[i].Primary = i == primary
	}
	return out
}

var attributesPlan = bind.MustFor[attributes]()

func errStored() error { return broken("Stored SCIM User attribute state is invalid") }

// record reads the User in a row.
func (u *userRow) record() (*record, error) {
	r := &record{userName: u.UserName, displayName: u.DisplayName, externalID: deref(u.ExternalID), active: u.Active}
	var doc any
	var err error
	if text := deref(u.Attributes); text != "" {
		if js.Len(text) > maxAttributes {
			return nil, errStored()
		}
		doc, err = jsonx.Decode([]byte(text))
	} else {
		// The row is from a version that did not store the document.
		name := map[string]any{"formatted": u.FormattedName}
		if s := deref(u.GivenName); s != "" {
			name["givenName"] = s
		}
		if s := deref(u.FamilyName); s != "" {
			name["familyName"] = s
		}
		var emails any
		emails, err = jsonx.Decode([]byte(u.Emails))
		doc = map[string]any{"schemas": []any{UserSchema}, "name": name, "emails": emails}
	}
	if err != nil {
		return nil, errStored()
	}
	a, err := attributesPlan.DecodeValue(doc)
	if err != nil {
		return nil, errStored()
	}
	r.attributes = *a
	return r, nil
}

// storedEmail has the members of an address in the order of userRow.Emails.
type storedEmail struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitzero"`
	Primary bool   `json:"primary"`
}

// write puts the User into a row, except for ids, keys and times.
func (r *record) write(u *userRow) error {
	document, err := jsonx.Marshal(&r.attributes)
	if err != nil {
		return err
	}
	if js.Len(string(document)) > maxAttributes {
		return errStored()
	}
	list := make([]storedEmail, len(r.Emails))
	for i, e := range r.Emails {
		list[i] = storedEmail{e.Value, e.Type, e.Primary}
	}
	emails, err := jsonx.Marshal(list)
	if err != nil {
		return err
	}
	u.UserName, u.UserNameKey = r.userName, userNameKey(u.ConnectionID, r.userName)
	u.PrimaryEmail, u.DisplayName, u.Active = primaryEmail(r.Emails), r.displayName, r.active
	u.WorkEmailIndex, u.EmailIndex = emailIndex(r.Emails, "work"), emailIndex(r.Emails, "")
	u.FormattedName, u.GivenName, u.FamilyName = r.Name.Formatted, pointer(r.Name.GivenName), pointer(r.Name.FamilyName)
	u.Emails, u.Attributes = string(emails), new(string(document))
	u.ExternalID, u.ExternalIDKey = pointer(r.externalID), userExternalKey(u.ConnectionID, r.externalID)
	return nil
}

// user returns the resource without id and metadata.
func (r *record) user() User {
	return User{
		Schemas: r.Schemas, ExternalID: r.externalID, UserName: r.userName, Name: r.Name, DisplayName: r.displayName,
		Emails: r.Emails, Profile: r.Profile, Active: r.active, Enterprise: r.Enterprise,
	}
}

// resource returns the User in a row as the response to a request.
func (u *userRow) resource(base string, s *selection) (User, error) {
	r, err := u.record()
	if err != nil {
		return User{}, err
	}
	out := r.user()
	out.ID = u.ID
	out.Meta = &Meta{ResourceType: users.kind, Created: u.CreatedAt, LastModified: u.UpdatedAt, Location: location(base, users, u.ID)}
	if s == nil {
		return out, nil
	}
	tree, err := s.apply(out)
	if err != nil {
		return User{}, err
	}
	selected := &plainUser{}
	if err := readSelected(tree, selected); err != nil {
		return User{}, err
	}
	selected.selected = tree
	return User(*selected), nil
}
