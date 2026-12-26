package scim

import (
	"cmp"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// userTarget is what the path of an operation on a User leads to.
type userTarget struct {
	attribute *Attribute // nil for the extension as a whole
	sub       *Attribute // nil for the attribute as a whole
	extended  bool       // the attribute belongs to the extension
	selector  selector
}

// selector picks values of a list. The zero value picks all.
type selector struct {
	typ     string
	primary *bool
}

func (s selector) selects() bool { return s != selector{} }

func (s selector) matches(v map[string]any) bool {
	if s.primary != nil {
		return v["primary"] == *s.primary
	}
	typ, _ := v["type"].(string)
	return s.typ == "" || js.ToLower(js.TrimSpace(typ)) == s.typ
}

func (t *userTarget) root() bool { return t.attribute == nil }

func (t *userTarget) readOnly() bool {
	return t.attribute != nil && t.attribute.Mutability == readOnly || t.sub != nil && t.sub.Mutability == readOnly
}

// extensionAlias is another name for the extension, which stored documents use.
const extensionAlias = "enterprise"

// userPath separates a path into the extension and the part below the schema.
func userPath(path string) (rest string, extended bool) {
	if rest, ok := users.extensionPath(path); ok {
		return rest, true
	}
	rest = users.unqualified(path)
	if below, ok := cutPrefixFold(rest, extensionAlias); ok && (below == "" || below[0] == '.' && len(below) > 1) {
		return strings.TrimPrefix(below, "."), true
	}
	return rest, false
}

func resolveUserPath(path string) (*userTarget, error) {
	unsupported := invalid(InvalidPath, "User PATCH path "+path+" is not supported")
	rest, extended := userPath(path)
	t := &userTarget{extended: extended}
	attributes := userSchema.Attributes
	if extended {
		if rest == "" {
			return t, nil
		}
		attributes = enterpriseSchema.Attributes
	}
	p := parsePath(rest)
	if p.malformed {
		return nil, unsupported
	}
	if t.attribute = findAttribute(attributes, p.name); t.attribute == nil {
		return nil, unsupported
	}
	if p.attribute != "" {
		if t.sub = t.attribute.sub(p.attribute); t.sub == nil {
			return nil, unsupported
		}
	}
	if p.selector != nil {
		var ok bool
		if t.selector, ok = newSelector(p.selector); !ok {
			return nil, unsupported
		}
		if !t.attribute.MultiValued {
			return nil, invalid(InvalidPath, "User PATCH path "+path+" is not a multi-valued attribute")
		}
	}
	return t, nil
}

// newSelector accepts `type eq "work"`, `primary eq true` and `primary eq "true"`.
func newSelector(c *comparison) (selector, bool) {
	if !c.equals() || c.path.attribute != "" {
		return selector{}, false
	}
	switch {
	case equalFold(c.path.name, "type"):
		typ, _ := c.value.value.(string)
		typ = js.ToLower(js.TrimSpace(typ))
		return selector{typ: typ}, typ != ""
	case equalFold(c.path.name, "primary"):
		primary, ok := toBoolean(c.value.value).(bool)
		return selector{primary: &primary}, ok
	}
	return selector{}, false
}

// userNullRule is the nullRule of a path of a User.
func userNullRule(path string) nullRule {
	if rest, extended := userPath(path); !extended && equalFold(rest, "active") {
		// Without a value the User would be active.
		return nullRule{kind: nullRefused}
	}
	t, err := resolveUserPath(path)
	switch {
	case err != nil:
		return nullRule{} // the removal reports the problem
	case t.root():
		separator := "."
		if equalFold(path, EnterpriseSchema) {
			separator = ":"
		}
		return nullRule{kind: nullMerges, below: func(name string) string { return path + separator + name }}
	case t.readOnly():
		return nullRule{kind: nullIgnored}
	case t.sub != nil || !t.attribute.complex() || t.selector.selects():
		return nullRule{} // selected values handle null themselves
	case t.attribute.MultiValued:
		return nullRule{kind: nullEntries}
	}
	return nullRule{kind: nullMerges, below: func(name string) string { return path + "." + name }}
}

// userPatch is a User while operations are applied to it. Names and addresses
// depend on each other and are checked at each step. Everything else is a JSON
// document that is validated at the end.
type userPatch struct {
	record
	doc map[string]any // the members of a UserBody
}

var bodyPlan = bind.MustFor[UserBody]()

// applyToUser returns the User after the operations.
func applyToUser(before *record, list []operation) (*record, error) {
	p := &userPatch{record: *before}
	p.Emails = slices.Clone(before.Emails)
	text, err := jsonx.Marshal(&before.attributes)
	if err != nil {
		return nil, err
	}
	doc, err := jsonx.Decode(text)
	if err != nil {
		return nil, err
	}
	p.doc = doc.(map[string]any)
	if extension, ok := p.doc[extensionAlias]; ok {
		delete(p.doc, extensionAlias)
		p.doc[EnterpriseSchema] = extension
	}

	if list, err = expandNulls(list, userNullRule); err != nil {
		return nil, err
	}
	for _, o := range list {
		if o.path != "" {
			if err := p.apply(o.op, o.path, o.value); err != nil {
				return nil, err
			}
			continue
		}
		if o.op == Remove {
			return nil, invalid(NoTarget, "A remove User PATCH operation requires a path")
		}
		doc, ok := o.value.(*jsonx.Object)
		if !ok {
			return nil, invalid(InvalidValue, "A pathless User PATCH value must be an object")
		}
		for path, v := range doc.All() {
			if err := p.apply(o.op, path, v); err != nil {
				return nil, err
			}
		}
	}
	return p.finish()
}

// finish validates the User like one that is sent as a whole.
func (p *userPatch) finish() (*record, error) {
	p.doc["userName"], p.doc["displayName"], p.doc["active"] = p.userName, p.displayName, p.active
	delete(p.doc, "externalId")
	if p.externalID != "" {
		p.doc["externalId"] = p.externalID
	}
	p.doc["name"], p.doc["emails"] = p.Name, p.Emails
	body, err := bodyPlan.DecodeValue(p.doc)
	if e, ok := errors.AsType[*bind.Error](err); ok {
		issue := e.Issues[0]
		return nil, invalid(InvalidValue, cmp.Or(issue.Path.String(), "User")+": "+issue.Message)
	}
	if err != nil {
		return nil, err
	}
	return newRecord(body), nil
}

// changes reports whether the User differs from another one.
func (r *record) changes(before *record) bool { return !reflect.DeepEqual(r, before) }

func (p *userPatch) apply(op Op, path string, v any) error {
	rest, extended := userPath(path)
	if extended {
		return p.applyStored(op, path, v)
	}
	name := strings.ToLower(rest)
	if isCommonReadOnly(name) {
		return isReadOnly(path)
	}
	remove := op == Remove
	switch name {
	case "username":
		if remove {
			return isReadOnly("userName")
		}
		return readText(&p.userName, v, "userName")
	case "externalid":
		if remove {
			p.externalID = ""
			return nil
		}
		return readText(&p.externalID, v, "externalId")
	case "active":
		active, ok := single(v).(bool)
		if remove {
			active, ok = true, true
		}
		if !ok {
			return invalid(InvalidValue, "active must be a boolean")
		}
		p.active = active
		return nil
	case "displayname":
		if remove {
			p.displayName = p.Name.Formatted
			return nil
		}
		return readText(&p.displayName, v, "displayName")
	case "name":
		return p.applyName(remove, v)
	case "name.formatted":
		formatted := cmp.Or(strings.TrimSpace(p.Name.GivenName+" "+p.Name.FamilyName), p.displayName, primaryEmail(p.Emails))
		if !remove {
			if err := readText(&formatted, v, "name.formatted"); err != nil {
				return err
			}
		}
		p.setFormatted(formatted)
		return nil
	case "emails", "emails.value":
		return p.applyEmails(op, name == "emails", v)
	}
	if part, ok := strings.CutPrefix(name, "name."); ok {
		if a := nameSchema.sub(part); a != nil {
			field := p.Name.part(a.Name)
			if remove {
				*field = ""
				return nil
			}
			return readText(field, v, "name."+a.Name)
		}
	}
	if t, err := resolveUserPath(path); err == nil && t.selectsAddresses() {
		return p.applySelectedEmails(op, t.selector, v)
	}
	return p.applyStored(op, path, v)
}

// selectsAddresses reports whether the target is emails[...].value with a selector
// that can be used to change it.
func (t *userTarget) selectsAddresses() bool {
	byFlag := t.selector.primary != nil && *t.selector.primary
	return t.attribute.Name == "emails" && t.sub != nil && t.sub.Name == "value" && (byFlag || t.selector.typ != "")
}

func readText(field *string, v any, attribute string) error {
	s, err := textValue(v, attribute)
	if err == nil {
		*field = s
	}
	return err
}

// Names.

var nameSchema = findAttribute(userSchema.Attributes, "name")

// part returns the field for a sub-attribute of the schema.
func (n *Name) part(name string) *string {
	switch name {
	case "formatted":
		return &n.Formatted
	case "givenName":
		return &n.GivenName
	case "familyName":
		return &n.FamilyName
	case "middleName":
		return &n.MiddleName
	case "honorificPrefix":
		return &n.HonorificPrefix
	case "honorificSuffix":
		return &n.HonorificSuffix
	}
	panic("scim: unknown part of a name: " + name)
}

func (p *userPatch) applyName(remove bool, v any) error {
	if remove {
		formatted := p.Name.Formatted
		p.Name = Name{Formatted: formatted}
		p.setFormatted(cmp.Or(p.displayName, primaryEmail(p.Emails)))
		return nil
	}
	doc, ok := v.(*jsonx.Object)
	if !ok {
		return invalid(InvalidValue, "name must be an object")
	}
	name := p.Name
	for part, v := range doc.All() {
		a := nameSchema.sub(part)
		if a == nil {
			return invalid(InvalidPath, "User attribute name."+part+" is not supported")
		}
		if err := readText(name.part(a.Name), v, "name."+a.Name); err != nil {
			return err
		}
	}
	formatted := name.Formatted
	name.Formatted = p.Name.Formatted
	p.Name = name
	p.setFormatted(formatted)
	return nil
}

// setFormatted also changes a display name that was derived from the old value.
func (p *userPatch) setFormatted(name string) {
	if p.displayName == p.Name.Formatted {
		p.displayName = name
	}
	p.Name.Formatted = name
}

// Addresses.

type patchEmails struct {
	Emails []patchEmail `json:"emails" check:"nonempty,max=20"`
}

type patchEmail struct {
	Value   string `json:"value" check:"email,max=254"`
	Primary bool   `json:"primary" check:"optional"`
	Type    string `json:"type" check:"optional,trim,nonempty"`
}

var emailsPlan = bind.MustFor[patchEmails]()

func errEmails() error {
	return invalid(InvalidValue, "emails must contain between 1 and 20 valid emails")
}

func readEmails(v any) ([]Email, error) {
	in, err := emailsPlan.DecodeValue(map[string]any{"emails": plain(v)})
	if err != nil {
		return nil, errEmails()
	}
	out := make([]Email, len(in.Emails))
	for i, e := range in.Emails {
		out[i] = Email{Value: js.ToLower(e.Value), Primary: e.Primary, Type: js.ToLower(e.Type)}
	}
	return out, nil
}

func readAddress(v any) (string, error) {
	s, ok := v.(string)
	if !ok || !isAddress(s) {
		return "", invalid(InvalidValue, "emails.value must be an email")
	}
	return js.ToLower(s), nil
}

func (p *userPatch) setEmails(emails []Email) error {
	if len(emails) == 0 || len(emails) > 20 {
		return errEmails()
	}
	if err := Values[Email](emails).Validate(); err != nil {
		first, _, _ := strings.Cut(err.Error(), "\n")
		return invalid(InvalidValue, first)
	}
	p.Emails = normalizeEmails(p.userName, emails)
	return nil
}

// applyEmails changes the list, or the address of every value in it.
func (p *userPatch) applyEmails(op Op, list bool, v any) error {
	switch {
	case op == Remove && list:
		return invalid(InvalidValue, "emails cannot be removed")
	case op == Remove:
		return invalid(InvalidValue, "emails.value cannot be removed")
	case !list:
		address, err := readAddress(v)
		if err != nil {
			return err
		}
		return p.replaceAddresses(address, func(Email) bool { return true })
	}
	emails, err := readEmails(v)
	if err != nil {
		return err
	}
	if op == Replace {
		return p.setEmails(emails)
	}
	return p.addEmails(emails)
}

func (p *userPatch) replaceAddresses(address string, matches func(Email) bool) error {
	emails := slices.Clone(p.Emails)
	for i := range emails {
		if matches(emails[i]) {
			emails[i].Value = address
		}
	}
	return p.setEmails(emails)
}

// addEmails adds those that are not there yet. A new primary one takes over.
func (p *userPatch) addEmails(emails []Email) error {
	var added []Email
	known := map[emailKey]int{} // the position in added, or -1
	for _, e := range p.Emails {
		known[keyOf(e)] = -1
	}
	primaries := map[emailKey]bool{}
	for _, e := range emails {
		if e.Primary {
			primaries[keyOf(e)] = true
		}
		i, exists := known[keyOf(e)]
		switch {
		case !exists:
			known[keyOf(e)] = len(added)
			added = append(added, e)
		case i >= 0:
			added[i].Primary = added[i].Primary || e.Primary
		}
	}
	if len(primaries) > 1 {
		return invalid(InvalidValue, "emails cannot contain multiple primary values")
	}
	if len(added) == 0 {
		return nil
	}
	all := slices.Clone(p.Emails)
	if slices.ContainsFunc(added, func(e Email) bool { return e.Primary }) {
		for i := range all {
			all[i].Primary = false
		}
	}
	return p.setEmails(append(all, added...))
}

// applySelectedEmails changes addresses by their type or primary flag.
func (p *userPatch) applySelectedEmails(op Op, s selector, v any) error {
	matches := func(e Email) bool { return s.primary != nil && e.Primary || s.typ != "" && e.Type == s.typ }
	found := slices.ContainsFunc(p.Emails, matches)
	if op == Remove {
		switch {
		case s.primary != nil:
			return invalid(InvalidValue, "emails.value cannot be removed")
		case !found:
			return nil
		}
		return p.setEmails(slices.DeleteFunc(slices.Clone(p.Emails), matches))
	}
	address, err := readAddress(v)
	if err != nil {
		return err
	}
	if !found && s.primary == nil {
		// Entra ID replaces addresses that it has not created yet. The new one is
		// not primary, so that a miss cannot change where the user signs in.
		return p.setEmails(append(slices.Clone(p.Emails), Email{Value: address, Type: s.typ}))
	}
	return p.replaceAddresses(address, matches)
}

// Other attributes.

// applyStored changes the document.
func (p *userPatch) applyStored(op Op, path string, v any) error {
	t, err := resolveUserPath(path)
	switch {
	case err != nil:
		return err
	case t.readOnly():
		return isReadOnly(path)
	case t.root():
		return p.applyExtension(op, v)
	case !t.extended && (t.attribute.Name == "emails" || t.attribute.Name == "name"):
		return invalid(InvalidPath, "User PATCH path "+path+" is not supported")
	}
	extension, extends := p.doc[EnterpriseSchema].(map[string]any)
	if !t.extended {
		if !t.attribute.MultiValued {
			setMember(p.doc, t.attribute.Name, op, v)
			return nil
		}
		if extends && len(extension) == 0 {
			p.dropExtension()
		}
		return applyValues(p.doc, t, op, path, v)
	}

	if op != Remove {
		if extension == nil {
			extension = map[string]any{}
			p.doc[EnterpriseSchema] = extension
		}
		p.declareExtension(true)
	}
	if extension == nil {
		return nil
	}
	if err := p.applyEmployee(extension, t, op, v); err != nil {
		return err
	}
	if len(extension) == 0 {
		p.dropExtension()
	}
	return nil
}

func (p *userPatch) dropExtension() {
	delete(p.doc, EnterpriseSchema)
	p.declareExtension(false)
}

func setMember(doc map[string]any, name string, op Op, v any) {
	if op == Remove {
		delete(doc, name)
		return
	}
	doc[name] = plain(v)
}

func (p *userPatch) declareExtension(declared bool) {
	list, _ := p.doc["schemas"].([]any)
	list = slices.DeleteFunc(slices.Clone(list), func(v any) bool { return v == any(EnterpriseSchema) })
	if declared {
		list = append(list, EnterpriseSchema)
	}
	p.doc["schemas"] = list
}

// applyExtension changes the extension as a whole.
func (p *userPatch) applyExtension(op Op, v any) error {
	if op == Remove {
		p.dropExtension()
		return nil
	}
	changes, err := readEnterprise(v, EnterpriseSchema)
	if err != nil {
		return err
	}
	extension, _ := p.doc[EnterpriseSchema].(map[string]any)
	if extension == nil {
		extension = map[string]any{}
		p.doc[EnterpriseSchema] = extension
	}
	for name, v := range changes {
		if manager, ok := v.(map[string]any); ok {
			v = merged(extension[name], manager)
		}
		extension[name] = v
	}
	p.declareExtension(true)
	return nil
}

// applyEmployee changes one attribute of the extension.
func (p *userPatch) applyEmployee(extension map[string]any, t *userTarget, op Op, v any) error {
	name := t.attribute.Name
	if !t.attribute.complex() {
		setMember(extension, name, op, v)
		return nil
	}
	manager, _ := extension[name].(map[string]any)
	switch {
	case t.sub != nil:
		if manager == nil {
			if op == Remove {
				return nil
			}
			manager = map[string]any{}
			extension[name] = manager
		}
		if setMember(manager, t.sub.Name, op, v); len(manager) == 0 {
			delete(extension, name)
		}
	case op == Remove || v == any(""): // Entra ID clears a manager with an empty string
		delete(extension, name)
	default:
		doc := &jsonx.Object{}
		doc.Set(name, v)
		changes, err := readEnterprise(doc, EnterpriseSchema+":"+name)
		if err != nil {
			return err
		}
		change, ok := changes[name].(map[string]any)
		if !ok {
			return invalid(InvalidValue, "manager must contain value or $ref")
		}
		extension[name] = merged(manager, change)
	}
	return nil
}

// merged adds changes to an object, or to a new one if current is none.
func merged(current any, changes map[string]any) map[string]any {
	out, _ := current.(map[string]any)
	if out == nil {
		out = make(map[string]any, len(changes))
	}
	maps.Copy(out, changes)
	return out
}

var enterprisePlan = bind.MustFor[Enterprise]()

// readEnterprise validates attributes of the extension and returns those that are
// set.
func readEnterprise(v any, attribute string) (map[string]any, error) {
	doc, ok := v.(*jsonx.Object)
	if !ok {
		return nil, invalid(InvalidValue, attribute+" must be an object")
	}
	for name := range doc.All() {
		if findAttribute(enterpriseSchema.Attributes, name) == nil {
			return nil, invalid(InvalidPath, "User PATCH path "+EnterpriseSchema+":"+name+" is not supported")
		}
	}
	in, err := enterprisePlan.DecodeValue(plain(doc))
	if e, ok := errors.AsType[*bind.Error](err); ok {
		issue := e.Issues[0]
		return nil, invalid(InvalidValue, attribute+"."+issue.Path.String()+": "+issue.Message)
	}
	if err != nil {
		return nil, err
	}
	text, err := jsonx.Marshal(in)
	if err != nil {
		return nil, err
	}
	out, err := jsonx.Decode(text)
	if err != nil {
		return nil, err
	}
	return out.(map[string]any), nil
}

// applyValues changes an attribute that is a list, all of it, some of its values,
// or a member of them.
//
// A selector that matches nothing creates a value instead of failing with
// noTarget, as RFC 7644 wants it. Entra ID replaces values that do not exist yet,
// and an error would undo the operations that come with it.
func applyValues(doc map[string]any, t *userTarget, op Op, path string, v any) error {
	name := t.attribute.Name
	stored, _ := doc[name].([]any)
	values := slices.Clone(stored)
	if !t.selector.selects() && t.sub == nil {
		if op == Remove {
			delete(doc, name)
			return nil
		}
		added := additions(v)
		if op == Replace {
			values = nil
		}
		first := firstPrimary(added)
		if first >= 0 {
			first += len(values)
		}
		doc[name] = onlyPrimary(append(values, added...), first)
		return nil
	}

	var selected []int
	for i, item := range values {
		if m, ok := item.(map[string]any); !t.selector.selects() || ok && t.selector.matches(m) {
			selected = append(selected, i)
		}
	}
	if len(selected) == 0 {
		if op == Remove {
			return nil
		}
		added := t.create(v)
		if len(added) == 0 {
			return nil
		}
		first := -1
		if t.sub == nil || t.sub.Name == "primary" && v == true {
			first = firstPrimary(added)
		}
		if first >= 0 {
			first += len(values)
		}
		doc[name] = onlyPrimary(append(values, added...), first)
		return nil
	}

	if t.sub == nil && op == Remove {
		for _, i := range slices.Backward(selected) {
			values = slices.Delete(values, i, i+1)
		}
		if len(values) == 0 {
			delete(doc, name)
		} else {
			doc[name] = values
		}
		return nil
	}
	changes := map[string]any{}
	if t.sub == nil {
		added := additions(v)
		m, ok := map[string]any(nil), false
		if len(added) == 1 {
			m, ok = added[0].(map[string]any)
		}
		if !ok {
			return invalid(InvalidValue, "User PATCH path "+path+" requires one complex value")
		}
		changes = m
	} else if op != Remove {
		changes[t.sub.Name] = plain(v)
	}
	for _, i := range selected {
		item, ok := values[i].(map[string]any)
		if !ok {
			return invalid(InvalidValue, name+" must contain objects")
		}
		item = maps.Clone(item)
		if t.sub != nil && op == Remove {
			delete(item, t.sub.Name)
		}
		for member, v := range changes {
			if v == nil && t.sub == nil {
				delete(item, member) // null in a merged value removes the member
				continue
			}
			item[member] = v
		}
		values[i] = item
	}
	first := -1
	if changes["primary"] == true {
		first = selected[0]
	}
	doc[name] = onlyPrimary(values, first)
	return nil
}

// additions returns a value, or the values of a list.
func additions(v any) []any {
	if list, ok := plain(v).([]any); ok {
		return list
	}
	return []any{plain(v)}
}

// create returns the values for a selector that matches nothing. They get the type
// or flag it asks for.
func (t *userTarget) create(v any) []any {
	mark := func(m map[string]any) {
		if t.selector.typ != "" {
			m["type"] = t.selector.typ
		}
		if t.selector.primary != nil {
			m["primary"] = *t.selector.primary
		}
	}
	if t.sub != nil {
		m := map[string]any{}
		mark(m)
		m[t.sub.Name] = plain(v)
		return []any{m}
	}
	var out []any
	for _, item := range additions(v) {
		m, ok := item.(map[string]any)
		if !ok {
			out = append(out, item)
			continue
		}
		before := len(m)
		for name, v := range m {
			if v == nil {
				delete(m, name)
			}
		}
		if len(m) == 0 && before > 0 {
			continue // it only clears members of a value that does not exist
		}
		mark(m)
		out = append(out, m)
	}
	return out
}

func firstPrimary(values []any) int {
	return slices.IndexFunc(values, func(v any) bool {
		m, ok := v.(map[string]any)
		return ok && m["primary"] == true
	})
}

// onlyPrimary clears the primary flag of all values but the one at index, unless
// that is negative.
func onlyPrimary(values []any, index int) []any {
	if index < 0 {
		return values
	}
	for i, v := range values {
		if m, ok := v.(map[string]any); ok && i != index && m["primary"] == true {
			m = maps.Clone(m)
			m["primary"] = false
			values[i] = m
		}
	}
	return values
}
