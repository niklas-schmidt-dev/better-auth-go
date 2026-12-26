package saml

import (
	"errors"
	"fmt"
	"iter"
	"strings"
	"unicode/utf8"

	"github.com/beevik/etree"
)

// Namespaces of the documents this package reads.
const (
	nsProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsDSig      = "http://www.w3.org/2000/09/xmldsig#"
	nsEnc       = "http://www.w3.org/2001/04/xmlenc#"
	nsEnc11     = "http://www.w3.org/2009/xmlenc11#"
	nsXML       = "http://www.w3.org/XML/1998/namespace"
	nsXMLNS     = "http://www.w3.org/2000/xmlns/"
)

// Limits on the shape of a document. Canonicalization copies the namespaces in
// scope for every element, so both bound its cost.
const (
	maxDepth      = 100
	maxNamespaces = 100
	maxAttributes = 200
)

var errXML = errors.New("saml: not an acceptable XML document")

// parse reads a document and returns its root element.
//
// It refuses everything a SAML message has no use for and that parsers are known
// to disagree about: document types and with them entities, invalid UTF-8,
// attributes given twice, undeclared prefixes, and ids used twice. The encoding
// that the document claims to have is ignored, since .NET servers send UTF-8
// that is labeled as UTF-16.
func parse(data []byte) (*etree.Element, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid UTF-8", errXML)
	}
	doc := etree.NewDocument()
	doc.ReadSettings = etree.ReadSettings{
		PreserveDuplicateAttrs: true,
		MaxDepth:               maxDepth,
	}
	if err := doc.ReadFromBytes(data); err != nil {
		return nil, fmt.Errorf("%w: %w", errXML, err)
	}
	var root *etree.Element
	for _, t := range doc.Child {
		switch t := t.(type) {
		case *etree.Element:
			if root != nil {
				return nil, fmt.Errorf("%w: several root elements", errXML)
			}
			root = t
		case *etree.CharData:
			if strings.Trim(t.Data, " \t\r\n\ufeff") != "" {
				return nil, fmt.Errorf("%w: text outside the root element", errXML)
			}
		case *etree.Directive:
			return nil, fmt.Errorf("%w: markup declaration", errXML)
		}
	}
	if root == nil {
		return nil, fmt.Errorf("%w: no root element", errXML)
	}
	return root, wellFormed(root)
}

func wellFormed(root *etree.Element) error {
	c := checker{prefixes: map[string]int{"xml": 1}, ids: map[string]bool{}}
	if err := c.element(root); err != nil {
		return fmt.Errorf("%w: %w", errXML, err)
	}
	return nil
}

// checker enforces what the tokenizer does not.
type checker struct {
	prefixes map[string]int // declarations in scope
	ids      map[string]bool
}

func (c *checker) element(e *etree.Element) error {
	if len(e.Attr) > maxAttributes {
		return errors.New("too many attributes")
	}
	var declared []string
	for i := range e.Attr {
		a := &e.Attr[i]
		if a.Space != "xmlns" {
			continue
		}
		switch {
		case a.Key == "xmlns", a.Value == nsXMLNS, (a.Key == "xml") != (a.Value == nsXML):
			return errors.New("reserved namespace")
		case a.Value == "":
			return errors.New("prefix without a namespace")
		}
		c.prefixes[a.Key]++
		declared = append(declared, a.Key)
	}
	if len(c.prefixes) > maxNamespaces {
		return errors.New("too many namespaces")
	}
	if err := c.name(e.Space, e.Tag); err != nil {
		return err
	}
	if err := c.attributes(e); err != nil {
		return err
	}
	for _, t := range e.Child {
		switch t := t.(type) {
		case *etree.Element:
			if err := c.element(t); err != nil {
				return err
			}
		case *etree.Directive:
			return errors.New("markup declaration")
		}
	}
	for _, prefix := range declared {
		if c.prefixes[prefix]--; c.prefixes[prefix] == 0 {
			delete(c.prefixes, prefix)
		}
	}
	return nil
}

func (c *checker) name(space, local string) error {
	if local == "" || strings.Contains(local, ":") {
		return errors.New("malformed name")
	}
	if space != "" && c.prefixes[space] == 0 {
		return errors.New("undeclared prefix " + space)
	}
	return nil
}

func (c *checker) attributes(e *etree.Element) error {
	type name struct{ space, local string }
	seen := make(map[name]bool, len(e.Attr))
	for i := range e.Attr {
		a := &e.Attr[i]
		n := name{a.Space, a.Key}
		if a.Space != "xmlns" {
			if err := c.name(a.Space, a.Key); err != nil {
				return err
			}
			if a.Space != "" && a.Space != "xml" {
				// Two prefixes may stand for one namespace.
				n.space = a.NamespaceURI()
			}
		}
		if seen[n] {
			return errors.New("attribute given twice")
		}
		seen[n] = true
		if a.Space == "" && (a.Key == "ID" || a.Key == "Id" || a.Key == "id") && a.Value != "" {
			if c.ids[a.Value] {
				return errors.New("id used twice")
			}
			c.ids[a.Value] = true
		}
	}
	return nil
}

// isRoot reports whether e is the outermost element of its document.
func isRoot(e *etree.Element) bool {
	return e.Parent() != nil && e.Parent().Parent() == nil && e.Parent().Tag == ""
}

// is reports whether e has the given name.
func is(e *etree.Element, namespace, local string) bool {
	return e != nil && e.Tag == local && e.NamespaceURI() == namespace
}

// named iterates over the direct children of e with the local name, whatever
// their namespace. It is only for configured documents.
func named(e *etree.Element, local string) iter.Seq[*etree.Element] {
	return func(yield func(*etree.Element) bool) {
		if e == nil {
			return
		}
		for _, t := range e.Child {
			if c, ok := t.(*etree.Element); ok && c.Tag == local && !yield(c) {
				return
			}
		}
	}
}

// children iterates over the direct children of e with the given name.
func children(e *etree.Element, namespace, local string) iter.Seq[*etree.Element] {
	return func(yield func(*etree.Element) bool) {
		if e == nil {
			return
		}
		for _, t := range e.Child {
			if c, ok := t.(*etree.Element); ok && is(c, namespace, local) && !yield(c) {
				return
			}
		}
	}
}

// first returns the first child of e with the given name, or nil.
func first(e *etree.Element, namespace, local string) *etree.Element {
	for c := range children(e, namespace, local) {
		return c
	}
	return nil
}

// only returns the single child of e with the given name. Several are an error,
// since two readers could choose different ones. None is nil.
func only(e *etree.Element, namespace, local string) (*etree.Element, error) {
	var found *etree.Element
	for c := range children(e, namespace, local) {
		if found != nil {
			return nil, fmt.Errorf("saml: several %s elements", local)
		}
		found = c
	}
	return found, nil
}

// descendants iterates over e and all elements below it in document order.
func descendants(e *etree.Element) iter.Seq[*etree.Element] {
	return func(yield func(*etree.Element) bool) { walk(e, yield) }
}

func walk(e *etree.Element, yield func(*etree.Element) bool) bool {
	if !yield(e) {
		return false
	}
	for _, t := range e.Child {
		if c, ok := t.(*etree.Element); ok && !walk(c, yield) {
			return false
		}
	}
	return true
}

// text returns the character data of e. A comment splits it into several nodes,
// and reading only the first one would turn the signed "a@x.com<!---->.evil.com"
// into another value. The etree method Text does that.
func text(e *etree.Element) string {
	if e == nil {
		return ""
	}
	var b strings.Builder
	for _, t := range e.Child {
		if d, ok := t.(*etree.CharData); ok {
			b.WriteString(d.Data)
		}
	}
	return b.String()
}

// attr returns the value of an attribute without a namespace, or "".
func attr(e *etree.Element, name string) string {
	v, _ := lookup(e, name)
	return v
}

func lookup(e *etree.Element, name string) (string, bool) {
	if e == nil {
		return "", false
	}
	for i := range e.Attr {
		if a := &e.Attr[i]; a.Space == "" && a.Key == name {
			return a.Value, true
		}
	}
	return "", false
}

// builder writes XML. Values are escaped, names are not.
type builder struct{ strings.Builder }

var escaper = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;", "\t", "&#9;", "\n", "&#10;", "\r", "&#13;",
)

// open writes a start tag. Attributes are names and values in turn; one with an
// empty value is left out.
func (b *builder) open(name string, attributes ...string) { b.tag(name, attributes, ">") }

// empty writes an element without content.
func (b *builder) empty(name string, attributes ...string) { b.tag(name, attributes, "/>") }

func (b *builder) tag(name string, attributes []string, end string) {
	b.WriteString("<" + name)
	for i := 0; i+1 < len(attributes); i += 2 {
		if attributes[i+1] != "" {
			b.WriteString(" " + attributes[i] + `="` + escaper.Replace(attributes[i+1]) + `"`)
		}
	}
	b.WriteString(end)
}

func (b *builder) close(name string) { b.WriteString("</" + name + ">") }

// leaf writes an element with text.
func (b *builder) leaf(name, value string, attributes ...string) {
	b.open(name, attributes...)
	b.WriteString(escaper.Replace(value))
	b.close(name)
}
