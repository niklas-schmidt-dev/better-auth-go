package scim

import (
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// maxPageSize is the largest number of resources in a response.
const maxPageSize = 100

// Selection chooses the attributes of the resources in a response. The members
// exclude each other. Each entry is a path such as "userName" or "emails.value",
// or several with commas between them. Schemas and ID are always there.
type Selection struct {
	Attributes         []string `query:"attributes" check:"optional,single"`
	ExcludedAttributes []string `query:"excludedAttributes" check:"optional,single"`
}

// ListInput selects a page of Users or Groups.
type ListInput struct {
	// Filter is one or more comparisons joined with "and". Only "eq" is
	// supported, on the attributes id, externalId, userName, emails.value and
	// emails[type eq "work"].value of a User and id, externalId and displayName
	// of a Group.
	Filter string `query:"filter" check:"optional"`
	// StartIndex is the position of the first resource, from 1. Count limits
	// their number, 100 at most and by default. Both are an int, or a string that
	// holds one.
	StartIndex any `query:"startIndex" check:"optional,type=string|number"`
	Count      any `query:"count" check:"optional,type=string|number"`
	Selection
}

// List is one page of resources.
type List[T any] struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []T      `json:"Resources"`
}

func newList[T any](resources []T, total, start int) *List[T] {
	return &List[T]{
		Schemas: []string{listSchema}, TotalResults: total, StartIndex: start,
		ItemsPerPage: len(resources), Resources: resources,
	}
}

// listQuery is a checked ListInput.
type listQuery struct {
	where        []db.Query
	start, count int
	selection    *selection
}

func (r *resource) parseList(connection string, in *ListInput) (*listQuery, error) {
	start, err := integer("startIndex", in.StartIndex, 1)
	if err != nil {
		return nil, err
	}
	count, err := integer("count", in.Count, maxPageSize)
	if err != nil {
		return nil, err
	}
	conditions, err := r.parseFilter(in.Filter)
	if err != nil {
		return nil, err
	}
	q := &listQuery{start: max(start, 1), count: min(max(count, 0), maxPageSize)}
	q.where = []db.Query{db.Eq("connectionId", connection)}
	for _, c := range conditions {
		q.where = append(q.where, r.lookups[c.attribute](connection, c.value))
	}
	q.selection, err = r.parseSelection(&in.Selection)
	return q, err
}

// page returns the conditions, order and limits of the query.
func (q *listQuery) page() []db.Query {
	return append(slices.Clone(q.where), db.OrderBy("orderKey"), db.Limit(q.count), db.Offset(q.start-1))
}

var digits = regexp.MustCompile(`^-?[0-9]+$`)

func integer(name string, v any, missing int) (int, error) {
	n := math.NaN()
	switch v := v.(type) {
	case nil:
		return missing, nil
	case float64:
		n = v
	case string:
		if v = js.TrimSpace(v); digits.MatchString(v) {
			n = js.ParseNumber(v)
		}
	}
	if n != math.Trunc(n) || math.Abs(n) > 1<<53-1 {
		return 0, invalid(InvalidValue, name+" must be an integer")
	}
	return int(n), nil
}

// selection is a checked Selection. The nil value selects everything.
type selection struct {
	paths   pathSet
	exclude bool
}

// pathSet is a tree of lowercase attribute names.
type pathSet struct {
	whole bool // the path ends here
	below map[string]*pathSet
}

func (s *pathSet) add(names []string) {
	for _, name := range names {
		next := s.below[name]
		if next == nil {
			next = &pathSet{}
			if s.below == nil {
				s.below = map[string]*pathSet{}
			}
			s.below[name] = next
		}
		s = next
	}
	s.whole = true
}

func (r *resource) parseSelection(in *Selection) (*selection, error) {
	included, err := r.parsePaths("attributes", in.Attributes)
	if err != nil {
		return nil, err
	}
	excluded, err := r.parsePaths("excludedAttributes", in.ExcludedAttributes)
	if err != nil {
		return nil, err
	}
	switch {
	case included != nil && excluded != nil:
		return nil, invalid(InvalidValue, "attributes and excludedAttributes cannot be used together")
	case included != nil:
		return &selection{paths: *included}, nil
	case excluded != nil:
		return &selection{paths: *excluded, exclude: true}, nil
	}
	return nil, nil
}

// parsePaths returns nil if the lists name no attribute.
func (r *resource) parsePaths(parameter string, lists []string) (*pathSet, error) {
	var set *pathSet
	for _, list := range lists {
		if js.TrimSpace(list) == "" {
			continue
		}
		for path := range strings.SplitSeq(list, ",") {
			path = js.TrimSpace(path)
			if path == "" || strings.ContainsFunc(path, isSpace) {
				return nil, invalid(InvalidValue, parameter+" must be a comma-separated list of attribute paths")
			}
			if set == nil {
				set = &pathSet{}
			}
			set.add(r.pathNames(js.ToLower(path)))
		}
	}
	return set, nil
}

// pathNames splits a lowercase path into the names of members in a response, where
// an extension is one member named by its URI.
func (r *resource) pathNames(path string) []string {
	rest, extended := r.extensionPath(path)
	if !extended {
		rest = r.unqualified(path)
		if r.extension != nil {
			id := strings.ToLower(r.extension.ID)
			if below, ok := strings.CutPrefix(rest, id+"."); ok {
				rest, extended = below, true
			}
		}
	}
	var names []string
	if extended {
		names = []string{strings.ToLower(r.extension.ID)}
	}
	if rest != "" {
		names = append(names, strings.Split(rest, ".")...)
	}
	return names
}

// wants reports whether the response needs any part of a top-level attribute.
func (s *selection) wants(name string) bool {
	if s == nil {
		return true
	}
	below := s.paths.below[name]
	if s.exclude {
		return below == nil || !below.whole
	}
	return below != nil
}

// apply returns the selected members of a resource, as JSON.
func (s *selection) apply(resource any) (*jsonx.Object, error) {
	text, err := jsonx.Marshal(resource)
	if err != nil {
		return nil, err
	}
	tree, err := jsonx.Parse(text)
	if err != nil {
		return nil, err
	}
	out := &jsonx.Object{}
	for name, v := range tree.(*jsonx.Object).All() {
		if name != "schemas" && name != "id" {
			var ok bool
			if v, ok = s.member(v, s.paths.below[strings.ToLower(name)]); !ok {
				continue
			}
		}
		out.Set(name, v)
	}
	return out, nil
}

// member returns the selected part of a value. paths are those below it, or nil.
func (s *selection) member(v any, paths *pathSet) (any, bool) {
	if paths == nil {
		return v, s.exclude
	}
	if paths.whole {
		return v, !s.exclude
	}
	switch v := v.(type) {
	case []any:
		var list []any
		for _, item := range v {
			if item, ok := s.member(item, paths); ok {
				list = append(list, item)
			}
		}
		return list, s.exclude || len(list) > 0
	case *jsonx.Object:
		out := &jsonx.Object{}
		for name, item := range v.All() {
			if item, ok := s.member(item, paths.below[strings.ToLower(name)]); ok {
				out.Set(name, item)
			}
		}
		return out, s.exclude || out.Len() > 0
	}
	return v, s.exclude
}
