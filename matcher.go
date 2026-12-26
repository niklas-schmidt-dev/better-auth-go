package betterauth

import (
	"fmt"
	"slices"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Matcher selects the requests that a hook, a middleware or a rate limit is for.
type Matcher func(r *Request) bool

// Always matches every request.
func Always(*Request) bool { return true }

// Paths matches [Request.Path] with any of the patterns. A star stands for any
// run of characters except slashes, a question mark for one of them, and "/**"
// at the end for everything below a path and the path itself: "/sign-in/*"
// matches "/sign-in/email", "/scim/**" matches "/scim/v2/Users".
//
// Hooks see the path of the endpoint, such as "/callback/{id}", but middleware
// and rate limits that of the request.
func Paths(patterns ...string) Matcher {
	set := newPathSet(patterns)
	return func(r *Request) bool { return set.match(r.Path) }
}

// PathPrefix matches paths that start with any of the prefixes, whether a segment
// ends there or not: "/sign-in" also matches "/sign-in-as".
func PathPrefix(prefixes ...string) Matcher {
	return func(r *Request) bool {
		return slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(r.Path, p) })
	}
}

// pathSet is a compiled list of path patterns.
type pathSet struct {
	exact map[string]struct{}
	below []string // with a slash at the end
	globs []*netx.Glob
}

func newPathSet(patterns []string) pathSet {
	s := pathSet{exact: make(map[string]struct{}, len(patterns))}
	for _, p := range patterns {
		// A glob "/x/**" would also match "/xy", which is no path below "/x".
		base, below := strings.CutSuffix(p, "/**")
		switch {
		case !hasWildcard(base):
			s.exact[base] = struct{}{}
			if below {
				s.below = append(s.below, base+"/")
			}
		case below:
			s.globs = append(s.globs, netx.ParseGlob(base), netx.ParseGlob(base+"/**/*"))
		default:
			s.globs = append(s.globs, netx.ParseGlob(p))
		}
	}
	return s
}

func (s *pathSet) match(path string) bool {
	if _, ok := s.exact[path]; ok {
		return true
	}
	return slices.ContainsFunc(s.below, func(p string) bool { return strings.HasPrefix(path, p) }) ||
		slices.ContainsFunc(s.globs, func(g *netx.Glob) bool { return g.Match(path) })
}

func hasWildcard(pattern string) bool { return strings.ContainsAny(pattern, `*?\`) }

// checkPaths finds patterns that cannot match any path.
func checkPaths(patterns ...string) error {
	for _, p := range patterns {
		if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "*") || len(p) > 1 && strings.HasSuffix(p, "/") {
			return fmt.Errorf("path %q must start with a slash and not end with one", p)
		}
	}
	return nil
}
