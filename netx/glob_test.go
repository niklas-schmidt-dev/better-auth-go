package netx

import "testing"

func TestGlobBelow(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		pattern string
		yes, no []string
	}{
		{"/a/**", []string{"/a", "/a/", "/a//", "/a/b", "/a/b/", "/a/b/c", `/a\b`, "/a/b\nc", "/a/\xff"}, []string{"", "/", "a", "/ab", "/ab/bc", "/a.b", "/a\n", "/x/a"}},
		{"/a/*/**", []string{"/a/b", "/a/b/", "/a/b/c/d"}, []string{"/a", "/ab"}},
		{"/a/**/**", []string{"/a", "/a/b/c"}, []string{"/ab"}},
		{"a//**", []string{"a/", "a/b", "a//b"}, []string{"a", "ab"}},
		{"/**", []string{"", "/", "//", "/a", "/a/b/"}, []string{"a", "a/b"}},
		{"**/**", []string{"", "/", "a", "a/b"}, nil},
	} {
		g := ParseGlob(c.pattern)
		for _, s := range c.yes {
			if !g.Match(s) {
				t.Errorf("%q does not match %q", c.pattern, s)
			}
		}
		for _, s := range c.no {
			if g.Match(s) {
				t.Errorf("%q matches %q", c.pattern, s)
			}
		}
	}
}
