package betterauth_test

import (
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
)

func TestErrorPage(t *testing.T) {
	t.Parallel()
	development := pipeNoUser.New(t, func(c *betterauth.Config) { c.Advanced.Development = true })
	for _, tc := range []struct{ query, code, text string }{
		{"", "UNKNOWN", "We encountered an unexpected error."},
		{"?error=access_denied", "access_denied", "/docs/reference/errors/access_denied"},
		{"?error=access_denied&error_description=No+%26+never", "access_denied", "No &amp; never"},
		{"?error=TEST&error_description=%3Cscript%3Ealert(1)%3C/script%3E", "TEST", "&lt;script&gt;alert(1)&lt;/script&gt;"},
		{"?error=TEST&error_description=%22'%26lt;%26%2339;%26x;", "TEST", "&quot;&#39;&lt;&#39;&amp;x;"},
		{"?error=%3Cscript%3E", "UNKNOWN", "We encountered an unexpected error."},
		{"?error=a%20b", "UNKNOWN", ""},
		{"?error=first&error=%3Cb%3E", "first", ""},
		{"?error=can't", "can&#39;t", "/errors/can%27t'"},
	} {
		r := development.Client().Open(t, "/error"+tc.query).Want(t, 200)
		page := string(r.Body)
		if r.Header.Get("Content-Type") != "text/html" || !strings.HasPrefix(page, "<!DOCTYPE html>") || !strings.HasSuffix(page, "</html>") {
			t.Errorf("%s: %v", tc.query, r.Header)
		}
		if !strings.Contains(page, "\n                "+tc.code+"\n") || !strings.Contains(page, tc.text) || strings.Contains(page, "<script") || strings.Contains(page, "{{") {
			t.Errorf("%s: %s", tc.query, page[strings.Index(page, "CODE:"):])
		}
	}

	styled := pipeNoUser.New(t, func(c *betterauth.Config) {
		c.OnError.Page = &betterauth.ErrorPage{
			Colors: betterauth.ErrorPageColors{Primary: "rebeccapurple"}, Sizes: betterauth.ErrorPageSizes{Text6xl: "9rem"}, DefaultFont: "Comic Sans",
			DisableBackgroundGrid: true, DisableCornerDecorations: true, DisableTitleBorder: true,
		}
	})
	page := string(styled.Client().Open(t, "/error").Want(t, 200).Body)
	for _, want := range []string{"--primary: rebeccapurple;", "--text-6xl: 9rem;", "font-family: Comic Sans;", "border: 2px solid transparent;"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	for _, unwanted := range []string{"Corner decorations", "linear-gradient"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("the page has %q", unwanted)
		}
	}
}

func TestErrorRedirect(t *testing.T) {
	t.Parallel()
	production := pipeNoUser.New(t)
	own := pipeNoUser.New(t, func(c *betterauth.Config) { c.OnError.URL = "https://app.example.com/oops?from=auth#top" })
	path := pipeNoUser.New(t, func(c *betterauth.Config) { c.OnError.URL, c.OnError.Page = "/oops", &betterauth.ErrorPage{} })
	for _, tc := range []struct{ query, production, own, path string }{
		{"", "/?error=UNKNOWN", "https://app.example.com/oops?from=auth&error=UNKNOWN#top", "/oops?error=UNKNOWN"},
		{
			"?error=denied&error_description=%3Cb%3E+no", "/?error=denied&error_description=%3Cb%3E+no",
			"https://app.example.com/oops?from=auth&error=denied&error_description=%3Cb%3E+no#top", "/oops?error=denied&error_description=%3Cb%3E+no",
		},
	} {
		for want, srv := range map[string]*betterauthtest.Instance{tc.production: production, tc.own: own, tc.path: path} {
			if got := srv.Client().Open(t, "/error"+tc.query).Want(t, 302).Location(); got != want {
				t.Errorf("%q: %s, want %s", tc.query, got, want)
			}
		}
	}
}
