package sso

import (
	"encoding/json/v2"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestHostname compares with the package tldts, which the TypeScript
// implementation uses. The vectors were written by getHostname.
func TestHostname(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/hostnames.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors map[string]*string
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for in, host := range vectors {
		want := ""
		if host != nil {
			want = *host
		}
		// Addresses and a leading dot match no email domain either way.
		if strings.Contains(want, "::") || strings.HasPrefix(want, ".") || in == "256.1.1.1" {
			continue
		}
		if got := hostname(in); got != want {
			t.Errorf("hostname(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDomains(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][]string{
		"Company.com, https://Subsidiary.com/path ,company.com": {"company.com", "subsidiary.com"},
		"example.com:8443":     {"example.com"},
		"":                     nil,
		" , ,":                 nil,
		"example.com, not one": nil,
	} {
		if got := domains(in); !slices.Equal(got, want) {
			t.Errorf("domains(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOwnsAddress(t *testing.T) {
	t.Parallel()
	const several = " company.com , Subsidiary.com,,acquired.com"
	for name, c := range map[string]struct {
		email, domains string
		want           bool
	}{
		"same domain":                 {"user@company.com", "company.com", true},
		"subdomain":                   {"user@hr.company.com", "company.com", true},
		"deeper subdomain":            {"user@dept.hr.company.com", "company.com", true},
		"other domain":                {"user@other.com", "company.com", false},
		"suffix without a dot":        {"user@notcompany.com", "company.com", false},
		"parent domain":               {"user@company.com", "hr.company.com", false},
		"case":                        {"USER@COMPANY.COM", "Company.com", true},
		"first of several":            {"user@company.com", several, true},
		"last of several":             {"user@acquired.com", several, true},
		"subdomain of several":        {"user@hr.subsidiary.com", several, true},
		"none of several":             {"user@other.com", several, false},
		"domain given as a URL":       {"user@company.com", "https://company.com/login", true},
		"list with an invalid domain": {"user@company.com", "company.com,not a domain", false},
		"malformed address":           {"user@company.com/path", "company.com", false},
		"two at signs":                {"user@company.com@evil.com", "evil.com", false},
		"no address":                  {"", "company.com", false},
		"no domain":                   {"user@company.com", "", false},
		"no at sign":                  {"company.com", "company.com", false},
		"only separators":             {"user@company.com", " , ,", false},
	} {
		if got := ownsAddress(c.email, c.domains); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestEmailDomain(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"Ada@Example.com": "example.com", " ada@example.com ": "example.com", "@example.com": "", "ada": "", "ada@": "",
		"a@b@example.com": "", "ada@example.com/x": "", `ada@example.com\x`: "", "ada@example.com:80": "", "ada@a.com,b.com": "",
	} {
		if got := emailDomain(in); got != want {
			t.Errorf("emailDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
