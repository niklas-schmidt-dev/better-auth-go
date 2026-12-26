package sso_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/samltest"
)

const (
	unspecified = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
	persistent  = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
)

// placeholder gives users without an address one.
func placeholder(_ context.Context, id *sso.Identity) (err error) {
	if id.Profile.Email == "" {
		id.Profile.Email, err = netx.PlaceholderEmail(id.Account.AccountID, id.ProviderID)
	}
	return err
}

// logs collects the log of a server.
type logs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func logTo(w io.Writer) func(*betterauth.Config) {
	return func(b *betterauth.Config) { b.Logger = slog.New(slog.NewTextHandler(w, nil)) }
}

// externalUser returns the user of an account at a provider, or nil.
func (s *server) externalUser(t *testing.T, provider string) (*betterauth.User, *betterauth.Account) {
	t.Helper()
	a, err := s.DB().First[betterauth.Account](t.Context(), db.Eq("providerId", provider))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.Users.Get(t.Context(), a.UserID)
	if err != nil {
		t.Fatal(err)
	}
	return u, a
}

func TestSAMLAddress(t *testing.T) {
	t.Parallel()
	const claim, oid = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "urn:oid:0.9.2342.19200300.100.1.3"
	attribute := func(pairs ...string) (out [][2]string) {
		for p := range slices.Chunk(pairs, 2) {
			out = append(out, [2]string{p[0], p[1]})
		}
		return append(out, [2]string{"other", "x"})
	}
	for name, c := range map[string]struct {
		mapped     string
		nameID     string
		format     string
		attributes [][2]string
		want       string // "" if the sign-in is refused
	}{
		"attribute":                             {"", "id-1", samltest.Email, attribute("mail", "b@example.com", "email", "A@example.com"), "a@example.com"},
		"NameID before other attributes":        {"", "n@example.com", samltest.Email, attribute("mail", "b@example.com"), "n@example.com"},
		"claim of Microsoft products":           {"", "id-1", persistent, attribute("mail", "b@example.com", claim, "c@example.com"), "c@example.com"},
		"mail":                                  {"", "id-1", persistent, attribute(oid, "d@example.com", "mail", "b@example.com"), "b@example.com"},
		"mail by its OID":                       {"", "id-1", persistent, attribute(oid, "d@example.com"), "d@example.com"},
		"mapped attribute":                      {"work", "id-1", persistent, attribute("work", "w@example.com", "email", "a@example.com"), "w@example.com"},
		"mapped attribute that is missing":      {"work", "id-1", persistent, attribute("email", "a@example.com", "mail", "b@example.com"), ""},
		"mapped attribute is missing, NameID":   {"work", "n@example.com", samltest.Email, attribute("email", "a@example.com"), "n@example.com"},
		"NameID with another format":            {"", "n@example.com", persistent, attribute(), ""},
		"NameID with an unspecified format":     {"", "n@example.com", unspecified, attribute(), ""},
		"NameID with a format that looks alike": {"", "n@example.com", "urn:oasis:names:tc:SAML:2.0:nameid-format:emailAddress", attribute(), ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var out logs
			mapping := object{}
			if c.mapped != "" {
				mapping["email"] = c.mapped
			}
			s := withSAML(t, sso.Config{}, object{"mapping": mapping}, logTo(&out))
			f := s.begin(t, nil)
			a := f.answer()
			a.NameID, a.NameIDFormat, a.Attributes = c.nameID, c.format, c.attributes
			_, r := f.post(t, a)
			u, account := s.externalUser(t, "saml")
			if c.want == "" {
				code, _ := failure(t, r.Want(t, 302).Location())
				if log := out.String(); code != "missing_user_info" || u != nil || !strings.Contains(log, "set SAMLMapping.Email") || !strings.Contains(log, "nameIDFormat="+c.format) {
					t.Errorf("ended at %s, log %s", r.Location(), log)
				}
				return
			}
			// The address is the name of a user who has none, and never the NameID.
			if u == nil || u.Email != c.want || u.Name != c.want || account.AccountID != c.nameID {
				t.Errorf("ended at %s, user %+v", r.Location(), u)
			}
		})
	}
	t.Run("no format", func(t *testing.T) {
		t.Parallel()
		s := withSAML(t, sso.Config{}, nil)
		f := s.begin(t, nil)
		a := f.answer()
		a.Attributes = attribute()
		a.Edit = func(xml string) string { return strings.Replace(xml, ` Format="`+samltest.Email+`"`, "", 1) }
		if _, r := f.post(t, a); !strings.Contains(r.Location(), "error=missing_user_info") {
			t.Errorf("ended at %s", r.Location())
		}
	})
}

// TestMapProfile runs with both protocols, which share the rules.
func TestMapProfile(t *testing.T) {
	t.Parallel()
	set := func(email string) func(*sso.Identity) error {
		return func(id *sso.Identity) error { id.Profile.Email = email; return nil }
	}
	const missing, failed = "missing_user_info", "SSO_PROFILE_MAPPING_FAILED"
	for name, c := range map[string]struct {
		sent    string // address of the provider
		mapping func(*sso.Identity) error
		want    string // address, "" if the sign-in is refused
		as      string // name, by default that of the provider
		failure string
		trusted bool // the address counts as verified
		log     string
	}{
		"nothing":            {sent: "Ada@example.com", mapping: func(*sso.Identity) error { return nil }, want: "ada@example.com", trusted: true},
		"placeholder":        {mapping: func(id *sso.Identity) error { return placeholder(t.Context(), id) }, want: "id-1@corp.placeholder.invalid"},
		"no address":         {mapping: func(*sso.Identity) error { return nil }, failure: missing, log: "address"},
		"address is refused": {sent: "ada@example.com", mapping: set(""), failure: missing, log: "address"},
		"another address":    {sent: "ada@example.com", mapping: set("Other@example.com"), want: "other@example.com"},
		"another spelling":   {sent: "Ada@example.com", mapping: set("ada@EXAMPLE.com"), want: "ada@example.com", trusted: true},
		"an unusual address of the provider": {
			sent: "ada@intranet", mapping: func(id *sso.Identity) error { id.Profile.Name = "Mapped"; return nil }, want: "ada@intranet", as: "Mapped", trusted: true,
		},
		"an unusual address of the callback": {sent: "ada@example.com", mapping: set("ada@intranet"), failure: failed, log: "invalid address"},
		"no address at all":                  {mapping: set("id-1"), failure: failed, log: "invalid address"},
		"verification": {sent: "ada@example.com", mapping: func(id *sso.Identity) error {
			id.Profile.Email, id.Profile.EmailVerified = "other@example.com", true
			return nil
		}, want: "other@example.com"},
		"error": {sent: "ada@example.com", mapping: func(*sso.Identity) error {
			return betterauth.StatusError(403, "directory unavailable")
		}, failure: failed, log: "directory unavailable"},
		"everything else is only there to read": {sent: "ada@example.com", mapping: func(id *sso.Identity) error {
			id.Account.AccountID, id.Profile.Subject, id.ProviderID = "another", "another", "another"
			id.Profile.Raw["sub"], id.Profile.Extra["role"] = "another", "admin"
			if id.Claims != nil {
				id.Claims["groups"].([]any)[0] = "admins"
			}
			for _, values := range id.Attributes {
				values[0] = "admins"
			}
			return nil
		}, want: "ada@example.com", trusted: true},
	} {
		for _, protocol := range []sso.Protocol{sso.ProtocolOIDC, sso.ProtocolSAML} {
			t.Run(name+" "+string(protocol), func(t *testing.T) {
				t.Parallel()
				var out logs
				var provisioned betterauthtest.Recorder[sso.Provisioning]
				var resolved betterauthtest.Recorder[sso.Identity]
				s := start(t, sso.Config{
					TrustEmailVerified: true, ProvisionUser: provisioned.Record,
					MapProfile: func(_ context.Context, id *sso.Identity) error {
						if id.Protocol != protocol || id.ProviderID != "corp" || id.Account.AccountID != "id-1" || id.Account.Issuer == "" || id.Profile.Email != c.sent ||
							id.Profile.EmailVerified != (c.sent != "") || id.Reference.ProviderID != "corp" {
							t.Errorf("identity %+v", id)
						}
						return c.mapping(id)
					},
					ResolveUser: func(ctx context.Context, id sso.Identity) (sso.Resolution, error) {
						return sso.Resolution{}, resolved.Record(ctx, id)
					},
				}, logTo(&out))
				var browser *betterauthtest.Client
				var target string
				if protocol == sso.ProtocolOIDC {
					s.register(t, oidc(nil, nil))
					claims := object{"sub": "id-1", "name": "Ada", "groups": []string{"math"}}
					if c.sent != "" {
						claims["email"], claims["email_verified"] = c.sent, true
					}
					s.idp.SetUser(claims)
					browser, target = s.complete(t, object{"providerId": "corp"})
				} else {
					s.register(t, s.samlInput(object{"mapping": object{"emailVerified": "verified"}}, object{"providerId": "corp"}))
					f := s.begin(t, object{"providerId": "corp"})
					a := f.answer()
					a.NameID, a.NameIDFormat, a.Attributes = "id-1", persistent, [][2]string{{"displayName", "Ada"}, {"groups", "math"}}
					if c.sent != "" {
						a.Attributes = append(a.Attributes, [2]string{"email", c.sent}, [2]string{"verified", "true"})
					}
					var r *betterauthtest.Reply
					browser, r = f.post(t, a)
					target = r.Want(t, 302).Location()
				}
				u, account := s.externalUser(t, "corp")
				if c.failure != "" {
					code, description := failure(t, target)
					if protocol == sso.ProtocolOIDC && c.failure == missing {
						code, description = description, code
					}
					if code != c.failure || strings.Contains(target, "directory") || u != nil || signedIn(t, browser) != "" || !strings.Contains(out.String(), c.log) {
						t.Errorf("ended at %s, code %s, description %s, log %s", target, code, description, out.String())
					}
					if c.failure == failed && description != "Unable to map the SSO profile" {
						t.Errorf("description %q", description)
					}
					return
				}
				if c.as == "" {
					c.as = "Ada"
				}
				if u == nil || u.Email != c.want || u.Name != c.as || u.EmailVerified != c.trusted || account.AccountID != "id-1" || signedIn(t, browser) != c.want {
					t.Fatalf("ended at %s, user %+v, account %+v", target, u, account)
				}
				info := provisioned.Last(t).UserInfo
				if email, _ := info["email"].(string); !strings.EqualFold(email, c.want) || info["id"] != "id-1" || info["name"] != c.as || info["emailVerified"] != c.trusted {
					t.Errorf("provisioned with %v", info)
				}
				id := resolved.Last(t)
				if !strings.EqualFold(id.Profile.Email, c.want) || id.Profile.Name != c.as || id.Account.AccountID != "id-1" {
					t.Errorf("resolved %+v", id)
				}
				if protocol == sso.ProtocolOIDC && (id.Claims["sub"] != "id-1" || id.IDTokenClaims["sub"] != "id-1" || id.Claims["groups"].([]any)[0] != "math") ||
					protocol == sso.ProtocolSAML && (id.Attributes["groups"][0] != "math" || id.NameIDFormat != persistent) {
					t.Errorf("resolved %+v", id)
				}
			})
		}
	}
}

// What the callback returns is a name and an image, too. That of an organization
// sees it as well.
func TestMappedProfileOfMembers(t *testing.T) {
	t.Parallel()
	var member betterauthtest.Recorder[sso.Provisioning]
	s := start(t, sso.Config{
		MapProfile: func(ctx context.Context, id *sso.Identity) error {
			id.Profile.Name, id.Profile.Image = "Mapped Name", "https://example.com/mapped.png"
			return placeholder(ctx, id)
		},
		Organizations: sso.OrganizationProvisioning{RoleFunc: func(ctx context.Context, p sso.Provisioning) (string, error) {
			return "member", member.Record(ctx, p)
		}},
	}, withOrganizations)
	owner := s.SignIn(t)
	owner.Post(t, "/sso/register", oidc(nil, object{"organizationId": s.organization(t, owner, "corp")})).Want(t, 200)
	s.idp.SetUser(object{"sub": "id-1"})
	if _, target := s.complete(t, object{"providerId": "corp"}); target != "/welcome" {
		t.Fatalf("ended at %s", target)
	}
	const address = "id-1@corp.placeholder.invalid"
	if u, _ := s.externalUser(t, "corp"); u.Email != address || u.Name != "Mapped Name" || u.Image == nil || *u.Image != "https://example.com/mapped.png" || u.EmailVerified {
		t.Errorf("user %+v", u)
	}
	equalJSON(t, member.Last(t).UserInfo, object{"id": "id-1", "email": address, "emailVerified": false, "name": "Mapped Name", "image": "https://example.com/mapped.png"})
}

// An opaque NameID is no name of a user.
func TestSAMLOpaqueName(t *testing.T) {
	t.Parallel()
	s := withSAML(t, sso.Config{MapProfile: func(_ context.Context, id *sso.Identity) error {
		if id.Profile.Name != "" {
			t.Errorf("name %q", id.Profile.Name)
		}
		id.Profile.Email, id.Profile.Name = "opaque@example.com", "Member"
		return nil
	}}, nil)
	f := s.begin(t, nil)
	a := f.answer()
	a.NameID, a.NameIDFormat, a.Attributes = "a1b2c3d4", persistent, [][2]string{}
	f.post(t, a)
	if u, _ := s.externalUser(t, "saml"); u == nil || u.Name != "Member" {
		t.Errorf("user %+v", u)
	}
}

// A provider may send addresses as names of an unspecified format. Whether that
// is so is for the application to know.
func TestSAMLUnspecifiedNameID(t *testing.T) {
	t.Parallel()
	for format, want := range map[string]string{unspecified: "ada@example.com", persistent: ""} {
		s := withSAML(t, sso.Config{MapProfile: func(_ context.Context, id *sso.Identity) error {
			if id.ProviderID == "saml" && id.Profile.Email == "" && (id.NameIDFormat == "" || strings.HasSuffix(id.NameIDFormat, ":unspecified")) && strings.Contains(id.Account.AccountID, "@") {
				id.Profile.Email = id.Account.AccountID
			}
			return nil
		}}, nil)
		f := s.begin(t, nil)
		a := f.answer()
		a.NameID, a.NameIDFormat, a.Attributes = "Ada@example.com", format, [][2]string{{"x", "y"}}
		_, r := f.post(t, a)
		u, account := s.externalUser(t, "saml")
		if want == "" {
			if !strings.Contains(r.Location(), "error=missing_user_info") || u != nil {
				t.Errorf("ended at %s", r.Location())
			}
		} else if u == nil || u.Email != want || u.EmailVerified || account.AccountID != "Ada@example.com" {
			t.Errorf("ended at %s, user %+v", r.Location(), u)
		}
	}
}
