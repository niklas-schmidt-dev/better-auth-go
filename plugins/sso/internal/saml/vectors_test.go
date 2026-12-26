package saml

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"log/slog"
	"os"
	"slices"
	"testing"
	"time"
)

// vectors are messages of other SAML software with the verdict of samlify, see
// testdata/vectors.mjs.
type vectors struct {
	Now                      time.Time
	Issuer, Entity, ACS, SLO string
	Keys                     map[string]struct{ Key, Cert string }
	EncryptedKeys            map[string]string
	TraditionalKey           string
	Metadata                 string
	Responses                []responseVector
	Logouts                  []logoutVector
}

type responseVector struct {
	Name         string
	Encrypted    bool
	XML          string
	Accepted     bool
	Error        string
	NameID       string
	SessionIndex string
	Attributes   map[string]any
}

type logoutVector struct {
	Name, Kind, Binding string
	Signed              bool
	Query, Message      string
	Accepted            bool
	Error               string
}

func load(t *testing.T) *vectors {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	v := new(vectors)
	if err := json.Unmarshal(data, v, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v *vectors) idp(t *testing.T) *IdentityProvider {
	t.Helper()
	idp, err := ParseIdentityProvider(v.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	return idp
}

func (v *vectors) sp(t *testing.T, change ...func(*ServiceProviderConfig)) *ServiceProvider {
	t.Helper()
	c := ServiceProviderConfig{
		EntityID: v.Entity, ConsumerURL: v.ACS, LogoutURL: v.SLO, DecryptionKey: v.Keys["sp"].Key,
		Policy: Policy{Deprecated: Allow}, Log: slog.New(slog.DiscardHandler),
	}
	for _, f := range change {
		f(&c)
	}
	sp, err := NewServiceProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func (v *vectors) response(t *testing.T, name string) responseVector {
	t.Helper()
	i := slices.IndexFunc(v.Responses, func(r responseVector) bool { return r.Name == name })
	if i < 0 {
		t.Fatalf("no vector %q", name)
	}
	return v.Responses[i]
}

func encode(xml string) string { return base64.StdEncoding.EncodeToString([]byte(xml)) }

// TestResponseVectors compares the verdict and what is read with samlify.
func TestResponseVectors(t *testing.T) {
	t.Parallel()
	v := load(t)
	for _, r := range v.Responses {
		t.Run(r.Name, func(t *testing.T) {
			t.Parallel()
			idp := v.idp(t)
			idp.EncryptedAssertions = r.Encrypted
			res, err := v.sp(t).ParseResponse(idp, encode(r.XML), v.Now)
			if (err == nil) != r.Accepted {
				t.Fatalf("error %v, samlify: %v %s", err, r.Accepted, r.Error)
			}
			if err != nil {
				if !errors.Is(err, ErrInvalid) {
					t.Errorf("error %v is not ErrInvalid", err)
				}
				return
			}
			if res.NameID != r.NameID || res.SessionIndex != r.SessionIndex || res.AssertionID != "_assertion" || res.InResponseTo != "_request" || res.Issuer != v.Issuer {
				t.Errorf("read %+v, want name %q and session %q", res, r.NameID, r.SessionIndex)
			}
			got := map[string]any{}
			for _, a := range res.Attributes {
				if a.Single {
					got[a.Name] = a.Values[0]
					continue
				}
				list := []any{}
				for _, value := range a.Values {
					list = append(list, value)
				}
				got[a.Name] = list
			}
			a, _ := json.Marshal(got, json.Deterministic(true))
			b, _ := json.Marshal(r.Attributes, json.Deterministic(true))
			if string(a) != string(b) {
				t.Errorf("attributes %s, want %s", a, b)
			}
			if want := v.Now.Add(5 * time.Minute); !res.ExpiresAt().Equal(want) {
				t.Errorf("expires at %v, want %v", res.ExpiresAt(), want)
			}
		})
	}
}

// TestLogoutVectors does the same for logout messages.
func TestLogoutVectors(t *testing.T) {
	t.Parallel()
	v := load(t)
	for _, l := range v.Logouts {
		t.Run(l.Name, func(t *testing.T) {
			t.Parallel()
			m := Received{Binding: BindingPost, Message: l.Message, Query: l.Query}
			if l.Binding == "redirect" {
				m.Binding = BindingRedirect
			}
			var err error
			var req *LogoutRequest
			var answered string
			if l.Kind == "LogoutRequest" {
				req, err = v.sp(t).ParseLogoutRequest(v.idp(t), m, l.Signed, v.Now)
			} else {
				answered, err = v.sp(t).ParseLogoutResponse(v.idp(t), m, l.Signed)
			}
			if (err == nil) != l.Accepted {
				t.Fatalf("error %v, samlify: %v %s", err, l.Accepted, l.Error)
			}
			switch {
			case err != nil:
				if !errors.Is(err, ErrInvalid) {
					t.Errorf("error %v is not ErrInvalid", err)
				}
			case req != nil:
				if req.NameID != "ada@example.com" || !slices.Equal(req.SessionIndexes, []string{"_session"}) || req.ID == "" {
					t.Errorf("read %+v", req)
				}
			case answered != "_request":
				t.Errorf("answers %q", answered)
			}
		})
	}
}
