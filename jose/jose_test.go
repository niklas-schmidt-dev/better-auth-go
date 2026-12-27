package jose

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	gojose "github.com/go-jose/go-jose/v4"

	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	secretA = "secret-a-at-least-32-chars-long!!"
	secretB = "secret-b-at-least-32-chars-long!!"
)

// vectors come from the published npm packages, see testdata/vectors.mjs.
type vectors struct {
	Keyrings     map[string]testKeyring `json:"keyrings"`
	Claims       map[string]any         `json:"claims"`
	Keys         []keyVector            `json:"keys"`
	SecretTokens []secretToken          `json:"secretTokens"`
	Sealed       []sealedToken          `json:"sealed"`
	Expired      []string               `json:"expired"`
	WrongCipher  string                 `json:"wrongCipher"`
	ClaimCases   []struct {
		Payload jsontext.Value `json:"payload"`
		Options struct {
			Issuer         stringList `json:"issuer"`
			Audience       stringList `json:"audience"`
			Algorithms     stringList `json:"algorithms"`
			Subject        string     `json:"subject"`
			Typ            string     `json:"typ"`
			RequiredClaims []string   `json:"requiredClaims"`
			MaxTokenAge    int        `json:"maxTokenAge"`
			ClockTolerance int        `json:"clockTolerance"`
		} `json:"options"`
		Token string `json:"token"`
		outcome
	} `json:"claimCases"`
	KeySets []struct {
		Name  string `json:"name"`
		Alg   string `json:"alg"`
		Kid   string `json:"kid"`
		Set   KeySet `json:"set"`
		Token string `json:"token"`
		outcome
	} `json:"keySets"`
	Thumbprints []struct {
		JWK        JWK    `json:"jwk"`
		Thumbprint string `json:"thumbprint"`
	} `json:"thumbprints"`
}

type testKeyring struct {
	Secret   string   `json:"secret"`
	Versions [][2]any `json:"versions"`
	Legacy   string   `json:"legacy"`
}

type keyVector struct {
	Alg        Algorithm `json:"alg"`
	Public     JWK       `json:"public"`
	Private    JWK       `json:"private"`
	PKCS8      string    `json:"pkcs8"`
	SPKI       string    `json:"spki"`
	Thumbprint string    `json:"thumbprint"`
	Token      string    `json:"token"`
}

type secretToken struct {
	Secret string `json:"secret"`
	Token  string `json:"token"`
}

type sealedToken struct {
	Keyring string `json:"keyring"`
	Salt    string `json:"salt"`
	NoKeyID bool   `json:"noKeyId"`
	Token   string `json:"token"`
}

type outcome struct {
	OK      bool   `json:"ok"`
	Kind    string `json:"kind"`
	Message string `json:"message"`
}

var kinds = map[string]error{
	"malformed": ErrMalformed, "algorithm": ErrAlgorithm, "signature": ErrSignature, "expired": ErrExpired,
	"claim": ErrInvalidClaim, "no-key": ErrNoKey, "ambiguous": ErrAmbiguousKey, "key-set": ErrKeySet,
}

func (o outcome) check(t *testing.T, err error) {
	t.Helper()
	switch {
	case o.OK && err != nil:
		t.Errorf("got error %v, want success", err)
	case !o.OK && (!errors.Is(err, kinds[o.Kind]) || err.Error() != o.Message):
		t.Errorf("got error %v, want %s: %s", err, o.Kind, o.Message)
	}
}

// stringList is a string or an array of strings, nil if absent.
type stringList []string

func (l *stringList) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	return (*Audience)(l).UnmarshalJSONFrom(dec)
}

func readVectors(t testing.TB) vectors {
	t.Helper()
	data, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (k testKeyring) build() *secret.Keyring {
	if k.Secret != "" {
		return must(secret.New(k.Secret))
	}
	var versions []secret.Version
	for _, v := range k.Versions {
		versions = append(versions, secret.Version{Number: int(v[0].(float64)), Value: v[1].(string)})
	}
	return must(secret.NewVersioned(versions, k.Legacy))
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func hmacKey(t testing.TB, s string) *Key {
	t.Helper()
	return must(NewHMACKey(HS256, []byte(s)))
}

// sameClaims compares claims without the ones set at signing.
func sameClaims(t *testing.T, got, want map[string]any) {
	t.Helper()
	got = maps.Clone(got)
	for _, name := range []string{"iat", "exp", "jti"} {
		delete(got, name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("claims = %v, want %v", got, want)
	}
}

func TestVectors(t *testing.T) {
	t.Parallel()
	v := readVectors(t)
	for _, k := range v.Keys {
		t.Run(string(k.Alg), func(t *testing.T) {
			t.Parallel()
			public := must(k.Public.Key(k.Alg))
			private := must(k.Private.Key(k.Alg))
			for name, key := range map[string]*Key{
				"jwk": public, "private jwk": private,
				"spki": must(ParsePEM(k.Alg, []byte(k.SPKI))), "pkcs8": must(ParsePEM(k.Alg, []byte(k.PKCS8))),
			} {
				token, err := Verify[map[string]any](t.Context(), k.Token, key, Expect{Algorithms: []Algorithm{k.Alg}})
				if err != nil {
					t.Errorf("%s: %v", name, err)
					continue
				}
				sameClaims(t, token.Claims, v.Claims)
				if want := (Header{Algorithm: k.Alg, KeyID: "key-1", Type: "JWT"}); !reflect.DeepEqual(token.Header, want) {
					t.Errorf("header = %+v", token.Header)
				}
			}
			if got, err := k.Public.Thumbprint(); err != nil || got != k.Thumbprint {
				t.Errorf("Thumbprint = %s, %v; want %s", got, err, k.Thumbprint)
			}
			exported := must(private.PrivateJWK())
			exported.Algorithm = ""
			if !reflect.DeepEqual(exported, k.Private) {
				t.Errorf("PrivateJWK differs from the imported key for %v", exported)
			}
			exported = must(private.PublicJWK())
			exported.Algorithm = ""
			if !reflect.DeepEqual(exported, k.Public) {
				t.Errorf("PublicJWK = %+v, want %+v", exported, k.Public)
			}
			if public.CanSign() || !private.CanSign() {
				t.Error("CanSign is wrong")
			}
			if _, err := Sign(public, Header{}, Claims{}); !errors.Is(err, ErrInvalidKey) {
				t.Errorf("Sign with a public key = %v", err)
			}
		})
	}
	for _, s := range v.SecretTokens {
		keys := must(secret.New(s.Secret))
		for name, key := range map[string]*Key{"hmac": hmacKey(t, s.Secret), "keyring": SecretKey(keys)} {
			token, err := Verify[map[string]any](t.Context(), s.Token, key, Expect{Algorithms: []Algorithm{HS256}})
			if err != nil {
				t.Errorf("%s key of %q: %v", name, s.Secret, err)
				continue
			}
			sameClaims(t, token.Claims, v.Claims)
		}
	}
	for _, thumbprint := range v.Thumbprints {
		if got, err := thumbprint.JWK.Thumbprint(); err != nil || got != thumbprint.Thumbprint {
			t.Errorf("Thumbprint of %v = %s, %v; want %s", thumbprint.JWK, got, err, thumbprint.Thumbprint)
		}
	}
}

func TestExpect(t *testing.T) {
	t.Parallel()
	for _, c := range readVectors(t).ClaimCases {
		options := must(json.Marshal(c.Options, json.Deterministic(true)))
		t.Run(string(options)+c.Payload.String(), func(t *testing.T) {
			var algorithms []Algorithm
			if c.Options.Algorithms != nil {
				algorithms = []Algorithm{}
			}
			for _, a := range c.Options.Algorithms {
				algorithms = append(algorithms, Algorithm(a))
			}
			_, err := Verify[map[string]any](t.Context(), c.Token, hmacKey(t, secretA), Expect{
				Algorithms: algorithms,
				Issuers:    c.Options.Issuer,
				Audiences:  c.Options.Audience,
				Subject:    c.Options.Subject,
				Type:       c.Options.Typ,
				Required:   c.Options.RequiredClaims,
				MaxAge:     time.Duration(c.Options.MaxTokenAge) * time.Second,
				Leeway:     time.Duration(c.Options.ClockTolerance) * time.Second,
			})
			c.check(t, err)
			if claim, ok := errors.AsType[*ClaimError](err); ok && !strings.Contains(claim.Error(), claim.Claim) {
				t.Errorf("Claim = %q does not belong to %q", claim.Claim, claim)
			}
		})
	}
}

func TestExpectTimes(t *testing.T) {
	t.Parallel()
	key := hmacKey(t, secretA)
	tests := []struct {
		name    string
		claims  Claims
		want    Expect
		advance time.Duration
		wantErr error
	}{
		{"valid until the last second", Claims{}, Expect{}, 59 * time.Second, nil},
		{"expired at exp", Claims{}, Expect{}, 60 * time.Second, ErrExpired},
		{"leeway", Claims{}, Expect{Leeway: 15 * time.Second}, 74 * time.Second, nil},
		{"past the leeway", Claims{}, Expect{Leeway: 15 * time.Second}, 75 * time.Second, ErrExpired},
		{"allow expired", Claims{}, Expect{AllowExpired: true}, time.Hour, nil},
		{"max age", Claims{}, Expect{MaxAge: 30 * time.Second}, 30 * time.Second, nil},
		{"past max age", Claims{}, Expect{MaxAge: 30 * time.Second}, 31 * time.Second, ErrExpired},
		{"max age with leeway", Claims{}, Expect{MaxAge: 30 * time.Second, Leeway: 5 * time.Second}, 35 * time.Second, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				token := must(SignFor(key, tt.claims, time.Minute))
				time.Sleep(tt.advance)
				if _, err := Verify[Claims](t.Context(), token, key, tt.want); !errors.Is(err, tt.wantErr) {
					t.Errorf("Verify = %v, want %v", err, tt.wantErr)
				}
			})
		})
	}
	t.Run("not before", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			token := must(Sign(key, Header{}, Claims{NotBefore: At(time.Now().Add(10 * time.Second))}))
			if _, err := Verify[Claims](t.Context(), token, key, Expect{Leeway: 9 * time.Second}); !errors.Is(err, ErrInvalidClaim) {
				t.Errorf("Verify = %v", err)
			}
			if _, err := Verify[Claims](t.Context(), token, key, Expect{Leeway: 10 * time.Second}); err != nil {
				t.Errorf("Verify with leeway = %v", err)
			}
		})
	})
}

// TestClaimErrors has claims sets with defects. If there are several, the order of the
// checks decides.
func TestClaimErrors(t *testing.T) {
	t.Parallel()
	const invalid = "JWT Claims Set must be a top-level JSON object"
	all := Expect{Issuers: []string{"i"}, Subject: "s", Audiences: []string{"a"}, MaxAge: time.Minute}
	for _, tt := range []struct {
		payload string
		want    Expect
		err     string // "" for none
	}{
		{` {"\u0069ss":"i","sub":"s","aud":["x","\u0061"],"iat":NOW,"exp":1e300,"nbf":-0.5,"x":{"iat":"y"}} `, all, ""},
		{`{"iat":0,"nbf":1E0,"exp":9007199254740993,"iss":1,"sub":null,"aud":{}}`, Expect{}, ""},

		{``, Expect{}, invalid},
		{`null`, Expect{}, invalid},
		{`[]`, Expect{}, invalid},
		{`"{}"`, Expect{}, invalid},
		{`{}{}`, Expect{}, invalid},
		{`{"exp":01}`, Expect{}, invalid},
		{"{\"x\":\"\xff\"}", Expect{}, invalid},
		{`{"exp":1,"exp":1}`, Expect{}, invalid},
		{`{"exp":1,"\u0065xp":1}`, Expect{}, invalid},
		{`{"x":1,"x":1}`, Expect{}, invalid},
		{`{"x":{"a":1,"a":1}}`, Expect{}, invalid},
		{`{"aud":[{"a":1,"a":1}]}`, Expect{}, invalid},

		{`{"iat":"NOW"}`, Expect{}, `"iat" claim must be a number`},
		{`{"iat":null}`, Expect{}, `"iat" claim must be a number`},
		{`{"nbf":[1]}`, Expect{}, `"nbf" claim must be a number`},
		{`{"exp":true}`, Expect{AllowExpired: true}, `"exp" claim must be a number`},
		{`{"exp":1e999}`, Expect{}, `"exp" claim must be a number`},
		{`{"nbf":-1e999}`, Expect{}, `"nbf" claim must be a number`},
		{`{"exp":1e-999}`, Expect{}, `"exp" claim timestamp check failed`},
		{`{"nbf":1e300}`, Expect{}, `"nbf" claim timestamp check failed`},
		{`{"exp":1,"nbf":1e300,"iat":{}}`, Expect{}, `"iat" claim must be a number`},
		{`{"exp":1,"nbf":1e300}`, Expect{}, `"nbf" claim timestamp check failed`},

		{`{"x":1}`, all, `missing required "iss" claim`},
		{`{"iss":1}`, all, `missing required "sub" claim`},
		{`{"iss":1,"sub":1}`, all, `missing required "aud" claim`},
		{`{"iss":1,"sub":1,"aud":1}`, all, `missing required "iat" claim`},
		{`{"iss":1,"sub":1,"aud":1,"iat":""}`, all, `unexpected "iss" claim value`},
		{`{"iss":"i","sub":["s"],"aud":1,"iat":""}`, all, `unexpected "sub" claim value`},
		{`{"iss":"i","sub":"s","aud":["a",1],"iat":""}`, all, `unexpected "aud" claim value`},
		{`{"iss":"i","sub":"s","aud":"a","iat":""}`, all, `"iat" claim must be a number`},
		{`{"iss":"i","sub":"s","aud":"a","iat":1}`, all, `"iat" claim timestamp check failed (too far in the past)`},
		{`{"iss":"i","sub":"s","aud":"a","iat":1e300}`, all, `"iat" claim timestamp check failed (it should be in the past)`},

		{`{"x":null,"exp":1}`, Expect{Required: []string{"exp", "x"}, AllowExpired: true}, ""},
		{`{"x":null,"exp":1}`, Expect{Required: []string{"y", "exp", "z", "x"}}, `missing required "z" claim`},
		{`{"X":1}`, Expect{Required: []string{"x"}, Subject: "s"}, `missing required "sub" claim`},
		{`{"X":1}`, Expect{Required: []string{"x"}}, `missing required "x" claim`},
	} {
		payload := strings.ReplaceAll(tt.payload, "NOW", strconv.FormatInt(time.Now().Unix(), 10))
		got := ""
		if err := tt.want.check(Header{}, []byte(payload)); err != nil {
			got = err.Error()
		}
		if got != tt.err {
			t.Errorf("%s: %q, want %q", tt.payload, got, tt.err)
		}
	}
}

func TestEmptyAudienceNeverMatches(t *testing.T) {
	t.Parallel()
	key := hmacKey(t, secretA)
	for _, payload := range []string{`{"aud":"","iss":""}`, `{"aud":["",""],"iss":""}`, `{"aud":null}`, `{}`} {
		token := must(Sign(key, Header{}, jsontext.Value(payload)))
		if _, err := Verify[map[string]any](t.Context(), token, key, Expect{Audiences: []string{""}}); !errors.Is(err, ErrInvalidClaim) {
			t.Errorf("%s: audience check = %v", payload, err)
		}
		if _, err := Verify[map[string]any](t.Context(), token, key, Expect{Issuers: []string{""}}); !errors.Is(err, ErrInvalidClaim) {
			t.Errorf("%s: issuer check = %v", payload, err)
		}
	}
}

func TestSign(t *testing.T) {
	t.Parallel()
	type accessClaims struct {
		Claims
		Scope string `json:"scope"`
	}
	for alg := range algorithms {
		t.Run(string(alg), func(t *testing.T) {
			t.Parallel()
			var key *Key
			if alg.Symmetric() {
				key = must(NewHMACKey(alg, []byte(strings.Repeat("k", 64))))
			} else {
				key = must(GenerateKey(alg))
			}
			key = key.WithID("id-1")
			now := time.Now()
			want := accessClaims{Claims{
				Issuer: "iss", Subject: "sub", Audience: Audience{"a", "b"}, ID: "jti",
				ExpiresAt: At(now.Add(time.Hour)), NotBefore: At(now), IssuedAt: At(now),
			}, "read write"}
			token := must(Sign(key, Header{Type: "at+jwt"}, want))
			got, err := Verify[accessClaims](t.Context(), token, key, Expect{Type: "at+jwt", Audiences: []string{"b"}})
			if err != nil {
				t.Fatal(err)
			}
			if got.Claims.Scope != want.Scope || !got.Claims.ExpiresAt.Equal(want.ExpiresAt.Time) || !slices.Equal(got.Claims.Audience, want.Audience) {
				t.Errorf("claims = %+v, want %+v", got.Claims, want)
			}
			if got.Header.KeyID != "id-1" || got.Header.Algorithm != alg {
				t.Errorf("header = %+v", got.Header)
			}

			// An independent implementation agrees.
			if alg == Ed25519 {
				return // go-jose only knows the older name
			}
			signed, err := gojose.ParseSignedCompact(token, []gojose.SignatureAlgorithm{gojose.SignatureAlgorithm(alg)})
			if err != nil {
				t.Fatal(err)
			}
			var public any = key.Public()
			if alg.Symmetric() {
				public = []byte(strings.Repeat("k", 64))
			}
			if _, err := signed.Verify(public); err != nil {
				t.Errorf("go-jose rejects the signature: %v", err)
			}

			head, rest, _ := strings.Cut(token, ".")
			payload, signature, _ := strings.Cut(rest, ".")
			raw := must(decodeSegment(signature))
			raw[len(raw)/2] ^= 1
			for name, bad := range map[string]string{
				"flipped signature": head + "." + payload + "." + encodeSegment(raw),
				"no signature":      head + "." + payload + ".",
				"short signature":   head + "." + payload + "." + encodeSegment(raw[:8]),
				"other payload":     head + "." + encodeSegment([]byte(`{"sub":"admin"}`)) + "." + signature,
				"other header":      encodeSegment([]byte(`{"alg":"`+string(alg)+`"}`)) + "." + payload + "." + signature,
			} {
				if _, err := Verify[accessClaims](t.Context(), bad, key, Expect{}); !errors.Is(err, ErrSignature) {
					t.Errorf("%s: Verify = %v, want ErrSignature", name, err)
				}
			}
		})
	}
}

func TestSignFor(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		key := SecretKey(must(secret.New(secretA)))
		token := must(SignFor(key, jsontext.Value(`{"b":1,"iat":5,"a":"<é>","exp":6,"jti":"kept"}`), time.Hour))
		head, rest, _ := strings.Cut(token, ".")
		payload, _, _ := strings.Cut(rest, ".")
		if got := string(must(decodeSegment(head))); got != `{"alg":"HS256"}` {
			t.Errorf("header = %s", got)
		}
		now := time.Now().Unix()
		if got, want := string(must(decodeSegment(payload))), fmt.Sprintf(`{"b":1,"a":"<é>","jti":"kept","iat":%d,"exp":%d}`, now, now+3600); got != want {
			t.Errorf("payload = %s, want %s", got, want)
		}
		if got := must(SignFor(key, struct{}{}, time.Hour)); strings.Contains(got, "..") {
			t.Errorf("empty claims = %s", got)
		}
		for _, claims := range []any{nil, "text", []int{1}, func() {}} {
			if _, err := SignFor(key, claims, time.Hour); err == nil {
				t.Errorf("SignFor(%T) succeeds", claims)
			}
			if _, err := Sign(key, Header{}, claims); err == nil {
				t.Errorf("Sign(%T) succeeds", claims)
			}
		}
	})
}

func TestVerifyMalformed(t *testing.T) {
	t.Parallel()
	key := hmacKey(t, secretA)
	head := func(s string) string { return encodeSegment([]byte(s)) }
	sign := func(header, payload string) string {
		input := head(header) + "." + payload
		return input + "." + encodeSegment(must(key.sign([]byte(input))))
	}
	good := must(Sign(key, Header{}, jsontext.Value(`{"sub":"u"}`)))
	for name, tt := range map[string]struct {
		token string
		want  error
	}{
		"empty":                {"", ErrMalformed},
		"two segments":         {"a.b", ErrMalformed},
		"five segments":        {"a.b.c.d.e", ErrMalformed},
		"header not base64":    {"!!." + good, ErrMalformed},
		"header is an array":   {sign(`["alg"]`, "e30"), ErrMalformed},
		"header is null":       {sign(`null`, "e30"), ErrMalformed},
		"duplicate alg":        {sign(`{"alg":"none","alg":"HS256"}`, "e30"), ErrMalformed},
		"alg missing":          {sign(`{}`, "e30"), ErrMalformed},
		"alg none":             {head(`{"alg":"none"}`) + ".e30.", ErrAlgorithm},
		"alg None":             {head(`{"alg":"None"}`) + ".e30.", ErrAlgorithm},
		"other hmac":           {sign(`{"alg":"HS512"}`, "e30"), ErrAlgorithm},
		"critical extension":   {sign(`{"alg":"HS256","crit":["b64"],"b64":false}`, "e30"), ErrMalformed},
		"payload is an array":  {sign(`{"alg":"HS256"}`, head(`[]`)), ErrMalformed},
		"payload is null":      {sign(`{"alg":"HS256"}`, head(`null`)), ErrMalformed},
		"payload not JSON":     {sign(`{"alg":"HS256"}`, head(`{`)), ErrMalformed},
		"payload not base64":   {sign(`{"alg":"HS256"}`, "=="), ErrMalformed},
		"duplicate claim":      {sign(`{"alg":"HS256"}`, head(`{"sub":"a","sub":"b"}`)), ErrMalformed},
		"padded signature":     {good + "=", ErrMalformed},
		"newline in signature": {good[:len(good)-4] + "\n" + good[len(good)-4:], ErrMalformed},
		"space around":         {" " + good, ErrMalformed},
	} {
		if _, err := Verify[map[string]any](t.Context(), tt.token, key, Expect{}); !errors.Is(err, tt.want) {
			t.Errorf("%s: Verify = %v, want %v", name, err, tt.want)
		}
	}
	if _, err := Verify[struct {
		Sub int `json:"sub"`
	}](t.Context(), good, key, Expect{}); !errors.Is(err, ErrMalformed) {
		t.Errorf("claims of another type: %v", err)
	}
}

// A public key is no secret, so a verifier that takes it for an HMAC key
// accepts tokens made by anyone.
func TestAlgorithmConfusion(t *testing.T) {
	t.Parallel()
	private := must(GenerateRSAKey(RS256, 2048))
	set := &KeySet{Keys: []JWK{must(private.PublicJWK())}}
	set.Keys[0].Algorithm = ""
	pem := []byte(readVectors(t).Keys[0].SPKI)
	forged := must(Sign(must(NewHMACKey(HS256, pem)), Header{}, Claims{Subject: "admin"}))
	for name, source := range map[string]KeySource{"key": private, "set": set} {
		if _, err := Verify[Claims](t.Context(), forged, source, Expect{}); !errors.Is(err, ErrAlgorithm) {
			t.Errorf("%s: HMAC token = %v", name, err)
		}
	}
	// A key is bound to RS256 even though it could verify PS256 as well.
	other := must(NewKey(PS256, private.signer))
	token := must(Sign(other, Header{}, Claims{Subject: "u"}))
	if _, err := Verify[Claims](t.Context(), token, private, Expect{}); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("PS256 token with an RS256 key = %v", err)
	}
	if _, err := Verify[Claims](t.Context(), token, set, Expect{Algorithms: []Algorithm{RS256}}); !errors.Is(err, ErrAlgorithm) {
		t.Errorf("algorithm outside the allowlist = %v", err)
	}
	if _, err := Verify[Claims](t.Context(), token, set, Expect{}); err != nil {
		t.Errorf("a set entry without alg fits both RSA algorithms, got %v", err)
	}
}

func TestDecodeUnverified(t *testing.T) {
	t.Parallel()
	token := must(Sign(hmacKey(t, "x"), Header{KeyID: "k", Type: "JWT"}, Claims{Subject: "u", ExpiresAt: At(time.Unix(1, 0))}))
	got, err := DecodeUnverified[Claims](token)
	if err != nil || got.Claims.Subject != "u" || got.Header.KeyID != "k" {
		t.Errorf("DecodeUnverified = %+v, %v", got, err)
	}
	for _, bad := range []string{"", "a.b", "e30.!!.", "!!.e30.", "e30.W10."} {
		if _, err := DecodeUnverified[Claims](bad); !errors.Is(err, ErrMalformed) {
			t.Errorf("DecodeUnverified(%q) = %v", bad, err)
		}
	}
}

func TestClaimsJSON(t *testing.T) {
	t.Parallel()
	var got Claims
	if err := json.Unmarshal([]byte(`{"aud":"one","exp":1700000000.5,"iat":null}`), &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Audience, Audience{"one"}) || got.ExpiresAt.UnixMilli() != 1700000000500 || !got.IssuedAt.IsZero() {
		t.Errorf("Claims = %+v", got)
	}
	if out := string(must(json.Marshal(Claims{Audience: Audience{"a"}, ExpiresAt: got.ExpiresAt}))); out != `{"aud":"a","exp":1700000000}` {
		t.Errorf("one audience = %s", out)
	}
	if out := string(must(json.Marshal(Claims{Audience: Audience{"a", "b"}}))); out != `{"aud":["a","b"]}` {
		t.Errorf("two audiences = %s", out)
	}
	for _, bad := range []string{`{"aud":5}`, `{"aud":[5]}`, `{"exp":"1"}`, `{"exp":1e300}`} {
		if err := json.Unmarshal([]byte(bad), new(Claims)); err == nil {
			t.Errorf("%s decodes", bad)
		}
	}
}

func TestNewKeyRejects(t *testing.T) {
	t.Parallel()
	small := rsa.PrivateKey{PublicKey: rsa.PublicKey{N: must(rand.Prime(rand.Reader, 1024)), E: 65537}}
	p256 := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	ed := must(GenerateKey(EdDSA))
	for name, tt := range map[string]struct {
		alg  Algorithm
		key  any
		want error
	}{
		"small RSA key":     {RS256, &small.PublicKey, ErrInvalidKey},
		"wrong curve":       {ES384, p256, ErrInvalidKey},
		"EC key for RSA":    {RS256, p256, ErrInvalidKey},
		"Ed25519 for ECDSA": {ES256, ed.Public(), ErrInvalidKey},
		"bytes for HMAC":    {HS256, []byte("secret"), ErrInvalidKey},
		"PEM text":          {RS256, "-----BEGIN", ErrInvalidKey},
		"nil":               {RS256, nil, ErrInvalidKey},
		"unknown algorithm": {"none", ed.Public(), ErrAlgorithm},
		"encryption-only":   {"dir", ed.Public(), ErrAlgorithm},
		//lint:ignore SA1019 only raw coordinates can make an invalid key
		"point off the curve": {ES256, &ecdsa.PublicKey{Curve: elliptic.P256(), X: p256.X, Y: p256.X}, ErrInvalidKey},
	} {
		if _, err := NewKey(tt.alg, tt.key); !errors.Is(err, tt.want) {
			t.Errorf("%s: NewKey = %v, want %v", name, err, tt.want)
		}
	}
	for name, err := range map[string]error{
		"empty HMAC key":      second(NewHMACKey(HS256, nil)),
		"RSA key of 1024":     second(GenerateRSAKey(RS256, 1024)),
		"no PEM":              second(ParsePEM(RS256, []byte("text"))),
		"PEM of another type": second(ParsePEM(RS256, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"))),
	} {
		if !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"generate HMAC":       second(GenerateKey(HS256)),
		"RSA size for ECDSA":  second(GenerateRSAKey(ES256, 2048)),
		"RSA algorithm, HMAC": second(NewHMACKey(RS256, []byte("x"))),
	} {
		if !errors.Is(err, ErrAlgorithm) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// kmsSigner stands for a key that cannot be exported.
type kmsSigner struct{ key crypto.Signer }

func (s kmsSigner) Public() crypto.PublicKey { return s.key.Public() }
func (s kmsSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(r, digest, opts)
}

func TestExternalSigner(t *testing.T) {
	t.Parallel()
	for _, alg := range []Algorithm{EdDSA, ES256, ES512, RS256, PS256} {
		key := must(NewKey(alg, kmsSigner{must(GenerateKey(alg)).signer}))
		token := must(Sign(key, Header{}, Claims{Subject: "u"}))
		if _, err := Verify[Claims](t.Context(), token, key, Expect{}); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
		if _, err := key.PublicJWK(); err != nil {
			t.Errorf("%s: PublicJWK = %v", alg, err)
		}
		if _, err := key.PrivateJWK(); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s: PrivateJWK = %v", alg, err)
		}
	}
}

func TestSealer(t *testing.T) {
	t.Parallel()
	v := readVectors(t)
	for _, s := range v.Sealed {
		token, err := NewSealer(v.Keyrings[s.Keyring].build(), s.Salt).Open[map[string]any](s.Token)
		if err != nil {
			t.Errorf("%s, %s: %v", s.Keyring, s.Salt, err)
			continue
		}
		sameClaims(t, token.Claims, v.Claims)
		if (token.Header.KeyID == "") != s.NoKeyID {
			t.Errorf("kid = %q", token.Header.KeyID)
		}
		if _, err := NewSealer(v.Keyrings[s.Keyring].build(), "other").Open[map[string]any](s.Token); !errors.Is(err, ErrDecrypt) {
			t.Errorf("another salt: %v", err)
		}
	}

	noKeyID := v.Sealed[slices.IndexFunc(v.Sealed, func(s sealedToken) bool { return s.NoKeyID })].Token
	const salt = "better-auth-session"
	single := must(secret.New(secretA))
	oldKeys := must(secret.NewVersioned([]secret.Version{{Number: 1, Value: secretA}}, ""))
	rotated := must(secret.NewVersioned([]secret.Version{{Number: 2, Value: secretB}, {Number: 1, Value: secretA}}, ""))
	legacy := must(secret.NewVersioned([]secret.Version{{Number: 2, Value: secretB}}, secretA))
	other := must(secret.NewVersioned([]secret.Version{{Number: 2, Value: secretB}}, ""))
	seal := func(keys *secret.Keyring) string {
		return must(NewSealer(keys, salt).Seal(map[string]string{"foo": "bar"}, time.Hour))
	}
	for _, tt := range []struct {
		name  string
		token string
		open  *secret.Keyring
		want  error
	}{
		{"single secret", seal(single), single, nil},
		{"versioned", seal(oldKeys), oldKeys, nil},
		{"rotated keeps the old key", seal(oldKeys), rotated, nil},
		{"legacy secret", seal(single), legacy, nil},
		{"no matching kid", seal(oldKeys), other, ErrDecrypt},
		{"without kid tries all secrets", noKeyID, rotated, nil},
		{"without kid tries the legacy secret", noKeyID, legacy, nil},
		{"without kid and no fitting secret", noKeyID, other, ErrDecrypt},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := NewSealer(tt.open, salt).Open[map[string]any](tt.token); !errors.Is(err, tt.want) {
				t.Errorf("Open = %v, want %v", err, tt.want)
			}
		})
	}

	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		sealer := NewSealer(single, salt)
		for _, token := range v.Expired {
			if _, err := sealer.Open[map[string]any](token); !errors.Is(err, ErrExpired) {
				t.Errorf("Open = %v, want ErrExpired", err)
			}
		}
		synctest.Test(t, func(t *testing.T) {
			token := must(sealer.Seal(Claims{Subject: "u"}, time.Minute))
			time.Sleep(74 * time.Second)
			if _, err := sealer.Open[Claims](token); err != nil {
				t.Errorf("Open within the tolerance = %v", err)
			}
			time.Sleep(time.Second)
			if _, err := sealer.Open[Claims](token); !errors.Is(err, ErrExpired) {
				t.Errorf("Open after the tolerance = %v", err)
			}
		})
	})
	t.Run("claims", func(t *testing.T) {
		t.Parallel()
		sealer := NewSealer(single, salt)
		first := must(sealer.Open[Claims](must(sealer.Seal(Claims{Subject: "u", ID: "mine"}, time.Hour))))
		second := must(sealer.Open[Claims](must(sealer.Seal(Claims{}, time.Hour))))
		if first.Claims.Subject != "u" || len(first.Claims.ID) != 36 || first.Claims.ID == second.Claims.ID {
			t.Errorf("claims = %+v and %+v", first.Claims, second.Claims)
		}
		if got := first.Claims.ExpiresAt.Sub(first.Claims.IssuedAt.Time); got != time.Hour {
			t.Errorf("lifetime = %v", got)
		}
		if _, err := sealer.Seal("text", time.Hour); err == nil {
			t.Error("a string is no claims set")
		}
	})
	t.Run("damaged", func(t *testing.T) {
		t.Parallel()
		sealer := NewSealer(single, salt)
		token := seal(single)
		parts := strings.Split(token, ".")
		with := func(i int, s string) string {
			p := slices.Clone(parts)
			p[i] = s
			return strings.Join(p, ".")
		}
		flip := func(i int) string {
			raw := must(decodeSegment(parts[i]))
			raw[0] ^= 1
			return with(i, encodeSegment(raw))
		}
		header := func(s string) string { return with(0, encodeSegment([]byte(s))) }
		for name, tt := range map[string]struct {
			token string
			want  error
		}{
			"empty":           {"", ErrMalformed},
			"four segments":   {strings.Join(parts[:4], "."), ErrMalformed},
			"six segments":    {token + ".", ErrMalformed},
			"encrypted key":   {with(1, "AA"), ErrMalformed},
			"iv":              {flip(2), ErrDecrypt},
			"short iv":        {with(2, "AAAA"), ErrMalformed},
			"ciphertext":      {flip(3), ErrDecrypt},
			"no ciphertext":   {with(3, ""), ErrDecrypt},
			"tag":             {flip(4), ErrDecrypt},
			"short tag":       {with(4, parts[4][:8]), ErrMalformed},
			"no tag":          {with(4, ""), ErrMalformed},
			"other alg":       {header(`{"alg":"A256KW","enc":"A256CBC-HS512"}`), ErrAlgorithm},
			"other enc":       {v.WrongCipher, ErrAlgorithm},
			"changed header":  {header(`{"alg":"dir","enc":"A256CBC-HS512"}`), ErrDecrypt},
			"critical header": {header(`{"alg":"dir","enc":"A256CBC-HS512","crit":["x"]}`), ErrMalformed},
			"not a header":    {with(0, "AAAA"), ErrMalformed},
		} {
			if _, err := sealer.Open[map[string]any](tt.token); !errors.Is(err, tt.want) {
				t.Errorf("%s: Open = %v, want %v", name, err, tt.want)
			}
		}
	})
}

func TestKeysAreNotPrinted(t *testing.T) {
	t.Parallel()
	key := must(GenerateKey(EdDSA)).WithID("id")
	private := must(key.PrivateJWK())
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, value := range []any{key, private, KeySet{[]JWK{private}}} {
			if out := fmt.Sprintf(format, value); strings.Contains(out, private.D) || len(out) > 100 {
				t.Errorf("%s of %T = %s", format, value, out)
			}
		}
	}
}

func FuzzVerify(f *testing.F) {
	key := hmacKey(f, secretA)
	sealer := NewSealer(must(secret.New(secretA)), "salt")
	f.Add(must(Sign(key, Header{}, Claims{Subject: "u"})))
	f.Add(must(sealer.Seal(Claims{Subject: "u"}, time.Hour)))
	f.Add("e30.e30.")
	f.Add("....")
	f.Fuzz(func(t *testing.T, token string) {
		if got, err := Verify[Claims](context.Background(), token, key, Expect{}); err == nil && got.Header.Algorithm != HS256 {
			t.Errorf("accepted %q", token)
		}
		DecodeUnverified[map[string]any](token)
		if got, err := sealer.Open[Claims](token); err == nil && got.Header.Algorithm != directKey {
			t.Errorf("opened %q", token)
		}
	})
}

func benchmarkClaims() map[string]any {
	return map[string]any{
		"session": map[string]any{"id": "s1", "token": strings.Repeat("t", 32), "userId": "u1", "expiresAt": time.Now(), "createdAt": time.Now(), "updatedAt": time.Now(), "userAgent": strings.Repeat("a", 120)},
		"user":    map[string]any{"id": "u1", "name": "Test User", "email": "test@example.com", "emailVerified": true, "createdAt": time.Now(), "updatedAt": time.Now()},
		"version": "1",
	}
}

func BenchmarkSealerOpen(b *testing.B) {
	sealer := NewSealer(must(secret.New(secretA)), "better-auth-session")
	token := must(sealer.Seal(benchmarkClaims(), time.Hour))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := sealer.Open[jsontext.Value](token); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSealerSeal(b *testing.B) {
	sealer := NewSealer(must(secret.New(secretA)), "better-auth-session")
	claims := benchmarkClaims()
	b.ReportAllocs()
	for b.Loop() {
		must(sealer.Seal(claims, time.Hour))
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, alg := range []Algorithm{HS256, EdDSA, ES256, RS256} {
		b.Run(string(alg), func(b *testing.B) {
			key := hmacKey(b, secretA)
			if alg != HS256 {
				key = must(GenerateKey(alg))
			}
			token := must(SignFor(key, benchmarkClaims(), time.Hour))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := Verify[jsontext.Value](b.Context(), token, key, Expect{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// TestWriteVectors writes values for testdata/vectors.mjs to check:
//
//	WRITE_VECTORS=/tmp/go.json go test ./jose -run TestWriteVectors
//	node jose/testdata/vectors.mjs check /tmp/go.json
func TestWriteVectors(t *testing.T) {
	path := os.Getenv("WRITE_VECTORS")
	if path == "" {
		t.Skip("WRITE_VECTORS is not set")
	}
	v := readVectors(t)
	var out struct {
		Keys         []keyVector   `json:"keys"`
		SecretTokens []secretToken `json:"secretTokens"`
		Sealed       []sealedToken `json:"sealed"`
	}
	for _, k := range v.Keys {
		key := must(GenerateKey(k.Alg)).WithID("go-key")
		out.Keys = append(out.Keys, keyVector{
			Alg:     k.Alg,
			Public:  must(key.PublicJWK()),
			Private: must(key.PrivateJWK()),
			Token:   must(Sign(key, Header{Type: "JWT"}, v.Claims)),
		})
	}
	for _, s := range v.SecretTokens {
		key := SecretKey(must(secret.New(s.Secret)))
		out.SecretTokens = append(out.SecretTokens, secretToken{s.Secret, must(SignFor(key, v.Claims, time.Hour))})
	}
	for _, s := range v.Sealed {
		s.Token = must(NewSealer(v.Keyrings[s.Keyring].build(), s.Salt).Seal(v.Claims, time.Hour))
		out.Sealed = append(out.Sealed, s)
	}
	if err := os.WriteFile(path, must(json.Marshal(out)), 0o600); err != nil {
		t.Fatal(err)
	}
}
