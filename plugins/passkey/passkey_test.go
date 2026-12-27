package passkey_test

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/passkey"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

type object = map[string]any

const challengeCookie = "better-auth.better-auth-passkey"

func newServer(t *testing.T, c passkey.Config, configure ...func(*betterauth.Config)) (*betterauthtest.Instance, *passkey.Plugin) {
	t.Helper()
	p := passkey.New(c)
	return betterauthtest.New(t, append([]func(*betterauth.Config){func(cfg *betterauth.Config) { cfg.Plugins = append(cfg.Plugins, p) }}, configure...)...), p
}

func registrationOptions(t *testing.T, c *betterauthtest.Client, query string) *passkey.CreationOptions {
	t.Helper()
	o := c.Get(t, "/passkey/generate-register-options"+query).Want(t, 200).Decode[passkey.CreationOptions](t)
	return &o
}

func authenticationOptions(t *testing.T, c *betterauthtest.Client) *passkey.RequestOptions {
	t.Helper()
	o := c.Get(t, "/passkey/generate-authenticate-options").Want(t, 200).Decode[passkey.RequestOptions](t)
	return &o
}

func verifyRegistration(t *testing.T, c *betterauthtest.Client, response any, more ...string) *betterauthtest.Reply {
	t.Helper()
	body := object{"response": response}
	for i := 0; i < len(more); i += 2 {
		body[more[i]] = more[i+1]
	}
	return c.Post(t, "/passkey/verify-registration", body)
}

func verifyAuthentication(t *testing.T, c *betterauthtest.Client, response any) *betterauthtest.Reply {
	t.Helper()
	return c.Post(t, "/passkey/verify-authentication", object{"response": response})
}

// register adds a passkey to the user of the browser.
func register(t *testing.T, c *betterauthtest.Client, d *authenticator, more ...string) passkey.Passkey {
	t.Helper()
	return verifyRegistration(t, c, d.create(registrationOptions(t, c, "").Challenge, situation{}), more...).Want(t, 200).Decode[passkey.Passkey](t)
}

// signIn signs a new browser in.
func signIn(t *testing.T, srv *betterauthtest.Instance, d *authenticator, s situation) (*betterauthtest.Client, *betterauthtest.Reply) {
	t.Helper()
	c := srv.Client()
	return c, verifyAuthentication(t, c, d.get(authenticationOptions(t, c).Challenge, s))
}

func current(t *testing.T, c *betterauthtest.Client) *betterauth.GetSessionResult {
	t.Helper()
	return c.Get(t, "/get-session").Want(t, 200).Decode[*betterauth.GetSessionResult](t)
}

func stored(t *testing.T, srv *betterauthtest.Instance) []passkey.Passkey {
	t.Helper()
	list, err := srv.DB().Find[passkey.Passkey](t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestRegisterAndSignIn(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, passkey.Config{})
	browser := srv.SignIn(t)
	d := newAuthenticator(t, passkey.ES256)
	d.aaguid = []byte{0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21, 0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5, 0x75, 0xd4}

	pk := register(t, browser, d, "name", "  My Work Key  ")
	user := current(t, browser).User
	if pk.ID == "" || *pk.Name != "My Work Key" || pk.UserID != user.ID || pk.CredentialID != d.credentialID() || pk.Counter != 0 ||
		pk.DeviceType != "singleDevice" || pk.BackedUp || *pk.Transports != "internal,hybrid" || pk.CreatedAt == nil || *pk.AAGUID != "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" {
		t.Errorf("passkey %+v", pk)
	}
	if _, err := base64.StdEncoding.DecodeString(pk.PublicKey); err != nil {
		t.Errorf("public key %q: %v", pk.PublicKey, err)
	}
	if list := browser.Get(t, "/passkey/list-user-passkeys").Want(t, 200).Decode[[]passkey.Passkey](t); len(list) != 1 || !reflect.DeepEqual(list[0], pk) {
		t.Errorf("list %+v, want %+v", list, pk)
	}

	c, r := signIn(t, srv, d, situation{})
	if s := r.Want(t, 200).Decode[betterauth.GetSessionResult](t); s.User.ID != user.ID || s.Session.UserID != user.ID {
		t.Errorf("signed in as %+v", s)
	}
	if s := current(t, c); s == nil || s.User.Email != betterauthtest.TestUser().Email {
		t.Errorf("session %+v", s)
	}
	if n := stored(t, srv)[0].Counter; n != 1 {
		t.Errorf("counter %d", n)
	}
	// The page may be in a frame of another site.
	_, r = signIn(t, srv, d, situation{topOrigin: "https://embedder.example.com"})
	r.Want(t, 200)
	// Authenticators that do not count always send 0.
	other := newAuthenticator(t, passkey.ES256)
	register(t, browser, other)
	for range 2 {
		_, r := signIn(t, srv, other, situation{noCounter: true})
		r.Want(t, 200)
	}
}

func TestCreationOptions(t *testing.T) {
	t.Parallel()
	srv, p := newServer(t, passkey.Config{}, func(c *betterauth.Config) { c.AppName = "Example" })
	c := srv.SignIn(t)
	r := c.Get(t, "/passkey/generate-register-options").Want(t, 200)
	o := r.Decode[object](t)
	challenge, _ := base64.RawURLEncoding.DecodeString(o["challenge"].(string))
	userID, _ := base64.RawURLEncoding.DecodeString(o["user"].(object)["id"].(string))
	if len(challenge) != 32 || len(userID) != 32 {
		t.Errorf("challenge of %d bytes, user id of %d bytes", len(challenge), len(userID))
	}
	delete(o, "challenge")
	delete(o["user"].(object), "id")
	offered := []any{object{"alg": -8.0, "type": "public-key"}, object{"alg": -7.0, "type": "public-key"}, object{"alg": -35.0, "type": "public-key"}, object{"alg": -257.0, "type": "public-key"}}
	if postQuantum() {
		offered = slices.Insert(offered, 0, any(object{"alg": -48.0, "type": "public-key"}))
	}
	want := object{
		"rp":               object{"name": "Example", "id": "localhost"},
		"user":             object{"name": "test@test.com", "displayName": "test@test.com"},
		"pubKeyCredParams": offered,
		"timeout":          60000.0, "attestation": "none", "excludeCredentials": []any{}, "hints": []any{},
		"authenticatorSelection": object{"residentKey": "preferred", "userVerification": "preferred", "requireResidentKey": false},
		"extensions":             object{"credProps": true},
	}
	if !reflect.DeepEqual(o, want) {
		t.Errorf("options\n%v, want\n%v", o, want)
	}
	if k, _ := r.Cookie(challengeCookie); k.Value == "" || k.MaxAge != 5*time.Minute || !k.HTTPOnly {
		t.Errorf("cookie %+v", k)
	}

	d := newAuthenticator(t, passkey.ES256)
	register(t, c, d)
	got := registrationOptions(t, c, "?authenticatorAttachment=cross-platform&name=Phone")
	if got.AuthenticatorSelection.Attachment != passkey.CrossPlatform || got.User.Name != "Phone" || got.User.DisplayName != "test@test.com" ||
		!reflect.DeepEqual(got.ExcludeCredentials, []passkey.CredentialDescriptor{{ID: d.credentialID(), Transports: []string{"internal", "hybrid"}, Type: "public-key"}}) {
		t.Errorf("options %+v", got)
	}
	c.Get(t, "/passkey/generate-register-options?authenticatorAttachment=usb").WantError(t, 400, betterauth.ErrValidationError)
	srv.Client().Get(t, "/passkey/generate-register-options").Want(t, 401)
	if o, err := p.API.RegistrationOptions.Call(t.Context(), passkey.RegistrationOptionsInput{}, betterauth.WithHeader(c.Header())); err != nil || o.Challenge == "" {
		t.Errorf("RegistrationOptions = %+v, %v", o, err)
	}
}

func TestRequestOptions(t *testing.T) {
	t.Parallel()
	srv, p := newServer(t, passkey.Config{RPID: "example.com"}, func(c *betterauth.Config) { c.BaseURL = "https://auth.example.com" })
	r := srv.Client().Get(t, "/passkey/generate-authenticate-options").Want(t, 200)
	o := r.Decode[object](t)
	delete(o, "challenge")
	if want := (object{"rpId": "example.com", "timeout": 60000.0, "userVerification": "preferred"}); !reflect.DeepEqual(o, want) {
		t.Errorf("options %v, want %v", o, want)
	}
	c := srv.SignIn(t)
	if o := authenticationOptions(t, c); o.AllowCredentials != nil {
		t.Errorf("credentials %v of a user without passkeys", o.AllowCredentials)
	}
	d := newAuthenticator(t, passkey.ES256)
	verifyRegistration(t, c, d.create(registrationOptions(t, c, "").Challenge, situation{origin: "https://auth.example.com", rpID: "example.com"})).Want(t, 200)
	if o := authenticationOptions(t, c); !reflect.DeepEqual(o.AllowCredentials, []passkey.CredentialDescriptor{{ID: d.credentialID(), Transports: []string{"internal", "hybrid"}, Type: "public-key"}}) {
		t.Errorf("credentials %v", o.AllowCredentials)
	}
	if o, err := p.API.AuthenticationOptions.Call(t.Context(), betterauth.None{}); err != nil || o.RPID != "example.com" {
		t.Errorf("AuthenticationOptions = %+v, %v", o, err)
	}
}

func TestExtensions(t *testing.T) {
	t.Parallel()
	largeBlob := object{"support": "preferred"}
	srv, _ := newServer(t, passkey.Config{
		Selection:      passkey.Selection{Attachment: passkey.Platform, ResidentKey: passkey.Required, UserVerification: passkey.Discouraged},
		Registration:   passkey.Registration{Extensions: passkey.Extensions{"largeBlob": largeBlob, "credProps": false}},
		Authentication: passkey.Authentication{ExtensionsFunc: func(context.Context) (passkey.Extensions, error) { return passkey.Extensions{"appid": "x"}, nil }},
	})
	c := srv.SignIn(t)
	o := registrationOptions(t, c, "")
	if !reflect.DeepEqual(o.Extensions, passkey.Extensions{"largeBlob": largeBlob, "credProps": true}) {
		t.Errorf("extensions %v", o.Extensions)
	}
	if s := o.AuthenticatorSelection; s.Attachment != passkey.Platform || s.ResidentKey != passkey.Required || !s.RequireResidentKey || s.UserVerification != passkey.Discouraged {
		t.Errorf("selection %+v", s)
	}
	if o := authenticationOptions(t, c); !reflect.DeepEqual(o.Extensions, passkey.Extensions{"appid": "x"}) || o.UserVerification != passkey.Discouraged {
		t.Errorf("options %+v", o)
	}
}

func offeredTo(t *testing.T, c *betterauthtest.Client) []passkey.Algorithm {
	t.Helper()
	var list []passkey.Algorithm
	for _, param := range registrationOptions(t, c, "").PubKeyCredParams {
		list = append(list, param.Algorithm)
	}
	return list
}

// postQuantum reports whether the tests run with a FIPS module that has ML-DSA.
func postQuantum() bool {
	_, err := mldsa.GenerateKey(mldsa.MLDSA44())
	return err == nil
}

func TestAlgorithms(t *testing.T) {
	t.Parallel()
	defaults := []passkey.Algorithm{passkey.EdDSA, passkey.ES256, passkey.ES384, passkey.RS256}
	all := append([]passkey.Algorithm{passkey.ES512, passkey.RS384, passkey.RS512, passkey.RS1, passkey.PS256, passkey.PS384, passkey.PS512}, defaults...)
	if postQuantum() {
		defaults = append([]passkey.Algorithm{passkey.MLDSA44}, defaults...)
		all = append(all, passkey.MLDSA44, passkey.MLDSA65, passkey.MLDSA87)
	}
	for _, a := range all {
		t.Run(a.String(), func(t *testing.T) {
			t.Parallel()
			var algorithms []passkey.Algorithm
			if !slices.Contains(defaults, a) {
				algorithms = []passkey.Algorithm{a}
				srv, _ := newServer(t, passkey.Config{})
				c := srv.SignIn(t)
				verifyRegistration(t, c, newAuthenticator(t, a).create(registrationOptions(t, c, "").Challenge, situation{})).WantError(t, 400, passkey.ErrRegistrationFailed)
			}
			srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{Algorithms: algorithms}})
			d := newAuthenticator(t, a)
			register(t, srv.SignIn(t), d)
			c, r := signIn(t, srv, d, situation{})
			if r.Want(t, 200); current(t, c) == nil {
				t.Error("not signed in")
			}
			_, r = signIn(t, srv, d, situation{forged: true})
			r.WantError(t, 401, passkey.ErrAuthenticationFailed)
		})
	}
	t.Run("default", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{})
		if got := offeredTo(t, srv.SignIn(t)); !slices.Equal(got, defaults) {
			t.Errorf("offered %v, want %v", got, defaults)
		}
	})
	t.Run("only classical ones", func(t *testing.T) {
		t.Parallel()
		list := []passkey.Algorithm{passkey.EdDSA, passkey.ES256, passkey.RS256}
		srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{Algorithms: list}})
		c := srv.SignIn(t)
		if got := offeredTo(t, c); !slices.Equal(got, list) {
			t.Errorf("offered %v", got)
		}
		for _, a := range all {
			if !slices.Contains(list, a) {
				verifyRegistration(t, c, newAuthenticator(t, a).create(registrationOptions(t, c, "").Challenge, situation{})).WantError(t, 400, passkey.ErrRegistrationFailed)
			}
		}
	})
	t.Run("post-quantum ones first", func(t *testing.T) {
		t.Parallel()
		if !postQuantum() {
			t.Skip("the FIPS module has no ML-DSA")
		}
		list := []passkey.Algorithm{passkey.MLDSA87, passkey.MLDSA65, passkey.MLDSA44, passkey.ES512}
		srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{Algorithms: list}})
		c := srv.SignIn(t)
		if got := offeredTo(t, c); !slices.Equal(got, list) {
			t.Errorf("offered %v", got)
		}
		register(t, c, newAuthenticator(t, passkey.ES512))
	})
	t.Run("configured", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{Algorithms: []passkey.Algorithm{passkey.RS256, passkey.ES512}}})
		c := srv.SignIn(t)
		o := registrationOptions(t, c, "")
		if len(o.PubKeyCredParams) != 2 || o.PubKeyCredParams[0].Algorithm != passkey.RS256 || o.PubKeyCredParams[1].Algorithm != passkey.ES512 {
			t.Errorf("offered %v", o.PubKeyCredParams)
		}
		register(t, c, newAuthenticator(t, passkey.ES512))
		verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "").Challenge, situation{})).WantError(t, 400, passkey.ErrRegistrationFailed)
	})
	// A narrower list does not lock out existing passkeys, nor does the default one.
	t.Run("narrowed later", func(t *testing.T) {
		t.Parallel()
		for _, list := range [][]passkey.Algorithm{nil, {passkey.EdDSA, passkey.ES256}} {
			srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{Algorithms: list}})
			browser := srv.SignIn(t)
			d := newAuthenticator(t, passkey.ES512)
			other, _ := newServer(t, passkey.Config{Registration: passkey.Registration{Algorithms: []passkey.Algorithm{passkey.ES512}}})
			c := other.SignIn(t)
			pk := register(t, c, d)
			pk.UserID = current(t, browser).User.ID
			if err := srv.DB().Insert(t.Context(), &pk); err != nil {
				t.Fatal(err)
			}
			_, r := signIn(t, srv, d, situation{})
			r.Want(t, 200)
		}
	})
}

func TestRefusedRegistration(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, passkey.Config{Selection: passkey.Selection{UserVerification: passkey.Required}})
	c := srv.SignIn(t)
	for name, s := range map[string]situation{
		"other origin": {origin: "https://evil.example.com"}, "origin in capitals": {origin: "HTTP://localhost:3000"}, "origin with a slash": {origin: "http://localhost:3000/"},
		"other relying party": {rpID: "evil.example.com"}, "other challenge": {challenge: "AAAA"}, "other ceremony": {ceremony: "webauthn.get"},
		"user not present": {flags: userVerified}, "user not verified": {flags: userPresent},
		"backed up but not eligible": {flags: userPresent | userVerified | backedUp},
		"forged attestation":         {selfSigned: true, forged: true},
	} {
		r := verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "").Challenge, s)).WantError(t, 400, passkey.ErrRegistrationFailed)
		if string(r.Body) != `{"code":"FAILED_TO_VERIFY_REGISTRATION","message":"Failed to verify registration"}` {
			t.Errorf("%s: reply %s", name, r.Body)
		}
	}
	for name, change := range map[string]func(response, inner object){
		"another raw id": func(r, _ object) { r["rawId"] = "AAAA" }, "another type": func(r, _ object) { r["type"] = "password" },
		"id of another credential": func(r, _ object) { r["id"], r["rawId"] = "AAAA", "AAAA" },
		"no id":                    func(r, _ object) { delete(r, "id") }, "no attestation": func(_, i object) { delete(i, "attestationObject") },
		"broken attestation": func(_, i object) { i["attestationObject"] = "AAAA" }, "broken client data": func(_, i object) { i["clientDataJSON"] = "AAAA" },
		"no base64": func(_, i object) { i["attestationObject"] = "a b" },
	} {
		response := newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "").Challenge, situation{})
		change(response, response["response"].(object))
		if r := verifyRegistration(t, c, response); r.Status != 400 || r.Code() != "FAILED_TO_VERIFY_REGISTRATION" {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	for _, response := range []any{"text", 5, []any{}, object{}, nil} {
		registrationOptions(t, c, "")
		verifyRegistration(t, c, response).WantError(t, 400, passkey.ErrRegistrationFailed)
	}
	c.Post(t, "/passkey/verify-registration", object{}).WantError(t, 400, betterauth.ErrValidationError)
	if n := len(stored(t, srv)); n != 0 {
		t.Errorf("%d passkeys were stored", n)
	}
	verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "").Challenge, situation{selfSigned: true, flags: userPresent | userVerified | backupEligible | backedUp})).Want(t, 200)
	if pk := stored(t, srv)[0]; pk.DeviceType != "multiDevice" || !pk.BackedUp {
		t.Errorf("passkey %+v", pk)
	}
}

func TestUniqueCredentials(t *testing.T) {
	t.Parallel()
	unique := passkey.Config{Registration: passkey.Registration{UniqueCredentials: true}}
	other := betterauthtest.Credentials{Name: "Grace", Email: "grace@example.com", Password: "password1234"}
	again := func(t *testing.T, c *betterauthtest.Client, d *authenticator) *betterauthtest.Reply {
		return verifyRegistration(t, c, d.create(registrationOptions(t, c, "").Challenge, situation{}))
	}
	for name, ids := range map[string]db.IDs{"random ids": db.RandomIDs, "UUIDs": db.UUIDs, "serial ids": db.SerialIDs} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv, _ := newServer(t, unique, func(c *betterauth.Config) { c.Advanced.IDs = ids })
			owner, stranger := srv.SignIn(t), srv.Client()
			stranger.SignUp(t, other)
			d := newAuthenticator(t, passkey.ES256)
			pk := register(t, owner, d)
			for _, c := range []*betterauthtest.Client{owner, stranger} {
				again(t, c, d).WantError(t, 400, passkey.ErrPreviouslyRegistered)
			}
			register(t, stranger, newAuthenticator(t, passkey.ES256))
			if n := len(stored(t, srv)); n != 2 {
				t.Errorf("%d passkeys", n)
			}
			_, r := signIn(t, srv, d, situation{})
			r.Want(t, 200)
			owner.Post(t, "/passkey/delete-passkey", object{"id": pk.ID}).Want(t, 200)
			if moved := register(t, stranger, d); moved.UserID == pk.UserID {
				t.Errorf("passkey %+v", moved)
			}
		})
	}
	t.Run("stored without the setting", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, unique)
		browser := srv.SignIn(t)
		d := newAuthenticator(t, passkey.ES256)
		pk := register(t, browser, d)
		if _, err := srv.DB().Delete[passkey.Passkey](t.Context(), db.Eq("id", pk.ID)); err != nil {
			t.Fatal(err)
		}
		if err := srv.DB().Insert(t.Context(), &pk); err != nil {
			t.Fatal(err)
		}
		again(t, browser, d).WantError(t, 400, passkey.ErrPreviouslyRegistered)
	})
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{})
		owner, stranger := srv.SignIn(t), srv.Client()
		stranger.SignUp(t, other)
		d := newAuthenticator(t, passkey.ES256)
		register(t, owner, d)
		again(t, stranger, d).Want(t, 200)
	})
	for _, name := range []string{"sqlite", "postgres", "memory"} {
		t.Run("at the same time, "+name, func(t *testing.T) {
			t.Parallel()
			const n = 4
			// AfterVerify runs after the credential was looked for. It holds the
			// registrations until all are there, if the database lets them run at once.
			var checked atomic.Int32
			all := make(chan struct{})
			c := unique
			c.Registration.AfterVerify = func(context.Context, passkey.VerifiedRegistration) (passkey.Assignment, error) {
				if checked.Add(1) == n {
					close(all)
				}
				select {
				case <-all:
				case <-time.After(300 * time.Millisecond):
				}
				return passkey.Assignment{}, nil
			}
			srv := betterauthtest.Options{Database: betterauthtest.Database(name)}.New(t, func(b *betterauth.Config) { b.Plugins = append(b.Plugins, passkey.New(c)) })
			d := newAuthenticator(t, passkey.ES256)
			var registered atomic.Int32
			var wg sync.WaitGroup
			for i := range n {
				browser := srv.Client()
				browser.SignUp(t, betterauthtest.Credentials{Name: "User", Email: fmt.Sprintf("user%d@example.com", i), Password: "password1234"})
				response := d.create(registrationOptions(t, browser, "").Challenge, situation{})
				wg.Go(func() {
					r := verifyRegistration(t, browser, response)
					if r.Status == 200 {
						registered.Add(1)
					} else if r.Status != 400 || r.Code() != "PREVIOUSLY_REGISTERED" {
						t.Errorf("status %d: %s", r.Status, r.Body)
					}
				})
			}
			wg.Wait()
			if registered.Load() != 1 || len(stored(t, srv)) != 1 {
				t.Errorf("%d registrations, %d passkeys", registered.Load(), len(stored(t, srv)))
			}
		})
	}
}

func TestRefusedAuthentication(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, passkey.Config{Selection: passkey.Selection{UserVerification: passkey.Required}})
	browser := srv.SignIn(t)
	d := newAuthenticator(t, passkey.ES256)
	d.counter = 10
	register(t, browser, d)
	sessions := func() int {
		n, err := srv.DB().Count[betterauth.Session](t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := sessions()
	for name, tt := range map[string]struct {
		situation
		status int
	}{
		"other origin": {situation{origin: "https://evil.example.com"}, 400}, "other relying party": {situation{rpID: "evil.example.com"}, 400},
		"other challenge": {situation{challenge: "AAAA"}, 400}, "other ceremony": {situation{ceremony: "webauthn.create"}, 400},
		"user not present": {situation{flags: userVerified}, 400}, "user not verified": {situation{flags: userPresent}, 400},
		"counter gone": {situation{noCounter: true}, 400}, "backed up but not eligible": {situation{flags: userPresent | userVerified | backedUp}, 400},
		"signed with another key": {situation{forged: true}, 401},
	} {
		t.Run(name, func(t *testing.T) {
			c, r := signIn(t, srv, d, tt.situation)
			r.WantError(t, tt.status, passkey.ErrAuthenticationFailed)
			if current(t, c) != nil {
				t.Error("signed in")
			}
		})
	}
	t.Run("counter goes back", func(t *testing.T) {
		d.counter = 9
		_, r := signIn(t, srv, d, situation{})
		r.WantError(t, 400, passkey.ErrAuthenticationFailed)
		d.counter = 10
	})
	t.Run("unknown passkey", func(t *testing.T) {
		_, r := signIn(t, srv, newAuthenticator(t, passkey.ES256), situation{})
		r.WantError(t, 401, passkey.ErrNotFound)
	})
	for name, change := range map[string]func(response, inner object){
		"signature is no ASN.1": func(_, i object) { i["signature"] = "AAAA" }, "no signature": func(_, i object) { delete(i, "signature") },
		"short data": func(_, i object) { i["authenticatorData"] = "AAAA" }, "another raw id": func(r, _ object) { r["rawId"] = "AAAA" },
		"another type": func(r, _ object) { r["type"] = "password" },
	} {
		t.Run(name, func(t *testing.T) {
			c := srv.Client()
			response := d.get(authenticationOptions(t, c).Challenge, situation{})
			change(response, response["response"].(object))
			verifyAuthentication(t, c, response).WantError(t, 400, passkey.ErrAuthenticationFailed)
		})
	}
	if n := sessions(); n != before {
		t.Errorf("%d new sessions", n-before)
	}
	_, r := signIn(t, srv, d, situation{})
	r.Want(t, 200)
}

func TestUserVerification(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		policy, requested passkey.Requirement
		verified          bool
		status            int
	}{
		{passkey.Required, passkey.Required, false, 400}, {passkey.Required, passkey.Required, true, 200},
		{"", passkey.Preferred, false, 200}, {passkey.Discouraged, passkey.Discouraged, false, 200},
	} {
		t.Run(or(string(tt.policy), "default")+map[bool]string{true: " verified", false: " not verified"}[tt.verified], func(t *testing.T) {
			t.Parallel()
			srv, _ := newServer(t, passkey.Config{Selection: passkey.Selection{UserVerification: tt.policy}})
			browser := srv.SignIn(t)
			s := situation{flags: userPresent}
			if tt.verified {
				s.flags |= userVerified
			}
			d := newAuthenticator(t, passkey.ES256)
			verifyRegistration(t, browser, d.create(registrationOptions(t, browser, "").Challenge, s)).Want(t, tt.status)
			if tt.status != 200 {
				verifyRegistration(t, browser, d.create(registrationOptions(t, browser, "").Challenge, situation{})).Want(t, 200)
			}
			c := srv.Client()
			o := authenticationOptions(t, c)
			if o.UserVerification != tt.requested {
				t.Errorf("requested %q", o.UserVerification)
			}
			verifyAuthentication(t, c, d.get(o.Challenge, s)).Want(t, tt.status)
			if signedIn := current(t, c) != nil; signedIn != (tt.status == 200) {
				t.Errorf("signed in is %t", signedIn)
			}
		})
	}
}

func TestChallenge(t *testing.T) {
	t.Parallel()
	t.Run("single use", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{})
		browser := srv.SignIn(t)
		d := newAuthenticator(t, passkey.ES256)
		response := d.create(registrationOptions(t, browser, "").Challenge, situation{})
		srv.SignIn(t).Post(t, "/passkey/verify-registration", object{"response": response}).WantError(t, 400, passkey.ErrChallengeNotFound) // without the cookie
		verifyRegistration(t, browser, response).Want(t, 200)
		verifyRegistration(t, browser, response).WantError(t, 400, passkey.ErrChallengeNotFound)
		c := srv.Client()
		answer := d.get(authenticationOptions(t, c).Challenge, situation{})
		verifyAuthentication(t, srv.Client(), answer).WantError(t, 400, passkey.ErrChallengeNotFound)
		verifyAuthentication(t, c, answer).Want(t, 200)
		verifyAuthentication(t, c, answer).WantError(t, 400, passkey.ErrChallengeNotFound)
		// Also a failed attempt uses it up.
		c = srv.Client()
		challenge := authenticationOptions(t, c).Challenge
		verifyAuthentication(t, c, d.get(challenge, situation{forged: true})).Want(t, 401)
		verifyAuthentication(t, c, d.get(challenge, situation{})).WantError(t, 400, passkey.ErrChallengeNotFound)
	})
	t.Run("one ceremony", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{AllowSignedOut: true, ResolveUser: resolve("resolved-user-id")}})
		browser := srv.SignIn(t)
		d := newAuthenticator(t, passkey.ES256)
		register(t, browser, d)
		verifyAuthentication(t, browser, d.get(registrationOptions(t, browser, "").Challenge, situation{})).WantError(t, 400, passkey.ErrChallengeNotFound)
		c := srv.Client()
		verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(authenticationOptions(t, c).Challenge, situation{})).WantError(t, 400, passkey.ErrChallengeNotFound)
		if n := len(stored(t, srv)); n != 1 {
			t.Errorf("%d passkeys", n)
		}
	})
	t.Run("expires", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv, _ := newServer(t, passkey.Config{})
			time.Sleep(6 * time.Minute) // a deadline must not count from the start of the server
			browser := srv.SignIn(t)
			d := newAuthenticator(t, passkey.ES256)
			create := registrationOptions(t, browser, "").Challenge
			time.Sleep(5*time.Minute - time.Second)
			verifyRegistration(t, browser, d.create(create, situation{})).Want(t, 200)
			c := srv.Client()
			get := authenticationOptions(t, c).Challenge
			time.Sleep(5*time.Minute - time.Second)
			verifyAuthentication(t, c.Clone(), d.get(get, situation{})).Want(t, 200)
			create, get = registrationOptions(t, browser, "").Challenge, authenticationOptions(t, c).Challenge
			value, signIn := browser.Cookie(challengeCookie), c.Cookie(challengeCookie)
			time.Sleep(5*time.Minute + time.Second)
			browser.SetCookie(challengeCookie, value)
			c.SetCookie(challengeCookie, signIn)
			verifyRegistration(t, browser, d.create(create, situation{})).WantError(t, 400, passkey.ErrChallengeNotFound)
			verifyAuthentication(t, c, d.get(get, situation{})).WantError(t, 400, passkey.ErrChallengeNotFound)
		})
	})
	t.Run("refused by a hook", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{}, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return betterauth.ErrCancelWrite }
		})
		c := srv.SignIn(t)
		for _, path := range []string{"/passkey/generate-register-options", "/passkey/generate-authenticate-options"} {
			if r := c.Get(t, path).WantError(t, 500, betterauth.ErrFailedToCreateVerification); len(r.Cookies()) != 0 {
				t.Errorf("%s sets %v", path, r.Cookies())
			}
		}
	})
	t.Run("own cookie", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{CookieName: "my-app-passkey"})
		c := srv.SignIn(t)
		register(t, c, newAuthenticator(t, passkey.ES256))
		if c.Cookie("better-auth.my-app-passkey") == "" {
			t.Errorf("cookies %v", c.CookieNames())
		}
	})
}

func TestConcurrentUse(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		database  string
		configure func(*betterauth.Config)
	}{
		"sqlite":            {"sqlite", nil},
		"postgres":          {"postgres", nil},
		"memory":            {"memory", nil},
		"secondary storage": {"", func(c *betterauth.Config) { c.SecondaryStorage = db.NewMemoryKV() }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := betterauthtest.Options{Database: betterauthtest.Database(tt.database)}.New(t, func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, passkey.New(passkey.Config{}))
			}, tt.configure)
			browser := srv.SignIn(t)
			d := newAuthenticator(t, passkey.ES256)
			// together sends one response many times and returns the number of successes.
			together := func(c *betterauthtest.Client, send func(c *betterauthtest.Client) *betterauthtest.Reply) int {
				var mu sync.Mutex
				var wg sync.WaitGroup
				accepted := 0
				for range 8 {
					c := c.Clone()
					wg.Go(func() {
						r := send(c)
						mu.Lock()
						defer mu.Unlock()
						if r.Status == 200 {
							accepted++
						} else if r.Code() != "CHALLENGE_NOT_FOUND" {
							t.Errorf("status %d: %s", r.Status, r.Body)
						}
					})
				}
				wg.Wait()
				return accepted
			}
			response := d.create(registrationOptions(t, browser, "").Challenge, situation{})
			if n := together(browser, func(c *betterauthtest.Client) *betterauthtest.Reply { return verifyRegistration(t, c, response) }); n != 1 || len(stored(t, srv)) != 1 {
				t.Errorf("%d registrations, %d passkeys", n, len(stored(t, srv)))
			}
			c := srv.Client()
			answer := d.get(authenticationOptions(t, c).Challenge, situation{})
			if n := together(c, func(c *betterauthtest.Client) *betterauthtest.Reply { return verifyAuthentication(t, c, answer) }); n != 1 {
				t.Errorf("%d sign-ins", n)
			}
		})
	}
}

// Copies of an authenticator that sign at the same time have challenges of their
// own, but the same counter.
func TestClonedAuthenticator(t *testing.T) {
	t.Parallel()
	for _, database := range []string{"sqlite", "postgres", "memory"} {
		t.Run(database, func(t *testing.T) {
			t.Parallel()
			var arrived sync.WaitGroup
			const clones = 4
			arrived.Add(clones)
			srv := betterauthtest.Options{Database: betterauthtest.Database(database)}.New(t, func(c *betterauth.Config) {
				c.Plugins = append(c.Plugins, passkey.New(passkey.Config{Authentication: passkey.Authentication{AfterVerify: func(context.Context, passkey.VerifiedAuthentication) error {
					arrived.Done()
					arrived.Wait() // until all have passed the check
					return nil
				}}}))
			})
			d := newAuthenticator(t, passkey.ES256)
			register(t, srv.SignIn(t), d)
			var wg sync.WaitGroup
			var mu sync.Mutex
			statuses := map[int]int{}
			for range clones {
				clone := *d
				c := srv.Client()
				answer := clone.get(authenticationOptions(t, c).Challenge, situation{})
				wg.Go(func() {
					r := verifyAuthentication(t, c, answer)
					mu.Lock()
					defer mu.Unlock()
					statuses[r.Status]++
				})
			}
			wg.Wait()
			if !reflect.DeepEqual(statuses, map[int]int{200: 1, 400: clones - 1}) {
				t.Errorf("statuses %v", statuses)
			}
		})
	}
}

func resolve(id string) func(context.Context, string) (passkey.User, error) {
	return func(_ context.Context, invitation string) (passkey.User, error) {
		return passkey.User{ID: id, Name: "pre-auth@example.com"}, nil
	}
}

func cookieCache(c *betterauth.Config) { c.Session.CookieCache.Enabled = true }

func revoke(t *testing.T, srv *betterauthtest.Instance, c *betterauthtest.Client) {
	t.Helper()
	token, _, _ := strings.Cut(c.Cookie("better-auth.session_token"), ".")
	if err := srv.Sessions.Delete(t.Context(), token); err != nil {
		t.Fatal(err)
	}
}

func TestRegistrationNeedsSession(t *testing.T) {
	t.Parallel()
	signedOut := passkey.Registration{AllowSignedOut: true, ResolveUser: resolve("unused-resolver")}
	t.Run("revoked before the options", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{}, cookieCache)
		c := srv.SignIn(t)
		revoke(t, srv, c)
		if current(t, c.Clone()) == nil {
			t.Fatal("the cookie cache is off")
		}
		c.Get(t, "/passkey/generate-register-options").Want(t, 401)
	})
	for name, config := range map[string]passkey.Config{"required": {}, "optional": {Registration: signedOut}} {
		t.Run("revoked before the end, "+name, func(t *testing.T) {
			t.Parallel()
			srv, _ := newServer(t, config, cookieCache)
			c := srv.SignIn(t)
			response := newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "").Challenge, situation{})
			revoke(t, srv, c)
			verifyRegistration(t, c, response).Want(t, 401)
			if n := len(stored(t, srv)); n != 0 {
				t.Errorf("%d passkeys", n)
			}
		})
	}
	t.Run("same session", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{Registration: signedOut})
		c := srv.SignIn(t)
		challenge := registrationOptions(t, c, "").Challenge
		token, _, _ := strings.Cut(c.Cookie("better-auth.session_token"), ".")
		rows, err := srv.DB().Find[betterauth.Verification](t.Context())
		if err != nil || len(rows) != 1 || strings.Contains(rows[0].Value, token) || !strings.Contains(rows[0].Value, secret.HashBase64URL(token)) {
			t.Errorf("stored %+v, %v", rows, err)
		}
		pk := verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(challenge, situation{})).Want(t, 200).Decode[passkey.Passkey](t)
		if pk.UserID != current(t, c).User.ID {
			t.Errorf("passkey %+v", pk)
		}
	})
	t.Run("another session", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{Registration: signedOut})
		c := srv.SignIn(t)
		challenge := registrationOptions(t, c, "").Challenge
		c.SignIn(t, betterauthtest.TestUser().Email, betterauthtest.TestUser().Password)
		verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(challenge, situation{})).WantError(t, 401, passkey.ErrSessionRequired)
	})
	t.Run("another user", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{})
		c := srv.SignIn(t)
		challenge := registrationOptions(t, c, "").Challenge
		c.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@example.com", Password: "password-1234"})
		verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(challenge, situation{})).WantError(t, 401, passkey.ErrNotAllowed)
	})
	t.Run("not fresh", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv, _ := newServer(t, passkey.Config{})
			c := srv.SignIn(t)
			time.Sleep(25 * time.Hour)
			if r := c.Get(t, "/passkey/generate-register-options").WantError(t, 403, betterauth.ErrSessionNotFresh); len(r.Cookies()) != 0 {
				t.Errorf("a refusal sets %v", r.Cookies())
			}
			c.Get(t, "/passkey/list-user-passkeys").Want(t, 200)
		})
	})
}

func TestSignUpWithPasskey(t *testing.T) {
	t.Parallel()
	// invite creates the user once the passkey is verified.
	invite := func(srv **betterauthtest.Instance) passkey.Registration {
		return passkey.Registration{
			AllowSignedOut: true, ResolveUser: resolve("pending"),
			AfterVerify: func(ctx context.Context, v passkey.VerifiedRegistration) (passkey.Assignment, error) {
				u := &betterauth.User{Name: "Passkey First", Email: v.Context + "@example.com"}
				err := (*srv).Users.Create(ctx, u, betterauth.ProvisioningSource{Method: "passkey"})
				return passkey.Assignment{UserID: u.ID}, err
			},
		}
	}
	start := func(t *testing.T, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
		var srv *betterauthtest.Instance
		srv, _ = newServer(t, passkey.Config{Registration: invite(&srv)}, configure...)
		return srv
	}
	t.Run("with a session", func(t *testing.T) {
		t.Parallel()
		srv := start(t)
		c := srv.Client()
		d := newAuthenticator(t, passkey.ES256)
		o := registrationOptions(t, c, "?context=grace")
		if o.User.Name != "pre-auth@example.com" || o.User.DisplayName != "pre-auth@example.com" {
			t.Errorf("user %+v", o.User)
		}
		res := c.Post(t, "/passkey/verify-registration", object{"response": d.create(o.Challenge, situation{}), "createSession": true}).Want(t, 200).Decode[passkey.RegistrationResult](t)
		if res.CredentialID != d.credentialID() || res.User.Email != "grace@example.com" || res.UserID != res.User.ID || res.Session.UserID != res.User.ID {
			t.Errorf("result %+v", res)
		}
		if s := current(t, c); s == nil || s.User.ID != res.User.ID {
			t.Errorf("session %+v", s)
		}
		_, r := signIn(t, srv, d, situation{})
		r.Want(t, 200)
	})
	t.Run("without a session", func(t *testing.T) {
		t.Parallel()
		srv := start(t)
		c := srv.Client()
		r := verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "?context=grace").Challenge, situation{})).Want(t, 200)
		if body := r.Decode[object](t); body["session"] != nil || body["user"] != nil || current(t, c) != nil {
			t.Errorf("reply %s", r.Body)
		}
	})
	// Everything is one transaction, so nothing is left of a failure.
	for name, tt := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"session canceled": {betterauth.ErrCancelWrite, 500, "UNABLE_TO_CREATE_SESSION"},
		"session refused":  {betterauth.NewError("SESSION_BLOCKED", "session blocked").WithStatus(403), 403, "SESSION_BLOCKED"},
		"session failed":   {errors.New("no database"), 500, "FAILED_TO_VERIFY_REGISTRATION"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fail := false
			srv := start(t, func(c *betterauth.Config) {
				c.OnError.Handle = func(context.Context, error) {}
				c.DatabaseHooks.Session.BeforeCreate = func(context.Context, *betterauth.Session) error {
					if fail {
						return tt.err
					}
					return nil
				}
			})
			fail = true
			c := srv.Client()
			r := c.Post(t, "/passkey/verify-registration", object{"response": newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "?context=grace").Challenge, situation{}), "createSession": true})
			if r.Status != tt.status || r.Code() != tt.code {
				t.Errorf("status %d: %s", r.Status, r.Body)
			}
			if len(stored(t, srv)) != 0 {
				t.Error("the passkey was stored")
			}
			if _, err := srv.Users.ByEmail(t.Context(), "grace@example.com"); !errors.Is(err, db.ErrNotFound) {
				t.Errorf("the user was stored: %v", err)
			}
			if c.Cookie("better-auth.session_token") != "" {
				t.Error("signed in")
			}
		})
	}
}

func TestResolveUser(t *testing.T) {
	t.Parallel()
	c := passkey.Registration{AllowSignedOut: true}
	srv, _ := newServer(t, passkey.Config{Registration: c})
	srv.Client().Get(t, "/passkey/generate-register-options").WantError(t, 400, passkey.ErrResolveUserRequired)
	register(t, srv.SignIn(t), newAuthenticator(t, passkey.ES256)) // a session is enough

	var passed []string
	user, fail := passkey.User{}, error(nil)
	c.ResolveUser = func(_ context.Context, invitation string) (passkey.User, error) {
		passed = append(passed, invitation)
		return user, fail
	}
	srv, p := newServer(t, passkey.Config{Registration: c})
	for _, invalid := range []passkey.User{{}, {ID: "x"}, {Name: "x"}} {
		user = invalid
		srv.Client().Get(t, "/passkey/generate-register-options").WantError(t, 400, passkey.ErrResolvedUserInvalid)
	}
	fail = betterauth.NewError("INVITATION_EXPIRED", "Ask for another one").WithStatus(403)
	if r := srv.Client().Get(t, "/passkey/generate-register-options?context=token").Want(t, 403); r.Code() != "INVITATION_EXPIRED" {
		t.Errorf("reply %s", r.Body)
	}
	if !slices.Equal(passed, []string{"", "", "", "token"}) {
		t.Errorf("contexts %q", passed)
	}
	user, fail = passkey.User{ID: "new", Name: "new@example.com", DisplayName: "New User"}, nil
	if o, err := p.API.RegistrationOptions.Call(t.Context(), passkey.RegistrationOptionsInput{}); err != nil || o.User.DisplayName != "New User" {
		t.Errorf("RegistrationOptions = %+v, %v", o, err)
	}
}

func TestAfterRegistration(t *testing.T) {
	t.Parallel()
	google := []byte{0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21, 0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5, 0x75, 0xd4}
	t.Run("name", func(t *testing.T) {
		t.Parallel()
		calls := 0
		srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{AfterVerify: func(_ context.Context, v passkey.VerifiedRegistration) (passkey.Assignment, error) {
			calls++
			if v.Passkey.CredentialID != v.Response["id"] || v.AttestationFormat != "none" || !v.UserVerified || v.User.Name != betterauthtest.TestUser().Email {
				t.Errorf("registration %+v", v)
			}
			return passkey.Assignment{Name: passkey.AuthenticatorName(*v.Passkey.AAGUID)}, nil
		}}})
		c := srv.SignIn(t)
		for sent, want := range map[string]string{"": "Google Password Manager", "   ": "Google Password Manager", "Explicit Name": "Explicit Name"} {
			d := newAuthenticator(t, passkey.ES256)
			d.aaguid = google
			var more []string
			if sent != "" {
				more = []string{"name", sent}
			}
			if pk := register(t, c, d, more...); pk.Name == nil || *pk.Name != want {
				t.Errorf("sent %q: name %v, want %q", sent, pk.Name, want)
			}
		}
		if calls != 3 {
			t.Errorf("%d calls", calls)
		}
	})
	t.Run("no name", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{})
		c := srv.SignIn(t)
		for _, more := range [][]string{nil, {"name", "   "}} {
			d := newAuthenticator(t, passkey.ES256)
			d.aaguid = google
			if pk := register(t, c, d, more...); pk.Name != nil || *pk.AAGUID != "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4" {
				t.Errorf("passkey %+v", pk)
			}
		}
	})
	t.Run("another owner", func(t *testing.T) {
		t.Parallel()
		owner := ""
		var passed string
		srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{
			AllowSignedOut: true, ResolveUser: resolve("pre-auth-user-id"),
			AfterVerify: func(_ context.Context, v passkey.VerifiedRegistration) (passkey.Assignment, error) {
				passed = v.Context
				return passkey.Assignment{UserID: owner}, nil
			},
		}})
		owner = current(t, srv.SignIn(t)).User.ID
		c := srv.Client()
		pk := verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "?context=link-token").Challenge, situation{})).Want(t, 200).Decode[passkey.Passkey](t)
		if pk.UserID != owner || passed != "link-token" {
			t.Errorf("owner %q, context %q", pk.UserID, passed)
		}
		// But not to somebody else than the user of the session.
		eve := srv.Client()
		eve.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@example.com", Password: "password-1234"})
		verifyRegistration(t, eve, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, eve, "").Challenge, situation{})).WantError(t, 401, passkey.ErrNotAllowed)
	})
	t.Run("no owner", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{AllowSignedOut: true, ResolveUser: resolve("seed-user-id")}})
		c := srv.Client()
		challenge := registrationOptions(t, c, "").Challenge
		rows, err := srv.DB().Find[betterauth.Verification](t.Context())
		if err != nil || len(rows) != 1 {
			t.Fatalf("%d rows, %v", len(rows), err)
		}
		if _, err := srv.DB().Update[betterauth.Verification](t.Context(), db.Patch{"value": strings.Replace(rows[0].Value, `"id":"seed-user-id"`, `"id":""`, 1)}, db.Eq("id", rows[0].ID)); err != nil {
			t.Fatal(err)
		}
		verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(challenge, situation{})).WantError(t, 400, passkey.ErrResolvedUserInvalid)
	})
	t.Run("unknown owner", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{AllowSignedOut: true, ResolveUser: resolve("nobody")}})
		c := srv.Client()
		response := newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "").Challenge, situation{})
		c.Post(t, "/passkey/verify-registration", object{"response": response, "createSession": true}).WantError(t, 500, betterauth.ErrUserNotFound)
	})
	t.Run("error", func(t *testing.T) {
		t.Parallel()
		srv, _ := newServer(t, passkey.Config{Registration: passkey.Registration{AfterVerify: func(context.Context, passkey.VerifiedRegistration) (passkey.Assignment, error) {
			return passkey.Assignment{}, errors.New("database unavailable")
		}}})
		c := srv.SignIn(t)
		r := verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "").Challenge, situation{})).WantError(t, 500, passkey.ErrRegistrationFailed)
		if strings.Contains(string(r.Body), "database") || len(stored(t, srv)) != 0 {
			t.Errorf("reply %s", r.Body)
		}
	})
}

func TestAfterAuthentication(t *testing.T) {
	t.Parallel()
	var seen passkey.VerifiedAuthentication
	fail := error(nil)
	srv, _ := newServer(t, passkey.Config{Authentication: passkey.Authentication{AfterVerify: func(_ context.Context, v passkey.VerifiedAuthentication) error {
		seen = v
		return fail
	}}})
	d := newAuthenticator(t, passkey.ES256)
	register(t, srv.SignIn(t), d)
	_, r := signIn(t, srv, d, situation{})
	if r.Want(t, 200); seen.Counter != 1 || !seen.UserVerified || seen.Passkey.CredentialID != d.credentialID() || seen.Response["id"] != d.credentialID() {
		t.Errorf("authentication %+v", seen)
	}
	fail = betterauth.NewError("DEVICE_BLOCKED", "This device is blocked").WithStatus(403)
	c, r := signIn(t, srv, d, situation{})
	if r.Want(t, 403); r.Code() != "DEVICE_BLOCKED" || current(t, c) != nil {
		t.Errorf("reply %s", r.Body)
	}
}

func TestManage(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, passkey.Config{})
	owner, eve := srv.SignIn(t), srv.Client()
	eve.SignUp(t, betterauthtest.Credentials{Name: "Eve", Email: "eve@example.com", Password: "password-1234"})
	d := newAuthenticator(t, passkey.ES256)
	pk := register(t, owner, d, "name", "original")

	update := func(c *betterauthtest.Client, id, name string) *betterauthtest.Reply {
		return c.Post(t, "/passkey/update-passkey", object{"id": id, "name": name})
	}
	remove := func(c *betterauthtest.Client, id string) *betterauthtest.Reply {
		return c.Post(t, "/passkey/delete-passkey", object{"id": id})
	}
	if res := update(owner, pk.ID, " new name ").Want(t, 200).Decode[passkey.UpdateResult](t); *res.Passkey.Name != "new name" || res.Passkey.ID != pk.ID {
		t.Errorf("result %+v", res)
	}
	update(owner, pk.ID, "   ").WantError(t, 400, betterauth.ErrValidationError)
	update(eve, pk.ID, "hacked").WantError(t, 401, passkey.ErrNotAllowed)
	update(owner, "unknown", "x").WantError(t, 404, passkey.ErrNotFound)
	remove(eve, pk.ID).Want(t, 401)
	if list := stored(t, srv); len(list) != 1 || *list[0].Name != "new name" {
		t.Errorf("passkeys %+v", list)
	}
	if list := eve.Get(t, "/passkey/list-user-passkeys").Want(t, 200).Decode[[]passkey.Passkey](t); len(list) != 0 {
		t.Errorf("eve sees %+v", list)
	}
	srv.Client().Get(t, "/passkey/list-user-passkeys").Want(t, 401)
	if r := remove(owner, pk.ID).Want(t, 200); string(r.Body) != `{"status":true}` {
		t.Errorf("reply %s", r.Body)
	}
	remove(owner, pk.ID).WantError(t, 404, passkey.ErrNotFound)
	_, r := signIn(t, srv, d, situation{})
	r.WantError(t, 401, passkey.ErrNotFound)
}

func TestDeletedUser(t *testing.T) {
	t.Parallel()
	p := passkey.New(passkey.Config{})
	srv := betterauthtest.Options{Database: "memory"}.New(t, func(c *betterauth.Config) {
		c.Plugins, c.User.DeleteUser.Enabled = append(c.Plugins, p), true
	})
	c := srv.SignIn(t)
	d := newAuthenticator(t, passkey.ES256)
	pk := register(t, c, d)
	c.Post(t, "/delete-user", object{"password": betterauthtest.TestUser().Password}).Want(t, 200)
	if n := len(stored(t, srv)); n != 0 {
		t.Errorf("%d passkeys are left", n)
	}
	// One that is left all the same does not sign anybody in.
	if err := srv.DB().Insert(t.Context(), &pk); err != nil {
		t.Fatal(err)
	}
	c, r := signIn(t, srv, d, situation{})
	if r.Want(t, 500); r.Message() != "User not found" || current(t, c) != nil {
		t.Errorf("reply %s", r.Body)
	}
}

func TestTable(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, passkey.Config{Table: db.TableOptions{
		Name: "webauthn_credential", Columns: map[string]string{"credentialID": "credential_id"},
		Extra: []*db.Column{{Name: "color", Kind: db.KindString, Nullable: true, Default: func() any { return "blue" }}},
	}})
	c := srv.SignIn(t)
	register(t, c, newAuthenticator(t, passkey.ES256))
	if table := srv.Schema().Table("passkey"); table.Name != "webauthn_credential" || table.Column("credentialID").Physical() != "credential_id" {
		t.Errorf("table %+v", table)
	}
	if list := c.Get(t, "/passkey/list-user-passkeys").Want(t, 200).Decode[[]object](t); len(list) != 1 || list[0]["color"] != "blue" {
		t.Errorf("list %v", list)
	}
}

func TestHiddenColumn(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, passkey.Config{Table: db.TableOptions{Extra: []*db.Column{
		{Name: "risk", Kind: db.KindString, Nullable: true, Hidden: true, Default: func() any { return "secret-score" }},
	}}})
	c := srv.SignIn(t)
	registered := verifyRegistration(t, c, newAuthenticator(t, passkey.ES256).create(registrationOptions(t, c, "").Challenge, situation{})).Want(t, 200)
	id := registered.Decode[passkey.Passkey](t).ID
	for name, r := range map[string]*betterauthtest.Reply{
		"registration": registered,
		"list":         c.Get(t, "/passkey/list-user-passkeys").Want(t, 200),
		"update":       c.Post(t, "/passkey/update-passkey", object{"id": id, "name": "x"}).Want(t, 200),
	} {
		if strings.Contains(string(r.Body), "risk") || strings.Contains(string(r.Body), "secret-score") {
			t.Errorf("%s: %s", name, r.Body)
		}
	}
	if got := stored(t, srv)[0].Extra["risk"]; got != "secret-score" {
		t.Errorf("stored %v", got)
	}
}

func TestInvalidConfig(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]passkey.Config{
		"no algorithm":      {Registration: passkey.Registration{Algorithms: []passkey.Algorithm{}}},
		"unknown algorithm": {Registration: passkey.Registration{Algorithms: []passkey.Algorithm{-999, passkey.ES256}}},
		"ES256K":            {Registration: passkey.Registration{Algorithms: []passkey.Algorithm{-47}}},
		"twice":             {Registration: passkey.Registration{Algorithms: []passkey.Algorithm{passkey.ES256, passkey.ES256}}},
		"unused resolver":   {Registration: passkey.Registration{ResolveUser: resolve("x")}},
		"requirement":       {Selection: passkey.Selection{UserVerification: "always"}},
		"attachment":        {Selection: passkey.Selection{Attachment: "usb"}},
		"origin":            {Origins: []string{"https://example.com/"}},
	} {
		if _, err := betterauth.New(t.Context(), betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Plugins: []betterauth.Plugin{passkey.New(c)}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAuthenticatorName(t *testing.T) {
	t.Parallel()
	for aaguid, want := range map[string]string{
		"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": "Google Password Manager", "fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "Apple Passwords",
		"bada5566-a7aa-401f-bd96-45619a55120d": "1Password", "d548826e-79b4-db40-a3d8-11116f7e8349": "Bitwarden",
		"53414d53-554e-4700-0000-000000000000": "Samsung Pass", "08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello",
		"9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello", "6028b017-b1d4-4c02-b4b3-afcdafc96bb2": "Windows Hello",
		"  DD4EC289-E01D-41C9-BB89-70FA845D4BF2  ": "iCloud Keychain (Managed)",
		"00000000-0000-0000-0000-000000000000":     "", "11111111-1111-1111-1111-111111111111": "", "": "", "   ": "",
	} {
		if got := passkey.AuthenticatorName(aaguid); got != want {
			t.Errorf("AuthenticatorName(%q) = %q, want %q", aaguid, got, want)
		}
	}
}

func TestStatelessServer(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, passkey.Config{}, func(c *betterauth.Config) { c.Database = nil })
	r := srv.Client().Get(t, "/passkey/generate-authenticate-options").Want(t, http.StatusOK)
	if r.Decode[passkey.RequestOptions](t).Challenge == "" {
		t.Errorf("reply %s", r.Body)
	}
}

// A passkey signs in without anything else, so it does not stay on an account that
// the owner of the address takes over.
func TestClaim(t *testing.T) {
	t.Parallel()
	srv, _ := newServer(t, passkey.Config{})
	browser := srv.SignIn(t)
	d := newAuthenticator(t, passkey.ES256)
	register(t, browser, d)
	pending := registrationOptions(t, browser, "")
	early, err := srv.Users.Get(t.Context(), current(t, browser).User.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := srv.Users.ClaimEmail(t.Context(), early); err != nil || !u.EmailVerified {
		t.Fatalf("user %+v, %v", u, err)
	}
	if rows := stored(t, srv); len(rows) != 0 {
		t.Errorf("passkeys %+v", rows)
	}
	if _, r := signIn(t, srv, d, situation{}); r.Status != http.StatusUnauthorized || r.Code() != passkey.ErrNotFound.Code {
		t.Errorf("the passkey still signs in: %d %s", r.Status, r.Body)
	}
	// A registration that has begun before does not go on.
	verifyRegistration(t, browser, newAuthenticator(t, passkey.ES256).create(pending.Challenge, situation{})).Want(t, http.StatusUnauthorized)
	if rows := stored(t, srv); len(rows) != 0 {
		t.Errorf("passkeys %+v", rows)
	}
}
