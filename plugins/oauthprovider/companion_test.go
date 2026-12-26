package oauthprovider_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/oauthprovider"
)

// TestCompanionMethods calls what other plugins use in their own endpoints and
// grants.
func TestCompanionMethods(t *testing.T) {
	t.Parallel()
	const grant = "urn:example:grant:flow"
	var handle func(ctx context.Context, g *oauthprovider.Grant, r *betterauth.Request) error
	x := &oauthprovider.Extension{Grants: map[string]oauthprovider.GrantHandler{
		grant: func(ctx context.Context, g *oauthprovider.Grant) (res oauthprovider.TokenResponse, err error) {
			r, _ := betterauth.RequestFrom(ctx)
			return res, handle(ctx, g, r)
		},
	}}
	e := start(t, boundResource, options{plugins: []betterauth.Plugin{&extending{"flow", x}}})
	withGrant := func(in *clientInput) { in.GrantTypes = []string{grant} }
	c, other := e.client(t, withGrant), e.client(t, withGrant)
	f := form{"grant_type": grant}

	t.Run("expected client", func(t *testing.T) {
		open := e.client(t, withGrant, public)
		expect := func(id string) {
			handle = func(ctx context.Context, g *oauthprovider.Grant, _ *betterauth.Request) error {
				got, err := g.AuthenticateClient(ctx, oauthprovider.ClientAuthOptions{ClientID: id, AllowPublic: true})
				if err == nil && id != "" && got.ClientID != id {
					t.Errorf("client %s, want %s", got.ClientID, id)
				}
				return err
			}
		}
		const mismatch = "client_id does not match the expected client"
		expect(c.ClientID)
		e.token(t, c, f).Want(t, 200)
		wantError(t, e.token(t, other, f), 401, "invalid_client", mismatch)
		wantError(t, e.token(t, nil, form{"grant_type": grant, "client_id": other.ClientID}), 400, "invalid_client", mismatch)
		// The registered method counts, whoever the request names.
		wantError(t, e.token(t, nil, f), 400, "invalid_client", "")
		expect(open.ClientID)
		e.token(t, nil, f).Want(t, 200)
		wantError(t, e.token(t, c, f, func(r *http.Request) { r.Header.Set("Authorization", oauth.EncodeBasicCredentials(open.ClientID, "x")) }), 401, "invalid_client", "")

		// An assertion says by itself who has signed it.
		signer := newSigner(t, "k")
		signing, stranger := e.client(t, withGrant, withKeys(t, signer)), e.client(t, withGrant, withKeys(t, signer))
		assertion := func(id string) form { return asserted(signer.assertion(t, id, e.BaseURL, nil), f) }
		expect(signing.ClientID)
		e.token(t, nil, assertion(signing.ClientID)).Want(t, 200)
		foreign := assertion(stranger.ClientID)
		foreign["client_id"] = stranger.ClientID
		wantError(t, e.token(t, nil, foreign), 400, "invalid_client", mismatch)
		delete(foreign, "client_id")
		wantError(t, e.token(t, nil, foreign), 400, "invalid_client", "client_id does not match assertion sub/iss")
		// Neither attempt has used it up.
		expect(stranger.ClientID)
		e.token(t, nil, foreign).Want(t, 200)
		expect("")
		wantError(t, e.token(t, nil, f), 400, "invalid_request", "Missing required client_id")
	})

	t.Run("proof", func(t *testing.T) {
		key, another := newProofKey(t), newProofKey(t)
		var o oauthprovider.ProofOptions
		handle = func(ctx context.Context, g *oauthprovider.Grant, r *betterauth.Request) error {
			proof, err := e.p.VerifyProof(ctx, r, o)
			if err == nil && r.Header.Get("DPoP") != "" && proof.Thumbprint != key.thumbprint(t) {
				t.Errorf("proof %+v", proof)
			}
			return err
		}
		e.token(t, c, f).Want(t, 200)
		used := key.forToken(t, e)
		e.token(t, c, f, used).Want(t, 200)
		wantError(t, e.token(t, c, f, used), 400, "invalid_dpop_proof", "DPoP proof jti has already been used")
		for _, o = range []oauthprovider.ProofOptions{{Required: true}, {Thumbprint: key.thumbprint(t)}} {
			wantError(t, e.token(t, c, f), 400, "invalid_dpop_proof", "DPoP proof header is required")
			e.token(t, c, f, key.forToken(t, e)).Want(t, 200)
		}
		wantError(t, e.token(t, c, f, another.forToken(t, e)), 400, "invalid_dpop_proof", "DPoP proof key does not match the bound token")
	})

	t.Run("confirmation", func(t *testing.T) {
		key := newProofKey(t)
		var in oauthprovider.ConfirmationRequest
		want := ""
		handle = func(ctx context.Context, g *oauthprovider.Grant, r *betterauth.Request) error {
			client, err := g.AuthenticateClient(ctx, oauthprovider.ClientAuthOptions{})
			if err != nil {
				return err
			}
			in.Client = client.Client
			got, err := e.p.ResolveConfirmation(ctx, r, in)
			if err == nil && (got == nil) != (want == "") || got != nil && got.Thumbprint+got.Certificate != want {
				t.Errorf("confirmation %+v, want %q", got, want)
			}
			return err
		}
		e.token(t, c, f).Want(t, 200)
		want = key.thumbprint(t)
		e.token(t, c, f, key.forToken(t, e)).Want(t, 200)
		in.Resources, want = []string{bound}, ""
		wantError(t, e.token(t, c, f), 400, "invalid_dpop_proof", "DPoP proof header is required")
		in.Resources, in.Thumbprint = nil, key.thumbprint(t)
		wantError(t, e.token(t, c, f), 400, "invalid_dpop_proof", "DPoP proof header is required")
		wantError(t, e.token(t, c, f, newProofKey(t).forToken(t, e)), 400, "invalid_dpop_proof", "DPoP proof key does not match the bound token")
		want = key.thumbprint(t)
		e.token(t, c, f, key.forToken(t, e)).Want(t, 200)
		in.Confirmation = &oauthprovider.Confirmation{Thumbprint: want}
		e.token(t, c, f).Want(t, 200)
		in.Confirmation = &oauthprovider.Confirmation{Thumbprint: "another"}
		wantError(t, e.token(t, c, f), 400, "invalid_dpop_proof", "Client authentication confirmation does not match the bound token")
		in.Confirmation, want = &oauthprovider.Confirmation{Certificate: "x"}, "x"
		wantError(t, e.token(t, c, f), 400, "invalid_dpop_proof", "Client authentication confirmation does not match the bound token")
		in.Thumbprint = ""
		e.token(t, c, f).Want(t, 200)
		in.Confirmation.Thumbprint = "y"
		wantError(t, e.token(t, c, f), 500, "server_error", "invalid confirmation in ResolveConfirmation: it must have exactly one of jkt or x5t#S256")
	})
}

func TestCheckConsent(t *testing.T) {
	t.Parallel()
	e := start(t, nil)
	c := e.client(t, needsConsent)
	client, err := e.p.Client(t.Context(), c.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	user := e.user.Get(t, "/get-session").Decode[betterauth.SessionUser](t).User.ID
	insert := func(reference *string) *oauthprovider.Consent {
		consent := &oauthprovider.Consent{ClientID: c.ClientID, UserID: &user, ReferenceID: reference, Scopes: []string{"openid", "email"}, CreatedAt: time.Now(), UpdatedAt: time.Now()}
		if err := e.DB().Insert(t.Context(), consent); err != nil {
			t.Fatal(err)
		}
		return consent
	}
	check := func(reference, want string, scopes ...string) {
		t.Helper()
		err := e.p.CheckConsent(t.Context(), client, user, reference, scopes...)
		if want == "" && err != nil || want != "" && (err == nil || oauthprovider.ErrorCode(err) != "invalid_grant" || !strings.HasSuffix(err.Error(), "invalid_grant: "+want)) {
			t.Errorf("reference %q, scopes %v: %v, want %q", reference, scopes, err, want)
		}
	}
	const revoked, narrowed = "consent revoked", "consent no longer covers this authorization"
	check("", revoked, "openid")
	consent := insert(nil)
	check("", "", "openid")
	check("", narrowed, "openid", "profile")
	check("team", revoked, "openid")
	client.SkipConsent = ptr(true)
	check("team", "", "profile")

	// The tokens of other clients, users and references stay.
	for name, reference := range map[string]*string{"none": nil, "empty": ptr(""), "team": ptr("team")} {
		token := &oauthprovider.AccessToken{Token: name, ClientID: c.ClientID, UserID: &user, ReferenceID: reference, Scopes: []string{}, CreatedAt: time.Now(), ExpiresAt: time.Now()}
		if err := e.DB().Insert(t.Context(), token); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.p.RevokeConsent(t.Context(), consent); err != nil {
		t.Fatal(err)
	}
	left, err := e.DB().Find[oauthprovider.AccessToken](t.Context(), db.Eq("clientId", c.ClientID))
	if err != nil || len(left) != 1 || left[0].Token != "team" {
		t.Errorf("left %+v, %v", left, err)
	}
}
