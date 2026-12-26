package betterauth_test

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// nonceServer accepts ID tokens of Google only with a nonce of its own.
func nonceServer(t *testing.T, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	return betterauthtest.New(t, append([]func(*betterauth.Config){
		oauthGoogle(func(c *social.GoogleConfig) { c.RequireIssuedNonce = true }),
		func(c *betterauth.Config) {
			c.Social = append(c.Social, social.GitHub(social.Config{ClientID: "test", ClientSecret: "test"}))
		},
	}, configure...)...)
}

func nonceIssue(t *testing.T, srv *betterauthtest.Instance) string {
	t.Helper()
	return srv.Client().Post(t, "/id-token/nonce", map[string]any{"provider": "google"}).Want(t, http.StatusOK).Decode[betterauth.NonceResult](t).Nonce
}

// nonceBody has an ID token with a claim, and the nonce that is sent next to it.
func nonceBody(t *testing.T, srv *betterauthtest.Instance, claim, nonce any, claims map[string]any) map[string]any {
	t.Helper()
	all := googleUser("native", "native@example.com", map[string]any{"nonce": claim})
	maps.Copy(all, claims)
	token, err := srv.Google.IDToken(all)
	if err != nil {
		t.Fatal(err)
	}
	in := map[string]any{"token": token}
	if nonce != nil {
		in["nonce"] = nonce
	}
	return map[string]any{"provider": "google", "idToken": in}
}

func TestIDTokenNonce(t *testing.T) {
	t.Parallel()
	srv := nonceServer(t)
	signIn := func(t *testing.T, claim, nonce any) *betterauthtest.Reply {
		t.Helper()
		return srv.Client().Post(t, "/sign-in/social", nonceBody(t, srv, claim, nonce, nil))
	}

	t.Run("works once", func(t *testing.T) {
		t.Parallel()
		r := srv.Client().Post(t, "/id-token/nonce", map[string]any{"provider": "google"}).Want(t, http.StatusOK)
		nonce := r.Decode[betterauth.NonceResult](t).Nonce
		if !regexp.MustCompile(`^[a-zA-Z0-9]{32}$`).MatchString(nonce) || r.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("nonce %q, header %v", nonce, r.Header)
		}
		v, err := srv.Verifications.Get(t.Context(), "id-token-nonce:google:"+nonce)
		if err != nil || v.Value != "id-token-nonce:google" || time.Until(v.ExpiresAt).Round(time.Second) != 5*time.Minute {
			t.Errorf("stored %+v, %v", v, err)
		}
		body := nonceBody(t, srv, nonce, nonce, nil)
		if r := srv.Client().Post(t, "/sign-in/social", body).Want(t, http.StatusOK); !oauthSignedIn(r) {
			t.Errorf("reply %s", r.Body)
		}
		srv.Client().Post(t, "/sign-in/social", body).WantError(t, http.StatusBadRequest, betterauth.ErrInvalidIDTokenNonce)
	})
	t.Run("not issued", func(t *testing.T) {
		t.Parallel()
		unknown := strings.Repeat("a", 32)
		for _, nonce := range []any{nil, "", "short", unknown, unknown + "a", strings.Repeat("*", 32)} {
			signIn(t, nonce, nonce).WantError(t, http.StatusBadRequest, betterauth.ErrInvalidIDTokenNonce)
		}
	})
	t.Run("another claim", func(t *testing.T) {
		t.Parallel()
		nonce := nonceIssue(t, srv)
		signIn(t, strings.Repeat("b", 32), nonce).WantError(t, http.StatusUnauthorized, betterauth.ErrInvalidToken)
		// The attempt has used the nonce up.
		signIn(t, nonce, nonce).WantError(t, http.StatusBadRequest, betterauth.ErrInvalidIDTokenNonce)
	})
	t.Run("expired", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			srv := nonceServer(t)
			nonce := nonceIssue(t, srv)
			time.Sleep(5*time.Minute + time.Second)
			srv.Client().Post(t, "/sign-in/social", nonceBody(t, srv, nonce, nonce, nil)).
				WantError(t, http.StatusBadRequest, betterauth.ErrInvalidIDTokenNonce)
		})
	})
	t.Run("link", func(t *testing.T) {
		t.Parallel()
		srv := nonceServer(t)
		browser, claims := srv.SignIn(t), map[string]any{"email": betterauthtest.TestUser().Email}
		browser.Post(t, "/link-social", nonceBody(t, srv, nil, nil, claims)).WantError(t, http.StatusBadRequest, betterauth.ErrInvalidIDTokenNonce)
		nonce := nonceIssue(t, srv)
		browser.Post(t, "/link-social", nonceBody(t, srv, nonce, nonce, claims)).Want(t, http.StatusOK)
	})
	t.Run("other providers", func(t *testing.T) {
		t.Parallel()
		ask := func(srv *betterauthtest.Instance, provider any) *betterauthtest.Reply {
			return srv.Client().Post(t, "/id-token/nonce", map[string]any{"provider": provider})
		}
		ask(srv, "github").WantError(t, http.StatusBadRequest, betterauth.ErrIDTokenNonceNotEnabled)
		ask(srv, "apple").WantError(t, http.StatusNotFound, betterauth.ErrProviderNotFound)
		ask(srv, nil).WantError(t, http.StatusBadRequest, betterauth.ErrValidationError)
		// Without the option a nonce is compared, but does not have to come from here.
		free := betterauthtest.New(t)
		free.Client().Post(t, "/sign-in/social", nonceBody(t, free, "own", "own", nil)).Want(t, http.StatusOK)
		// A redirect needs none.
		browser := srv.Client()
		if r := browser.Open(t, oauthApprove(t, srv, oauthBegin(t, browser, "/sign-in/social", "google", nil))); !oauthSignedIn(r) {
			t.Errorf("redirect to %s", r.Header.Get("Location"))
		}
	})
	t.Run("secondary storage", func(t *testing.T) {
		t.Parallel()
		kv := db.NewMemoryKV()
		srv := nonceServer(t, func(c *betterauth.Config) { c.SecondaryStorage = kv })
		nonce := nonceIssue(t, srv)
		if _, ok, err := kv.Get(t.Context(), "verification:id-token-nonce:google:"+nonce); !ok || err != nil {
			t.Errorf("not in the storage: %v", err)
		}
		body := nonceBody(t, srv, nonce, nonce, nil)
		srv.Client().Post(t, "/sign-in/social", body).Want(t, http.StatusOK)
		srv.Client().Post(t, "/sign-in/social", body).WantError(t, http.StatusBadRequest, betterauth.ErrInvalidIDTokenNonce)
	})
	t.Run("refused by a hook", func(t *testing.T) {
		t.Parallel()
		srv := nonceServer(t, func(c *betterauth.Config) {
			c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return betterauth.ErrCancelWrite }
		})
		srv.Client().Post(t, "/id-token/nonce", map[string]any{"provider": "google"}).
			WantError(t, http.StatusInternalServerError, betterauth.ErrFailedToCreateVerification)
	})
}

// TestNonce uses nonces as a plugin does.
func TestNonce(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t)
	nonce, err := srv.IssueNonce(t.Context(), "badge")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.TakeNonce(t.Context(), "other", nonce); !errors.Is(err, betterauth.ErrInvalidIDTokenNonce) {
		t.Errorf("another scope: %v", err)
	}
	for _, want := range []error{nil, betterauth.ErrInvalidIDTokenNonce} {
		if err := srv.TakeNonce(t.Context(), "badge", nonce); !errors.Is(err, want) {
			t.Errorf("got %v, want %v", err, want)
		}
	}
}

// TestFacebookNonce posts an access token in the place of an ID token.
func TestFacebookNonce(t *testing.T) {
	t.Parallel()
	facebook := social.Facebook(social.FacebookConfig{Config: social.Config{ClientID: "test", ClientSecret: "test"}})
	if err := oauth.VerifyIDToken(t.Context(), facebook, "opaque-graph-access-token", ""); err != nil {
		t.Error(err)
	}
	if err := oauth.VerifyIDToken(t.Context(), facebook, "opaque-graph-access-token", "n1"); err == nil {
		t.Error("a token without claims was accepted for a nonce")
	}
}
