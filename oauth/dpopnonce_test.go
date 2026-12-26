package oauth_test

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const nonceSecret = "dpop-nonce-secret-that-is-long-enough"

func newNonces(t *testing.T, value string, lifetime time.Duration) *oauth.DPoPNonces {
	t.Helper()
	keys, err := secret.New(value)
	if err != nil {
		t.Fatal(err)
	}
	return oauth.NewDPoPNonces(keys, lifetime)
}

func TestDPoPNonceFormat(t *testing.T) {
	t.Parallel()
	nonces := newNonces(t, nonceSecret, 0)
	if nonce := nonces.Issue(); !regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]+$`).MatchString(nonce) { // RFC 9449 §8.1
		t.Errorf("nonce = %q", nonce)
	}
	// createDpopNonce of better-auth 1.8.0-beta.13 returns this for the same secret
	// and time.
	const theirs = "AAAAAGtJ0gA.lE5Eaft-DByuf-2h5__-zuKE7IVn0lyJVL9hIjtGJVk"
	at := time.Unix(1_800_000_000, 0)
	c := oauth.DPoPCheck{
		Proof:  customProof(t, ecKey(), nil, map[string]any{"iat": at.Unix(), "nonce": theirs}),
		Method: "GET", URL: resourceURL, Time: at,
	}
	proof, err := oauth.DPoPPolicy{Nonces: nonces}.VerifyProof(t.Context(), c)
	if err != nil || proof.Nonce != theirs {
		t.Errorf("proof = %+v, error = %v", proof, err)
	}
	// A rotation starts with a new secret and does not accept nonces of the old one.
	rotated, err := secret.NewVersioned([]secret.Version{{Number: 2, Value: "new"}, {Number: 1, Value: nonceSecret}}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = oauth.DPoPPolicy{Nonces: oauth.NewDPoPNonces(rotated, 0)}.VerifyProof(t.Context(), c)
	wantCode(t, err, oauth.CodeUseDPoPNonce, "invalid or expired")
}

func TestDPoPNonces(t *testing.T) {
	t.Parallel()
	const none = "DPoP proof must include a server-provided nonce"
	const invalid = "DPoP proof nonce is invalid or expired"
	verify := func(t *testing.T, policy oauth.DPoPPolicy, claims map[string]any) error {
		t.Helper()
		_, err := policy.VerifyProof(t.Context(), oauth.DPoPCheck{Proof: customProof(t, ecKey(), nil, claims), Method: "GET", URL: resourceURL})
		return err
	}
	issue := func(t *testing.T, value string) string { return newNonces(t, value, 0).Issue() }

	t.Run("lifetime", func(t *testing.T) {
		t.Parallel()
		for lifetime, want := range map[time.Duration]time.Duration{0: 5 * time.Minute, time.Minute: time.Minute} {
			synctest.Test(t, func(t *testing.T) {
				policy := oauth.DPoPPolicy{Nonces: newNonces(t, nonceSecret, lifetime)}
				nonce := map[string]any{"nonce": policy.Nonces.Issue()}
				time.Sleep(want)
				if err := verify(t, policy, nonce); err != nil {
					t.Error(err)
				}
				time.Sleep(time.Second)
				wantCode(t, verify(t, policy, nonce), oauth.CodeUseDPoPNonce, invalid)
			})
		}
	})
	t.Run("clocks that differ", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(time.Hour)
			nonces := newNonces(t, nonceSecret, 0)
			nonce, now := nonces.Issue(), time.Now()
			check := func(before time.Duration) error {
				at := now.Add(-before)
				_, err := oauth.DPoPPolicy{Nonces: nonces}.VerifyProof(t.Context(), oauth.DPoPCheck{
					Proof: customProof(t, ecKey(), nil, map[string]any{"nonce": nonce, "iat": at.Unix()}), Method: "GET", URL: resourceURL, Time: at,
				})
				return err
			}
			if err := check(time.Minute); err != nil {
				t.Error(err)
			}
			wantCode(t, check(61*time.Second), oauth.CodeUseDPoPNonce, invalid)
		})
	})

	policy := oauth.DPoPPolicy{Nonces: newNonces(t, nonceSecret, 0)}
	stamp, _, _ := strings.Cut(issue(t, nonceSecret), ".")
	_, mac, _ := strings.Cut("AAAAAGtJ0gA.lE5Eaft-DByuf-2h5__-zuKE7IVn0lyJVL9hIjtGJVk", ".")
	for name, tt := range map[string]struct {
		claims     map[string]any
		code, want string
	}{
		"none":                 {nil, oauth.CodeUseDPoPNonce, none},
		"of another secret":    {map[string]any{"nonce": issue(t, "another deployment")}, oauth.CodeUseDPoPNonce, invalid},
		"with another time":    {map[string]any{"nonce": stamp + "." + mac}, oauth.CodeUseDPoPNonce, invalid},
		"text":                 {map[string]any{"nonce": "not-a-nonce"}, oauth.CodeUseDPoPNonce, invalid},
		"three parts":          {map[string]any{"nonce": "a.b.c"}, oauth.CodeUseDPoPNonce, invalid},
		"no signature":         {map[string]any{"nonce": "AAAAAAAAAAA."}, oauth.CodeUseDPoPNonce, invalid},
		"no time":              {map[string]any{"nonce": ".AAAAAAAAAAA"}, oauth.CodeUseDPoPNonce, invalid},
		"long":                 {map[string]any{"nonce": strings.Repeat("x", 200)}, oauth.CodeUseDPoPNonce, invalid},
		"a number":             {map[string]any{"nonce": 123}, oauth.CodeInvalidDPoPProof, "nonce must be a non-empty string"},
		"empty":                {map[string]any{"nonce": ""}, oauth.CodeInvalidDPoPProof, "nonce must be a non-empty string"},
		"none and wrong claim": {map[string]any{"htm": "POST"}, oauth.CodeInvalidDPoPProof, "htm does not match"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantCode(t, verify(t, policy, tt.claims), tt.code, tt.want)
		})
	}

	t.Run("a refused proof is not used up", func(t *testing.T) {
		t.Parallel()
		p := oauth.DPoPPolicy{Nonces: policy.Nonces, Replays: oauth.ReplayStoreFunc(func(context.Context, string, time.Time) (bool, error) {
			t.Error("the proof was recorded")
			return true, nil
		})}
		wantCode(t, verify(t, p, nil), oauth.CodeUseDPoPNonce, none)
	})
	t.Run("one nonce for several proofs", func(t *testing.T) {
		t.Parallel()
		p := oauth.DPoPPolicy{Nonces: policy.Nonces, Replays: new(oauth.MemoryReplayStore)}
		nonce := p.Nonces.Issue()
		for _, id := range []string{"first", "second"} {
			if err := verify(t, p, map[string]any{"nonce": nonce, "jti": id}); err != nil {
				t.Error(err)
			}
		}
		wantCode(t, verify(t, p, map[string]any{"nonce": nonce, "jti": "first"}), oauth.CodeInvalidDPoPProof, "already been used")
	})
	t.Run("binding", func(t *testing.T) {
		t.Parallel()
		claims := map[string]any{"cnf": map[string]any{"jkt": thumbprint(t, ecKey())}}
		err := policy.EnforceBinding(t.Context(), claims, oauth.Authorization{Scheme: oauth.SchemeDPoP, Token: accessToken},
			oauth.DPoPCheck{Proof: newProof(t, ecKey(), accessToken), Method: "GET", URL: resourceURL})
		wantCode(t, err, oauth.CodeUseDPoPNonce, none)
		if err := policy.EnforceBinding(t.Context(), nil, oauth.Authorization{Scheme: oauth.SchemeBearer, Token: accessToken}, oauth.DPoPCheck{}); err != nil {
			t.Error(err)
		}
	})
}

func TestDPoPNonceCheck(t *testing.T) {
	t.Parallel()
	nonces := newNonces(t, nonceSecret, 0)
	proof := func(claims map[string]any) string { return customProof(t, ecKey(), nil, claims) }
	current, now := proof(map[string]any{"nonce": nonces.Issue()}), time.Now()
	for name, tt := range map[string]struct {
		proof string
		at    time.Time
		want  bool
	}{
		"none":                    {proof: proof(nil)},
		"current":                 {proof: current, want: true},
		"at the time it is given": {proof: current, at: now.Add(299 * time.Second), want: true},
		"too late":                {proof: current, at: now.Add(302 * time.Second)},
		"no proof at all":         {proof: "not-a-jwt", want: true},
		"no text":                 {proof: proof(map[string]any{"nonce": 42}), want: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := nonces.Check(tt.proof, tt.at)
			if tt.want && err != nil {
				t.Error(err)
			}
			if !tt.want {
				wantCode(t, err, oauth.CodeUseDPoPNonce, "")
			}
		})
	}
}

func TestDPoPNonceHeader(t *testing.T) {
	t.Parallel()
	h := http.Header{"Access-Control-Expose-Headers": {"X-Request-Id, dpop-nonce", "", "X-Other"}, "Cache-Control": {"max-age=60"}}
	newNonces(t, nonceSecret, 0).SetHeader(h)
	if got := h["Access-Control-Expose-Headers"]; len(got) != 1 || got[0] != "X-Request-Id, dpop-nonce, X-Other" {
		t.Errorf("exposed headers = %q", got)
	}
	if h.Get("Dpop-Nonce") == "" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("header = %v", h)
	}
}
