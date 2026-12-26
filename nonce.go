package betterauth

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	nonceLength    = 32
	nonceExpiresIn = 5 * time.Minute
)

var noncePattern = regexp.MustCompile(`^[a-zA-Z0-9]{32}$`)

// IssueNonce returns a random value that the client has to bring back within five
// minutes, inside of something that others have signed for it, such as an ID token.
// The scope separates the uses of nonces. [Auth.TakeNonce] accepts it once.
//
// The error is an answer for the client if a hook keeps the nonce from being
// stored.
func (a *Auth) IssueNonce(ctx context.Context, scope string) (string, error) {
	nonce := secret.RandomStringFrom(nonceLength, secret.Alphanumeric)
	err := a.Verifications.Create(ctx, &Verification{
		Identifier: scope + ":" + nonce, Value: scope, ExpiresAt: time.Now().Add(nonceExpiresIn),
	})
	if errors.Is(err, ErrCancelWrite) {
		return "", ErrFailedToCreateVerification.WithStatus(http.StatusInternalServerError)
	}
	return nonce, err
}

// TakeNonce uses up a nonce of [Auth.IssueNonce]. For any other value it returns
// [ErrInvalidIDTokenNonce]. Call it before the signature is checked, so that a
// failed attempt costs the nonce as well, and compare the nonce with the signed one
// afterwards.
func (a *Auth) TakeNonce(ctx context.Context, scope, nonce string) error {
	err := db.ErrNotFound
	if noncePattern.MatchString(nonce) {
		_, err = a.Verifications.Take(ctx, scope+":"+nonce)
	}
	if errors.Is(err, db.ErrNotFound) {
		return ErrInvalidIDTokenNonce.WithStatus(http.StatusBadRequest)
	}
	return err
}

// NonceResult is the answer of endpoints that call [Auth.IssueNonce].
type NonceResult struct {
	Nonce string `json:"nonce"`
}

// IDTokenNonceInput selects the provider of [API.IssueIDTokenNonce].
type IDTokenNonceInput struct {
	// Provider is the id of the provider, such as "google".
	Provider string `json:"provider" msg.type:"Invalid input"`
}

func idTokenNonce(p oauth.Provider) string { return "id-token-nonce:" + p.ID() }

func (a *Auth) issueIDTokenNonce(ctx context.Context, _ *Request, in *IDTokenNonceInput) (NonceResult, error) {
	p, ok := a.Provider(in.Provider)
	if !ok {
		return NonceResult{}, ErrProviderNotFound.WithStatus(http.StatusNotFound)
	}
	if !p.Policy().RequireIssuedNonce {
		return NonceResult{}, ErrIDTokenNonceNotEnabled.WithStatus(http.StatusBadRequest)
	}
	nonce, err := a.IssueNonce(ctx, idTokenNonce(p))
	return NonceResult{Nonce: nonce}, err
}
