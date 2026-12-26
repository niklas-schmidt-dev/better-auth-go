package betterauth

import (
	"context"
	"errors"
	"slices"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

type signOutAPI struct {
	SignOut *Endpoint[SignOutInput, *SignOutResult]
}

// SignOutInput is the input of sign-out. Its fields concern the logout at the
// identity provider.
type SignOutInput struct {
	_               struct{} `check:"optional"`
	CallbackURL     *string  `json:"callbackURL" doc:"The URL to redirect to after provider logout"`
	DisableRedirect *bool    `json:"disableRedirect" doc:"Return the provider logout URL without redirecting"`
	State           *string  `json:"state" doc:"State to pass to the provider logout endpoint"`
}

// SignOutResult is the output of sign-out. URL and Redirect are set if the user
// signed in with a provider that has a logout page.
type SignOutResult struct {
	Success  bool   `json:"success"`
	URL      string `json:"url,omitzero"`
	Redirect *bool  `json:"redirect,omitzero"`
}

func newSignOutAPI(a *Auth) signOutAPI {
	return signOutAPI{SignOut: NewEndpoint(Spec{
		Name: "signOut", Methods: []string{"POST"}, Path: "/sign-out", NeedsHeader: true,
		Doc: Doc{Description: "Sign out the current user"},
	}, a.signOut)}
}

// signOut always deletes the cookies. A store that fails is logged, since the
// browser must not stay signed in because of it.
func (a *Auth) signOut(ctx context.Context, r *Request, in *SignOutInput) (*SignOutResult, error) {
	var s *SessionUser
	if token, ok := r.SignedCookie(r.sessionCookies().token.Name); ok {
		var err error
		if s, err = a.Sessions.Get(ctx, token); err != nil && !errors.Is(err, db.ErrNotFound) {
			a.log.ErrorContext(ctx, "failed to read the session to sign out", "error", err)
		}
		if err := a.Sessions.Delete(ctx, token); err != nil {
			a.log.ErrorContext(ctx, "failed to delete the session to sign out", "error", err)
		}
	}
	if err := r.EndSession(); err != nil {
		return nil, err
	}
	res := &SignOutResult{Success: true}
	if s == nil {
		return res, nil
	}
	location, err := a.providerLogout(ctx, r, s.User.ID, in)
	if err != nil {
		a.log.ErrorContext(ctx, "failed to create the logout URL of the provider", "error", err)
	}
	if location != "" {
		redirect := in.DisableRedirect == nil || !*in.DisableRedirect
		if redirect {
			r.ResponseHeader().Set("Location", location)
		}
		res.URL, res.Redirect = location, &redirect
	}
	return res, nil
}

// providerLogout returns the logout page of the provider the user has used
// last, or "".
func (a *Auth) providerLogout(ctx context.Context, r *Request, userID string, in *SignOutInput) (string, error) {
	enders := map[string]oauth.EndSessionURLer{}
	for _, p := range a.providers {
		if e, ok := p.(oauth.EndSessionURLer); ok {
			enders[p.ID()] = e
		}
	}
	if len(enders) == 0 {
		return "", nil
	}
	accounts, err := a.Accounts.ByUser(ctx, userID)
	if err != nil {
		return "", err
	}
	slices.SortStableFunc(accounts, func(x, y Account) int { return y.UpdatedAt.Compare(x.UpdatedAt) })
	var req oauth.EndSessionRequest
	if in.CallbackURL != nil && *in.CallbackURL != "" {
		base, err := netx.ParseURL(r.baseURL)
		if err != nil {
			return "", err
		}
		target, err := base.Resolve(*in.CallbackURL)
		if err != nil {
			return "", err
		}
		req.PostLogoutRedirectURI = target.String()
	}
	if in.State != nil {
		req.State = *in.State
	}
	for i := range accounts {
		id := accounts[i].ProviderID
		provider := enders[id]
		if provider == nil {
			continue
		}
		delete(enders, id) // only the latest account of a provider counts
		if req.IDToken = ""; accounts[i].IDToken != nil {
			req.IDToken = *accounts[i].IDToken
		}
		u, err := provider.EndSessionURL(ctx, req)
		if err != nil {
			a.log.ErrorContext(ctx, "failed to create the logout URL of the provider", "provider", id, "error", err)
			continue
		}
		if u != nil {
			return u.String(), nil
		}
	}
	return "", nil
}
