package betterauth

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/flight"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

func (a *Auth) accountEndpoints(api *API) {
	refused := map[int]string{http.StatusBadRequest: "Invalid refresh token or provider configuration"}
	api.ListUserAccounts = NewEndpoint(Spec{
		Name: "listUserAccounts", Methods: []string{http.MethodGet}, Path: "/list-accounts", Use: []Middleware{NeedSession},
		Doc: Doc{Description: "List all accounts linked to the user"},
	}, a.listUserAccounts)
	api.LinkSocialAccount = NewEndpoint(Spec{
		Name: "linkSocialAccount", Methods: []string{http.MethodPost}, Path: "/link-social", Use: []Middleware{NeedStoredSession}, NeedsHeader: true,
		Doc: Doc{Description: "Link a social account to the user"},
	}, a.linkSocialAccount)
	api.UnlinkAccount = NewEndpoint(Spec{
		Name: "unlinkAccount", Methods: []string{http.MethodPost}, Path: "/unlink-account", Use: []Middleware{NeedFreshSession},
		Doc: Doc{Description: "Unlink an account"},
	}, a.unlinkAccount)
	api.GetAccessToken = NewEndpoint(Spec{
		Name: "getAccessToken", Methods: []string{http.MethodPost}, Path: "/get-access-token",
		Doc: Doc{Description: "Get a valid access token, doing a refresh if needed", Errors: refused},
	}, a.getAccessToken)
	api.RefreshToken = NewEndpoint(Spec{
		Name: "refreshToken", Methods: []string{http.MethodPost}, Path: "/refresh-token",
		Doc: Doc{Description: "Refresh the access token using a refresh token", Errors: refused},
	}, a.refreshToken)
	api.AccountInfo = NewEndpoint(Spec{
		Name: "accountInfo", Methods: []string{http.MethodGet}, Path: "/account-info",
		Doc: Doc{Description: "Get the account info provided by the provider"},
	}, a.accountInfo)
}

// LinkedAccount is an account of a user without its secrets.
type LinkedAccount struct {
	ID         string    `json:"id"`
	ProviderID string    `json:"providerId"`
	AccountID  string    `json:"accountId"`
	UserID     string    `json:"userId"`
	Scopes     []string  `json:"scopes"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
	Extra      db.Values `json:",embed"`
}

func (a *Auth) listUserAccounts(ctx context.Context, r *Request, _ *None) ([]LinkedAccount, error) {
	accounts, err := a.Accounts.ByUser(ctx, r.Session().User.ID)
	if err != nil {
		return nil, err
	}
	out := make([]LinkedAccount, len(accounts))
	for i, acc := range accounts {
		out[i] = LinkedAccount{
			ID: acc.ID, ProviderID: acc.ProviderID, AccountID: acc.AccountID, UserID: acc.UserID, Scopes: storedScopes(acc.Scope),
			CreatedAt: acc.CreatedAt, UpdatedAt: acc.UpdatedAt, Extra: visible(a.Accounts.columns, acc.Extra),
		}
	}
	return out, nil
}

// storedScopes splits the scope column.
func storedScopes(scope *string) []string {
	scopes := []string{}
	for s := range strings.SplitSeq(deref(scope), ",") {
		if s = js.TrimSpace(s); s != "" {
			scopes = append(scopes, s)
		}
	}
	return scopes
}

// LinkSocialInput selects the provider of [API.LinkSocialAccount]. The current
// session must be in the store, a cached one is not enough. See
// [SignInSocialInput] for the fields.
type LinkSocialInput struct {
	Provider         string `json:"provider" msg.type:"Invalid input"`
	CallbackURL      string `json:"callbackURL" check:"optional" doc:"The URL to redirect to after the user has signed in"`
	ErrorCallbackURL string `json:"errorCallbackURL" check:"optional" doc:"The URL to redirect to if there is an error during the link process"`
	DisableRedirect  bool   `json:"disableRedirect" check:"optional" doc:"Disable automatic redirection to the provider. Useful for handling the redirection yourself"`
	// IDToken links the account without a redirect.
	IDToken          *IDTokenInput       `json:"idToken"`
	Scopes           []string            `json:"scopes" check:"optional" doc:"Additional scopes to request from the provider"`
	RequestSignUp    bool                `json:"requestSignUp" check:"optional"`
	LoginHint        string              `json:"loginHint" check:"optional" doc:"The login hint to use for the authorization code request"`
	AdditionalParams AuthorizationParams `json:"additionalParams" check:"optional" doc:"Extra query parameters to append to the provider authorization URL (e.g. Cognito identity_provider, Google hd)."`
	AdditionalData   map[string]any      `json:"additionalData" check:"optional"`
}

// LinkSocialResult has the URL to send the user to, or Status if the account is
// linked already, see [API.LinkSocialAccount].
type LinkSocialResult struct {
	URL      string `json:"url"`
	Status   bool   `json:"status,omitzero"`
	Redirect bool   `json:"redirect"`
}

func (a *Auth) linkSocialAccount(ctx context.Context, r *Request, in *LinkSocialInput) (LinkSocialResult, error) {
	p, err := a.signInProvider(ctx, in.Provider)
	if err != nil {
		return LinkSocialResult{}, err
	}
	if in.IDToken != nil {
		if err := a.linkIDToken(ctx, r, p, in.IDToken); err != nil {
			return LinkSocialResult{}, err
		}
		return LinkSocialResult{Status: true}, nil
	}
	target, err := r.OAuth().Start(ctx, p, &OAuthState{
		CallbackURL: in.CallbackURL, ErrorURL: in.ErrorCallbackURL, RequestSignUp: in.RequestSignUp,
		Link: r.OAuth().NewLink(r.Session()), ClientData: in.AdditionalData,
	}, oauth.AuthorizationRequest{Scopes: in.Scopes, LoginHint: in.LoginHint, Extra: in.AdditionalParams.Query()})
	if err != nil {
		return LinkSocialResult{}, err
	}
	if !in.DisableRedirect {
		r.ResponseHeader().Set("Location", target.String())
	}
	return LinkSocialResult{URL: target.String(), Redirect: !in.DisableRedirect}, nil
}

// linkIDToken adds the account of a posted ID token to the user of the session.
func (a *Auth) linkIDToken(ctx context.Context, r *Request, p oauth.Provider, in *IDTokenInput) error {
	user := &r.Session().User
	profile, tokens, err := a.verifyIDToken(ctx, p, in, oauth.ProfileHint{})
	if err != nil {
		return err
	}
	id := NewExternalIdentity(p.ID(), profile, tokens)
	key := AccountKey{p.ID(), profile.Subject}
	unlock, err := a.lockIdentity(ctx, key)
	if err != nil {
		return err
	}
	defer unlock()
	find := func() (*Account, error) {
		acc, err := a.Accounts.ByKey(ctx, key)
		if errors.Is(err, db.ErrNotFound) {
			return nil, nil
		}
		if err == nil && acc.UserID != user.ID {
			return nil, ErrSocialAccountAlreadyLinked.WithStatus(http.StatusConflict)
		}
		return acc, err
	}
	existing, err := find()
	if err != nil {
		return err
	}
	if existing == nil {
		if err := a.mayLink(ctx, r, id, user); err != nil {
			return err
		}
	}
	if id.Account.Extra, err = a.accountFields(ctx, p, tokens, profile); err != nil {
		return err
	}
	if existing == nil {
		var acc *Account
		if acc, err = a.newAccount(ctx, id, user.ID); err != nil {
			return err
		}
		err = a.Accounts.Create(ctx, acc)
		if errors.Is(err, db.ErrUnique) && !db.InTransaction(ctx) { // another server was faster
			other, lookup := find()
			if lookup != nil {
				return lookup
			}
			if other != nil {
				existing, err = other, nil
			}
		}
		if err != nil && !errors.Is(err, ErrCancelWrite) {
			return &Error{Status: http.StatusExpectationFailed, Code: "LINKING_FAILED", Message: "Account not linked - unable to create account", Err: err}
		}
	}
	if existing != nil {
		if _, err := a.Accounts.Update(ctx, existing.ID, a.accountPatch(id)); err != nil && !notWritten(err) {
			return err
		}
	}
	a.copyProfile(ctx, user.ID, profile)
	return nil
}

// mayLink applies the rules for a new account of a signed-in user.
func (a *Auth) mayLink(ctx context.Context, r *Request, id *ExternalIdentity, user *User) error {
	linking, p := &a.config.Account.Linking, &id.Profile
	trusted, err := r.OAuth().TrustsProvider(ctx, id.Account.ProviderID)
	if err != nil {
		return err
	}
	if !trusted && !p.EmailVerified || linking.Disabled {
		return &Error{Status: http.StatusUnauthorized, Code: "LINKING_NOT_ALLOWED", Message: "Account not linked - linking not allowed"}
	}
	if !linking.AllowDifferentEmails && js.ToLower(p.Email) != js.ToLower(user.Email) {
		return &Error{Status: http.StatusUnauthorized, Code: "LINKING_DIFFERENT_EMAILS_NOT_ALLOWED", Message: "Account not linked - different emails not allowed"}
	}
	src := ProvisioningSource{Action: ActionLinkAccount, Method: MethodOAuth, ProviderID: id.Account.ProviderID, Profile: p.Raw}
	return a.Users.Validate(ctx, id.user(user.ID), src)
}

// UnlinkAccountInput names an account of the current user, see
// [API.UnlinkAccount].
type UnlinkAccountInput struct {
	// ID is LinkedAccount.ID, not the id at the provider.
	ID string `json:"accountId" doc:"The Better Auth account ID to unlink"`
}

func (a *Auth) unlinkAccount(ctx context.Context, r *Request, in *UnlinkAccountInput) (StatusResult, error) {
	accounts, err := a.Accounts.ByUser(ctx, r.Session().User.ID)
	if err != nil {
		return StatusResult{}, err
	}
	if len(accounts) == 1 && !a.config.Account.Linking.AllowUnlinkingAll {
		return StatusResult{}, ErrFailedToUnlinkLastAccount.WithStatus(http.StatusBadRequest)
	}
	if !slices.ContainsFunc(accounts, func(acc Account) bool { return acc.ID == in.ID }) {
		return StatusResult{}, ErrAccountNotFound.WithStatus(http.StatusBadRequest)
	}
	return StatusResult{Status: true}, a.Accounts.Delete(ctx, in.ID)
}

// AccountSelector names an account in exactly one way. [SelectAccount] and
// [SelectAccountCookie] create one.
type AccountSelector struct {
	_      struct{} `check:"union"`
	ByID   *accountByID
	Cookie *accountInCookie
}

// accountByID selects an account in the database.
type accountByID struct {
	_ struct{} `check:"strict"`
	// ID is LinkedAccount.ID, not the id at the provider.
	ID string `json:"accountId" doc:"The Better Auth account ID"`
	// UserID is the owner, for calls from Go without a session.
	UserID string `json:"userId" check:"optional" doc:"The user ID associated with the account"`
}

// accountInCookie selects the account of the last sign-in, which the browser
// keeps if AccountConfig.StoreInCookie is set.
type accountInCookie struct {
	_                struct{} `check:"strict"`
	UseAccountCookie bool     `json:"useAccountCookie" check:"oneof=true" doc:"Select the current OAuth account from its signed cookie"`
	UserID           string   `json:"userId" check:"optional" doc:"The user ID associated with the account"`
}

// SelectAccount selects an account by LinkedAccount.ID. The user id is needed in
// calls from Go without a session, and ignored otherwise.
func SelectAccount(accountID, userID string) AccountSelector {
	return AccountSelector{ByID: &accountByID{ID: accountID, UserID: userID}}
}

// SelectAccountCookie selects the account in the cookie of the request.
func SelectAccountCookie() AccountSelector {
	return AccountSelector{Cookie: &accountInCookie{UseAccountCookie: true}}
}

// find returns the account and whether it came from the cookie.
func (sel *AccountSelector) find(ctx context.Context, r *Request) (acc *Account, cookie bool, err error) {
	var userID string
	if sel.ByID != nil {
		userID = sel.ByID.UserID
	} else {
		userID = sel.Cookie.UserID
	}
	// These endpoints hand out access to other services, so a revoked session
	// must not live on in the cache.
	s, err := r.AuthenticateStored(ctx)
	switch {
	case err != nil:
		return nil, false, err
	case s != nil:
		userID = s.User.ID
	case !r.Trusted():
		return nil, false, &Error{Status: http.StatusUnauthorized}
	case userID == "":
		return nil, false, &Error{Status: http.StatusBadRequest, Code: "USER_ID_OR_SESSION_REQUIRED", Message: "Either userId or session is required"}
	}

	a := r.auth
	if sel.ByID != nil {
		accounts, err := a.Accounts.ByUser(ctx, userID)
		if err != nil {
			return nil, false, err
		}
		if i := slices.IndexFunc(accounts, func(acc Account) bool { return acc.ID == sel.ByID.ID }); i >= 0 {
			return &accounts[i], false, nil
		}
	} else if a.config.Account.StoreInCookie {
		// Without a database the same person has another user id on every
		// server, and the cookie is all there is to go by.
		if acc := r.OAuth().AccountCookie(); acc != nil && (!a.hasDatabase || acc.UserID == userID) {
			return acc, true, nil
		}
	}
	return nil, false, ErrAccountNotFound.WithStatus(http.StatusBadRequest)
}

// AccessTokenResult is a valid access token of a provider. [API.GetAccessToken]
// has refreshed it if it had expired.
type AccessTokenResult struct {
	AccessToken          string    `json:"accessToken"`
	AccessTokenExpiresAt time.Time `json:"accessTokenExpiresAt,omitzero"`
	Scopes               []string  `json:"scopes"`
	IDToken              *string   `json:"idToken,omitzero"`
}

func (a *Auth) getAccessToken(ctx context.Context, r *Request, in *AccountSelector) (AccessTokenResult, error) {
	acc, cookie, err := in.find(ctx, r)
	if err != nil {
		return AccessTokenResult{}, err
	}
	return a.validAccessToken(ctx, r, acc, cookie)
}

// tokenLeeway is the remaining lifetime at which an access token is refreshed.
const tokenLeeway = 5 * time.Second

// validAccessToken returns the access token of an account, after refreshing it
// if it has expired.
func (a *Auth) validAccessToken(ctx context.Context, r *Request, acc *Account, cookie bool) (AccessTokenResult, error) {
	p, ok := a.Provider(acc.ProviderID)
	if !ok {
		return AccessTokenResult{}, providerNotSupported(acc.ProviderID)
	}
	failed := func(err error) error {
		return &Error{Status: http.StatusBadRequest, Code: "FAILED_TO_GET_ACCESS_TOKEN", Message: "Failed to get a valid access token", Err: err}
	}
	out := AccessTokenResult{Scopes: storedScopes(acc.Scope), IDToken: acc.IDToken}
	if acc.AccessTokenExpiresAt != nil {
		out.AccessTokenExpiresAt = *acc.AccessTokenExpiresAt
	}
	var res *refreshed
	if deref(acc.RefreshToken) != "" && expiresSoon(acc.AccessTokenExpiresAt) {
		var err error
		// Without support for refreshing, the stored token is all there is.
		if res, err = a.refreshAccount(ctx, p, acc, cookie); err != nil && !errors.Is(err, errors.ErrUnsupported) {
			return AccessTokenResult{}, failed(err)
		}
	}
	if res != nil {
		if err := r.OAuth().SetAccountCookie(res.account); err != nil {
			return AccessTokenResult{}, failed(err)
		}
		if !res.tokens.AccessTokenExpiresAt.IsZero() {
			out.AccessTokenExpiresAt = res.tokens.AccessTokenExpiresAt
		}
		if res.tokens.IDToken != "" {
			out.IDToken = &res.tokens.IDToken
		}
		out.AccessToken = res.tokens.AccessToken
		return out, nil
	}
	token, err := a.openToken(deref(acc.AccessToken))
	if err != nil {
		return AccessTokenResult{}, failed(err)
	}
	out.AccessToken = token
	return out, nil
}

func expiresSoon(t *time.Time) bool { return t != nil && time.Until(*t) < tokenLeeway }

func providerNotSupported(id string) error {
	return &Error{Status: http.StatusBadRequest, Code: "PROVIDER_NOT_SUPPORTED", Message: "Provider " + id + " is not supported."}
}

// refreshed is the outcome of a refresh.
type refreshed struct {
	tokens *oauth.Tokens // in plain text; RefreshToken is always set
	// account has the new tokens as they are stored.
	account *Account
}

// refreshAccount gets new tokens from the provider and stores them. Providers
// that rotate refresh tokens accept each of them once, and some revoke
// everything when they see one again, so requests at the same time share a
// refresh. The account comes from the database unless cookie is set.
func (a *Auth) refreshAccount(ctx context.Context, provider oauth.Provider, acc *Account, cookie bool) (*refreshed, error) {
	p, ok := provider.(oauth.Refresher)
	if !ok {
		return nil, errors.ErrUnsupported
	}
	if db.InTransaction(ctx) {
		return a.refreshOnce(ctx, p, acc, cookie)
	}
	return flight.Do(ctx, &a.refreshes, acc.ID+"\x00"+deref(acc.RefreshToken), func(ctx context.Context) (*refreshed, error) {
		ctx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		return a.refreshOnce(ctx, p, acc, cookie)
	})
}

func (a *Auth) refreshOnce(ctx context.Context, p oauth.Refresher, acc *Account, cookie bool) (*refreshed, error) {
	if !cookie {
		if res := a.refreshedMeanwhile(ctx, acc); res != nil {
			return res, nil
		}
	}
	sent, err := a.openToken(deref(acc.RefreshToken))
	if err != nil {
		return nil, err
	}
	answer, err := p.Refresh(ctx, sent)
	if err == nil && answer == nil {
		err = errors.New("the provider returned no tokens")
	}
	if err != nil {
		if !cookie {
			if res := a.refreshedMeanwhile(ctx, acc); res != nil {
				return res, nil
			}
		}
		return nil, err
	}
	tokens, next := *answer, *acc
	next.AccessToken = a.sealToken(&tokens.AccessToken)
	next.AccessTokenExpiresAt = optional(tokens.AccessTokenExpiresAt)
	set := db.Patch{"accessToken": *next.AccessToken, "refreshToken": *acc.RefreshToken}
	if next.AccessTokenExpiresAt != nil {
		set["accessTokenExpiresAt"] = tokens.AccessTokenExpiresAt
	}
	if tokens.RefreshToken == "" {
		tokens.RefreshToken = sent
	} else {
		next.RefreshToken = a.sealToken(&tokens.RefreshToken)
		set["refreshToken"] = *next.RefreshToken
	}
	if !tokens.RefreshTokenExpiresAt.IsZero() {
		next.RefreshTokenExpiresAt = &tokens.RefreshTokenExpiresAt
	}
	if next.RefreshTokenExpiresAt != nil {
		set["refreshTokenExpiresAt"] = *next.RefreshTokenExpiresAt
	}
	if tokens.IDToken != "" {
		next.IDToken = &tokens.IDToken
	}
	if next.IDToken != nil {
		set["idToken"] = *next.IDToken
	}
	// The scope stays: the answer may name fewer than the user has granted.
	if acc.ID != "" {
		stored, err := a.Accounts.Update(ctx, acc.ID, set)
		if err != nil && !notWritten(err) {
			return nil, err
		}
		if err == nil {
			next = *stored
		}
	}
	return &refreshed{&tokens, &next}, nil
}

// refreshedMeanwhile returns the stored tokens of acc if another request has
// replaced them since it was loaded, else nil.
func (a *Auth) refreshedMeanwhile(ctx context.Context, acc *Account) *refreshed {
	current, err := a.conn.First[Account](ctx, db.Eq("id", acc.ID))
	if err != nil || deref(current.RefreshToken) == "" || deref(current.RefreshToken) == deref(acc.RefreshToken) || expiresSoon(current.AccessTokenExpiresAt) {
		return nil
	}
	access, err1 := a.openToken(deref(current.AccessToken))
	refresh, err2 := a.openToken(deref(current.RefreshToken))
	if err1 != nil || err2 != nil || access == "" {
		return nil
	}
	tokens := &oauth.Tokens{AccessToken: access, RefreshToken: refresh, IDToken: deref(current.IDToken)}
	if current.AccessTokenExpiresAt != nil {
		tokens.AccessTokenExpiresAt = *current.AccessTokenExpiresAt
	}
	return &refreshed{tokens, current}
}

// RefreshTokenResult holds the tokens a provider has issued for a refresh
// token, see [API.RefreshToken].
type RefreshTokenResult struct {
	AccessToken          string    `json:"accessToken"`
	RefreshToken         string    `json:"refreshToken"`
	AccessTokenExpiresAt time.Time `json:"accessTokenExpiresAt,omitzero"`
	// Without a database, what is not known is absent instead of null.
	RefreshTokenExpiresAt opt.Value[time.Time] `json:"refreshTokenExpiresAt,omitzero"`
	Scope                 opt.Value[string]    `json:"scope,omitzero"`
	IDToken               opt.Value[string]    `json:"idToken,omitzero"`
	ProviderID            string               `json:"providerId"`
	AccountID             string               `json:"accountId"`
}

func (a *Auth) refreshToken(ctx context.Context, r *Request, in *AccountSelector) (RefreshTokenResult, error) {
	acc, cookie, err := in.find(ctx, r)
	if err != nil {
		return RefreshTokenResult{}, err
	}
	p, ok := a.Provider(acc.ProviderID)
	if !ok {
		return RefreshTokenResult{}, providerNotSupported(acc.ProviderID)
	}
	unsupported := &Error{Status: http.StatusBadRequest, Code: "TOKEN_REFRESH_NOT_SUPPORTED", Message: "Provider " + acc.ProviderID + " does not support token refreshing."}
	if deref(acc.RefreshToken) == "" {
		if !canRefresh(ctx, p) {
			return RefreshTokenResult{}, unsupported
		}
		return RefreshTokenResult{}, &Error{Status: http.StatusBadRequest, Code: "REFRESH_TOKEN_NOT_FOUND", Message: "Refresh token not found"}
	}
	res, err := a.refreshAccount(ctx, p, acc, cookie)
	if errors.Is(err, errors.ErrUnsupported) {
		return RefreshTokenResult{}, unsupported
	}
	if err == nil && cookie {
		err = r.OAuth().SetAccountCookie(res.account)
	}
	if err != nil {
		return RefreshTokenResult{}, &Error{Status: http.StatusBadRequest, Code: "FAILED_TO_REFRESH_ACCESS_TOKEN", Message: "Failed to refresh access token", Err: err}
	}
	return RefreshTokenResult{
		AccessToken: res.tokens.AccessToken, RefreshToken: res.tokens.RefreshToken, AccessTokenExpiresAt: res.tokens.AccessTokenExpiresAt,
		RefreshTokenExpiresAt: stored(a, res.account.RefreshTokenExpiresAt), Scope: stored(a, cmp.Or(res.account.Scope, acc.Scope)),
		IDToken: stored(a, res.account.IDToken), ProviderID: acc.ProviderID, AccountID: acc.ID,
	}, nil
}

func canRefresh(ctx context.Context, p oauth.Provider) bool {
	r, ok := p.(oauth.Refresher)
	if !ok {
		return false
	}
	_, err := r.Refresh(ctx, "")
	return !errors.Is(err, errors.ErrUnsupported)
}

// stored returns the value of a column for a response.
func stored[T any](a *Auth, v *T) opt.Value[T] {
	if v == nil && !a.hasDatabase {
		return opt.Value[T]{}
	}
	return opt.FromPtr(v)
}

// AccountInfoInput selects the account whose user [API.AccountInfo] loads from
// the provider.
type AccountInfoInput struct {
	AccountSelector `query:",embed"`
}

// AccountInfoResult is what a provider says about the user of an account, see
// [API.AccountInfo].
type AccountInfoResult struct {
	User    ExternalUser `json:"user"`
	Account AccountRef   `json:"account"`
	// Data is what the provider has sent.
	Data map[string]any `json:"data"`
}

// ExternalUser is a user as a provider describes it.
type ExternalUser struct {
	Name          string         `json:"name,omitzero"`
	Email         *string        `json:"email"`
	Image         string         `json:"image,omitzero"`
	EmailVerified bool           `json:"emailVerified"`
	Extra         map[string]any `json:",embed"`
}

// AccountRef names a stored account.
type AccountRef struct {
	ID         string `json:"id"`
	ProviderID string `json:"providerId"`
	AccountID  string `json:"accountId"`
}

func (a *Auth) accountInfo(ctx context.Context, r *Request, in *AccountInfoInput) (AccountInfoResult, error) {
	acc, cookie, err := in.find(ctx, r)
	if err != nil {
		return AccountInfoResult{}, err
	}
	p, ok := a.Provider(acc.ProviderID)
	if !ok {
		return AccountInfoResult{}, &Error{Status: http.StatusBadRequest, Code: "PROVIDER_NOT_CONFIGURED", Message: "Account is not associated with a configured social provider."}
	}
	token, err := a.validAccessToken(ctx, r, acc, cookie)
	if err != nil {
		return AccountInfoResult{}, err
	}
	if token.AccessToken == "" {
		return AccountInfoResult{}, &Error{Status: http.StatusBadRequest, Code: "ACCESS_TOKEN_NOT_FOUND", Message: "Access token not found"}
	}
	profile, err := p.Profile(ctx, &oauth.Tokens{
		AccessToken: token.AccessToken, AccessTokenExpiresAt: token.AccessTokenExpiresAt, IDToken: deref(token.IDToken), Scopes: token.Scopes,
	}, oauth.ProfileHint{})
	if err != nil && !errors.Is(err, oauth.ErrNoProfile) {
		return AccountInfoResult{}, err
	}
	if err != nil || profile == nil {
		return AccountInfoResult{}, ErrFailedToGetUserInfo.WithStatus(http.StatusUnauthorized).Because(err)
	}
	extra := maps.Clone(profile.Extra)
	for _, own := range []string{"name", "email", "image", "emailVerified"} {
		delete(extra, own)
	}
	return AccountInfoResult{
		User: ExternalUser{
			Name: profile.Name, Email: optional(profile.Email), Image: profile.Image, EmailVerified: profile.EmailVerified, Extra: extra,
		},
		Account: AccountRef{ID: acc.ID, ProviderID: acc.ProviderID, AccountID: acc.AccountID},
		Data:    profile.Raw,
	}, nil
}
