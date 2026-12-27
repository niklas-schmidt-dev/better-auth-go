package betterauth

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// ExternalIdentity is a user at an identity provider. Whoever creates one has
// verified that the current user is this one.
type ExternalIdentity struct {
	// Profile is what the provider says about the user.
	Profile oauth.Profile
	// Account describes the account to store: ProviderID, AccountID, the
	// tokens, Scope and additional columns in Extra. Tokens are in plain text
	// here and stored as AccountConfig.EncryptTokens says.
	Account Account
	// Scopes are the granted ones. Linking an account again adds them to those
	// it has.
	Scopes []string
}

// NewExternalIdentity returns the identity with the profile and tokens of a
// provider. The tokens may be nil.
func NewExternalIdentity(providerID string, p *oauth.Profile, t *oauth.Tokens) *ExternalIdentity {
	id := &ExternalIdentity{Profile: *p, Account: Account{ProviderID: providerID, AccountID: p.Subject}}
	if t == nil {
		return id
	}
	acc := &id.Account
	acc.AccessToken, acc.RefreshToken, acc.IDToken = optional(t.AccessToken), optional(t.RefreshToken), optional(t.IDToken)
	acc.AccessTokenExpiresAt, acc.RefreshTokenExpiresAt = optional(t.AccessTokenExpiresAt), optional(t.RefreshTokenExpiresAt)
	if t.Scopes != nil {
		id.Scopes, acc.Scope = t.Scopes, new(strings.Join(t.Scopes, ","))
	}
	return id
}

// optional returns nil for a zero value, else a pointer to it.
func optional[T comparable](v T) *T {
	if v == *new(T) {
		return nil
	}
	return &v
}

// user returns the profile as a user, for UserConfig.Validate.
func (id *ExternalIdentity) user(userID string) *User {
	p := &id.Profile
	return &User{
		ID: userID, Name: p.Name, Email: p.Email, EmailVerified: p.EmailVerified, Image: optional(p.Image), Extra: p.Extra,
	}
}

// sealToken encrypts an OAuth token for storage if that is configured.
func (a *Auth) sealToken(token *string) *string {
	if token == nil || *token == "" || !a.config.Account.EncryptTokens {
		return token
	}
	return new(a.keys.Encrypt(*token))
}

// openToken is the inverse of sealToken. Tokens stored before encryption was
// turned on are returned as they are.
func (a *Auth) openToken(token string) (string, error) {
	if !a.config.Account.EncryptTokens || !secret.IsEncrypted(token) {
		return token, nil
	}
	return a.keys.Decrypt(token)
}

// sealedAccount returns the account of an identity as it is stored.
func (a *Auth) sealedAccount(id *ExternalIdentity, userID string) *Account {
	acc := id.Account
	acc.UserID = userID
	acc.AccessToken, acc.RefreshToken = a.sealToken(acc.AccessToken), a.sealToken(acc.RefreshToken)
	return &acc
}

// newAccount is sealedAccount for an identity that is to be stored for the first
// time. The caller looks for the account again after db.ErrUnique, unless it is in
// a transaction.
func (a *Auth) newAccount(ctx context.Context, id *ExternalIdentity, userID string) (_ *Account, err error) {
	acc := a.sealedAccount(id, userID)
	if acc.ID == "" {
		acc.ID, err = a.Accounts.identityID(ctx, AccountKey{acc.ProviderID, acc.AccountID})
	}
	return acc, err
}

// accountPatch returns the changes to an existing account of the identity. What
// the provider did not send stays. The scope is left out, since the answer to a
// sign-in often covers less than the user has granted.
func (a *Auth) accountPatch(id *ExternalIdentity) db.Patch {
	acc := a.sealedAccount(id, "")
	set := db.Patch{}
	for name, v := range acc.Extra {
		set[name] = v
	}
	set["providerId"] = acc.ProviderID
	for name, v := range map[string]*string{"accessToken": acc.AccessToken, "refreshToken": acc.RefreshToken, "idToken": acc.IDToken} {
		if v != nil {
			set[name] = *v
		}
	}
	for name, v := range map[string]*time.Time{"accessTokenExpiresAt": acc.AccessTokenExpiresAt, "refreshTokenExpiresAt": acc.RefreshTokenExpiresAt} {
		if v != nil {
			set[name] = *v
		}
	}
	return set
}

// NewLink returns the target for adding an account to the user of s. The
// link fails if the session has ended when the user returns.
func (f OAuthFlow) NewLink(s *SessionUser) *OAuthLink {
	r, link := f.r, &OAuthLink{UserID: s.User.ID, Email: s.User.Email}
	if r.auth.stateful {
		link.SealedSession = r.auth.keys.Derive(secret.PurposeOAuthLinkSessionToken).Encrypt(s.Session.Token)
	}
	return link
}

func (a *Auth) linkSessionLives(ctx context.Context, link *OAuthLink) (bool, error) {
	if !a.stateful {
		return true, nil
	}
	if link.SealedSession == "" {
		return false, nil
	}
	token, err := a.keys.Derive(secret.PurposeOAuthLinkSessionToken).Decrypt(link.SealedSession)
	if err != nil {
		return false, nil
	}
	s, err := a.Sessions.Get(ctx, token)
	if errors.Is(err, db.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return s.Session.UserID == link.UserID && s.Session.ExpiresAt.After(time.Now()), nil
}

// Link adds an account to a user who asked for it. A refusal is an
// [*OAuthError].
func (f OAuthFlow) Link(ctx context.Context, link *OAuthLink, id *ExternalIdentity) error {
	r := f.r
	err := r.linkExternal(ctx, link, id)
	r.auth.logOAuthFailure(ctx, id, err)
	return err
}

func (r *Request) linkExternal(ctx context.Context, link *OAuthLink, id *ExternalIdentity) error {
	a, p := r.auth, &id.Profile
	if ok, err := a.linkSessionLives(ctx, link); err != nil {
		return err
	} else if !ok {
		return &OAuthError{Code: OAuthLinkFailed, Err: errors.New("the session that asked for the link has ended")}
	}
	src := ProvisioningSource{Action: ActionLinkAccount, Method: MethodOAuth, ProviderID: id.Account.ProviderID, Profile: p.Raw}
	if err := a.Users.Validate(ctx, id.user(link.UserID), src); err != nil {
		if e, ok := errors.AsType[*Error](err); ok && e.Code != "" {
			return &OAuthError{Code: OAuthCode(e.Code), Description: e.Message}
		}
		return err
	}
	linking := &a.config.Account.Linking
	trusted, err := r.OAuth().TrustsProvider(ctx, id.Account.ProviderID)
	if err != nil {
		return err
	}
	if !trusted && !p.EmailVerified || linking.Disabled {
		return &OAuthError{Code: OAuthLinkFailed, Err: errors.New("the provider is not trusted")}
	}
	if !linking.AllowDifferentEmails && js.ToLower(p.Email) != js.ToLower(link.Email) {
		return &OAuthError{Code: OAuthEmailMismatch}
	}

	key := AccountKey{id.Account.ProviderID, id.Account.AccountID}
	unlock, err := a.lockIdentity(ctx, key)
	if err != nil {
		return err
	}
	defer unlock()
	existing, err := a.Accounts.ByKey(ctx, key)
	if errors.Is(err, db.ErrNotFound) {
		var acc *Account
		if acc, err = a.newAccount(ctx, id, link.UserID); err != nil {
			return err
		}
		err = a.Accounts.Create(withSource(ctx, src), acc)
		if errors.Is(err, db.ErrUnique) && !db.InTransaction(ctx) { // another server was faster
			existing, err = a.Accounts.ByKey(ctx, key)
		}
	}
	switch {
	case errors.Is(err, ErrCancelWrite):
		return &OAuthError{Code: OAuthLinkFailed}
	case err != nil:
		return err
	case existing == nil: // created
	case existing.UserID != link.UserID:
		return &OAuthError{Code: OAuthLinkedToOtherUser}
	default:
		set := a.accountPatch(id)
		stored := ""
		if existing.Scope != nil {
			stored = *existing.Scope
		}
		if scope := oauth.MergeScopes(stored, id.Scopes); scope != "" {
			set["scope"] = scope
		}
		if _, err := a.Accounts.Update(ctx, existing.ID, set); err != nil && !notWritten(err) {
			return err
		}
	}
	a.copyProfile(ctx, link.UserID, p)
	return nil
}

// lockIdentity makes this server handle one sign-in or link of an account at a
// time. Inside a transaction it does nothing: whoever holds the lock may be
// waiting for the database connection of that transaction.
func (a *Auth) lockIdentity(ctx context.Context, key AccountKey) (unlock func(), err error) {
	if db.InTransaction(ctx) {
		return func() {}, nil
	}
	return a.identities.Acquire(ctx, key.ProviderID+":"+key.AccountID)
}

// notWritten reports whether an update changed nothing, because a hook canceled
// it or the row is gone.
func notWritten(err error) bool {
	return errors.Is(err, ErrCancelWrite) || errors.Is(err, db.ErrNotFound)
}

// profilePatch returns the changes a profile makes to a user. The address is
// not one of them.
func (a *Auth) profilePatch(p *oauth.Profile) (db.Patch, error) {
	columns := a.Users.columns
	extra, err := db.ParseUpdate(columns, db.Writable(columns, p.Extra))
	if err != nil {
		return nil, InputError(err)
	}
	set := db.Patch(extra)
	if p.Name != "" {
		set["name"] = p.Name
	}
	if p.Image != "" {
		set["image"] = p.Image
	}
	return set, nil
}

// copyProfile updates a user from a newly linked account if that is configured,
// and returns the user or nil. A failure does not undo the link.
func (a *Auth) copyProfile(ctx context.Context, userID string, p *oauth.Profile) *User {
	if !a.config.Account.Linking.UpdateUserInfo {
		return nil
	}
	set, err := a.profilePatch(p)
	if err == nil {
		var u *User
		if u, err = a.Users.Update(ctx, userID, set); err == nil {
			return u
		}
	}
	a.log.WarnContext(ctx, "could not update the user from a linked account", "error", err)
	return nil
}

// ExternalSignIn describes a sign-in with an external identity.
type ExternalSignIn struct {
	Identity *ExternalIdentity
	// CallbackURL is where the link of a verification mail leads.
	CallbackURL string
	// DisableSignUp only lets existing users in.
	DisableSignUp bool
	// UpdateUserInfo overwrites an existing user with the profile, including the
	// address.
	UpdateUserInfo bool
	// Trusted links to a user with the same address although the provider does
	// not confirm it. By default that depends on AccountLinking, which
	// IgnoreTrustedProviders leaves out of account. Set the latter for providers
	// that users can name themselves.
	Trusted                bool
	IgnoreTrustedProviders bool
	// Source is passed to UserConfig.Validate. The zero value stands for the
	// method "oauth" with the provider and profile of Identity.
	Source ProvisioningSource
	// UserID signs in this user, chosen by the caller, instead of looking for
	// one with the same address. An account that belongs to somebody else is an
	// error.
	UserID string
	// ExactBinding fails if a database hook moves the account or the session to
	// another user or identity. It is implied by UserID.
	ExactBinding bool
}

func (in *ExternalSignIn) source(action ProvisioningAction) ProvisioningSource {
	src := in.Source
	if src.Method == "" {
		src.Method = MethodOAuth
	}
	src.ProviderID = cmp.Or(src.ProviderID, in.Identity.Account.ProviderID)
	if src.Profile == nil {
		src.Profile = in.Identity.Profile.Raw
	}
	src.Action = action
	return src
}

func (in *ExternalSignIn) exact() bool { return in.ExactBinding || in.UserID != "" }

func (in *ExternalSignIn) checkBinding(acc *Account, userID string) error {
	want := &in.Identity.Account
	if in.exact() && (acc.AccountID != want.AccountID || acc.ProviderID != want.ProviderID || acc.UserID != userID) {
		return &Error{Status: http.StatusConflict, Code: "account_hook_binding_conflict", Message: "Account hook changed the selected authentication binding"}
	}
	return nil
}

// ExternalSession is a new session of a user with an external identity.
type ExternalSession struct {
	SessionUser
	// Created is true if the user did not exist before.
	Created bool
}

// SignIn finds, links or creates the user of an identity and stores a
// session. Call [Request.StartSession] with the result to hand it to the
// browser.
//
// A refusal is an [*OAuthError], or an [*Error] of UserConfig.Validate or a
// database hook. If the provider requires a verified address, the user may have
// been created even though the error is OAuthEmailNotVerified; a caller with a
// transaction around the call should commit it then. Mails and cookies wait for
// the commit.
func (f OAuthFlow) SignIn(ctx context.Context, in ExternalSignIn) (*ExternalSession, error) {
	r := f.r
	acc := &in.Identity.Account
	unlock, err := r.auth.lockIdentity(ctx, AccountKey{acc.ProviderID, acc.AccountID})
	if err != nil {
		return nil, err
	}
	defer unlock()
	s, err := r.signInExternal(ctx, &in)
	if errors.Is(err, db.ErrUnique) && !db.InTransaction(ctx) {
		// Another server has just created this user or linked the account.
		s, err = r.signInExternal(ctx, &in)
	}
	r.auth.logOAuthFailure(ctx, in.Identity, err)
	return s, err
}

func (a *Auth) logOAuthFailure(ctx context.Context, id *ExternalIdentity, err error) {
	e, ok := errors.AsType[*OAuthError](err)
	switch {
	case !ok:
	case e.Err != nil:
		a.log.ErrorContext(ctx, "external identity refused", "provider", id.Account.ProviderID, "error", e)
	default:
		a.log.WarnContext(ctx, "external identity refused", "provider", id.Account.ProviderID, "reason", e.Code)
	}
}

func (r *Request) signInExternal(ctx context.Context, in *ExternalSignIn) (*ExternalSession, error) {
	user, acc, err := r.findExternalUser(ctx, in)
	if err != nil {
		return nil, err
	}
	created := user == nil
	switch {
	case created:
		user, err = r.createExternalUser(ctx, in)
	case acc == nil:
		user, err = r.linkExternalUser(ctx, in, user)
	default:
		err = r.refreshExternalAccount(ctx, in, user, acc)
	}
	if err != nil {
		return nil, err
	}
	if in.UpdateUserInfo && !created {
		if user, err = r.updateExternalUser(ctx, in, user); err != nil {
			return nil, err
		}
	}
	if err := r.requireExternalEmail(ctx, in, user, created); err != nil {
		return nil, err
	}
	src := in.source(ActionSignIn)
	session, err := r.auth.Sessions.Create(ctx, SessionParams{UserID: user.ID, Method: src.Method, ProviderID: src.ProviderID})
	if errors.Is(err, ErrCancelWrite) {
		return nil, &OAuthError{Code: OAuthSessionNotCreated}
	}
	if err != nil {
		return nil, err
	}
	if in.exact() && session.UserID != user.ID {
		return nil, &Error{Status: http.StatusConflict, Code: "session_hook_user_conflict", Message: "Session hook changed the selected user"}
	}
	return &ExternalSession{SessionUser{Session: *session, User: *user}, created}, nil
}

// findExternalUser returns the user to sign in and, if it is already linked, the
// account. Both are nil for a new user.
func (r *Request) findExternalUser(ctx context.Context, in *ExternalSignIn) (*User, *Account, error) {
	a, id := r.auth, in.Identity
	failed := func(err error) (*User, *Account, error) {
		a.log.ErrorContext(ctx, "could not look up the user of an external identity", "error", err)
		return nil, nil, r.OAuth().RedirectError("", &OAuthError{Code: OAuthServerError})
	}
	key := AccountKey{id.Account.ProviderID, id.Account.AccountID}
	acc, user, err := a.Accounts.Owner(ctx, key)
	switch {
	case err == nil && user == nil:
		// Falling back to the address would give the account to somebody else.
		return nil, nil, &OAuthError{Code: OAuthLinkFailed, Err: errors.New("the account belongs to a user that does not exist, repair or remove it")}
	case err == nil && in.UserID != "" && user.ID != in.UserID:
		return nil, nil, &Error{Status: http.StatusConflict, Code: "account_ownership_conflict", Message: "Account is already linked to another user"}
	case err == nil:
		return user, acc, nil
	case !errors.Is(err, db.ErrNotFound):
		return failed(err)
	}

	if in.UserID != "" {
		user, err := a.Users.Get(ctx, in.UserID)
		if errors.Is(err, db.ErrNotFound) {
			return nil, nil, &Error{Status: http.StatusNotFound, Code: "user_not_found", Message: "User not found"}
		}
		if err != nil {
			return failed(err)
		}
		return user, nil, nil
	}
	user, err = a.Users.ByEmail(ctx, js.ToLower(id.Profile.Email))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil {
		return failed(err)
	}
	return user, nil, nil
}

func (r *Request) createExternalUser(ctx context.Context, in *ExternalSignIn) (*User, error) {
	if in.DisableSignUp {
		return nil, &OAuthError{Code: OAuthSignUpDisabled}
	}
	a, p := r.auth, &in.Identity.Profile
	columns := a.Users.columns
	extra, err := db.ParseCreate(columns, db.Writable(columns, p.Extra))
	if err != nil {
		return nil, InputError(err)
	}
	user := &User{Name: p.Name, Email: p.Email, EmailVerified: p.EmailVerified, Image: optional(p.Image), Extra: extra}
	acc, err := a.newAccount(ctx, in.Identity, "")
	if err != nil {
		return nil, err
	}
	if err := a.Users.CreateWithAccount(ctx, user, acc, in.source(ActionCreateUser)); err != nil {
		return nil, storeFailure(OAuthUserNotCreated, err)
	}
	if err := in.checkBinding(acc, user.ID); err != nil {
		return nil, err
	}
	return user, r.keepAccount(ctx, acc)
}

// storeFailure reports a failed write as an [*OAuthError] with a code. Refusals
// for the client pass.
func storeFailure(code OAuthCode, err error) error {
	if _, ok := errors.AsType[*Error](err); ok {
		return err
	}
	if errors.Is(err, ErrCancelWrite) {
		err = nil
	}
	return &OAuthError{Code: code, Err: err}
}

// linkExternalUser adds the account to an existing user with the same address,
// or one that the caller chose.
func (r *Request) linkExternalUser(ctx context.Context, in *ExternalSignIn, user *User) (*User, error) {
	a, id := r.auth, in.Identity
	if in.UserID == "" {
		linking, trusted := &a.config.Account.Linking, in.Trusted
		if !trusted && !in.IgnoreTrustedProviders {
			var err error
			if trusted, err = r.OAuth().TrustsProvider(ctx, id.Account.ProviderID); err != nil {
				return nil, err
			}
		}
		// An address nobody has proven may have been registered by an attacker
		// who waits for its owner to sign in.
		if !trusted && !id.Profile.EmailVerified || !linking.AllowUnverifiedLocalEmail && !user.EmailVerified ||
			linking.Disabled || linking.DisableImplicit {
			return nil, &OAuthError{Code: OAuthNotLinked}
		}
	}
	if err := r.validateExternal(ctx, in, user, ActionLinkAccount); err != nil {
		return nil, err
	}
	acc, err := a.newAccount(ctx, id, user.ID)
	if err != nil {
		return nil, err
	}
	if err := a.Accounts.Create(withSource(ctx, in.source(ActionLinkAccount)), acc); err != nil {
		return nil, storeFailure(OAuthLinkFailed, err)
	}
	if err := in.checkBinding(acc, user.ID); err != nil {
		return nil, err
	}
	if err := r.keepAccount(ctx, acc); err != nil {
		return nil, err
	}
	if in.UserID != "" {
		return user, nil
	}
	if err := a.proveEmail(ctx, user, &id.Profile); err != nil {
		return nil, err
	}
	if a.config.Account.Linking.UpdateUserInfo {
		if updated := a.copyProfile(ctx, user.ID, &id.Profile); updated != nil {
			return updated, nil
		}
	}
	return user, nil
}

func (r *Request) validateExternal(ctx context.Context, in *ExternalSignIn, user *User, action ProvisioningAction) error {
	u := in.Identity.user(user.ID)
	u.Email = js.ToLower(u.Email)
	return r.auth.Users.Validate(ctx, u, in.source(action))
}

// proveEmail marks the address of a user as verified if the provider has
// verified the same one. As in the TypeScript server, the session that is being
// created still has the old state.
func (a *Auth) proveEmail(ctx context.Context, user *User, p *oauth.Profile) error {
	if !p.EmailVerified || user.EmailVerified || js.ToLower(p.Email) != user.Email {
		return nil
	}
	// The guard is for a user who changes the address at the same time.
	if _, err := a.Users.Update(ctx, user.ID, db.Patch{"emailVerified": true}, db.Eq("email", user.Email)); err != nil && !notWritten(err) {
		return err
	}
	return nil
}

// refreshExternalAccount stores the new tokens of an account that is already
// linked.
func (r *Request) refreshExternalAccount(ctx context.Context, in *ExternalSignIn, user *User, acc *Account) error {
	a := r.auth
	if err := r.validateExternal(ctx, in, user, ActionSignIn); err != nil {
		return err
	}
	if !a.config.Account.DisableUpdateOnSignIn {
		updated, err := a.Accounts.Update(ctx, acc.ID, a.accountPatch(in.Identity))
		if err != nil {
			if notWritten(err) {
				return &OAuthError{Code: OAuthAccountNotUpdated}
			}
			return err
		}
		if err := in.checkBinding(updated, user.ID); err != nil {
			return err
		}
		acc = updated
	}
	if err := r.keepAccount(ctx, acc); err != nil {
		return err
	}
	if in.UserID != "" {
		return nil
	}
	return a.proveEmail(ctx, user, &in.Identity.Profile)
}

// keepAccount puts the account into its cookie if that is configured.
func (r *Request) keepAccount(ctx context.Context, acc *Account) error {
	c := *acc
	return db.AfterCommit(ctx, func(context.Context) error { return r.OAuth().SetAccountCookie(&c) })
}

func (r *Request) updateExternalUser(ctx context.Context, in *ExternalSignIn, user *User) (*User, error) {
	a, p := r.auth, &in.Identity.Profile
	set, err := a.profilePatch(p)
	if err != nil {
		return nil, err
	}
	email := js.ToLower(p.Email)
	set["name"], set["email"] = p.Name, email
	set["emailVerified"] = p.EmailVerified || email == user.Email && user.EmailVerified
	updated, err := a.Users.Update(ctx, user.ID, set)
	if notWritten(err) {
		a.log.WarnContext(ctx, "could not update the user during sign-in, the session keeps the stored one", "error", err)
		return user, nil
	}
	return updated, err
}

// requireExternalEmail sends verification mails and refuses users without a
// verified address if the provider demands one.
func (r *Request) requireExternalEmail(ctx context.Context, in *ExternalSignIn, user *User, created bool) error {
	if user.EmailVerified {
		return nil
	}
	required := false
	if p, ok := r.auth.Provider(in.Identity.Account.ProviderID); ok {
		required = p.Policy().RequireEmailVerification
	}
	mails := &r.auth.config.EmailVerification
	if created && mails.SendOnSignUp.Or(required) || !created && required && mails.SendOnSignIn {
		r.SendVerificationMail(ctx, user, in.CallbackURL)
	}
	if required {
		return &OAuthError{Code: OAuthEmailNotVerified}
	}
	return nil
}

// Complete finishes the flow of st with the identity in.Identity: it links
// the account to the user who asked for that, or signs the user in and sets the
// session cookies. It always returns an error, usually the redirect to the
// application that the endpoint should answer with, whether the flow worked or
// not. CallbackURL of in is taken from st.
func (f OAuthFlow) Complete(ctx context.Context, st *OAuthState, in ExternalSignIn) error {
	r := f.r
	if st.Link != nil {
		err := r.OAuth().Link(ctx, st.Link, in.Identity)
		if err == nil {
			return Redirect(st.CallbackURL)
		}
		if e, ok := errors.AsType[*OAuthError](err); ok {
			return r.OAuth().RedirectError(st.ErrorURL, e)
		}
		return err
	}
	if in.Identity.Profile.Email == "" {
		r.auth.logMissingEmail(ctx, in.Identity.Account.ProviderID)
		return r.OAuth().RedirectError(st.ErrorURL, &OAuthError{Code: OAuthEmailNotFound})
	}
	in.CallbackURL = st.CallbackURL
	s, err := r.OAuth().SignIn(ctx, in)
	if err != nil {
		return r.OAuth().RedirectError(st.ErrorURL, err)
	}
	if err := r.StartSession(ctx, &s.SessionUser); err != nil {
		return err
	}
	if s.Created {
		return Redirect(cmp.Or(st.NewUserURL, st.CallbackURL))
	}
	return Redirect(st.CallbackURL)
}

func (a *Auth) logMissingEmail(ctx context.Context, providerID string) {
	a.log.ErrorContext(ctx, "the provider did not return an email; request its email scope or set a placeholder with MapProfile, see netx.PlaceholderEmail", "provider", providerID)
}

// OAuthCallback is what a provider sends along with the user.
type OAuthCallback struct {
	Code string
	// Issuer is the iss parameter of RFC 9207.
	Issuer   string
	DeviceID string
	// User is the JSON object with the name that Apple sends once.
	User string
}

// Exchange trades the code of a callback for tokens and loads the user.
// The state must be the one the flow was started with. A refusal is an
// [*OAuthError].
func (f OAuthFlow) Exchange(ctx context.Context, p oauth.Provider, st *OAuthState, cb OAuthCallback) (*ExternalIdentity, error) {
	r := f.r
	id, _, err := r.exchangeOAuthCode(ctx, p, st, cb)
	return id, err
}

func (r *Request) exchangeOAuthCode(ctx context.Context, p oauth.Provider, st *OAuthState, cb OAuthCallback) (*ExternalIdentity, *oauth.Tokens, error) {
	log, policy := r.auth.log.With("provider", p.ID()), p.Policy()
	refuse := func(code OAuthCode, err error) (*ExternalIdentity, *oauth.Tokens, error) {
		log.ErrorContext(ctx, "OAuth callback refused", "reason", code, "error", err)
		return nil, nil, &OAuthError{Code: code, Err: err}
	}
	if cb.Issuer != "" && policy.Issuer != "" && cb.Issuer != policy.Issuer {
		return refuse(OAuthIssuerMismatch, errors.New("the answer names another issuer"))
	}
	if policy.RequireNonce && st.Nonce == "" {
		// The flow began before the provider demanded a nonce. An ID token that
		// is not bound to the flow cannot be accepted.
		return refuse(OAuthNonceMissing, errors.New("the flow has no nonce"))
	}
	tokens, err := p.Exchange(ctx, oauth.CodeExchange{
		Code: cb.Code, CodeVerifier: st.CodeVerifier, DeviceID: cb.DeviceID, RedirectURI: r.OAuth().RedirectURI(p),
	})
	if err != nil || tokens == nil {
		return refuse(OAuthInvalidCode, err)
	}
	hint := userHint(cb.User)
	hint.Nonce = st.Nonce
	profile, err := p.Profile(ctx, tokens, hint)
	if err != nil && !errors.Is(err, oauth.ErrNoProfile) {
		return nil, nil, err
	}
	if err != nil || profile == nil {
		return refuse(OAuthNoUserInfo, err)
	}
	if !validSubject(profile.Subject) {
		return refuse(OAuthNoUserInfo, errInvalidSubject)
	}
	return NewExternalIdentity(p.ID(), profile, tokens), tokens, nil
}

// userHint reads the user object of a callback. Text that is no such object is
// ignored.
func userHint(text string) oauth.ProfileHint {
	v, _ := jsonx.Decode([]byte(text))
	user, _ := v.(map[string]any)
	name, _ := user["name"].(map[string]any)
	str := func(m map[string]any, key string) string { s, _ := m[key].(string); return s }
	return oauth.ProfileHint{FirstName: str(name, "firstName"), LastName: str(name, "lastName"), Email: str(user, "email")}
}

var errInvalidSubject = errors.New("the profile does not identify an account")

// validSubject refuses values with which different users would share an account.
// The two words are what broken mappers in JavaScript applications produce.
func validSubject(s string) bool {
	s = strings.TrimSpace(s)
	return s != "" && s != "undefined" && s != "null"
}

// accountFields returns the additional account columns the provider computes.
// Columns that the application marked read-only and those of this package cannot
// be set that way.
func (a *Auth) accountFields(ctx context.Context, p oauth.Provider, t *oauth.Tokens, profile *oauth.Profile) (db.Values, error) {
	compute := p.Policy().AccountFields
	if compute == nil {
		return nil, nil
	}
	fields, err := compute(ctx, t, profile)
	if err != nil || len(fields) == 0 {
		return nil, err
	}
	columns := a.Accounts.columns
	values, err := db.ParseUpdate(columns, db.Writable(columns, fields))
	if err != nil {
		return nil, InputError(err)
	}
	return values, nil
}
