package betterauth

import "context"

// SignInMethod is a way to sign in or to create a user. Plugins may use further
// values than the ones declared here.
type SignInMethod string

const (
	MethodEmailPassword SignInMethod = "email-password"
	MethodUsername      SignInMethod = "username"
	MethodPhoneNumber   SignInMethod = "phone-number"
	MethodEmailOTP      SignInMethod = "email-otp"
	MethodMagicLink     SignInMethod = "magic-link"
	MethodPasskey       SignInMethod = "passkey"
	MethodSIWE          SignInMethod = "siwe"
	MethodAnonymous     SignInMethod = "anonymous"
	// MethodOAuth is a social provider, whose id is ProviderID. MethodOIDC and
	// MethodSAML are the providers of the sso plugin.
	MethodOAuth SignInMethod = "oauth"
	MethodOIDC  SignInMethod = "sso-oidc"
	MethodSAML  SignInMethod = "sso-saml"
	// MethodEmailVerification is a user who opens the link in a verification mail
	// or enters its code, see EmailVerification.AutoSignIn.
	MethodEmailVerification SignInMethod = "email-verification"
	// MethodTwoFactor is the second step of a sign-in.
	MethodTwoFactor SignInMethod = "two-factor"
	// MethodAdmin and MethodSCIM are users whom an administrator or a directory
	// creates.
	MethodAdmin SignInMethod = "admin"
	MethodSCIM  SignInMethod = "scim"
)

// ProvisioningAction is what happens to a user.
type ProvisioningAction string

const (
	ActionCreateUser  ProvisioningAction = "create-user"
	ActionLinkAccount ProvisioningAction = "link-account"
	ActionSignIn      ProvisioningAction = "sign-in"
)

// ProvisioningSource says how a user came to the server.
type ProvisioningSource struct {
	Action ProvisioningAction
	Method SignInMethod
	// Password is set if the user has signed in with a password.
	Password bool
	// ProviderID and Profile are set for external identities. Profile is the
	// provider's raw data.
	ProviderID string
	Profile    map[string]any

	approved bool // by Users.Approve
}

type sourceKey struct{}

func withSource(ctx context.Context, src ProvisioningSource) context.Context {
	return context.WithValue(ctx, sourceKey{}, src)
}

// SourceFrom returns how the user of a write came to the server. Database hooks
// for new users, accounts and sessions use it. It reports false if the code that
// writes did not say so, and for updates and deletions.
func SourceFrom(ctx context.Context) (ProvisioningSource, bool) {
	src, ok := ctx.Value(sourceKey{}).(ProvisioningSource)
	return src, ok
}

// SignInOptions says how a user has signed in.
type SignInOptions struct {
	// Method is empty for a session that does not begin with a sign-in, such as
	// one that takes the place of another.
	Method SignInMethod
	// ProviderID is the id of the identity provider, if there is one.
	ProviderID string
	// Password is set if a password was all the user needed. The twofactor
	// plugin then asks for a second factor.
	Password bool
	// Temporary ends the session with the browser, after at most a day. By
	// default it lasts as long as SessionConfig.ExpiresIn, and the cookies keep
	// what the user has chosen for the current session.
	Temporary Switch
}

func (o *SignInOptions) source() ProvisioningSource {
	return ProvisioningSource{Action: ActionSignIn, Method: o.Method, ProviderID: o.ProviderID, Password: o.Password}
}

// NewSession is a session that a request has given to the browser. Method is empty
// if the request has only changed the current one.
type NewSession struct {
	SessionUser
	SignInOptions
}

type signInsKey struct{}

// noteSignIn remembers how the session with a token has begun, for StartSession
// and the hooks behind it.
func (r *Request) noteSignIn(token string, o SignInOptions) {
	known, _ := r.Value(signInsKey{}).(map[string]SignInOptions)
	if known == nil {
		known = map[string]SignInOptions{}
		r.SetValue(signInsKey{}, known)
	}
	known[token] = o
}

func (r *Request) signInOf(token string) SignInOptions {
	known, _ := r.Value(signInsKey{}).(map[string]SignInOptions)
	return known[token]
}
