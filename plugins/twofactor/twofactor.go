// Package twofactor asks for a second factor after a sign-in with a password: a
// code of an authenticator app (TOTP), a code sent as a message, or a backup
// code.
//
//	second := twofactor.New(twofactor.Config{
//		OTP: twofactor.OTP{Send: func(ctx context.Context, m twofactor.Message) error {
//			return mailer.Send(ctx, m.User.Email, "Your code is "+m.Code)
//		}},
//	})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		AppName: "Example",
//		Plugins: []betterauth.Plugin{second},
//		...
//	})
//
// A user turns it on with POST /two-factor/enable. From then on a sign-in with
// a password does not start a session. It answers with [Required] and a cookie, and
// one of the verify endpoints completes it. In Go, [*Required] is the error of the
// call.
//
// Guesses are limited per message, per sign-in and per account, see [Lockout].
// Guesses at the same time cannot share one attempt.
//
// Other ways to sign in, such as magic links, are not challenged. Add
// [Plugin.RequireSecondFactor] as an after hook where they should be:
//
//	Hooks: betterauth.EndpointHooks{After: func(ctx context.Context, r *betterauth.Request) error {
//		if s := r.NewSession(); s != nil && s.Method == betterauth.MethodEmailOTP {
//			return second.RequireSecondFactor(ctx, r)
//		}
//		return nil
//	}},
package twofactor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/otp"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Config configures the plugin. The zero value supports authenticator apps and
// backup codes.
type Config struct {
	// Issuer names the application in authenticator apps. The default is
	// betterauth.Config.AppName.
	Issuer string
	// DisableSetupVerification turns TOTP on without asking for a first code, which
	// would show that the user's app has the secret.
	DisableSetupVerification bool
	// AllowPasswordless lets users without a password manage their second factor
	// without one. Users with a password always have to confirm with it.
	AllowPasswordless bool

	TOTP        TOTP
	OTP         OTP
	BackupCodes BackupCodes
	Lockout     Lockout

	// ChallengeExpiresIn is the time a user has for the second step of a
	// sign-in, 10 minutes by default.
	ChallengeExpiresIn time.Duration
	// TrustedDeviceExpiresIn is how long a trusted device is not asked again, 30
	// days by default. Every sign-in extends it.
	TrustedDeviceExpiresIn time.Duration
	// RateLimit is the limit of each endpoint of the plugin, 3 requests in 10
	// seconds by default.
	RateLimit betterauth.RateLimitRule

	// Table renames the table twoFactor and its columns or adds some. The column
	// of the user is renamed with betterauth.Config.User.Table.
	Table db.TableOptions
}

// TOTP configures codes of authenticator apps.
type TOTP struct {
	Disabled bool
	Digits   int           // 6 (the default) or 8
	Period   time.Duration // default 30 seconds
	// AllowPasswordless is that of Config for reading the URI, by default the same.
	AllowPasswordless betterauth.Switch
}

// OTP configures codes that are sent as messages.
type OTP struct {
	// Send turns them on. An error is logged and not shown to the user.
	Send        func(ctx context.Context, m Message) error
	Digits      int           // default 6
	ExpiresIn   time.Duration // default 3 minutes
	MaxAttempts int           // wrong guesses per code, default 5
	// Storage is how codes are stored, by default secret.Plain.
	Storage secret.Storage
}

// Message is a request to send a code.
type Message struct {
	User *betterauth.User
	Code string
}

// BackupCodes configures the codes for users who lost their second factor.
type BackupCodes struct {
	Count  int // default 10
	Length int // default 10
	// Generate replaces the random codes.
	Generate func(ctx context.Context) ([]string, error)
	// Storage is how the list of codes is stored: secret.Encrypted, which is the
	// default, secret.Plain or secret.EncryptedBy. The rest of the list is needed
	// when one is used, so a hash is not possible.
	Storage secret.Storage
	// AllowPasswordless is that of Config for new backup codes, by default the
	// same.
	AllowPasswordless betterauth.Switch
}

// Lockout refuses the second step of sign-ins for a while after too many wrong
// guesses in a row, whichever factor and sign-in they belong to.
type Lockout struct {
	MaxFailures int           // default 10, negative for no lockout
	ExpiresIn   time.Duration // default 15 minutes
}

// The error codes of the plugin.
var (
	ErrOTPNotConfigured      = betterauth.NewError("OTP_NOT_CONFIGURED", "OTP is not available")
	ErrCodeExpired           = betterauth.NewError("OTP_HAS_EXPIRED", "OTP has expired")
	ErrTOTPNotEnabled        = betterauth.NewError("TOTP_NOT_ENABLED", "TOTP not enabled")
	ErrTOTPAlreadyEnabled    = betterauth.NewError("TOTP_ALREADY_ENABLED", "TOTP is already enabled")
	ErrTOTPNotConfigured     = betterauth.NewError("TOTP_NOT_CONFIGURED", "TOTP is not available")
	ErrNotEnabled            = betterauth.NewError("TWO_FACTOR_NOT_ENABLED", "Two factor isn't enabled")
	ErrBackupCodesNotEnabled = betterauth.NewError("BACKUP_CODES_NOT_ENABLED", "Backup codes aren't enabled")
	ErrInvalidBackupCode     = betterauth.NewError("INVALID_BACKUP_CODE", "Invalid backup code")
	ErrInvalidCode           = betterauth.NewError("INVALID_CODE", "Invalid code")
	ErrTooManyAttempts       = betterauth.NewError("TOO_MANY_ATTEMPTS_REQUEST_NEW_CODE", "Too many attempts. Please request a new code.")
	ErrLocked                = betterauth.NewError("ACCOUNT_TEMPORARILY_LOCKED", "Too many failed verification attempts. Your account is temporarily locked. Please try again later.")
	ErrInvalidCookie         = betterauth.NewError("INVALID_TWO_FACTOR_COOKIE", "Invalid two factor cookie")
)

// Factor is the authenticator app of a user and the backup codes. A user has at
// most one. For a user without an app a row with an empty Secret counts the wrong
// guesses until the next right one.
type Factor struct {
	ID string `db:"id" json:"id"`
	// Secret is encrypted with the server secret. The plain value is the key
	// itself or, for secrets from another provider, "base32:" and the key in
	// Base32.
	Secret string `db:"secret,hidden,index" json:"-"`
	// BackupCodes is a JSON list, stored as Config.BackupCodes says.
	BackupCodes string `db:"backupCodes,hidden" json:"-"`
	UserID      string `db:"userId,hidden,index,ref=user.id" json:"-"`
	// Verified is false until the user has entered a first code. Rows from
	// before the column existed have none and count as verified.
	Verified                *bool      `db:"verified,readonly,default=true" json:"verified"`
	FailedVerificationCount *int64     `db:"failedVerificationCount,hidden,readonly,default=0" json:"-"`
	LockedUntil             *time.Time `db:"lockedUntil,hidden,readonly" json:"-"`
	Extra                   db.Values  `db:",extra" json:"-"`
}

// TableKey implements db.Model.
func (Factor) TableKey() string { return "twoFactor" }

// pending reports whether the user has not proved yet to have the secret.
func (f *Factor) pending() bool { return f.Verified != nil && !*f.Verified }

const enabledColumn = "twoFactorEnabled"

// Enabled reports whether the user is asked for a second factor.
func Enabled(u *betterauth.User) bool {
	enabled, _ := u.Extra[enabledColumn].(bool)
	return enabled
}

// API holds the endpoints of the plugin.
type API struct {
	// Enable starts the setup of an authenticator app or turns on codes by
	// message, and Disable turns the second factor off.
	Enable  *betterauth.Endpoint[EnableInput, EnableResult]
	Disable *betterauth.Endpoint[PasswordInput, betterauth.StatusResult]

	// TOTPURI returns the URI for authenticator apps again.
	TOTPURI    *betterauth.Endpoint[PasswordInput, TOTPURIResult]
	VerifyTOTP *betterauth.Endpoint[VerifyInput, VerifyResult]
	// GenerateTOTP returns the current code for a secret. It is not reachable
	// over HTTP.
	GenerateTOTP *betterauth.Endpoint[GenerateTOTPInput, GenerateTOTPResult]

	SendOTP   *betterauth.Endpoint[SendOTPInput, betterauth.StatusResult]
	VerifyOTP *betterauth.Endpoint[VerifyInput, VerifyResult]

	VerifyBackupCode *betterauth.Endpoint[VerifyBackupCodeInput, VerifyResult]
	// GenerateBackupCodes replaces all backup codes.
	GenerateBackupCodes *betterauth.Endpoint[PasswordInput, BackupCodesResult]
	// ViewBackupCodes returns the unused backup codes of a user. It is not
	// reachable over HTTP: the application decides who may see them.
	ViewBackupCodes *betterauth.Endpoint[ViewBackupCodesInput, BackupCodesResult]
}

// Plugin is the two-factor plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
	totp   totp
	codes  otp.Codes
}

// New returns the plugin, which belongs to one server. Mistakes in the
// configuration are reported by betterauth.New.
func New(c Config) *Plugin {
	c.applyDefaults()
	p := &Plugin{config: c, totp: totp{digits: c.TOTP.Digits, period: c.TOTP.Period}}
	p.addEndpoints()
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "two-factor" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	c := &p.config
	if err := c.check(); err != nil {
		return err
	}
	if c.Issuer == "" {
		c.Issuer = p.Auth().Config().AppName
	}
	p.codes = otp.Codes{Auth: p.Auth(), Storage: c.OTP.Storage, ExpiresIn: c.OTP.ExpiresIn, MaxAttempts: c.OTP.MaxAttempts}

	reg.Tables(db.TableOf[Factor](), &db.Table{Key: "user", Columns: []*db.Column{{
		Name: enabledColumn, Kind: db.KindBool, Nullable: true, ReadOnly: true,
		Default: func() any { return false }, DefaultConst: true,
	}}})
	reg.TableOptions(Factor{}.TableKey(), c.Table)
	reg.Errors(ErrOTPNotConfigured, ErrCodeExpired, ErrTOTPNotEnabled, ErrTOTPAlreadyEnabled,
		ErrTOTPNotConfigured, ErrNotEnabled, ErrBackupCodesNotEnabled, ErrInvalidBackupCode, ErrInvalidCode,
		ErrTooManyAttempts, ErrLocked, ErrInvalidCookie,
		betterauth.NewError("OTP_NOT_ENABLED", "OTP not enabled")) // no operation returns it
	reg.RateLimit(betterauth.PathPrefix("/two-factor/"), c.RateLimit)
	reg.After(withPassword, p.RequireSecondFactor)
	reg.DatabaseHooks(betterauth.DatabaseHooks{User: betterauth.Hooks[betterauth.User]{AfterDelete: p.forgetUser}})
	reg.OnClaim(p.forgetFactor)
	reg.Endpoints(&p.API)
	return nil
}

func (c *Config) applyDefaults() {
	c.TOTP.Digits = cmp.Or(c.TOTP.Digits, 6)
	c.TOTP.Period = cmp.Or(c.TOTP.Period, 30*time.Second)
	c.OTP.Digits = cmp.Or(c.OTP.Digits, 6)
	c.OTP.ExpiresIn = cmp.Or(c.OTP.ExpiresIn, 3*time.Minute)
	c.OTP.MaxAttempts = cmp.Or(c.OTP.MaxAttempts, 5)
	c.BackupCodes.Count = cmp.Or(c.BackupCodes.Count, 10)
	c.BackupCodes.Length = cmp.Or(c.BackupCodes.Length, 10)
	c.Lockout.MaxFailures = cmp.Or(c.Lockout.MaxFailures, 10)
	c.Lockout.ExpiresIn = cmp.Or(c.Lockout.ExpiresIn, 15*time.Minute)
	c.ChallengeExpiresIn = cmp.Or(c.ChallengeExpiresIn, 10*time.Minute)
	c.TrustedDeviceExpiresIn = cmp.Or(c.TrustedDeviceExpiresIn, 30*24*time.Hour)
	c.RateLimit.Max = cmp.Or(c.RateLimit.Max, 3)
	c.RateLimit.Window = cmp.Or(c.RateLimit.Window, 10*time.Second)
	if c.OTP.Storage == nil {
		c.OTP.Storage = secret.Plain
	}
	if c.BackupCodes.Storage == nil {
		c.BackupCodes.Storage = secret.Encrypted
	}
}

func (c *Config) check() error {
	var errs []error
	if c.TOTP.Digits != 6 && c.TOTP.Digits != 8 {
		errs = append(errs, fmt.Errorf("TOTP.Digits must be 6 or 8, not %d", c.TOTP.Digits))
	}
	if c.TOTP.Period < time.Second || c.TOTP.Period%time.Second != 0 {
		errs = append(errs, fmt.Errorf("TOTP.Period must be whole seconds, not %v", c.TOTP.Period))
	}
	if stored := c.BackupCodes.Storage; secret.Searchable(stored) && stored != secret.Storage(secret.Plain) {
		errs = append(errs, errors.New("BackupCodes.Storage must be secret.Encrypted, secret.Plain or secret.EncryptedBy, since the codes are read again"))
	}
	for name, positive := range map[string]bool{
		"OTP.Digits": c.OTP.Digits > 0, "OTP.ExpiresIn": c.OTP.ExpiresIn > 0, "OTP.MaxAttempts": c.OTP.MaxAttempts > 0,
		"BackupCodes.Count": c.BackupCodes.Count > 0, "BackupCodes.Length": c.BackupCodes.Length > 0,
		"Lockout.ExpiresIn":  c.Lockout.ExpiresIn > 0,
		"ChallengeExpiresIn": c.ChallengeExpiresIn > 0, "TrustedDeviceExpiresIn": c.TrustedDeviceExpiresIn > 0,
	} {
		if !positive {
			errs = append(errs, fmt.Errorf("%s must be positive", name))
		}
	}
	return errors.Join(errs...)
}

// PasswordInput confirms an operation with the user's password.
type PasswordInput struct {
	// Password is needed unless the user has none and Config.AllowPasswordless
	// is set.
	Password string `json:"password" doc:"User password"`
}

func (p *Plugin) addEndpoints() {
	post := []string{http.MethodPost}
	signedIn := []betterauth.Middleware{betterauth.NeedSession}
	passwordless := func(allowed betterauth.Switch) []string {
		if allowed.Or(p.config.AllowPasswordless) {
			return []string{"password"}
		}
		return nil
	}
	p.API.Enable = betterauth.NewEndpoint(betterauth.Spec{
		Name: "enableTwoFactor", Methods: post, Path: "/two-factor/enable", Use: signedIn, Optional: passwordless(betterauth.Auto),
		Doc: betterauth.Doc{Description: "Enable two factor authentication. Pass method 'totp' (default) to set up an authenticator app (returns TOTP URI and backup codes), or 'otp' to enable email/SMS-based codes immediately."},
	}, p.enable)
	p.API.Disable = betterauth.NewEndpoint(betterauth.Spec{
		Name: "disableTwoFactor", Methods: post, Path: "/two-factor/disable", Optional: passwordless(betterauth.Auto),
		// Without the cookie cache, so that a stolen copy of it is not enough.
		Use: []betterauth.Middleware{betterauth.NeedStoredSession},
		Doc: betterauth.Doc{Description: "Use this endpoint to disable two factor authentication."},
	}, p.disable)
	p.API.TOTPURI = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getTOTPURI", Methods: post, Path: "/two-factor/get-totp-uri", Use: signedIn, Optional: passwordless(p.config.TOTP.AllowPasswordless),
		Doc: betterauth.Doc{Description: "Use this endpoint to get the TOTP URI"},
	}, p.totpURI)
	p.API.VerifyTOTP = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyTOTP", Methods: post, Path: "/two-factor/verify-totp",
		Doc: betterauth.Doc{Description: "Verify two factor TOTP"},
	}, p.verifyTOTP)
	p.API.GenerateTOTP = betterauth.NewEndpoint(betterauth.Spec{
		Name: "generateTOTP", Methods: post,
		Doc: betterauth.Doc{Description: "Use this endpoint to generate a TOTP code"},
	}, p.generateTOTP)
	p.API.SendOTP = betterauth.NewEndpoint(betterauth.Spec{
		Name: "sendTwoFactorOTP", Methods: post, Path: "/two-factor/send-otp",
		Doc: betterauth.Doc{Description: "Send two factor OTP to the user"},
	}, p.sendOTP)
	p.API.VerifyOTP = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyTwoFactorOTP", Methods: post, Path: "/two-factor/verify-otp",
		Doc: betterauth.Doc{Description: "Verify two factor OTP"},
	}, p.verifyOTP)
	p.API.VerifyBackupCode = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyBackupCode", Methods: post, Path: "/two-factor/verify-backup-code",
		Doc: betterauth.Doc{Description: "Verify a backup code for two-factor authentication"},
	}, p.verifyBackupCode)
	p.API.GenerateBackupCodes = betterauth.NewEndpoint(betterauth.Spec{
		Name: "generateBackupCodes", Methods: post, Path: "/two-factor/generate-backup-codes", Use: signedIn, Optional: passwordless(p.config.BackupCodes.AllowPasswordless),
		Doc: betterauth.Doc{Description: "Generate new backup codes for two-factor authentication"},
	}, p.generateBackupCodes)
	p.API.ViewBackupCodes = betterauth.NewEndpoint(betterauth.Spec{Name: "viewBackupCodes", Methods: post}, p.viewBackupCodes)
}

// factor returns the authenticator app of a user, or nil. Earlier versions could store
// several. Then it is always the same one, and a verified one if possible.
func (p *Plugin) factor(ctx context.Context, userID string) (*Factor, error) {
	rows, err := p.Auth().DB().Find[Factor](ctx, db.Eq("userId", userID), db.Ne("secret", ""), db.OrderBy("id"))
	if len(rows) == 0 || err != nil {
		return nil, err
	}
	return &rows[max(0, slices.IndexFunc(rows, func(f Factor) bool { return !f.pending() }))], nil
}

// row returns the authenticator app of a user or, without one, the row that counts
// wrong guesses. It is nil if there is neither.
func (p *Plugin) row(ctx context.Context, userID string) (*Factor, error) {
	f, err := p.factor(ctx, userID)
	if f != nil || err != nil {
		return f, err
	}
	return p.first(ctx, db.Eq("userId", userID), db.Eq("secret", ""))
}

func (p *Plugin) first(ctx context.Context, where ...db.Query) (*Factor, error) {
	f, err := p.Auth().DB().First[Factor](ctx, where...)
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return f, err
}

// forgetUser removes what a database without foreign keys leaves behind.
func (p *Plugin) forgetUser(ctx context.Context, u *betterauth.User) error {
	_, err := p.Auth().DB().Delete[Factor](ctx, db.Eq("userId", u.ID))
	return err
}

// forgetFactor removes the second factor from a user who was claimed. Only the
// earlier holder of the account can have it.
func (p *Plugin) forgetFactor(ctx context.Context, u *betterauth.Update[betterauth.User]) error {
	user, err := u.Load(ctx)
	if err != nil {
		return err
	}
	if Enabled(user) {
		u.Set[enabledColumn] = false
	}
	if err := p.distrust(ctx, user.ID); err != nil {
		return err
	}
	return p.forgetUser(ctx, user)
}

// storedSession returns the current session as it is in the store, since a copy
// in the cookie cache may be older than the user's settings. A session without a
// row, such as that of an API key, is what the request carries.
func storedSession(ctx context.Context, r *betterauth.Request) (*betterauth.SessionUser, error) {
	if s := r.Session(); s != nil && r.IsTransient(&s.Session) {
		return s, nil
	}
	return r.AuthenticateStored(ctx)
}

var errUnauthorized = &betterauth.Error{Status: http.StatusUnauthorized, Code: "UNAUTHORIZED", Message: "Unauthorized"}

// requireStoredSession is storedSession behind betterauth.NeedSession.
func requireStoredSession(ctx context.Context, r *betterauth.Request) (*betterauth.SessionUser, error) {
	s, err := storedSession(ctx, r)
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, errUnauthorized
	}
	return s, nil
}
