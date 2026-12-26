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
// email, username or phone number and password does not start a session. It
// answers with a [Challenge] and a cookie, and one of the verify endpoints
// completes it. In Go, the challenge of a sign-in is found with
// betterauth.WithResult.
//
// Guesses are limited three times: per message, per sign-in and per account, see
// [Lockout]. Each guess first takes its counter out of the store, so that
// guesses at the same time cannot share one attempt.
//
// Other ways to sign in, such as magic links, are not challenged. Add
// [Plugin.RequireSecondFactor] as an after hook where they should be:
//
//	Hooks: betterauth.EndpointHooks{After: func(ctx context.Context, r *betterauth.Request) error {
//		if r.Path == "/sign-in/email-otp" {
//			return second.RequireSecondFactor(ctx, r)
//		}
//		return nil
//	}},
package twofactor

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/internal/otp"
)

// Config configures the plugin. The zero value supports authenticator apps and
// backup codes.
type Config struct {
	// Issuer names the application in authenticator apps. The default is
	// betterauth.Config.AppName.
	Issuer string
	// SkipVerification turns TOTP on without asking for a first code, which
	// would show that the user's app has the secret.
	SkipVerification bool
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
	// TrustDeviceFor is how long a trusted device is not asked again, 30 days by
	// default. Every sign-in extends it.
	TrustDeviceFor time.Duration

	// Table renames the table twoFactor and its columns or adds some. The column
	// of the user is renamed with betterauth.Config.User.Table.
	Table db.TableOptions
}

// Override replaces a setting of [Config] for a part of the plugin.
type Override uint8

const (
	// Inherit keeps the setting.
	Inherit Override = iota
	Allow
	Deny
)

func (o Override) or(inherited bool) bool {
	if o == Inherit {
		return inherited
	}
	return o == Allow
}

// TOTP configures codes of authenticator apps.
type TOTP struct {
	Disabled bool
	Digits   int           // 6 (the default) or 8
	Period   time.Duration // default 30 seconds
	// Passwordless replaces Config.AllowPasswordless for reading the URI.
	Passwordless Override
}

// OTP configures codes that are sent as messages.
type OTP struct {
	// Send turns them on. An error is logged and not shown to the user.
	Send        func(ctx context.Context, m Message) error
	Digits      int           // default 6
	ExpiresIn   time.Duration // default 3 minutes
	MaxAttempts int           // wrong guesses per code, default 5
	Storage     Storage
}

// Message is a request to send a code.
type Message struct {
	User *betterauth.User
	Code string
}

// Storage is the form in which sent codes are stored. The zero value stores them
// as they are.
type Storage struct {
	// Hashed stores the SHA-256 hash.
	Hashed bool
	// Encrypted encrypts with the server secret.
	Encrypted bool
	// Hash is a custom one-way function.
	Hash func(ctx context.Context, code string) (string, error)
	// Encrypt and Decrypt are a custom cipher.
	Encrypt, Decrypt func(ctx context.Context, value string) (string, error)
}

// BackupCodes configures the codes for users who lost their second factor.
type BackupCodes struct {
	Count  int // default 10
	Length int // default 10
	// Generate replaces the random codes.
	Generate func() ([]string, error)

	// Plaintext does not encrypt the codes in the database.
	Plaintext bool
	// Encrypt and Decrypt replace the encryption with the server secret.
	Encrypt, Decrypt func(ctx context.Context, value string) (string, error)

	// Passwordless replaces Config.AllowPasswordless for new backup codes.
	Passwordless Override
}

// Lockout refuses the second step of sign-ins for a while after too many wrong
// guesses in a row, whichever factor and sign-in they belong to. It covers users
// who have set up an authenticator app.
type Lockout struct {
	Disabled    bool
	MaxFailures int           // default 10
	Duration    time.Duration // default 15 minutes
}

// The error codes of the plugin.
var (
	ErrOTPNotEnabled         = betterauth.NewError("OTP_NOT_ENABLED", "OTP not enabled")
	ErrOTPNotConfigured      = betterauth.NewError("OTP_NOT_CONFIGURED", "OTP is not available")
	ErrOTPExpired            = betterauth.NewError("OTP_HAS_EXPIRED", "OTP has expired")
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
// most one.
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

// Plugin is the two-factor plugin. Create it with [New].
type Plugin struct {
	// Enable starts the setup of an authenticator app or turns on codes by
	// message, and Disable turns the second factor off.
	Enable  *betterauth.Endpoint[EnableInput, *EnableResult]
	Disable *betterauth.Endpoint[PasswordInput, betterauth.StatusResult]

	// GetTOTPURI returns the URI for authenticator apps again.
	GetTOTPURI *betterauth.Endpoint[PasswordInput, TOTPURIResult]
	VerifyTOTP *betterauth.Endpoint[VerifyInput, *VerifyResult]
	// GenerateTOTP returns the current code for a secret. It is not reachable
	// over HTTP.
	GenerateTOTP *betterauth.Endpoint[GenerateTOTPInput, GenerateTOTPResult]

	SendOTP   *betterauth.Endpoint[SendOTPInput, betterauth.StatusResult]
	VerifyOTP *betterauth.Endpoint[VerifyInput, *VerifyResult]

	VerifyBackupCode *betterauth.Endpoint[VerifyBackupCodeInput, *VerifyResult]
	// GenerateBackupCodes replaces all backup codes.
	GenerateBackupCodes *betterauth.Endpoint[PasswordInput, BackupCodesResult]
	// ViewBackupCodes returns the unused backup codes of a user. It is not
	// reachable over HTTP: the application decides who may see them.
	ViewBackupCodes *betterauth.Endpoint[ViewBackupCodesInput, BackupCodesResult]

	config Config
	auth   *betterauth.Auth
	totp   totp
	codes  otp.Codes
}

// New returns the plugin, which belongs to one server. Mistakes in the
// configuration are reported by betterauth.New.
func New(c Config) *Plugin { return &Plugin{config: c} }

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "two-factor" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.auth != nil {
		return errors.New("the plugin value already belongs to another server")
	}
	p.auth = reg.Auth()
	c := &p.config
	if err := c.complete(); err != nil {
		return err
	}
	if c.Issuer == "" {
		c.Issuer = p.auth.Config().AppName
	}
	p.totp = totp{digits: c.TOTP.Digits, period: c.TOTP.Period}
	p.codes = otp.Codes{Auth: p.auth, Storage: otp.Storage(c.OTP.Storage), ExpiresIn: c.OTP.ExpiresIn, MaxAttempts: c.OTP.MaxAttempts}

	reg.Tables(db.TableOf[Factor](), &db.Table{Key: "user", Columns: []*db.Column{{
		Name: enabledColumn, Kind: db.KindBool, Nullable: true, ReadOnly: true,
		Default: func() any { return false }, DefaultConst: true,
	}}})
	reg.TableOptions(Factor{}.TableKey(), c.Table)
	reg.Errors(ErrOTPNotEnabled, ErrOTPNotConfigured, ErrOTPExpired, ErrTOTPNotEnabled, ErrTOTPAlreadyEnabled,
		ErrTOTPNotConfigured, ErrNotEnabled, ErrBackupCodesNotEnabled, ErrInvalidBackupCode, ErrInvalidCode,
		ErrTooManyAttempts, ErrLocked, ErrInvalidCookie)
	reg.RateLimit(func(path string) bool { return strings.HasPrefix(path, "/two-factor/") }, 10*time.Second, 3)
	reg.After(betterauth.Paths(passwordPaths...), p.RequireSecondFactor)
	reg.DatabaseHooks(betterauth.DatabaseHooks{User: betterauth.Hooks[betterauth.User]{AfterDelete: p.forgetUser}})
	p.addEndpoints(reg)
	return nil
}

func (c *Config) complete() error {
	def := func(p *int, v int) {
		if *p == 0 {
			*p = v
		}
	}
	during := func(p *time.Duration, v time.Duration) {
		if *p == 0 {
			*p = v
		}
	}
	def(&c.TOTP.Digits, 6)
	during(&c.TOTP.Period, 30*time.Second)
	def(&c.OTP.Digits, 6)
	during(&c.OTP.ExpiresIn, 3*time.Minute)
	def(&c.OTP.MaxAttempts, 5)
	def(&c.BackupCodes.Count, 10)
	def(&c.BackupCodes.Length, 10)
	def(&c.Lockout.MaxFailures, 10)
	during(&c.Lockout.Duration, 15*time.Minute)
	during(&c.ChallengeExpiresIn, 10*time.Minute)
	during(&c.TrustDeviceFor, 30*24*time.Hour)

	var errs []error
	if c.TOTP.Digits != 6 && c.TOTP.Digits != 8 {
		errs = append(errs, fmt.Errorf("TOTP.Digits must be 6 or 8, not %d", c.TOTP.Digits))
	}
	if c.TOTP.Period < time.Second || c.TOTP.Period%time.Second != 0 {
		errs = append(errs, fmt.Errorf("TOTP.Period must be whole seconds, not %v", c.TOTP.Period))
	}
	if err := otp.Storage(c.OTP.Storage).Validate(); err != nil {
		errs = append(errs, fmt.Errorf("OTP: %w", err))
	}
	b := &c.BackupCodes
	if (b.Encrypt == nil) != (b.Decrypt == nil) {
		errs = append(errs, errors.New("BackupCodes: Encrypt and Decrypt belong together"))
	} else if b.Plaintext && b.Encrypt != nil {
		errs = append(errs, errors.New("BackupCodes: Plaintext and Encrypt exclude each other"))
	}
	for name, positive := range map[string]bool{
		"OTP.Digits": c.OTP.Digits > 0, "OTP.ExpiresIn": c.OTP.ExpiresIn > 0, "OTP.MaxAttempts": c.OTP.MaxAttempts > 0,
		"BackupCodes.Count": b.Count > 0, "BackupCodes.Length": b.Length > 0,
		"Lockout.MaxFailures": c.Lockout.MaxFailures > 0, "Lockout.Duration": c.Lockout.Duration > 0,
		"ChallengeExpiresIn": c.ChallengeExpiresIn > 0, "TrustDeviceFor": c.TrustDeviceFor > 0,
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

func (p *Plugin) addEndpoints(reg *betterauth.Registry) {
	post := []string{http.MethodPost}
	signedIn := []betterauth.Middleware{betterauth.RequireSession}
	passwordless := func(o Override) []string {
		if o.or(p.config.AllowPasswordless) {
			return []string{"password"}
		}
		return nil
	}
	p.Enable = betterauth.NewEndpoint(betterauth.Spec{
		Name: "enableTwoFactor", Methods: post, Path: "/two-factor/enable", Use: signedIn, Optional: passwordless(Inherit),
		Doc: betterauth.Doc{Description: "Enable two factor authentication. Pass method 'totp' (default) to set up an authenticator app (returns TOTP URI and backup codes), or 'otp' to enable email/SMS-based codes immediately."},
	}, p.enable)
	p.Disable = betterauth.NewEndpoint(betterauth.Spec{
		Name: "disableTwoFactor", Methods: post, Path: "/two-factor/disable", Optional: passwordless(Inherit),
		// Without the cookie cache, so that a stolen copy of it is not enough.
		Use: []betterauth.Middleware{betterauth.RequireStoredSession},
		Doc: betterauth.Doc{Description: "Use this endpoint to disable two factor authentication."},
	}, p.disable)
	p.GetTOTPURI = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getTOTPURI", Methods: post, Path: "/two-factor/get-totp-uri", Use: signedIn, Optional: passwordless(p.config.TOTP.Passwordless),
		Doc: betterauth.Doc{Description: "Use this endpoint to get the TOTP URI"},
	}, p.getTOTPURI)
	p.VerifyTOTP = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyTOTP", Methods: post, Path: "/two-factor/verify-totp",
		Doc: betterauth.Doc{Description: "Verify two factor TOTP"},
	}, p.verifyTOTP)
	p.GenerateTOTP = betterauth.NewEndpoint(betterauth.Spec{
		Name: "generateTOTP", Methods: post,
		Doc: betterauth.Doc{Description: "Use this endpoint to generate a TOTP code"},
	}, p.generateTOTP)
	p.SendOTP = betterauth.NewEndpoint(betterauth.Spec{
		Name: "sendTwoFactorOTP", Methods: post, Path: "/two-factor/send-otp",
		Doc: betterauth.Doc{Description: "Send two factor OTP to the user"},
	}, p.sendOTP)
	p.VerifyOTP = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyTwoFactorOTP", Methods: post, Path: "/two-factor/verify-otp",
		Doc: betterauth.Doc{Description: "Verify two factor OTP"},
	}, p.verifyOTP)
	p.VerifyBackupCode = betterauth.NewEndpoint(betterauth.Spec{
		Name: "verifyBackupCode", Methods: post, Path: "/two-factor/verify-backup-code",
		Doc: betterauth.Doc{Description: "Verify a backup code for two-factor authentication"},
	}, p.verifyBackupCode)
	p.GenerateBackupCodes = betterauth.NewEndpoint(betterauth.Spec{
		Name: "generateBackupCodes", Methods: post, Path: "/two-factor/generate-backup-codes", Use: signedIn, Optional: passwordless(p.config.BackupCodes.Passwordless),
		Doc: betterauth.Doc{Description: "Generate new backup codes for two-factor authentication"},
	}, p.generateBackupCodes)
	p.ViewBackupCodes = betterauth.NewEndpoint(betterauth.Spec{Name: "viewBackupCodes", Methods: post}, p.viewBackupCodes)
	reg.Endpoints(p.GenerateTOTP, p.GetTOTPURI, p.VerifyTOTP, p.SendOTP, p.VerifyOTP,
		p.VerifyBackupCode, p.GenerateBackupCodes, p.ViewBackupCodes, p.Enable, p.Disable)
}

// factor returns the authenticator app of a user, or nil.
func (p *Plugin) factor(ctx context.Context, userID string) (*Factor, error) {
	f, err := p.auth.DB().First[Factor](ctx, db.Eq("userId", userID))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return f, err
}

// forgetUser removes what a database without foreign keys leaves behind.
func (p *Plugin) forgetUser(ctx context.Context, u *betterauth.User) error {
	_, err := p.auth.DB().Delete[Factor](ctx, db.Eq("userId", u.ID))
	return err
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

// requireStoredSession is storedSession behind RequireSession.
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
