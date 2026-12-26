// Package username lets users sign in with a username and their password.
//
//	names := username.New(username.Config{MinLength: 5})
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
//		Plugins:       []betterauth.Plugin{names},
//		...
//	})
//
// Users choose their name at sign-up or later with /update-user, both of which
// take the members username and displayUsername. The username is stored in lower
// case and is unique, the display username keeps the spelling. [Username] and
// [DisplayUsername] read them from a user.
//
// The endpoint /is-username-available tells anybody whether a name is taken. Add
// it to Config.DisabledPaths if that is a secret.
package username

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"regexp"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
)

// Config configures the plugin. The zero value accepts names of 3 to 30 letters,
// digits, underscores and dots, ignoring case.
type Config struct {
	MinLength int // default 3, negative for none
	MaxLength int // default 30, negative for none

	// Validate decides whether a username is acceptable, besides its length. An
	// error is a failure of the check, not of the name.
	Validate func(ctx context.Context, username string) (bool, error)
	// ValidateDisplay does the same for display usernames, of which any is
	// accepted by default.
	ValidateDisplay func(ctx context.Context, display string) (bool, error)

	// Normalize maps spellings that belong to the same user to one string. By
	// default it converts to lower case. It may run several times on its own
	// result, which must not change that anymore.
	Normalize func(username string) string
	// CaseSensitive keeps usernames as they are if Normalize is not set.
	CaseSensitive bool
	// NormalizeDisplay changes display usernames before they are stored.
	NormalizeDisplay func(display string) string

	// ValidateNormalized checks the length and form of the normalized username
	// instead of the one that was typed, and ValidateNormalizedDisplay that of
	// the display username.
	ValidateNormalized        bool
	ValidateNormalizedDisplay bool

	// Immutable keeps users from changing a username they have set.
	Immutable bool
	// DisableDisplayUsername leaves out the column displayUsername.
	DisableDisplayUsername bool
}

// Errors of this plugin.
var (
	ErrInvalidUsernameOrPassword = betterauth.NewError("INVALID_USERNAME_OR_PASSWORD", "Invalid username or password")
	ErrTaken                     = betterauth.NewError("USERNAME_IS_ALREADY_TAKEN", "Username is already taken. Please try another.")
	ErrTooShort                  = betterauth.NewError("USERNAME_TOO_SHORT", "Username is too short")
	ErrTooLong                   = betterauth.NewError("USERNAME_TOO_LONG", "Username is too long")
	ErrInvalid                   = betterauth.NewError("INVALID_USERNAME", "Username is invalid")
	ErrInvalidDisplay            = betterauth.NewError("INVALID_DISPLAY_USERNAME", "Display username is invalid")
	ErrImmutable                 = betterauth.NewError("USERNAME_IS_IMMUTABLE", "Username cannot be updated")
)

// Columns the plugin adds to the user table.
const (
	usernameColumn = "username"
	displayColumn  = "displayUsername"
)

// Username returns the username of u, or "".
func Username(u *betterauth.User) string { s, _ := u.Extra[usernameColumn].(string); return s }

// DisplayUsername returns the display username of u, or "".
func DisplayUsername(u *betterauth.User) string { s, _ := u.Extra[displayColumn].(string); return s }

// API holds the endpoints of the plugin.
type API struct {
	// SignIn is the operation signInUsername.
	SignIn *betterauth.Endpoint[SignInInput, betterauth.SignInEmailResult]
	// IsAvailable is the operation isUsernameAvailable.
	IsAvailable *betterauth.Endpoint[IsAvailableInput, AvailableResult]
}

// Plugin is the username plugin.
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config Config
}

// New creates the plugin.
func New(c Config) *Plugin {
	c.MinLength = cmp.Or(c.MinLength, 3)
	c.MaxLength = cmp.Or(c.MaxLength, 30)
	if c.Validate == nil {
		c.Validate = func(_ context.Context, name string) (bool, error) { return plain.MatchString(name), nil }
	}
	same := func(s string) string { return s }
	if c.Normalize == nil {
		c.Normalize = js.ToLower
		if c.CaseSensitive {
			c.Normalize = same
		}
	}
	if c.NormalizeDisplay == nil {
		c.NormalizeDisplay = same
	}
	p := &Plugin{config: c}
	p.API.SignIn = betterauth.NewEndpoint(betterauth.Spec{
		Name: "signInUsername", Methods: []string{http.MethodPost}, Path: "/sign-in/username",
		Doc: betterauth.Doc{
			Description: "Sign in with username",
			Errors:      map[int]string{http.StatusUnprocessableEntity: "Unprocessable Entity. Validation error"},
		},
	}, p.signIn)
	p.API.IsAvailable = betterauth.NewEndpoint(betterauth.Spec{
		Name: "isUsernameAvailable", Methods: []string{http.MethodPost}, Path: "/is-username-available",
	}, p.isAvailable)
	return p
}

var plain = regexp.MustCompile(`^[a-zA-Z0-9_.]+$`)

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "username" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.config.MaxLength > 0 && p.config.MinLength > p.config.MaxLength {
		return errors.New("MinLength is greater than MaxLength")
	}
	columns := []*db.Column{{
		Name: usernameColumn, Kind: db.KindString, Nullable: true, Unique: true, Sortable: true,
		Validate: normalizing(p.config.Normalize),
	}}
	if !p.config.DisableDisplayUsername {
		columns = append(columns, &db.Column{
			Name: displayColumn, Kind: db.KindString, Nullable: true, Validate: normalizing(p.config.NormalizeDisplay),
		})
	}
	reg.Tables(&db.Table{Key: "user", Columns: columns})
	reg.Endpoints(&p.API)
	reg.Before(betterauth.Paths(signUpPath, updatePath), p.checkBody)
	reg.DatabaseHooks(betterauth.DatabaseHooks{
		User: betterauth.Hooks[betterauth.User]{BeforeCreate: p.beforeCreate, BeforeUpdate: p.beforeUpdate},
	})
	reg.Errors(ErrInvalidUsernameOrPassword, betterauth.ErrEmailNotVerified, ErrTaken, ErrTooShort, ErrTooLong,
		ErrInvalid, ErrInvalidDisplay, ErrImmutable,
		betterauth.NewError("UNEXPECTED_ERROR", "Unexpected error")) // no operation returns it
	return nil
}

func normalizing(f func(string) string) func(any) (any, error) {
	return func(v any) (any, error) {
		if s, ok := v.(string); ok {
			return f(s), nil
		}
		return v, nil
	}
}

// check returns why a username is not acceptable, as an error without a status.
// The second error is a failure of Config.Validate.
func (p *Plugin) check(ctx context.Context, name string) (refused *betterauth.Error, err error) {
	if p.config.ValidateNormalized {
		name = p.config.Normalize(name)
	}
	switch n := js.Len(name); {
	case n < p.config.MinLength:
		return ErrTooShort, nil
	case p.config.MaxLength > 0 && n > p.config.MaxLength:
		return ErrTooLong, nil
	}
	ok, err := p.config.Validate(ctx, name)
	if err != nil || ok {
		return nil, err
	}
	return ErrInvalid, nil
}

func (p *Plugin) checkDisplay(ctx context.Context, display string) error {
	if p.config.ValidateDisplay == nil {
		return nil
	}
	if p.config.ValidateNormalizedDisplay {
		display = p.config.NormalizeDisplay(display)
	}
	ok, err := p.config.ValidateDisplay(ctx, display)
	if err != nil || ok {
		return err
	}
	return ErrInvalidDisplay.WithStatus(http.StatusBadRequest)
}

// find returns the user with a username in any spelling, or nil.
func (p *Plugin) find(ctx context.Context, name string) (*betterauth.User, error) {
	u, err := p.Auth().DB().First[betterauth.User](ctx, db.Eq(usernameColumn, p.config.Normalize(name)))
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return u, err
}

// checkTaken refuses a username that another user than userID has.
func (p *Plugin) checkTaken(ctx context.Context, name, userID string) error {
	u, err := p.find(ctx, name)
	if err == nil && u != nil && u.ID != userID {
		return ErrTaken.WithStatus(http.StatusBadRequest)
	}
	return err
}
