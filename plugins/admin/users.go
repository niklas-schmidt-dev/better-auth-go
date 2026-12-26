package admin

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// CreateUserInput is the input of [API.CreateUser].
type CreateUserInput struct {
	Email string `json:"email" doc:"The email of the user"`
	// Password may be empty for a user who signs in without one.
	Password string `json:"password" check:"optional" doc:"The password of the user. If not provided, the user will be created without a credential account (useful for magic link or social login only users)."`
	Name     string `json:"name" doc:"The name of the user"`
	// Role defaults to Config.DefaultRole. Setting it needs UserSetRole.
	Role []string `json:"role" check:"single,optional" doc:"A string or array of strings representing the roles to apply to the new user. Eg: \"user\""`
	// Data holds values for all other columns.
	Data map[string]any `json:"data" check:"optional" doc:"Extra fields for the user. Including custom additional fields."`
}

var banColumns = []string{"banned", "banReason", "banExpires"}

func hasAny(data map[string]any, names ...string) bool {
	for _, name := range names {
		if _, ok := data[name]; ok {
			return true
		}
	}
	return false
}

func (p *Plugin) createUser(ctx context.Context, r *betterauth.Request, in *CreateUserInput) (UserResult, error) {
	current, err := caller(ctx, r)
	if err != nil {
		return UserResult{}, err
	}
	need := func(permission access.Permission, refusal *betterauth.Error) error {
		if current == nil {
			return nil
		}
		return p.requireOf(current, permission, refusal)
	}
	if err := need(UserCreate, ErrNotAllowedToCreateUsers); err != nil {
		return UserResult{}, err
	}
	// The role in the data is held to the same rules as the one next to it.
	data := map[string]any{}
	maps.Copy(data, in.Data)
	role, given := data["role"]
	delete(data, "role")
	if in.Role != nil {
		list := make([]any, len(in.Role))
		for i, name := range in.Role {
			list[i] = name
		}
		role, given = list, true
	}
	roles := []string{p.config.DefaultRole}
	if given {
		if err := need(UserSetRole, ErrNotAllowedToChangeRole); err != nil {
			return UserResult{}, err
		}
		if roles, err = p.parseRoles(role); err != nil {
			return UserResult{}, err
		}
	}
	if hasAny(data, banColumns...) {
		if err := need(UserBan, ErrNotAllowedToBanUsers); err != nil {
			return UserResult{}, err
		}
	}
	email := js.ToLower(in.Email)
	if !netx.IsEmail(email) {
		return UserResult{}, betterauth.ErrInvalidEmail.WithStatus(http.StatusBadRequest)
	}
	if err := p.Auth().CheckPasswordLength(ctx, in.Password); err != nil {
		return UserResult{}, err
	}
	data["email"], data["name"], data["role"] = email, in.Name, strings.Join(roles, ",")
	id, _ := data["id"].(string)
	values, err := p.parse(data)
	if err != nil {
		return UserResult{}, err
	}
	if _, err := p.Auth().Users.ByEmail(ctx, email); err == nil {
		return UserResult{}, betterauth.ErrUserAlreadyExistsUseAnotherEmail.WithStatus(http.StatusBadRequest)
	} else if !errors.Is(err, db.ErrNotFound) {
		return UserResult{}, err
	}

	// Hashing may refuse the password, so it comes before the user. It is slow,
	// so the transaction does not wait for it.
	hash := ""
	if in.Password != "" {
		if hash, err = p.Auth().Hasher().Hash(ctx, in.Password); err != nil {
			return UserResult{}, err
		}
	}
	u := newUser(id, values)
	src, err := p.Auth().Users.Approve(ctx, u, betterauth.ProvisioningSource{Method: betterauth.MethodAdmin})
	if err != nil {
		return UserResult{}, err
	}
	approved := *u
	err = p.Auth().DB().InTx(ctx, func(ctx context.Context) error {
		*u = approved // an earlier attempt may have changed it
		u.Extra = maps.Clone(approved.Extra)
		err := p.Auth().Users.Create(ctx, u, src)
		if errors.Is(err, betterauth.ErrCancelWrite) {
			return betterauth.ErrFailedToCreateUser.WithStatus(http.StatusInternalServerError)
		}
		if err != nil || hash == "" {
			return err
		}
		return p.linkPassword(ctx, u.ID, hash)
	})
	if err != nil {
		return UserResult{}, err
	}
	return UserResult{p.Auth().PublicUser(u)}, nil
}

// linkPassword adds a password account. A hook may skip that.
func (p *Plugin) linkPassword(ctx context.Context, userID, hash string) error {
	err := p.Auth().Accounts.Create(ctx, &betterauth.Account{
		UserID: userID, ProviderID: betterauth.CredentialProvider, AccountID: userID, Password: &hash,
	})
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return nil
	}
	return err
}

// parse converts user data to the types of the columns. Members without a column
// are dropped.
func (p *Plugin) parse(data map[string]any) (db.Values, error) {
	values, err := db.ParseUpdate(p.columns, data)
	if err != nil {
		return nil, betterauth.InputError(err)
	}
	delete(values, "id")
	return values, nil
}

func newUser(id string, values db.Values) *betterauth.User {
	u := &betterauth.User{ID: id, Extra: db.Values{}}
	for name, v := range values {
		switch name {
		case "name":
			u.Name, _ = v.(string)
		case "email":
			u.Email, _ = v.(string)
		case "emailVerified":
			u.EmailVerified, _ = v.(bool)
		case "image":
			if image, ok := v.(string); ok {
				u.Image = &image
			}
		case "createdAt":
			u.CreatedAt, _ = v.(time.Time)
		case "updatedAt":
			u.UpdatedAt, _ = v.(time.Time)
		default:
			u.Extra[name] = v
		}
	}
	return u
}

// GetUserInput is the input of [API.GetUser].
type GetUserInput struct {
	ID string `query:"id" doc:"The id of the User"`
}

func (p *Plugin) getUser(ctx context.Context, r *betterauth.Request, in *GetUserInput) (betterauth.PublicUser, error) {
	if err := p.require(r, UserGet, ErrNotAllowedToGetUser); err != nil {
		return betterauth.PublicUser{}, err
	}
	u, err := p.user(ctx, in.ID)
	if err != nil {
		return betterauth.PublicUser{}, err
	}
	return *p.Auth().PublicUser(u), nil
}

// UpdateUserInput is the input of [API.UpdateUser].
type UpdateUserInput struct {
	UserID string `json:"userId" check:"coerce" doc:"The user id"`
	// Data holds the new values by column. A role, the columns of a ban, the
	// email address and the phone number need permissions of their own.
	Data map[string]any `json:"data" doc:"The user data to update"`
}

func (p *Plugin) updateUser(ctx context.Context, r *betterauth.Request, in *UpdateUserInput) (*betterauth.PublicUser, error) {
	if err := p.require(r, UserUpdate, ErrNotAllowedToUpdateUsers); err != nil {
		return nil, err
	}
	data := maps.Clone(in.Data)
	switch {
	case len(data) == 0:
		return nil, ErrNoDataToUpdate.WithStatus(http.StatusBadRequest)
	case hasAny(data, "password"):
		return nil, ErrPasswordCannotBeUpdated.WithStatus(http.StatusBadRequest)
	case hasAny(data, "id"):
		return nil, ErrUserIDCannotBeUpdated.WithStatus(http.StatusBadRequest)
	}
	if role, ok := data["role"]; ok {
		if err := p.require(r, UserSetRole, ErrNotAllowedToChangeRole); err != nil {
			return nil, err
		}
		roles, err := p.parseRoles(role)
		if err != nil {
			return nil, err
		}
		data["role"] = strings.Join(roles, ",")
	}
	ban := data["banned"] == true || data["banned"] == "true"
	if hasAny(data, banColumns...) {
		if err := p.require(r, UserBan, ErrNotAllowedToBanUsers); err != nil {
			return nil, err
		}
		if ban && in.UserID == r.Session().User.ID {
			return nil, ErrCannotBanYourself.WithStatus(http.StatusBadRequest)
		}
	}
	if hasAny(data, "email", "emailVerified") {
		if err := p.require(r, UserSetEmail, ErrNotAllowedToSetEmail); err != nil {
			return nil, err
		}
	}
	if v, ok := data["email"]; ok {
		email := js.ToLower(js.String(v))
		if !netx.IsEmail(email) {
			return nil, betterauth.ErrInvalidEmail.WithStatus(http.StatusBadRequest)
		}
		other, err := p.Auth().Users.ByEmail(ctx, email)
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			return nil, err
		}
		if other != nil && other.ID != in.UserID {
			return nil, betterauth.ErrUserAlreadyExistsUseAnotherEmail.WithStatus(http.StatusBadRequest)
		}
		data["email"] = email
	}
	// A phone number is a way to sign in.
	if hasAny(data, "phoneNumber", "phoneNumberVerified") {
		if err := p.require(r, UserSetPhone, ErrNotAllowedToSetPhoneNumber); err != nil {
			return nil, err
		}
	}
	if _, err := p.user(ctx, in.UserID); err != nil {
		return nil, err
	}
	values, err := p.parse(data)
	if err != nil {
		return nil, err
	}
	u, err := p.change(ctx, in.UserID, db.Patch(values))
	if err != nil {
		return nil, err
	}
	if ban {
		if err := p.Auth().Sessions.DeleteByUser(ctx, in.UserID); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// SetUserPasswordInput is the input of [API.SetUserPassword].
type SetUserPasswordInput struct {
	NewPassword string `json:"newPassword" check:"nonempty" msg.nonempty:"newPassword cannot be empty" doc:"The new password"`
	UserID      string `json:"userId" check:"coerce,nonempty" msg.nonempty:"userId cannot be empty" doc:"The user id"`
}

func (p *Plugin) setUserPassword(ctx context.Context, r *betterauth.Request, in *SetUserPasswordInput) (res betterauth.StatusResult, err error) {
	if err := p.require(r, UserSetPassword, ErrNotAllowedToSetPassword); err != nil {
		return res, err
	}
	if err := p.Auth().CheckNewPassword(ctx, in.NewPassword); err != nil {
		return res, err
	}
	u, err := p.user(ctx, in.UserID)
	if err != nil {
		return res, err
	}
	hash, err := p.Auth().Hasher().Hash(ctx, in.NewPassword)
	if err != nil {
		return res, err
	}
	switch _, err := p.Auth().Accounts.Credential(ctx, u.ID); {
	case errors.Is(err, db.ErrNotFound):
		if err := p.linkPassword(ctx, u.ID, hash); err != nil {
			return res, err
		}
	case err != nil:
		return res, err
	default:
		if err := p.Auth().Accounts.SetPassword(ctx, u.ID, hash); err != nil && !errors.Is(err, betterauth.ErrCancelWrite) {
			return res, err
		}
	}
	return betterauth.StatusResult{Status: true}, nil
}

func (p *Plugin) deleteUser(ctx context.Context, r *betterauth.Request, in *UserInput) (res betterauth.SuccessResult, err error) {
	if err := p.require(r, UserDelete, ErrNotAllowedToDeleteUsers); err != nil {
		return res, err
	}
	if in.UserID == r.Session().User.ID {
		return res, ErrCannotRemoveYourself.WithStatus(http.StatusBadRequest)
	}
	if _, err := p.user(ctx, in.UserID); err != nil {
		return res, err
	}
	if err := p.Auth().Users.Delete(ctx, in.UserID); err != nil {
		return res, err
	}
	// A hook can cancel the deletion.
	if _, err := p.Auth().Users.Get(ctx, in.UserID); err == nil {
		return res, betterauth.ErrFailedToDeleteUser.WithStatus(http.StatusBadRequest)
	} else if !errors.Is(err, db.ErrNotFound) {
		return res, err
	}
	// Sessions that were created during the deletion.
	if err := p.Auth().Sessions.DeleteByUser(ctx, in.UserID); err != nil {
		return res, err
	}
	return betterauth.SuccessResult{Success: true}, nil
}
