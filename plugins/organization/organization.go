// Package organization lets users form organizations with members, roles,
// invitations and teams.
//
//	org := organization.New(organization.Config{
//		SendInvitation: func(ctx context.Context, m organization.InvitationMail) error {
//			return mailer.Send(ctx, m.Email, "https://app.example.com/accept?id="+m.ID)
//		},
//	})
//	auth, err := betterauth.New(ctx, betterauth.Config{Plugins: []betterauth.Plugin{org}, ...})
//
// The JavaScript client reaches the endpoints with authClient.organization. From
// Go they are fields of the plugin:
//
//	created, err := org.CreateOrganization.Call(ctx, organization.CreateOrganizationInput{
//		Name: "Acme", Slug: "acme", UserID: user.ID,
//	})
//
// Handlers of the application get the organization the user works in, and
// their permissions, from middleware:
//
//	mux.Handle("DELETE /projects/{id}", org.RequirePermission(DeleteProject)(http.HandlerFunc(
//		func(w http.ResponseWriter, r *http.Request) {
//			m, _ := organization.MembershipFrom(r.Context())
//			deleteProject(r.Context(), m.Organization.ID, r.PathValue("id"))
//		})))
package organization

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/access"
)

// Config configures the plugin. The zero value allows every user to create any
// number of organizations with up to 100 members.
type Config struct {
	// CreatorRole is given to whoever creates an organization, "owner" by
	// default. An organization keeps at least one member with it, and only such
	// members can give it to others.
	CreatorRole string
	// Roles replaces the default roles and their permissions. See
	// DefaultControl for an example.
	Roles access.Roles
	// Control knows all permissions of the application. Dynamic roles need it.
	Control *access.Control
	// DynamicRoles lets members define roles for their organization.
	DynamicRoles DynamicRoles
	// Teams divides organizations.
	Teams Teams

	// DisableCreation forbids users to create organizations. The application
	// still can, by passing a user id instead of a session.
	DisableCreation bool
	// AllowCreation decides per user, if DisableCreation is off.
	AllowCreation func(ctx context.Context, u *betterauth.User) (bool, error)
	// MaxOrganizations is the number of organizations a user may be a member of
	// and still create another. 0 is no limit.
	MaxOrganizations int
	// OrganizationLimitReached replaces MaxOrganizations.
	OrganizationLimitReached func(ctx context.Context, u *betterauth.User) (bool, error)
	// MaxMembers limits the members of an organization, 100 by default.
	MaxMembers int
	// MemberLimit replaces MaxMembers. u is the user who wants to join.
	MemberLimit func(ctx context.Context, u *betterauth.User, o *Organization) (int, error)
	// DisableDeletion forbids to delete organizations.
	DisableDeletion bool

	// SendInvitation sends the mail with a link to accept an invitation. The link
	// has to lead to a page that calls AcceptInvitation with the id.
	SendInvitation func(ctx context.Context, m InvitationMail) error
	// InvitationExpiresIn is 48 hours by default.
	InvitationExpiresIn time.Duration
	// MaxInvitations limits the pending invitations of an organization, 100 by
	// default.
	MaxInvitations int
	// InvitationLimit replaces MaxInvitations.
	InvitationLimit func(ctx context.Context, e InvitationLimitInput) (int, error)
	// ReplaceInvitations cancels a pending invitation when the same address is
	// invited again, instead of refusing that.
	ReplaceInvitations bool
	// EmailVerification says whether the recipient of an invitation must have a
	// verified address to see and answer it.
	EmailVerification EmailVerification

	// Hooks run around all operations.
	Hooks Hooks
	// Tables sets names in the database and adds columns.
	Tables Tables
}

// DynamicRoles configures roles that members create at run time.
type DynamicRoles struct {
	Enabled bool
	// Max is the number of roles per organization. 0 is no limit.
	Max int
	// Limit replaces Max.
	Limit func(ctx context.Context, organizationID string) (int, error)
}

// Teams configures teams.
type Teams struct {
	Enabled bool
	// NoDefaultTeam starts organizations without a team. Otherwise there is one
	// with the name of the organization, and the creator is a member.
	NoDefaultTeam bool
	// CreateDefault creates the first team in place of the plugin.
	CreateDefault func(ctx context.Context, o *Organization) (*Team, error)
	// Max is the number of teams per organization. 0 is no limit.
	Max int
	// Limit replaces Max. s is nil if the application acts without a session.
	Limit func(ctx context.Context, organizationID string, s *betterauth.SessionUser) (int, error)
	// MaxMembers is the number of members per team. 0 is no limit.
	MaxMembers int
	// MemberLimit replaces MaxMembers.
	MemberLimit func(ctx context.Context, e TeamLimitInput) (int, error)
	// AllowRemovingAll allows to remove the last team of an organization.
	AllowRemovingAll bool
}

// TeamLimitInput is what Teams.MemberLimit decides on.
type TeamLimitInput struct {
	TeamID         string
	OrganizationID string
	Session        *betterauth.SessionUser
}

// InvitationLimitInput is what Config.InvitationLimit decides on.
type InvitationLimitInput struct {
	// User is the inviter and Member their membership.
	User         *betterauth.User
	Member       *Member
	Organization *Organization
}

// EmailVerification is a policy for recipients of invitations.
type EmailVerification uint8

const (
	// VerifyPredictableIDs asks for a verified address unless ids are random. An
	// id that nobody can guess proves that the recipient has read the mail.
	VerifyPredictableIDs EmailVerification = iota
	// VerifyAlways is right when ids are visible to others, for example in lists
	// the application shows.
	VerifyAlways
	VerifyNever
)

// InvitationMail is the content of an invitation.
type InvitationMail struct {
	// ID, Role and Email are those of Invitation.
	ID           string
	Role         string
	Email        string
	Invitation   *Invitation
	Organization *Organization
	// Inviter is the user who invites and Member their membership.
	Inviter *betterauth.User
	Member  *Member
}

// Tables customizes the tables of the plugin. Additional columns are accepted as
// input by the matching endpoints unless they are read-only.
//
// The first member and the default team of an organization are created without
// input. A column of members or teams that must have a value therefore needs a
// default, or a hook that sets it.
type Tables struct {
	Organization db.TableOptions
	Member       db.TableOptions
	Invitation   db.TableOptions
	Team         db.TableOptions
	TeamMember   db.TableOptions // additional columns are not supported
	DynamicRole  db.TableOptions
	// ActiveOrganizationID and ActiveTeamID are names of session columns.
	ActiveOrganizationID string
	ActiveTeamID         string
}

const (
	defaultMembers     = 100
	defaultInvitations = 100
	defaultExpiry      = 48 * time.Hour
)

// Plugin implements betterauth.Plugin. Create it with [New].
type Plugin struct {
	API

	config Config
	roles  access.Roles // Config.Roles or the default ones
	hooks  []Hooks
	auth   *betterauth.Auth
	// endpoints that the configuration turns on.
	endpoints []betterauth.AnyEndpoint
	// hidden columns by table key, only for tables that have any.
	hidden map[string][]*db.Column
}

// New returns the plugin. It belongs to one server.
func New(c Config) *Plugin {
	if c.CreatorRole == "" {
		c.CreatorRole = "owner"
	}
	if c.MaxMembers <= 0 {
		c.MaxMembers = defaultMembers
	}
	if c.MaxInvitations <= 0 {
		c.MaxInvitations = defaultInvitations
	}
	if c.InvitationExpiresIn <= 0 {
		c.InvitationExpiresIn = defaultExpiry
	}
	p := &Plugin{config: c, roles: c.Roles, hooks: []Hooks{c.Hooks}, hidden: map[string][]*db.Column{}}
	if len(p.roles) == 0 {
		p.roles = builtInRoles
	}
	p.endpoints = slices.Concat(p.organizationEndpoints(), p.invitationEndpoints(), p.memberEndpoints())
	if teams := p.teamEndpoints(); c.Teams.Enabled {
		p.endpoints = append(p.endpoints, teams...)
	}
	if roles := p.roleEndpoints(); c.DynamicRoles.Enabled {
		p.endpoints = append(p.endpoints, roles...)
	}
	return p
}

// Lookup returns the plugin of a server, or false if it has none.
func Lookup(a *betterauth.Auth) (*Plugin, bool) { return betterauth.Lookup[*Plugin](a) }

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "organization" }

// Config returns the configuration with its defaults.
func (p *Plugin) Config() Config { return p.config }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if len(p.config.Tables.TeamMember.Extra) > 0 {
		return errors.New("Tables.TeamMember has no additional columns")
	}
	if p.auth != nil {
		return errors.New("the plugin value already belongs to another server")
	}
	p.auth = reg.Auth()
	reg.Endpoints(p.endpoints...)
	p.registerTables(reg)
	reg.Errors(errorCodes...)
	reg.DatabaseHooks(betterauth.DatabaseHooks{User: betterauth.Hooks[betterauth.User]{BeforeDelete: p.forgetUser}})
	reg.OnInit(func(context.Context) error { return p.findHidden() })
	return nil
}

func (p *Plugin) registerTables(reg *betterauth.Registry) {
	t := &p.config.Tables
	add := func(table *db.Table, o db.TableOptions) {
		reg.Tables(table)
		reg.TableOptions(table.Key, o)
	}
	session := &db.Table{Key: "session", Columns: []*db.Column{
		{Name: activeOrganization, DBName: t.ActiveOrganizationID, Kind: db.KindString, Nullable: true, ReadOnly: true},
	}}
	organizations := db.TableOf[Organization]()
	metadata := organizations.Column("metadata")
	metadata.Encode, metadata.Decode = encodeMetadata, decodeMetadata
	invitations := db.TableOf[Invitation]()

	add(organizations, t.Organization)
	if p.config.DynamicRoles.Enabled {
		add(db.TableOf[DynamicRole](), nullableExtras(t.DynamicRole))
	}
	if p.config.Teams.Enabled {
		add(db.TableOf[Team](), t.Team)
		add(db.TableOf[TeamMember](), t.TeamMember)
		invitations.Set(&db.Column{Name: teamColumn, Kind: db.KindString, Nullable: true, Sortable: true})
		session.Set(&db.Column{Name: activeTeam, DBName: t.ActiveTeamID, Kind: db.KindString, Nullable: true, ReadOnly: true})
	}
	add(db.TableOf[Member](), t.Member)
	add(invitations, t.Invitation)
	reg.Tables(session)
}

// nullableExtras makes additional columns of dynamic roles nullable, as they are
// in databases made by the TypeScript server. Input is still required.
func nullableExtras(o db.TableOptions) db.TableOptions {
	o.Extra = slices.Clone(o.Extra)
	for i, c := range o.Extra {
		column := *c
		column.Nullable = true
		o.Extra[i] = &column
	}
	return o
}

func encodeMetadata(v any) (any, error) {
	m, ok := v.(Metadata)
	if !ok || m == nil {
		return nil, nil
	}
	text, err := jsonx.Marshal(map[string]any(m))
	return string(text), err
}

func decodeMetadata(v any) (any, error) {
	if text, ok := v.(string); ok {
		return parseMetadata(text), nil
	}
	return nil, nil
}

func (p *Plugin) findHidden() error {
	find := func(key string, columns []*db.Column, err error) error {
		if err != nil {
			return fmt.Errorf("table %s: %w", key, err)
		}
		if slices.ContainsFunc(columns, func(c *db.Column) bool { return c.Hidden }) {
			p.hidden[key] = columns
		}
		return nil
	}
	conn := p.auth.DB()
	columns, err := conn.ExtraColumns[Organization]()
	errs := []error{find("organization", columns, err)}
	columns, err = conn.ExtraColumns[Member]()
	errs = append(errs, find("member", columns, err))
	columns, err = conn.ExtraColumns[Invitation]()
	errs = append(errs, find("invitation", columns, err))
	if p.config.Teams.Enabled {
		columns, err = conn.ExtraColumns[Team]()
		errs = append(errs, find("team", columns, err))
	}
	if p.config.DynamicRoles.Enabled {
		columns, err = conn.ExtraColumns[DynamicRole]()
		errs = append(errs, find("organizationRole", columns, err))
	}
	return errors.Join(errs...)
}

// public returns v for a response, without hidden columns. Hooks get all of
// them, so v itself stays as it is.
func (p *Plugin) public[T db.Model](v *T, extra func(*T) *db.Values) *T {
	if v == nil {
		return nil
	}
	columns := p.hidden[(*v).TableKey()]
	if columns == nil {
		return v
	}
	c := *v
	values := extra(&c)
	*values = db.Visible(columns, *values)
	return &c
}

func (p *Plugin) publicAll[T db.Model](list []T, extra func(*T) *db.Values) []T {
	for i := range list {
		list[i] = *p.public(&list[i], extra)
	}
	return list
}

func organizationExtra(o *Organization) *db.Values { return &o.Extra }
func memberExtra(m *Member) *db.Values             { return &m.Extra }
func invitationExtra(i *Invitation) *db.Values     { return &i.Extra }
func teamExtra(t *Team) *db.Values                 { return &t.Extra }
func roleExtra(r *DynamicRole) *db.Values          { return &r.Extra }

// input lets an endpoint take values for additional columns.
func input(path string, columns []*db.Column, partial bool) []betterauth.InputColumns {
	return []betterauth.InputColumns{{Path: path, Columns: columns, Partial: partial}}
}

// parseExtra converts what the client sent for additional columns.
func parseExtra(columns []*db.Column, given map[string]any, create bool) (db.Values, error) {
	writable := slices.DeleteFunc(slices.Clone(columns), func(c *db.Column) bool { return c.ReadOnly })
	parse := db.ParseUpdate
	if create {
		parse = db.ParseCreate
	}
	values, err := parse(writable, given)
	if err != nil {
		return nil, betterauth.InputError(err)
	}
	return values, nil
}

// patch joins the values of an update.
func patch(extra db.Values, set db.Patch) db.Patch {
	maps.Copy(set, extra)
	return set
}

// optional turns a missing row into nil.
func optional[T any](v *T, err error) (*T, error) {
	if errors.Is(err, db.ErrNotFound) {
		return nil, nil
	}
	return v, err
}

// now is the current time as it is stored.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }
