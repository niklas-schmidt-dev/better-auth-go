package organization

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Organization is a group of users. Columns added by the configuration or other
// plugins are in Extra.
type Organization struct {
	ID        string    `db:"id" json:"id"`
	Name      string    `db:"name,sortable" json:"name"`
	Slug      string    `db:"slug,unique,index,sortable" json:"slug"`
	Logo      *string   `db:"logo" json:"logo"`
	CreatedAt time.Time `db:"createdAt" json:"createdAt"`
	Metadata  Metadata  `db:"metadata,null,jsontext" json:"metadata"`
	Extra     db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Organization) TableKey() string { return "organization" }

// Metadata is free-form data of an organization. Clients expect it as text in
// most responses, so its JSON form is a string that holds an object. Creating
// and updating an organization answers with the object itself, see
// [OrganizationResult].
type Metadata map[string]any

// MarshalJSONTo implements json.MarshalerTo.
func (m Metadata) MarshalJSONTo(enc *jsontext.Encoder) error {
	if m == nil {
		return enc.WriteToken(jsontext.Null)
	}
	text, err := jsonx.Marshal(map[string]any(m))
	if err != nil {
		return err
	}
	return enc.WriteToken(jsontext.String(string(text)))
}

// UnmarshalJSONFrom implements json.UnmarshalerFrom. It takes both forms.
func (m *Metadata) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == '"' {
		var text string
		if err := json.UnmarshalDecode(dec, &text); err != nil {
			return err
		}
		*m = parseMetadata(text)
		return nil
	}
	return json.UnmarshalDecode(dec, (*map[string]any)(m))
}

// JSONSchema implements bind.Schemaer.
func (Metadata) JSONSchema() *bind.Schema {
	return &bind.Schema{Type: bind.Types{"string", "null"}, Description: "A JSON object as text"}
}

// parseMetadata returns nil for text that is no object. Other programs may have
// written it, and one such row must not make a whole list fail.
func parseMetadata(text string) Metadata {
	var m map[string]any
	if jsonx.Unmarshal([]byte(text), &m) != nil {
		return nil
	}
	return m
}

// Member is the membership of a user in an organization.
type Member struct {
	ID             string `db:"id" json:"id"`
	OrganizationID string `db:"organizationId,index,ref=organization.id" json:"organizationId"`
	UserID         string `db:"userId,index,ref=user.id" json:"userId"`
	// Role holds one or more names, separated by commas. See [Member.Roles].
	Role      string    `db:"role,sortable,default=member" json:"role"`
	CreatedAt time.Time `db:"createdAt" json:"createdAt"`
	Extra     db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Member) TableKey() string { return "member" }

// Roles returns the names of the roles.
func (m *Member) Roles() []string { return ParseRoles(m.Role) }

// HasRole reports whether the member has one of the roles.
func (m *Member) HasRole(names ...string) bool {
	return slices.ContainsFunc(m.Roles(), func(r string) bool { return slices.Contains(names, r) })
}

// ParseRoles splits a stored or submitted list of roles into trimmed names. It
// is the only right way to read a role column.
func ParseRoles(roles ...string) []string {
	names := []string{}
	for _, list := range roles {
		for name := range strings.SplitSeq(list, ",") {
			if name = js.TrimSpace(name); name != "" {
				names = append(names, name)
			}
		}
	}
	return names
}

// JoinRoles is the inverse of [ParseRoles]: the form roles are stored in.
func JoinRoles(names ...string) string { return strings.Join(ParseRoles(names...), ",") }

// MemberUser is what other members see of a user.
type MemberUser struct {
	ID    string  `json:"id"`
	Name  string  `json:"name"`
	Email string  `json:"email"`
	Image *string `json:"image"`
}

// MemberWithUser is a membership together with its user.
type MemberWithUser struct {
	Member
	// User is nil only if a member was removed by its id.
	User *MemberUser `json:"user,omitzero"`
}

func memberUser(u *betterauth.User) *MemberUser {
	return &MemberUser{ID: u.ID, Name: u.Name, Email: u.Email, Image: u.Image}
}

// InvitationStatus is the state of an invitation.
type InvitationStatus string

const (
	Pending  InvitationStatus = "pending"
	Accepted InvitationStatus = "accepted"
	Rejected InvitationStatus = "rejected"
	Canceled InvitationStatus = "canceled"
)

// Invitation asks somebody to join an organization. Whoever has its id and an
// account with the address can accept it, so treat the id like a link.
type Invitation struct {
	ID             string           `db:"id" json:"id"`
	OrganizationID string           `db:"organizationId,index,ref=organization.id" json:"organizationId"`
	Email          string           `db:"email,index,sortable" json:"email"`
	Role           string           `db:"role,null,sortable" json:"role"`
	Status         InvitationStatus `db:"status,sortable,default=pending" json:"status"`
	ExpiresAt      time.Time        `db:"expiresAt" json:"expiresAt"`
	CreatedAt      time.Time        `db:"createdAt,default=now" json:"createdAt"`
	InviterID      string           `db:"inviterId,ref=user.id" json:"inviterId"`
	// Extra holds "teamId" if teams are enabled, see [Invitation.TeamIDs].
	Extra db.Values `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Invitation) TableKey() string { return "invitation" }

const teamColumn = "teamId"

// TeamIDs returns the teams the invited user will join.
func (i *Invitation) TeamIDs() []string {
	list, _ := i.Extra[teamColumn].(string)
	if list == "" {
		return nil
	}
	return strings.Split(list, ",")
}

// SetTeamIDs changes the teams the invited user will join. It needs a server
// with teams.
func (i *Invitation) SetTeamIDs(ids ...string) {
	if i.Extra == nil {
		i.Extra = db.Values{}
	}
	i.Extra[teamColumn] = joinTeams(ids)
}

func joinTeams(ids []string) any {
	if len(ids) == 0 {
		return nil
	}
	return strings.Join(ids, ",")
}

// Team is a group within an organization.
type Team struct {
	ID             string     `db:"id" json:"id"`
	Name           string     `db:"name" json:"name"`
	MemberCount    int64      `db:"memberCount,hidden,readonly,default=0" json:"-"`
	OrganizationID string     `db:"organizationId,index,ref=organization.id" json:"organizationId"`
	CreatedAt      time.Time  `db:"createdAt" json:"createdAt"`
	UpdatedAt      *time.Time `db:"updatedAt,onupdate=now" json:"updatedAt"`
	Extra          db.Values  `db:",extra" json:",embed"`
}

// TableKey implements db.Model.
func (Team) TableKey() string { return "team" }

// TeamMember is the membership of a user in a team.
type TeamMember struct {
	ID     string `db:"id" json:"id"`
	TeamID string `db:"teamId,index,ref=team.id" json:"teamId"`
	UserID string `db:"userId,index,ref=user.id" json:"userId"`
	// MembershipKey is derived from the team and the user, so that its unique
	// index keeps a user from joining twice. Rows of older versions have none.
	MembershipKey *string    `db:"membershipKey,unique,hidden,readonly" json:"-"`
	CreatedAt     *time.Time `db:"createdAt" json:"createdAt"`
}

// TableKey implements db.Model.
func (TeamMember) TableKey() string { return "teamMember" }

const activeOrganization, activeTeam = "activeOrganizationId", "activeTeamId"

// ActiveOrganizationID returns the organization a session works in, or "". It
// does not say whether the user is still a member; see [Plugin.Active].
func ActiveOrganizationID(s *betterauth.Session) string {
	id, _ := s.Extra[activeOrganization].(string)
	return id
}

// ActiveTeamID returns the team a session works in, or "".
func ActiveTeamID(s *betterauth.Session) string {
	id, _ := s.Extra[activeTeam].(string)
	return id
}

// SetActiveOrganizationID chooses the organization of a session that is not
// stored yet, in a hook before its creation:
//
//	Session: betterauth.Hooks[betterauth.Session]{
//		BeforeCreate: func(ctx context.Context, s *betterauth.Session) error {
//			organization.SetActiveOrganizationID(s, lastOrganizationOf(s.UserID))
//			return nil
//		},
//	}
func SetActiveOrganizationID(s *betterauth.Session, id string) {
	if s.Extra == nil {
		s.Extra = db.Values{}
	}
	s.Extra[activeOrganization] = nullable(id)
}

func nullable(id string) any {
	if id == "" {
		return nil
	}
	return id
}
