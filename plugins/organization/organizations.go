package organization

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/js"
	"github.com/niklas-schmidt-dev/better-auth-go/opt"
)

// CreateInput is the input of [API.Create].
type CreateInput struct {
	Name string `json:"name" check:"nonempty" doc:"The name of the organization"`
	Slug string `json:"slug" check:"nonempty" doc:"The slug of the organization"`
	// UserID is the creator if the application acts without a session. It is
	// ignored otherwise.
	UserID   string         `json:"userId" check:"coerce,optional" doc:"The user id of the organization creator. If not provided, the current user will be used. Should only be used by admins or when called by the server. server-only. Eg: \"user-id\""`
	Logo     *string        `json:"logo" check:"nullable" doc:"The logo of the organization"`
	Metadata map[string]any `json:"metadata" check:"optional" doc:"The metadata of the organization"`
	// KeepCurrentActiveOrganization does not switch the session to the new
	// organization.
	KeepCurrentActiveOrganization bool `json:"keepCurrentActiveOrganization" check:"optional" doc:"Whether to keep the current active organization active after creating a new one. Eg: true"`
	// Extra holds values for additional columns.
	Extra map[string]any `json:",embed"`
}

// OrganizationResult is an organization whose metadata is an object in JSON.
type OrganizationResult struct {
	Organization
	Metadata map[string]any `json:"metadata,omitzero"`
}

// CreateResult is the output of [API.Create].
type CreateResult struct {
	OrganizationResult
	// Members holds the creator.
	Members []Member `json:"members"`
}

// UpdateInput is the input of [API.Update].
type UpdateInput struct {
	Data Changes `json:"data"`
	// OrganizationID defaults to the active organization.
	OrganizationID string `json:"organizationId" check:"optional" doc:"The organization ID. Eg: \"org-id\""`
}

// Changes holds new values for an organization. Fields that are not
// set stay as they are.
type Changes struct {
	Name     *string           `json:"name" check:"nonempty" doc:"The name of the organization"`
	Slug     *string           `json:"slug" check:"nonempty" doc:"The slug of the organization"`
	Logo     opt.Value[string] `json:"logo" doc:"The logo of the organization"`
	Metadata map[string]any    `json:"metadata" check:"optional" doc:"The metadata of the organization"`
	// Extra holds values for additional columns.
	Extra map[string]any `json:",embed"`
}

// DeleteInput is the input of [API.Delete].
type DeleteInput struct {
	OrganizationID string `json:"organizationId" doc:"The organization id to delete"`
}

// SetActiveInput is the input of [API.SetActive]. A null
// OrganizationID leaves the active organization. Without any value the current
// one is confirmed.
type SetActiveInput struct {
	OrganizationID   opt.Value[string] `json:"organizationId" doc:"The organization id to set as active. It can be null to unset the active organization. Eg: \"org-id\""`
	OrganizationSlug string            `json:"organizationSlug" check:"optional" doc:"The organization slug to set as active. It can be null to unset the active organization if organizationId is not provided. Eg: \"org-slug\""`
}

// GetInput is the input of [API.Get]. The slug wins over the
// id, and the default is the active organization.
type GetInput struct {
	OrganizationID   string `query:"organizationId" check:"optional" doc:"The organization id to get"`
	OrganizationSlug string `query:"organizationSlug" check:"optional" doc:"The organization slug to get"`
}

// GetFullInput is the input of [API.GetFull].
type GetFullInput struct {
	OrganizationID   string `query:"organizationId" check:"optional" doc:"The organization id to get"`
	OrganizationSlug string `query:"organizationSlug" check:"optional" doc:"The organization slug to get"`
	// MembersLimit is 100 by default.
	MembersLimit bind.Number `query:"membersLimit" check:"type=number|string,optional" doc:"The limit of members to get. By default, it uses the membershipLimit option."`
}

// FullOrganization is the output of [API.GetFull].
type FullOrganization struct {
	Organization
	Members []MemberWithUser `json:"members"`
	// Invitations are only visible to members who may invite.
	Invitations []Invitation `json:"invitations"`
	// Teams is nil if teams are not enabled.
	Teams []Team `json:"teams,omitzero"`
}

// CheckSlugInput is the input of [API.CheckSlug].
type CheckSlugInput struct {
	Slug string `json:"slug" doc:"The organization slug to check. Eg: \"my-org\""`
}

func (p *Plugin) organizationEndpoints() {
	post, get := []string{http.MethodPost}, []string{http.MethodGet}
	session := []betterauth.Middleware{betterauth.NeedSession}
	extra := p.config.Tables.Organization.Extra
	p.API.Create = betterauth.NewEndpoint(betterauth.Spec{
		Name: "createOrganization", Methods: post, Path: "/organization/create", Columns: input("", extra, false),
		Doc: betterauth.Doc{Description: "Create an organization"},
	}, p.createOrganization)
	p.API.Update = betterauth.NewEndpoint(betterauth.Spec{
		Name: "updateOrganization", Methods: post, Path: "/organization/update", NeedsHeader: true, Columns: input("data", extra, true),
		Doc: betterauth.Doc{Description: "Update an organization"},
	}, p.updateOrganization)
	p.API.Delete = betterauth.NewEndpoint(betterauth.Spec{
		Name: "deleteOrganization", Methods: post, Path: "/organization/delete", NeedsHeader: true,
		Doc: betterauth.Doc{Description: "Delete an organization"},
	}, p.deleteOrganization)
	p.API.SetActive = betterauth.NewEndpoint(betterauth.Spec{
		Name: "setActiveOrganization", Methods: post, Path: "/organization/set-active", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Set the active organization"},
	}, p.setActiveOrganization)
	p.API.Get = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getOrganization", Methods: get, Path: "/organization/get-organization", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Get the organization metadata"},
	}, p.getOrganization)
	p.API.GetFull = betterauth.NewEndpoint(betterauth.Spec{
		Name: "getFullOrganization", Methods: get, Path: "/organization/get-full-organization", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "Get the full organization"},
	}, p.getFullOrganization)
	p.API.List = betterauth.NewEndpoint(betterauth.Spec{
		Name: "listOrganizations", Methods: get, Path: "/organization/list", NeedsHeader: true, Use: session,
		Doc: betterauth.Doc{Description: "List all organizations"},
	}, p.listOrganizations)
	p.API.CheckSlug = betterauth.NewEndpoint(betterauth.Spec{
		Name: "checkOrganizationSlug", Methods: post, Path: "/organization/check-slug",
		Use: []betterauth.Middleware{betterauth.NeedSessionOverHTTP},
	}, p.checkSlug)
}

// Member returns the membership of a user, or db.ErrNotFound.
func (p *Plugin) Member(ctx context.Context, organizationID, userID string) (*Member, error) {
	return p.Auth().DB().First[Member](ctx, db.Eq("userId", userID), db.Eq("organizationId", organizationID))
}

// member is Member that returns missing if the user is none.
func (p *Plugin) member(ctx context.Context, organizationID, userID string, missing error) (*Member, error) {
	m, err := p.Member(ctx, organizationID, userID)
	if errors.Is(err, db.ErrNotFound) {
		return nil, missing
	}
	return m, err
}

func (p *Plugin) organization(ctx context.Context, where db.Query) (*Organization, error) {
	o, err := p.Auth().DB().First[Organization](ctx, where)
	if errors.Is(err, db.ErrNotFound) {
		return nil, ErrOrganizationNotFound.WithStatus(http.StatusBadRequest)
	}
	return o, err
}

// activate changes the organization or team of the current session. The session
// can be gone by now or never have been stored, which is no error.
func (p *Plugin) activate(ctx context.Context, r *betterauth.Request, set db.Patch) (*betterauth.SessionUser, error) {
	current := r.Session()
	if current == nil {
		return nil, nil
	}
	updated, err := p.Auth().Sessions.Update(ctx, current.Session.Token, set)
	if errors.Is(err, db.ErrNotFound) || errors.Is(err, betterauth.ErrCancelWrite) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s := &betterauth.SessionUser{Session: *updated, User: current.User}
	r.SetSession(s)
	return s, r.CacheSession(ctx, s)
}

// activateWithCookie also renews the session cookie.
func (p *Plugin) activateWithCookie(ctx context.Context, r *betterauth.Request, set db.Patch) error {
	s, err := p.activate(ctx, r, set)
	if s == nil || err != nil {
		return err
	}
	return r.StartSession(ctx, s)
}

// trusted reports whether the application itself calls, without a user.
func trusted(r *betterauth.Request) bool {
	return r.Session() == nil && r.Trusted()
}

func (p *Plugin) createOrganization(ctx context.Context, r *betterauth.Request, in *CreateInput) (CreateResult, error) {
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return CreateResult{}, err
	}
	var user *betterauth.User
	switch {
	case session != nil:
		user = &session.User
		if err := p.mayCreate(ctx, user); err != nil {
			return CreateResult{}, err
		}
	case !trusted(r) || in.UserID == "":
		return CreateResult{}, betterauth.StatusError(http.StatusUnauthorized, "")
	default:
		if user, err = optional(p.Auth().Users.Get(ctx, in.UserID)); err != nil {
			return CreateResult{}, err
		} else if user == nil {
			return CreateResult{}, betterauth.StatusError(http.StatusUnauthorized, "")
		}
	}
	limit, err := p.organizationLimit(ctx, user)
	if err != nil {
		return CreateResult{}, err
	}
	if err := p.checkOrganizationLimit(ctx, limit, user.ID); err != nil {
		return CreateResult{}, err
	}
	if taken, err := p.slugTaken(ctx, in.Slug, ""); err != nil {
		return CreateResult{}, err
	} else if taken {
		return CreateResult{}, ErrOrganizationAlreadyExists.WithStatus(http.StatusBadRequest)
	}
	extra, err := parseExtra(p.config.Tables.Organization.Extra, in.Extra, true)
	if err != nil {
		return CreateResult{}, err
	}
	template := &Organization{Name: in.Name, Slug: in.Slug, Logo: in.Logo, Metadata: in.Metadata, CreatedAt: js.Now(), Extra: extra}
	err = p.before(ctx, &OrganizationEvent{Organization: template, User: user}, func(h *Hooks) Hook[OrganizationEvent] { return h.BeforeCreateOrganization })
	if err != nil {
		return CreateResult{}, err
	}

	var o *Organization
	var m *Member
	store := func(ctx context.Context) error {
		c := *template
		o = &c
		if err := p.Auth().DB().InsertWithID(ctx, o); err != nil {
			return err
		}
		creator, err := p.addCreator(ctx, o, user)
		if err != nil {
			return err
		}
		m = creator
		active := db.Patch{activeOrganization: o.ID}
		if p.config.Teams.Enabled && !p.config.Teams.DisableDefaultTeam {
			team, err := p.createDefaultTeam(ctx, o, user)
			if err != nil {
				return err
			}
			active[activeTeam] = team.ID
		}
		err = p.after(ctx, &OrganizationEvent{Organization: o, User: user, Member: m}, func(h *Hooks) Hook[OrganizationEvent] { return h.AfterCreateOrganization })
		if err != nil || session == nil || in.KeepCurrentActiveOrganization {
			return err
		}
		_, err = p.activate(ctx, r, active)
		return err
	}
	if limit < 0 {
		err = p.Auth().DB().InTx(ctx, store)
	} else {
		err = p.withinOrganizationLimit(ctx, limit, user.ID, store)
	}
	if errors.Is(err, db.ErrUnique) {
		// Somebody else was faster, unless it is about an additional column.
		if taken, lookup := p.slugTaken(ctx, template.Slug, ""); lookup == nil && taken {
			return CreateResult{}, ErrOrganizationAlreadyExists.WithStatus(http.StatusBadRequest)
		}
	}
	if err != nil {
		return CreateResult{}, err
	}
	return CreateResult{
		OrganizationResult: p.result(o), Members: []Member{*p.public(m, memberExtra)},
	}, nil
}

func (p *Plugin) mayCreate(ctx context.Context, u *betterauth.User) error {
	allowed := !p.config.DisableCreation
	if allowed && p.config.AllowCreation != nil {
		var err error
		if allowed, err = p.config.AllowCreation(ctx, u); err != nil {
			return err
		}
	}
	if !allowed {
		return ErrNotAllowedToCreateOrganization.WithStatus(http.StatusForbidden)
	}
	return nil
}

// slugTaken reports whether an organization other than except has the slug.
func (p *Plugin) slugTaken(ctx context.Context, slug, except string) (bool, error) {
	o, err := optional(p.Auth().DB().First[Organization](ctx, db.Eq("slug", slug)))
	return o != nil && o.ID != except, err
}

func (p *Plugin) addCreator(ctx context.Context, o *Organization, u *betterauth.User) (*Member, error) {
	m := &Member{OrganizationID: o.ID, UserID: u.ID, Role: p.config.CreatorRole, CreatedAt: js.Now()}
	e := &MemberEvent{Member: m, User: u, Organization: o}
	if err := p.before(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.BeforeAddMember }); err != nil {
		return nil, err
	}
	if err := p.Auth().DB().Insert(ctx, m); err != nil {
		return nil, err
	}
	return m, p.after(ctx, e, func(h *Hooks) Hook[MemberEvent] { return h.AfterAddMember })
}

// result returns the form in which a changed organization is shown.
func (p *Plugin) result(o *Organization) OrganizationResult {
	return OrganizationResult{Organization: *p.public(o, organizationExtra), Metadata: o.Metadata}
}

func (p *Plugin) checkSlug(ctx context.Context, _ *betterauth.Request, in *CheckSlugInput) (betterauth.StatusResult, error) {
	taken, err := p.slugTaken(ctx, in.Slug, "")
	if err != nil {
		return betterauth.StatusResult{}, err
	}
	if taken {
		return betterauth.StatusResult{}, ErrSlugTaken.WithStatus(http.StatusBadRequest)
	}
	return betterauth.StatusResult{Status: true}, nil
}

// orActive returns id or, if it is empty, the active organization.
func orActive(r *betterauth.Request, id string) string {
	if s := r.Session(); id == "" && s != nil {
		return ActiveOrganizationID(&s.Session)
	}
	return id
}

func (p *Plugin) updateOrganization(ctx context.Context, r *betterauth.Request, in *UpdateInput) (OrganizationResult, error) {
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return OrganizationResult{}, err
	}
	if session == nil {
		return OrganizationResult{}, betterauth.StatusError(http.StatusUnauthorized, "User not found")
	}
	id := orActive(r, in.OrganizationID)
	if id == "" {
		return OrganizationResult{}, ErrOrganizationNotFound.WithStatus(http.StatusBadRequest)
	}
	m, err := p.member(ctx, id, session.User.ID, ErrUserNotMember.WithStatus(http.StatusBadRequest))
	if err != nil {
		return OrganizationResult{}, err
	}
	if err := p.require(ctx, m, Update, ErrNotAllowedToUpdateOrganization.WithStatus(http.StatusForbidden)); err != nil {
		return OrganizationResult{}, err
	}
	update := in.Data
	if update.Slug != nil {
		if taken, err := p.slugTaken(ctx, *update.Slug, id); err != nil {
			return OrganizationResult{}, err
		} else if taken {
			return OrganizationResult{}, ErrSlugTaken.WithStatus(http.StatusBadRequest)
		}
	}
	extra, err := parseExtra(p.config.Tables.Organization.Extra, update.Extra, false)
	if err != nil {
		return OrganizationResult{}, err
	}
	update.Extra = extra
	err = p.before(ctx, &OrganizationUpdateEvent{OrganizationID: id, Update: &update, User: &session.User, Member: m},
		func(h *Hooks) Hook[OrganizationUpdateEvent] { return h.BeforeUpdateOrganization })
	if err != nil {
		return OrganizationResult{}, err
	}
	o, err := p.storeUpdate(ctx, id, &update)
	if errors.Is(err, db.ErrUnique) && update.Slug != nil {
		return OrganizationResult{}, ErrSlugTaken.WithStatus(http.StatusBadRequest)
	}
	if err != nil {
		return OrganizationResult{}, err
	}
	err = p.after(ctx, &OrganizationEvent{Organization: o, User: &session.User, Member: m}, func(h *Hooks) Hook[OrganizationEvent] { return h.AfterUpdateOrganization })
	if err != nil {
		return OrganizationResult{}, err
	}
	return p.result(o), nil
}

func (p *Plugin) storeUpdate(ctx context.Context, id string, u *Changes) (*Organization, error) {
	set := patch(u.Extra, db.Patch{})
	if u.Name != nil {
		set["name"] = *u.Name
	}
	if u.Slug != nil {
		set["slug"] = *u.Slug
	}
	if u.Logo.Present() {
		set["logo"] = u.Logo.Any()
	}
	if u.Metadata != nil {
		set["metadata"] = Metadata(u.Metadata)
	}
	if len(set) == 0 {
		return p.organization(ctx, db.Eq("id", id))
	}
	o, err := p.Auth().DB().Update[Organization](ctx, set, db.Eq("id", id))
	if errors.Is(err, db.ErrNotFound) {
		return nil, ErrOrganizationNotFound.WithStatus(http.StatusBadRequest)
	}
	return o, err
}

func (p *Plugin) deleteOrganization(ctx context.Context, r *betterauth.Request, in *DeleteInput) (Organization, error) {
	if p.config.DisableDeletion {
		return Organization{}, ErrDeletionDisabled.WithStatus(http.StatusNotFound)
	}
	session, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return Organization{}, err
	}
	if session == nil {
		return Organization{}, betterauth.StatusError(http.StatusUnauthorized, "")
	}
	id := in.OrganizationID
	if id == "" {
		return Organization{}, ErrOrganizationNotFound.WithStatus(http.StatusBadRequest)
	}
	m, err := p.member(ctx, id, session.User.ID, ErrUserNotMember.WithStatus(http.StatusBadRequest))
	if err != nil {
		return Organization{}, err
	}
	if err := p.require(ctx, m, Delete, ErrNotAllowedToDeleteOrganization.WithStatus(http.StatusForbidden)); err != nil {
		return Organization{}, err
	}
	o, err := p.organization(ctx, db.Eq("id", id))
	if err != nil {
		return Organization{}, err
	}
	e := &OrganizationEvent{Organization: o, User: &session.User}
	if err := p.before(ctx, e, func(h *Hooks) Hook[OrganizationEvent] { return h.BeforeDeleteOrganization }); err != nil {
		return Organization{}, err
	}
	err = p.inOrganization(ctx, o, func(ctx context.Context) error {
		if err := p.deleteRows(ctx, id); err != nil {
			return err
		}
		if id != ActiveOrganizationID(&session.Session) {
			return nil
		}
		_, err := p.activate(ctx, r, db.Patch{activeOrganization: nil})
		return err
	})
	if err != nil {
		return Organization{}, err
	}
	if err := p.after(ctx, e, func(h *Hooks) Hook[OrganizationEvent] { return h.AfterDeleteOrganization }); err != nil {
		return Organization{}, err
	}
	return *p.public(o, organizationExtra), nil
}

// deleteRows removes an organization with everything that belongs to it. SQL
// databases would cascade, MongoDB does not.
func (p *Plugin) deleteRows(ctx context.Context, id string) error {
	conn, of := p.Auth().DB(), db.Eq("organizationId", id)
	if p.config.Teams.Enabled {
		teams, err := conn.Find[Team](ctx, of, db.NoLimit())
		if err != nil {
			return err
		}
		if len(teams) > 0 {
			if _, err := conn.Delete[TeamMember](ctx, db.In("teamId", teamIDs(teams))); err != nil {
				return err
			}
			if _, err := conn.Delete[Team](ctx, of); err != nil {
				return err
			}
		}
	}
	if p.config.DynamicRoles.Enabled {
		if _, err := conn.Delete[DynamicRole](ctx, of); err != nil {
			return err
		}
	}
	if _, err := conn.Delete[Member](ctx, of); err != nil {
		return err
	}
	if _, err := conn.Delete[Invitation](ctx, of); err != nil {
		return err
	}
	_, err := conn.Delete[Organization](ctx, db.Eq("id", id))
	return err
}

func teamIDs(teams []Team) []string {
	ids := make([]string, len(teams))
	for i := range teams {
		ids[i] = teams[i].ID
	}
	return ids
}

// refuseOutsider is the answer to a user who asks for an organization they are
// not a member of. Their session leaves the active one, which may be the one
// they were removed from.
func (p *Plugin) refuseOutsider(ctx context.Context, r *betterauth.Request) error {
	if _, err := p.activate(ctx, r, db.Patch{activeOrganization: nil}); err != nil {
		return err
	}
	return ErrUserNotMember.WithStatus(http.StatusForbidden)
}

// selected returns the organization with the slug or id, or the active one, and
// the membership of the current user. All are nil if there is none to return.
func (p *Plugin) selected(ctx context.Context, r *betterauth.Request, slug, id string) (*Organization, *Member, error) {
	where, mine := db.Eq("slug", slug), []db.Query{db.Eq("userId", r.Session().User.ID)}
	if slug != "" {
		mine = append(mine, db.Joined(where))
	} else {
		if id = orActive(r, id); id == "" {
			return nil, nil, nil
		}
		where = db.Eq("id", id)
		mine = append(mine, db.Eq("organizationId", id))
	}
	m, o, err := p.Auth().DB().FirstJoin[Member, Organization](ctx, db.On{Left: "organizationId", Right: "id"}, mine...)
	if !errors.Is(err, db.ErrNotFound) {
		return o, m, err
	}
	// The answer depends on whether there is such an organization.
	if _, err := p.organization(ctx, where); err != nil {
		return nil, nil, err
	}
	return nil, nil, p.refuseOutsider(ctx, r)
}

func (p *Plugin) getOrganization(ctx context.Context, r *betterauth.Request, in *GetInput) (*Organization, error) {
	o, _, err := p.selected(ctx, r, in.OrganizationSlug, in.OrganizationID)
	return p.public(o, organizationExtra), err
}

func (p *Plugin) getFullOrganization(ctx context.Context, r *betterauth.Request, in *GetFullInput) (*FullOrganization, error) {
	o, m, err := p.selected(ctx, r, in.OrganizationSlug, in.OrganizationID)
	if o == nil || err != nil {
		return nil, err
	}
	out := &FullOrganization{Organization: *p.public(o, organizationExtra)}
	of := db.Eq("organizationId", o.ID)
	// Inside a transaction these run one after the other.
	g, ctx := group.WithContext(ctx)
	g.Go(func() (err error) {
		query := []db.Query{of}
		limit := int(in.MembersLimit)
		if n := js.ParseInt(r.Query.Get("membersLimit")); limit == 0 && n > 0 && n <= math.MaxInt32 {
			limit = int(n) // clients may rely on "10 members" being 10
		}
		if limit > 0 {
			query = append(query, db.Limit(limit))
		}
		out.Members, err = p.membersWithUsers(ctx, query...)
		return err
	})
	g.Go(func() error {
		out.Invitations = []Invitation{}
		visible, err := p.allows(ctx, m, InvitationCreate)
		if !visible || err != nil {
			return err
		}
		out.Invitations, err = p.invitationsFor(ctx, m)
		return err
	})
	if p.config.Teams.Enabled {
		g.Go(func() error {
			teams, err := p.Auth().DB().Find[Team](ctx, of)
			out.Teams = p.publicAll(teams, teamExtra)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	return out, nil
}

// memberUserID is the part of a [Member] that a join with its user needs.
type memberUserID struct {
	_      struct{} `db:",partial"`
	UserID string   `db:"userId"`
}

func (memberUserID) TableKey() string { return Member{}.TableKey() }

// membersWithUsers returns the members a query selects, with their users. Members
// whose user is gone are left out.
//
// From a database server the users come with a join that runs at the same time, which
// saves a round trip. The members do not come from it, since it may return them in
// another order, and members without a user would not count for the limit of the query.
func (p *Plugin) membersWithUsers(ctx context.Context, query ...db.Query) ([]MemberWithUser, error) {
	conn := p.Auth().DB()
	var members []Member
	var joined []betterauth.User
	g, queries := group.WithContext(ctx)
	g.Go(func() (err error) {
		members, err = conn.Find[Member](queries, query...)
		return err
	})
	switch conn.Driver().Name() {
	case "postgres", "mysql", "mssql": // MongoDB would look up one user after the other
		g.Go(func() (err error) {
			_, joined, err = conn.FindJoin[memberUserID, betterauth.User](queries, db.On{Left: "userId", Right: "id"}, query...)
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	users := make(map[string]*betterauth.User, len(joined))
	for i := range joined {
		users[joined[i].ID] = &joined[i]
	}
	var missing []string
	for i := range members {
		if users[members[i].UserID] == nil {
			missing = append(missing, members[i].UserID)
		}
	}
	if len(missing) > 0 { // without a join, if its result differs, or if the user is gone
		late, err := conn.Find[betterauth.User](ctx, db.In("id", missing), db.NoLimit())
		if err != nil {
			return nil, err
		}
		for i := range late {
			users[late[i].ID] = &late[i]
		}
	}
	out := make([]MemberWithUser, 0, len(members))
	for i := range members {
		if u := users[members[i].UserID]; u != nil {
			out = append(out, MemberWithUser{*p.public(&members[i], memberExtra), memberUser(u)})
		}
	}
	return out, nil
}

func (p *Plugin) setActiveOrganization(ctx context.Context, r *betterauth.Request, in *SetActiveInput) (*Organization, error) {
	session := r.Session()
	current := ActiveOrganizationID(&session.Session)
	if in.OrganizationID.IsNull() {
		if current == "" {
			return nil, nil
		}
		return nil, p.activateWithCookie(ctx, r, db.Patch{activeOrganization: nil})
	}
	id := in.OrganizationID.Or("")
	if id == "" && in.OrganizationSlug == "" {
		if id = current; id == "" {
			return nil, nil
		}
	}
	var o *Organization
	if id == "" {
		var err error
		if o, err = p.organization(ctx, db.Eq("slug", in.OrganizationSlug)); err != nil {
			return nil, err
		}
		id = o.ID
	}
	m, err := optional(p.Member(ctx, id, session.User.ID))
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, p.refuseOutsider(ctx, r)
	}
	if o == nil {
		if o, err = p.organization(ctx, db.Eq("id", id)); err != nil {
			return nil, err
		}
	}
	if err := p.activateWithCookie(ctx, r, db.Patch{activeOrganization: o.ID}); err != nil {
		return nil, err
	}
	return p.public(o, organizationExtra), nil
}

func (p *Plugin) listOrganizations(ctx context.Context, r *betterauth.Request, _ *betterauth.None) ([]Organization, error) {
	members, err := p.Auth().DB().Find[Member](ctx, db.Eq("userId", r.Session().User.ID))
	if err != nil || len(members) == 0 {
		return []Organization{}, err
	}
	position := make(map[string]int, len(members))
	ids := make([]string, len(members))
	for i := range members {
		ids[i] = members[i].OrganizationID
		position[ids[i]] = i
	}
	organizations, err := p.Auth().DB().Find[Organization](ctx, db.In("id", ids), db.NoLimit())
	if err != nil {
		return nil, err
	}
	slices.SortFunc(organizations, func(a, b Organization) int { return position[a.ID] - position[b.ID] })
	return p.publicAll(organizations, organizationExtra), nil
}
