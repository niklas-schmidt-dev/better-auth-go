package oauthprovider

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// ConsentQuery names a consent.
type ConsentQuery struct {
	ID string `query:"id"`
}

// UpdateConsentInput changes a consent of the signed-in user.
type UpdateConsentInput struct {
	ID     string        `json:"id"`
	Update ConsentUpdate `json:"update"`
}

// ConsentUpdate holds the scopes a user grants from now on.
type ConsentUpdate struct {
	Scopes []string `json:"scopes"`
}

// DeleteConsentInput names a consent of the signed-in user.
type DeleteConsentInput struct {
	ID string `json:"id"`
}

func notFound(description string) error {
	return Error(http.StatusNotFound, codeNotFound, description)
}

// ownConsent returns a consent of the current user.
func (p *Plugin) ownConsent(ctx context.Context, r *betterauth.Request, id string) (*Consent, error) {
	if id == "" {
		return nil, notFound("missing id parameter")
	}
	c, err := p.Auth().DB().First[Consent](ctx, db.Eq("id", id))
	if errors.Is(err, db.ErrNotFound) {
		return nil, notFound("no consent")
	}
	if err != nil {
		return nil, err
	}
	if text(c.UserID) != r.Session().User.ID {
		return nil, bare(http.StatusUnauthorized)
	}
	return c, nil
}

// consentKey names what a user has granted to a client for one reference. No column
// makes it unique: two first approvals at the same moment both store a row. Together
// they are one consent.
type consentKey struct{ clientID, userID, reference string }

func (c *Consent) key() consentKey {
	return consentKey{c.ClientID, text(c.UserID), text(c.ReferenceID)}
}

// where selects the rows. No reference was stored as NULL or as an empty string.
func (k consentKey) where() db.Query {
	of := db.Eq("referenceId", k.reference)
	if k.reference == "" {
		of = db.Or(db.Eq("referenceId", nil), db.Eq("referenceId", ""))
	}
	return db.And(db.Eq("clientId", k.clientID), db.Eq("userId", k.userID), of)
}

// consentParts are lists that belong to one consent.
type consentParts struct{ scopes, resources, claims []string }

// consentRows returns the rows of a consent, the oldest first.
func (p *Plugin) consentRows(ctx context.Context, k consentKey) ([]Consent, error) {
	rows, err := p.Auth().DB().Find[Consent](ctx, k.where(), db.NoLimit())
	sortConsents(rows)
	return rows, err
}

func sortConsents(rows []Consent) {
	slices.SortFunc(rows, func(a, b Consent) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
}

// mergeConsents returns the oldest row with what all of them grant.
func mergeConsents(rows []Consent) *Consent {
	c := rows[0]
	if len(rows) == 1 {
		return &c
	}
	c.Scopes, c.Resources, c.UserInfo = []string{}, Strings{}, Strings{}
	for i := range rows {
		c.Scopes = unite(c.Scopes, rows[i].Scopes)
		c.Resources = unite(c.Resources, rows[i].Resources)
		c.UserInfo = unite(c.UserInfo, rows[i].UserInfo)
	}
	return &c
}

// unite returns the values of both lists without repetitions, never nil.
func unite[S ~[]string](a S, b []string) S {
	return append(S{}, unique(slices.Concat([]string(a), b))...)
}

// findConsent returns the consent for exactly this reference, or nil.
func (p *Plugin) findConsent(ctx context.Context, clientID, userID, reference string) (*Consent, error) {
	rows, err := p.consentRows(ctx, consentKey{clientID, userID, reference})
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return mergeConsents(rows), nil
}

// approved is what a user has agreed to when an authorization code or something like
// it was issued.
type approved struct {
	userID, reference         string
	scopes, resources, claims []string
}

// checkConsent refuses a grant whose consent has been withdrawn or narrowed since the
// user approved it. Another consent for the same things makes it good again.
func (p *Plugin) checkConsent(ctx context.Context, client *Client, a approved) error {
	if is(client.SkipConsent) {
		return nil
	}
	c, err := p.findConsent(ctx, client.ClientID, a.userID, a.reference)
	switch {
	case err != nil:
		return err
	case c == nil:
		return badRequest(codeInvalidGrant, "consent revoked")
	case !c.covers(a.scopes, a.resources, a.claims):
		return badRequest(codeInvalidGrant, "consent no longer covers this authorization")
	}
	return nil
}

func (c *Consent) covers(scopes, resources, claims []string) bool {
	return containsAll(c.Scopes, scopes) && containsAll(c.Resources, resources) && containsAll(c.UserInfo, claims)
}

// saveConsent adds an approval to what the user has granted before. It removes only
// what the page has offered and the user has declined, so that a client which asks
// for less does not lose anything. Resources cannot be declined.
func (p *Plugin) saveConsent(ctx context.Context, k consentKey, offered, given consentParts) error {
	decide := func(stored, offered, given []string) []string {
		kept := slices.DeleteFunc(slices.Clone(stored), func(s string) bool { return slices.Contains(offered, s) && !slices.Contains(given, s) })
		return unite(kept, given)
	}
	changed, err := p.changeConsent(ctx, k, func(c *Consent) {
		c.Scopes = decide(c.Scopes, offered.scopes, given.scopes)
		c.UserInfo = decide(c.UserInfo, offered.claims, given.claims)
		c.Resources = unite(c.Resources, given.resources)
	})
	if err != nil || changed != nil {
		return err
	}
	now := seconds()
	return p.Auth().DB().Insert(ctx, &Consent{
		ClientID: k.clientID, UserID: &k.userID, ReferenceID: ptr(k.reference), Scopes: unite(given.scopes, nil),
		UserInfo: unite(Strings(given.claims), nil), Resources: nonEmpty(given.resources), CreatedAt: now, UpdatedAt: now,
	})
}

func nonEmpty(list Strings) Strings {
	if len(list) == 0 {
		return nil
	}
	return unique(list)
}

const consentAttempts = 5

func consentContention() error {
	return Error(http.StatusServiceUnavailable, codeUnavailable, "consent changed while saving, try again")
}

// changeConsent changes a consent and returns it, or nil if there is none.
//
// Its oldest row stays. The others are taken away first, and what they had goes into
// that row with the change. Only who has taken a row may add its values: a row that
// somebody else has read before must not bring back what the change removes.
//
// The write succeeds only if nobody has written since the row was read. updatedAt says
// so, which grows by whole seconds, as some databases store no fractions. After a miss
// the change is made again on the newer row, without the values of the rows that were
// taken: whoever was faster may have removed them, and it is better to ask the user
// again.
//
// It must not run in a transaction, which would not see what others write.
func (p *Plugin) changeConsent(ctx context.Context, k consentKey, change func(c *Consent)) (*Consent, error) {
	conn := p.Auth().DB()
	for range consentAttempts {
		rows, err := p.consentRows(ctx, k)
		if err != nil || len(rows) == 0 {
			return nil, err
		}
		oldest := rows[0]
		others, err := p.takeConsents(ctx, k, oldest.ID, rows[1:])
		if err != nil {
			return nil, err
		}
		c := mergeConsents(append([]Consent{oldest}, others...))
		change(c)
		var read any // NULL
		updatedAt := seconds()
		if !oldest.UpdatedAt.IsZero() {
			read = oldest.UpdatedAt
			if next := oldest.UpdatedAt.Truncate(time.Second).Add(time.Second); next.After(updatedAt) {
				updatedAt = next
			}
		}
		set := db.Patch{"scopes": c.Scopes, "updatedAt": updatedAt}
		if c.UserInfo != nil {
			set["requestedUserInfoClaims"] = []string(c.UserInfo)
		}
		if len(c.Resources) > 0 {
			set["resources"] = []string(c.Resources)
		}
		written, err := conn.Update[Consent](ctx, set, db.Eq("id", oldest.ID), db.Eq("updatedAt", read))
		if !errors.Is(err, db.ErrNotFound) {
			return written, err
		}
	}
	return nil, consentContention()
}

// takeConsents deletes all rows of a consent but one, and returns those that this
// call has deleted. New ones may appear meanwhile.
func (p *Plugin) takeConsents(ctx context.Context, k consentKey, keep string, others []Consent) ([]Consent, error) {
	var taken []Consent
	for range consentAttempts {
		if len(others) == 0 {
			return taken, nil
		}
		for _, c := range others {
			row, err := p.Auth().DB().Take[Consent](ctx, db.Eq("id", c.ID))
			if errors.Is(err, db.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			taken = append(taken, *row)
		}
		rows, err := p.consentRows(ctx, k)
		if err != nil {
			return nil, err
		}
		others = slices.DeleteFunc(rows, func(c Consent) bool { return c.ID == keep })
		if len(others) == len(rows) {
			return taken, nil // the one to keep is gone, which the write will notice
		}
	}
	if len(others) == 0 {
		return taken, nil
	}
	return nil, consentContention()
}

func (p *Plugin) getConsent(ctx context.Context, r *betterauth.Request, in *ConsentQuery) (Consent, error) {
	c, err := p.ownConsent(ctx, r, in.ID)
	if err != nil {
		return Consent{}, err
	}
	whole, err := p.findConsent(ctx, c.ClientID, text(c.UserID), text(c.ReferenceID))
	if whole == nil {
		whole = c
	}
	return *whole, err
}

func (p *Plugin) listConsents(ctx context.Context, r *betterauth.Request, _ *betterauth.None) ([]Consent, error) {
	rows, err := p.Auth().DB().Find[Consent](ctx, db.Eq("userId", r.Session().User.ID))
	if err != nil {
		return nil, err
	}
	var keys []consentKey
	groups := map[consentKey][]Consent{}
	for _, c := range rows {
		if _, seen := groups[c.key()]; !seen {
			keys = append(keys, c.key())
		}
		groups[c.key()] = append(groups[c.key()], c)
	}
	out := make([]Consent, len(keys))
	for i, k := range keys {
		sortConsents(groups[k])
		out[i] = *mergeConsents(groups[k])
	}
	return out, nil
}

func (p *Plugin) updateConsent(ctx context.Context, r *betterauth.Request, in *UpdateConsentInput) (Consent, error) {
	c, err := p.ownConsent(ctx, r, in.ID)
	if err != nil {
		return Consent{}, err
	}
	client, err := p.Client(ctx, c.ClientID)
	if err != nil {
		return Consent{}, err
	}
	if client == nil {
		return Consent{}, notFound("client not found")
	}
	allowed := []string(client.Scopes)
	if allowed == nil {
		allowed = p.config.Scopes
	}
	if !containsAll(allowed, in.Update.Scopes) {
		owner := text(client.ReferenceID)
		if client.ReferenceID == nil {
			if owner = text(client.UserID); client.UserID == nil {
				owner = "null"
			}
		}
		return Consent{}, badRequest(codeInvalidRequest, "unable to provide scopes to "+owner)
	}
	c, err = p.changeConsent(ctx, c.key(), func(c *Consent) { c.Scopes = in.Update.Scopes })
	if err == nil && c == nil {
		err = notFound("no consent")
	}
	if err != nil {
		return Consent{}, err
	}
	return *c, nil
}

// deleteConsent also ends what the client has got under the consent. If that fails, the
// consent stays, so that the user can try again.
func (p *Plugin) deleteConsent(ctx context.Context, r *betterauth.Request, in *DeleteConsentInput) (none betterauth.None, err error) {
	c, err := p.ownConsent(ctx, r, in.ID)
	if err != nil {
		return none, err
	}
	return none, p.endConsent(ctx, c, func(ctx context.Context) error {
		_, err := p.Auth().DB().Delete[Consent](ctx, c.key().where())
		return err
	})
}
