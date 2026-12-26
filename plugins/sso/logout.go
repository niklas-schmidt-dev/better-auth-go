package sso

import (
	"cmp"
	"context"
	"errors"
	"html"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/sso/internal/saml"
)

// samlSession links a session here to the one at the identity provider. There is
// one record per session, all of a user under one identifier with the name the
// provider uses in logout messages.
type samlSession struct {
	SessionID    string `json:"sessionId"`
	Token        string `json:"sessionToken"`
	ProviderID   string `json:"providerId"`
	NameID       string `json:"nameID"`
	SessionIndex string `json:"sessionIndex,omitzero"`
}

func parseSAMLSession(v *betterauth.Verification) *samlSession {
	s := new(samlSession)
	if jsonx.Unmarshal([]byte(v.Value), s) != nil {
		return nil
	}
	return s
}

func isMissing(err error) bool { return errors.Is(err, db.ErrNotFound) }

// vetoed reports a verification value that a hook did not let pass.
func vetoed(err error) error {
	if errors.Is(err, betterauth.ErrCancelWrite) {
		return errVerificationCanceled
	}
	return err
}

// rememberSAMLSession stores the record for a new session. The sign-in does not
// depend on it.
func (p *Plugin) rememberSAMLSession(ctx context.Context, providerID string, res *saml.Response, s *betterauth.Session) {
	key := samlSessionPrefix + providerID + ":" + res.NameID
	value, err := jsonx.Marshal(samlSession{s.ID, s.Token, providerID, res.NameID, res.SessionIndex})
	if err == nil {
		err = errors.Join(
			p.Auth().Verifications.Create(ctx, &betterauth.Verification{Identifier: key, Value: string(value), ExpiresAt: s.ExpiresAt}),
			p.Auth().Verifications.Create(ctx, &betterauth.Verification{Identifier: samlSessionByID + s.ID, Value: key, ExpiresAt: s.ExpiresAt}),
		)
	}
	if err != nil {
		p.Auth().Logger().WarnContext(ctx, "cannot store the record that single logout needs", "error", err)
	}
}

// samlSessionOf returns the record of a session and where it is, or nil.
func (p *Plugin) samlSessionOf(ctx context.Context, sessionID string) (link *betterauth.Verification, record *betterauth.Verification, err error) {
	link, err = p.Auth().Verifications.Get(ctx, samlSessionByID+sessionID)
	if err != nil {
		if isMissing(err) {
			err = nil
		}
		return nil, nil, err
	}
	records, err := p.Auth().Verifications.List(ctx, link.Value)
	if err != nil {
		return nil, nil, err
	}
	for i := range records {
		if s := parseSAMLSession(&records[i]); s != nil && s.SessionID == sessionID {
			return link, &records[i], nil
		}
	}
	return link, nil, nil
}

// forgetSAMLSession runs before a sign-out.
func (p *Plugin) forgetSAMLSession(ctx context.Context, r *betterauth.Request) error {
	s, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if s == nil || err != nil {
		return err
	}
	p.dropRecords(ctx, s.Session.ID)
	return nil
}

// dropRecords removes what single logout knows about a session.
func (p *Plugin) dropRecords(ctx context.Context, sessionID string) {
	link, record, err := p.samlSessionOf(ctx, sessionID)
	if record != nil {
		err = errors.Join(err, p.Auth().Verifications.DeleteOne(ctx, record))
	}
	if link != nil {
		err = errors.Join(err, p.Auth().Verifications.Delete(ctx, link.Identifier))
	}
	if err != nil {
		p.Auth().Logger().WarnContext(ctx, "cannot remove the records of single logout", "error", err)
	}
}

// extendSAMLSession keeps the records of a session as long as the session, which
// is extended while it is in use.
func (p *Plugin) extendSAMLSession(ctx context.Context, s *betterauth.Session) error {
	link, err := p.Auth().Verifications.Get(ctx, samlSessionByID+s.ID)
	if isMissing(err) {
		return nil
	}
	if err == nil && !link.ExpiresAt.Before(s.ExpiresAt) {
		return nil
	}
	var record *betterauth.Verification
	if err == nil {
		link, record, err = p.samlSessionOf(ctx, s.ID)
	}
	set := db.Patch{"expiresAt": s.ExpiresAt}
	if err == nil && record != nil {
		_, err = p.Auth().Verifications.UpdateOne(ctx, record, set)
	}
	if err == nil && link != nil {
		// Last, since it decides above whether there is something to do.
		_, err = p.Auth().Verifications.Update(ctx, link.Identifier, set)
	}
	if err != nil && !isMissing(err) {
		p.Auth().Logger().WarnContext(ctx, "cannot extend the records of single logout", "error", err)
	}
	return nil
}

// singleLogout receives logout messages: a request to end a session, or the
// answer to one that StartLogout has sent.
func (p *Plugin) singleLogout(ctx context.Context, r *betterauth.Request, in *SLOInput) (*betterauth.Response, error) {
	if !p.config.SAML.SingleLogout {
		return nil, ErrSingleLogoutDisabled
	}
	request, answer, state, binding := in.SAMLRequest, in.SAMLResponse, in.RelayState, saml.BindingRedirect
	if form, response := posted(r, "SAMLRequest"), posted(r, "SAMLResponse"); form != "" || response != "" {
		request, answer, binding = form, response, saml.BindingPost
	}
	back := safeRedirect(r, r.Origin()+"/sso/saml2/sp/slo/"+in.ProviderID, state)
	if request == "" && answer == "" {
		return nil, r.OAuth().RedirectError(back, flowError("invalid_request", "missing_logout_data"))
	}
	_, c, err := p.findSAML(ctx, in.ProviderID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, ErrSAMLProviderNotFound
	}
	sp, idp, err := p.entities(r, in.ProviderID, c, true)
	if err != nil {
		return nil, err
	}
	received := saml.Received{Binding: binding, Message: cmp.Or(answer, request)}
	if r.HTTP != nil {
		received.Query = r.HTTP.URL.RawQuery
	}
	log := p.Auth().Logger().With("provider", in.ProviderID)

	if answer != "" {
		answered, err := sp.ParseLogoutResponse(idp, received, p.config.SAML.RequireSignedLogoutResponses)
		if err != nil {
			log.ErrorContext(ctx, "LogoutResponse refused", "error", err)
			return nil, ErrInvalidLogoutResponse
		}
		if answered != "" {
			key := logoutRequestPrefix + answered
			if _, err := p.Auth().Verifications.Get(ctx, key); isMissing(err) {
				log.WarnContext(ctx, "LogoutResponse answers an unknown or expired request")
			}
			if err := p.Auth().Verifications.Delete(ctx, key); err != nil {
				log.WarnContext(ctx, "cannot remove the logout request", "error", err)
			}
		}
		if err := r.EndSession(); err != nil {
			return nil, err
		}
		return nil, betterauth.Redirect(back)
	}

	req, err := sp.ParseLogoutRequest(idp, received, p.config.SAML.RequireSignedLogoutRequests, time.Now())
	if err != nil {
		log.ErrorContext(ctx, "LogoutRequest refused", "error", err)
		return nil, ErrInvalidLogoutRequest
	}
	if err := p.endSessions(ctx, r, in.ProviderID, req); err != nil {
		return nil, err
	}
	res, err := sp.LogoutResponse(idp, req, binding, state, time.Now())
	if errors.Is(err, saml.ErrNoLogoutService) || err == nil && binding == saml.BindingPost && !saml.IsHTTPURL(res.Action) {
		return nil, badRequest("SAML POST binding location must be an absolute http or https URL")
	}
	if err != nil {
		return nil, err
	}
	if binding == saml.BindingPost {
		return postForm(res.Action, res.Message, state), nil
	}
	return nil, betterauth.Redirect(res.URL)
}

// endSessions ends the sessions that a logout request is about: those with one
// of its indexes, or all of the user if it has none. The browser that delivers
// the request is signed out as well.
func (p *Plugin) endSessions(ctx context.Context, r *betterauth.Request, providerID string, req *saml.LogoutRequest) error {
	log := p.Auth().Logger().With("provider", providerID)
	records, err := p.Auth().Verifications.List(ctx, samlSessionPrefix+providerID+":"+req.NameID)
	if err != nil {
		return err
	}
	ended := 0
	for i := range records {
		s := parseSAMLSession(&records[i])
		if s == nil || s.NameID != req.NameID {
			continue // the database may find a name in another case
		}
		if len(req.SessionIndexes) > 0 && s.SessionIndex != "" && !slices.Contains(req.SessionIndexes, s.SessionIndex) {
			continue
		}
		ended++
		if s.Token != "" {
			if err := p.Auth().Sessions.Delete(ctx, s.Token); err != nil {
				log.WarnContext(ctx, "cannot end a session on a logout request", "error", err)
			}
		}
		err := errors.Join(p.Auth().Verifications.Delete(ctx, samlSessionByID+s.SessionID), p.Auth().Verifications.DeleteOne(ctx, &records[i]))
		if err != nil {
			log.WarnContext(ctx, "cannot remove the records of single logout", "error", err)
		}
	}
	if len(records) > 0 && ended == 0 {
		log.WarnContext(ctx, "LogoutRequest names another session of the user")
	}
	current, err := r.Authenticate(ctx, betterauth.AuthenticateOptions{})
	if err != nil {
		return err
	}
	if current != nil {
		if err := p.Auth().Sessions.Delete(ctx, current.Session.Token); err != nil {
			return err
		}
	}
	return r.EndSession()
}

// postForm returns a page that submits a message to the identity provider.
func postForm(action, message, relayState string) *betterauth.Response {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><body onload="document.forms[0].submit();"><form method="POST" action="` + html.EscapeString(action) +
		`"><input type="hidden" name="SAMLResponse" value="` + html.EscapeString(message) + `" />`)
	if relayState != "" {
		b.WriteString(`<input type="hidden" name="RelayState" value="` + html.EscapeString(relayState) + `" />`)
	}
	b.WriteString(`<noscript><input type="submit" value="Continue" /></noscript></form></body></html>`)
	return &betterauth.Response{Body: []byte(b.String()), Header: http.Header{"Content-Type": {"text/html"}}}
}

// startLogout signs the user out here and sends the browser to the identity
// provider to end the session there.
func (p *Plugin) startLogout(ctx context.Context, r *betterauth.Request, in *LogoutInput) (betterauth.None, error) {
	none := betterauth.None{}
	if !p.config.SAML.SingleLogout {
		return none, ErrSingleLogoutDisabled
	}
	_, c, err := p.findSAML(ctx, in.ProviderID)
	if err != nil {
		return none, err
	}
	if c == nil {
		return none, ErrSAMLProviderNotFound
	}
	if len(c.IDP.Logout) == 0 && !strings.Contains(c.IDP.Metadata, "SingleLogoutService") {
		return none, ErrSingleLogoutNotOffered
	}
	sp, idp, err := p.entities(r, in.ProviderID, c, true)
	if err != nil {
		return none, err
	}
	session := r.Session()
	nameID, index, err := p.principal(ctx, in.ProviderID, session)
	if err != nil {
		return none, err
	}
	now := time.Now()
	req, err := sp.LogoutRequest(idp, nameID, index, cmp.Or(in.CallbackURL, r.BaseURL()), now)
	if err != nil {
		return none, err
	}
	err = p.Auth().Verifications.Create(ctx, &betterauth.Verification{
		Identifier: logoutRequestPrefix + req.ID, Value: in.ProviderID, ExpiresAt: now.Add(p.config.SAML.LogoutRequestExpiresIn),
	})
	if err != nil && !errors.Is(err, betterauth.ErrCancelWrite) {
		return none, err
	}
	p.dropRecords(ctx, session.Session.ID)
	if err := p.Auth().Sessions.Delete(ctx, session.Session.Token); err != nil {
		return none, err
	}
	if err := r.EndSession(); err != nil {
		return none, err
	}
	return none, betterauth.Redirect(req.URL)
}

// principal returns the name and session index by which the identity provider
// knows the user.
func (p *Plugin) principal(ctx context.Context, providerID string, su *betterauth.SessionUser) (nameID, index string, err error) {
	_, record, err := p.samlSessionOf(ctx, su.Session.ID)
	if err != nil {
		return "", "", err
	}
	if record != nil {
		if s := parseSAMLSession(record); s != nil && s.NameID != "" {
			return s.NameID, s.SessionIndex, nil
		}
	}
	// The account has the name of the last sign-in.
	accounts, err := p.Auth().Accounts.ByUser(ctx, su.User.ID)
	if err != nil {
		return "", "", err
	}
	accounts = slices.DeleteFunc(accounts, func(a betterauth.Account) bool { return a.ProviderID != providerID })
	if len(accounts) == 0 {
		return su.User.Email, "", nil
	}
	newest := slices.MaxFunc(accounts, func(a, b betterauth.Account) int { return a.UpdatedAt.Compare(b.UpdatedAt) })
	return newest.AccountID, "", nil
}
