package oauthprovider

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
)

const (
	// GrantTokenExchange is the grant type of [TokenExchange].
	GrantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	// TokenTypeAccessToken is the only type of token it takes and issues.
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
)

// TokenExchange lets clients exchange the access token of a user for one that is good
// for another resource (RFC 8693). Create it with [NewTokenExchange].
type TokenExchange struct {
	betterauth.Base

	config   TokenExchangeConfig
	provider *Plugin
}

// TokenExchangeConfig configures [TokenExchange]. The zero value is ready to use.
type TokenExchangeConfig struct {
	// Allow is asked at the end, when everything else is right. The client gets an
	// error if it is one of [Error].
	Allow func(ctx context.Context, e Exchange) (bool, error)
	// MaxActors is how many actors a token may name, 1 by default. A negative value
	// allows none, so that nobody can act for a user.
	MaxActors int
	// ActorClaims returns members to add to the actor of the request. It is called
	// after Allow, and only if there is one. The names sub, sub_profile, iss and act
	// are dropped.
	ActorClaims func(ctx context.Context, e Exchange) (map[string]any, error)
	// PublicClients also accepts clients without a secret, but only for their own
	// tokens that are bound to a DPoP key. They have to prove that key, and the new
	// token is bound to it, too. They cannot send an actor.
	PublicClients bool
}

// Exchange is a request to exchange a token. Changes to it have no effect.
type Exchange struct {
	Client *Client
	// User is who both tokens are about.
	User *betterauth.User
	// Subject holds the claims of the token to exchange, with the ids of users.
	Subject Introspection
	// Resources and Scopes are those of the new token, and ReferenceID that of both.
	Resources   []string
	Scopes      []string
	ReferenceID string
	// Actor is nil if the client does not say who will act for the user.
	Actor *ExchangeActor
	// Act is the actor that the new token names, with those before it. Without Actor it
	// is that of Subject.
	Act *Actor
}

// ExchangeActor is who will act for the user, as an access token of the client says.
type ExchangeActor struct {
	// Subject is a user id, or the client id if the client acts itself.
	Subject string
	// User is nil if the client acts itself.
	User *betterauth.User
	// Token holds the claims of the token.
	Token Introspection
}

func (a *ExchangeActor) kind() ActorKind {
	if a.User != nil {
		return ActorUser
	}
	return ActorService
}

// NewTokenExchange returns the plugin. Use it next to the provider:
//
//	Plugins: []betterauth.Plugin{
//		jwt.New(jwt.Config{}), provider, oauthprovider.NewTokenExchange(oauthprovider.TokenExchangeConfig{}),
//	}
//
// An API that has to call another one for its user sends the token it has got to
// /oauth2/token. It needs a client of its own with the grant type [GrantTokenExchange],
// which is linked to the resource of that token and to the one it asks for:
//
//	grant_type=urn:ietf:params:oauth:grant-type:token-exchange
//	subject_token=<the token>&subject_token_type=urn:ietf:params:oauth:token-type:access_token
//	resource=https://other.example.com
//
// The new token is for the same user. It has no scope that the old one lacks, ends with
// it and with the session, and comes without a refresh token. Unless the client skips
// consent, the user must have granted it the scopes and resources before.
//
// With an actor_token, a token of the client itself or of another user, the new token
// names in the claim act who acts for the user. The claim may_act of the old token, which
// Config.AccessTokenClaims can set, says who may.
func NewTokenExchange(c TokenExchangeConfig) *TokenExchange {
	if c.MaxActors == 0 {
		c.MaxActors = 1
	}
	return &TokenExchange{config: c}
}

// ID implements betterauth.Plugin.
func (*TokenExchange) ID() string { return "oauth-token-exchange" }

// Register implements betterauth.Plugin.
func (x *TokenExchange) Register(reg *betterauth.Registry) error {
	reg.OnInit(func(context.Context) error {
		p, ok := x.Auth().Plugin[*Plugin]()
		if !ok {
			return errors.New("oauthprovider: NewTokenExchange needs the oauthprovider or the mcp plugin next to it")
		}
		x.provider = p
		return p.Extend(&Extension{Name: x.ID(), Grants: map[string]GrantHandler{GrantTokenExchange: x.exchange}})
	})
	return nil
}

func denied(description string) error { return badRequest(codeInvalidRequest, description) }

// exchange is the grant. Clients can observe the order of the checks.
func (x *TokenExchange) exchange(ctx context.Context, g *Grant) (TokenResponse, error) {
	in, err := readExchange(g.Input)
	if err != nil {
		return TokenResponse{}, err
	}
	client, err := g.AuthenticateClient(ctx, ClientAuthOptions{AllowPublic: x.config.PublicClients})
	if err != nil {
		return TokenResponse{}, err
	}
	if client.Public() {
		// Whoever holds a token that has leaked could exchange it, were it not for the
		// proof.
		if in.actor != "" {
			return TokenResponse{}, denied("a public client cannot send actor_token")
		}
		if dpopProof(g.r) == "" {
			return TokenResponse{}, badRequest(codeInvalidProof, "DPoP proof header is required")
		}
	}
	e := Exchange{Client: client.Client}
	if e.Resources, err = in.resources(x.provider.userInfoURL(g.r)); err != nil {
		return TokenResponse{}, err
	}
	if err := x.findSubject(ctx, g, in, &e); err != nil {
		return TokenResponse{}, err
	}
	if err := x.findActor(ctx, g, in, &e); err != nil {
		return TokenResponse{}, err
	}
	if e.Scopes, err = exchangedScopes(g.Input, &e); err != nil {
		return TokenResponse{}, err
	}
	policy, err := x.provider.policy(ctx, g.r, e.Client.ClientID, e.Resources, e.Scopes)
	if err != nil {
		return TokenResponse{}, err
	}
	e.Scopes = policy.scopes
	e.ReferenceID = e.Subject.Text("reference_id")
	if err := x.checkConsent(ctx, &e); err != nil {
		return TokenResponse{}, err
	}
	confirmation, err := x.bind(ctx, g, &e, client.Confirmation, policy.dpopRequired)
	if err != nil {
		return TokenResponse{}, err
	}
	// Taken before the application is asked, which gets copies.
	issue := Issue{
		Client: e.Client, User: e.User, Scopes: e.Scopes, Resources: e.Resources, ReferenceID: e.ReferenceID,
		SessionID: e.Subject.Text("sid"), Confirmation: confirmation, Actor: e.Act, NotAfter: expiry(e.Subject),
		Response: map[string]any{"issued_token_type": TokenTypeAccessToken},
		Recheck:  func(ctx context.Context) error { return x.checkConsent(ctx, &e) },
	}
	if e.Actor != nil {
		if end := expiry(e.Actor.Token); end.Before(issue.NotAfter) {
			issue.NotAfter = end
		}
	}
	if issue.Actor, err = x.ask(ctx, &e); err != nil {
		return TokenResponse{}, err
	}
	return g.Issue(ctx, issue)
}

// exchangeInput are the parameters of the request (RFC 8693 §2.1).
type exchangeInput struct {
	subject, actor string
	targets        []any
}

func readExchange(in *TokenInput) (*exchangeInput, error) {
	out := &exchangeInput{}
	if out.subject, _ = in.Extra["subject_token"].(string); out.subject == "" {
		return nil, denied("subject_token is required")
	}
	if in.Extra["subject_token_type"] != TokenTypeAccessToken {
		return nil, denied("subject_token_type must be " + TokenTypeAccessToken)
	}
	actor, hasActor := in.Extra["actor_token"]
	kind, hasKind := in.Extra["actor_token_type"]
	if hasActor != hasKind {
		return nil, denied("actor_token and actor_token_type must be sent together")
	}
	if hasActor {
		if out.actor, _ = actor.(string); out.actor == "" {
			return nil, denied("actor_token is invalid")
		}
		if kind != TokenTypeAccessToken {
			return nil, denied("actor_token_type must be " + TokenTypeAccessToken)
		}
	}
	if kind, given := in.Extra["requested_token_type"]; given && kind != TokenTypeAccessToken {
		return nil, denied("requested_token_type is not supported")
	}
	// Both parameters name resources that are registered here.
	for _, uri := range in.Resource.list() {
		out.targets = append(out.targets, uri)
	}
	switch audience := in.Extra["audience"].(type) {
	case nil:
	case []any:
		out.targets = append(out.targets, slices.DeleteFunc(slices.Clone(audience), func(v any) bool { return v == nil })...)
	default:
		out.targets = append(out.targets, audience)
	}
	if len(out.targets) == 0 {
		return nil, denied("resource or audience is required")
	}
	return out, nil
}

// resources returns what the new token is for. The UserInfo endpoint is only for tokens
// with the scope openid, which no new token has.
func (in *exchangeInput) resources(userInfo string) ([]string, error) {
	var out []string
	for _, v := range in.targets {
		uri, _ := v.(string)
		if uri == "" || uri == userInfo {
			return nil, badRequest(codeInvalidTarget, "each resource or audience must be a registered resource")
		}
		out = append(out, uri)
	}
	return unique(out), nil
}

// token returns the claims of an access token that the client may know about, or nil if it
// is not valid. They share nothing with anything else.
func (x *TokenExchange) token(ctx context.Context, g *Grant, token, clientID string) (Introspection, error) {
	claims, err := x.provider.IntrospectAccessToken(ctx, g.r, token, clientID)
	if err != nil && !isAnswer(err) {
		return nil, err
	}
	if err != nil || !claims.Active() || expiry(claims).IsZero() {
		return nil, nil
	}
	return claims.clone(), nil
}

// clone returns a deep copy.
func (i Introspection) clone() Introspection { return asObject(i) }

// expiry returns the claim exp, or the zero time.
func expiry(claims Introspection) time.Time {
	switch exp := claims["exp"].(type) {
	case float64:
		return time.Unix(int64(exp), 0)
	case int64:
		return time.Unix(exp, 0)
	}
	return time.Time{}
}

// findSubject checks the token to exchange. The client has got it itself, or serves one of
// its resources: a token that was never sent to it is not for it to exchange.
func (x *TokenExchange) findSubject(ctx context.Context, g *Grant, in *exchangeInput, e *Exchange) (err error) {
	const invalid = "subject_token is invalid"
	if e.Subject, err = x.token(ctx, g, in.subject, e.Client.ClientID); err != nil {
		return err
	}
	switch public := e.Client.Public(); {
	case e.Subject.Text("sub") == "":
		return denied(invalid)
	case public && e.Subject.Text("client_id") != e.Client.ClientID: // it cannot prove that it is the API
		return denied(invalid)
	case public && oauth.ConfirmationThumbprint(e.Subject["cnf"]) == "":
		return denied("a public client may only exchange a DPoP-bound subject_token")
	}
	if _, given := e.Subject[claimDetails]; given {
		// The new token would not have them (RFC 9396 §9).
		return denied("subject_token must not carry authorization_details")
	}
	if e.User, err = x.provider.user(ctx, e.Subject.Text("sub")); err != nil {
		return err
	}
	if e.User == nil {
		return denied("subject_token does not represent a user")
	}
	if act, given := e.Subject["act"]; given {
		if e.Act = actorOf(act); e.Act == nil {
			return denied(invalid)
		}
	}
	actors := 0
	for a := e.Act; a != nil; a = a.Actor {
		actors++
	}
	if in.actor != "" {
		actors++
	}
	if actors > max(x.config.MaxActors, 0) {
		return denied("delegation exceeds the maximum depth")
	}
	return nil
}

// actorOf reads a claim act, or returns nil if it is none.
func actorOf(v any) *Actor {
	m, _ := v.(map[string]any)
	a := &Actor{}
	if a.Subject, _ = m["sub"].(string); a.Subject == "" {
		return nil
	}
	for name, v := range m {
		switch name {
		case "sub":
		case "sub_profile":
			kind, ok := v.(string)
			if !ok {
				return nil
			}
			a.Kind = ActorKind(kind)
		case "act":
			if a.Actor = actorOf(v); a.Actor == nil {
				return nil
			}
		default:
			if a.Extra == nil {
				a.Extra = map[string]any{}
			}
			a.Extra[name] = v
		}
	}
	return a
}

// findActor checks the token of the actor and what the subject token says about actors.
// The actor joins those of the subject token, which are never dropped.
func (x *TokenExchange) findActor(ctx context.Context, g *Grant, in *exchangeInput, e *Exchange) error {
	if in.actor != "" {
		actor, err := x.actor(ctx, g, in.actor, e.Client.ClientID)
		if err != nil {
			return err
		}
		if actor.User != nil && actor.User.ID == e.User.ID {
			return denied("actor_token must not represent the subject token's user")
		}
		e.Actor = actor
		e.Act = &Actor{Subject: actor.Subject, Kind: actor.kind(), Actor: e.Act}
	}
	allowed, given := e.Subject["may_act"]
	if !given {
		return nil
	}
	m, ok := allowed.(map[string]any)
	if ok && m["sub"] == nil && m["client_id"] == nil {
		// The rest would allow anybody.
		return denied("the subject token's may_act names no actor")
	}
	if !ok || e.Actor == nil || !x.mayAct(g.r, m, e.Actor) {
		return denied("the actor is not permitted by the subject token's may_act")
	}
	return nil
}

// mayAct reports whether the actor is the one that a claim may_act describes (RFC 8693
// §4.4). A member that this server does not know could be a condition, so nobody meets it.
func (x *TokenExchange) mayAct(r *betterauth.Request, want map[string]any, actor *ExchangeActor) bool {
	for name, v := range want {
		s, _ := v.(string)
		ok := false
		switch name {
		case "sub":
			ok = s == actor.Subject
		case "sub_profile":
			ok = s == string(actor.kind())
		case "client_id":
			ok = s != "" && s == actor.Token.Text("client_id")
		case "iss":
			ok = slices.Contains(x.provider.acceptedIssuers(r), s)
		}
		if !ok {
			return false
		}
	}
	return true
}

// actor finds out whom an actor_token stands for. It has to be a token of the client
// itself: a client cannot name somebody whose token was only sent to it.
func (x *TokenExchange) actor(ctx context.Context, g *Grant, token, clientID string) (*ExchangeActor, error) {
	invalid := denied("actor_token is invalid")
	claims, err := x.token(ctx, g, token, clientID)
	_, delegated := claims["act"]
	switch {
	case err != nil:
		return nil, err
	case claims.Text("client_id") != clientID:
		return nil, invalid
	case delegated:
		// Its actors would be lost, or the client could claim to be one of them.
		return nil, denied("actor_token must not be a delegated token")
	}
	a := &ExchangeActor{Subject: claims.Text("sub"), Token: claims}
	if a.Subject == "" { // an opaque token without a user
		a.Subject = clientID
	}
	user, err := x.provider.user(ctx, a.Subject)
	switch {
	case err != nil:
		return nil, err
	case a.Subject == clientID && user != nil: // it could be a token of either
		return nil, invalid
	case a.Subject != clientID && user == nil:
		return nil, invalid
	}
	a.User = user
	return a, nil
}

// exchangedScopes returns the scopes that are asked for, or all that the client may have.
// The new token is for an API and no sign-in.
func exchangedScopes(in *TokenInput, e *Exchange) ([]string, error) {
	available := slices.DeleteFunc(strings.Fields(e.Subject.Text("scope")), func(s string) bool { return s == scopeOpenID || s == scopeOffline })
	scopes := unique(strings.Fields(text(in.Scope)))
	if len(scopes) == 0 {
		return slices.DeleteFunc(available, func(s string) bool { return e.Client.Scopes != nil && !slices.Contains(e.Client.Scopes, s) }), nil
	}
	for _, s := range scopes {
		if !slices.Contains(available, s) {
			return nil, badRequest(codeInvalidScope, "scope "+s+" is not available through token exchange")
		}
	}
	return scopes, e.Client.allowScopes(scopes)
}

// checkConsent looks for the consent under the reference of the subject token, which the
// user may have left by now.
func (x *TokenExchange) checkConsent(ctx context.Context, e *Exchange) error {
	if is(e.Client.SkipConsent) {
		return nil
	}
	c, err := x.provider.findConsent(ctx, e.Client.ClientID, e.User.ID, e.ReferenceID)
	if err == nil && (c == nil || !c.covers(e.Scopes, e.Resources, nil)) {
		err = denied("the user has not consented to this client for this exchange")
	}
	return err
}

// bind decides which key the new token is bound to. A client has to prove the key of each
// token that was issued to it. That of a token which was sent to it as an API belongs to
// somebody else.
func (x *TokenExchange) bind(ctx context.Context, g *Grant, e *Exchange, proven *Confirmation, required bool) (*Confirmation, error) {
	b := bindingRequest{client: e.Client, required: required}
	var own any
	if e.Subject.Text("client_id") == e.Client.ClientID {
		own = e.Subject["cnf"]
	}
	if b.code = oauth.ConfirmationThumbprint(own); b.code == "" && own != nil && !proven.is(own) {
		return nil, denied("client authentication does not match the subject_token binding")
	}
	if e.Actor != nil {
		cnf := e.Actor.Token["cnf"]
		switch key := oauth.ConfirmationThumbprint(cnf); {
		case key != "" && b.code != "" && key != b.code:
			return nil, badRequest(codeInvalidProof, "subject_token and actor_token are bound to different keys")
		case key != "":
			b.code = key
		case cnf != nil && !proven.is(cnf):
			return nil, denied("actor_token is bound to a key the request does not prove")
		}
	}
	if proven != nil {
		return proven, b.accepts(proven)
	}
	return x.provider.bindToProof(ctx, g.r, b)
}

// is reports whether a claim cnf holds exactly this confirmation.
func (c *Confirmation) is(claim any) bool {
	m, _ := claim.(map[string]any)
	if c == nil || len(m) != 1 {
		return false
	}
	return c.Thumbprint != "" && m["jkt"] == c.Thumbprint || c.Certificate != "" && m["x5t#S256"] == c.Certificate
}

// ask lets the application decide, and returns the actor for the new token.
func (x *TokenExchange) ask(ctx context.Context, e *Exchange) (*Actor, error) {
	if x.config.Allow != nil {
		ok, err := x.config.Allow(ctx, e.clone())
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, denied("token exchange denied by policy")
		}
	}
	if e.Actor == nil || x.config.ActorClaims == nil {
		return e.Act, nil
	}
	claims, err := x.config.ActorClaims(ctx, e.clone())
	if err != nil {
		return nil, err
	}
	act := e.Act.clone()
	act.Extra = x.provider.withoutReserved(ctx, "actor", claims, []string{"sub", "sub_profile", "iss", "act"})
	return act, nil
}

// clone returns a copy, so that nothing a callback changes reaches the token or the next
// callback.
func (e *Exchange) clone() Exchange {
	c := *e
	user := *e.User
	c.Client, c.User, c.Subject, c.Act = e.Client.clone(), &user, e.Subject.clone(), e.Act.clone()
	c.Resources, c.Scopes = slices.Clone(e.Resources), slices.Clone(e.Scopes)
	if e.Actor != nil {
		actor := *e.Actor
		actor.Token = actor.Token.clone()
		if actor.User != nil {
			user := *actor.User
			actor.User = &user
		}
		c.Actor = &actor
	}
	return c
}
