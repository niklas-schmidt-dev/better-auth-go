package oauthprovider

import (
	"encoding/base64"
	"errors"
	"maps"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

const (
	subjectPublic   = "public"
	subjectPairwise = "pairwise"

	// claimSubjects holds the user ids of a JWT access token whose subjects are
	// pairwise, encrypted. Nobody can compute the user from a pairwise subject.
	claimSubjects = "ba_sub"
)

// Subject returns the identifier of a user for a client, as in its ID tokens. The
// claims of access tokens that methods of this package return have the user id.
func (p *Plugin) Subject(userID string, c *Client) (string, error) { return p.subject(userID, c) }

func (p *Plugin) pairwise(c *Client) bool {
	return text(c.SubjectType) == subjectPairwise && p.config.PairwiseSecret != ""
}

// subject returns how a client knows the user: by the id or, for a client with
// pairwise subjects, by a value that only this sector gets (OpenID Connect Core
// §8.1).
func (p *Plugin) subject(userID string, c *Client) (string, error) {
	if !p.pairwise(c) {
		return userID, nil
	}
	sector := text(c.Sector)
	if sector == "" { // a client of an older version
		if len(c.RedirectURIs) == 0 {
			return "", errors.New("oauthprovider: client " + c.ClientID + " has no redirect URI, which pairwise subjects are derived from")
		}
		u, err := netx.ParseURL(c.RedirectURIs[0])
		if err != nil {
			return "", err
		}
		sector = u.Host()
	}
	return base64.StdEncoding.EncodeToString(secret.MAC([]byte(p.config.PairwiseSecret), []byte(sector+"."+userID))), nil
}

// asObject returns the JSON object of v, or nil if it is none.
func asObject(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	b, err := jsonx.Marshal(v)
	if err != nil {
		return nil
	}
	tree, err := jsonx.Decode(b)
	if err != nil {
		return nil
	}
	m, _ := tree.(map[string]any)
	return m
}

// present returns the claims that say who a token is about as the client sees them:
// sub, the actors in act, and who may act for the user in may_act. An actor that is
// marked as a service is a client, whose id is no secret. Everything else counts as a
// user, so that a mistake hides a client and shows no user.
func (p *Plugin) present(claims map[string]any, c *Client) (map[string]any, error) {
	if !p.pairwise(c) {
		return claims, nil
	}
	claims = maps.Clone(claims)
	var failed error
	convert := func(m map[string]any) map[string]any {
		id, ok := m["sub"].(string)
		if !ok || m["sub_profile"] == string(ActorService) {
			return m
		}
		m = maps.Clone(m)
		s, err := p.subject(id, c)
		if err != nil {
			failed = err
		}
		m["sub"] = s
		return m
	}
	var actor func(v any) map[string]any
	actor = func(v any) map[string]any {
		m := convert(asObject(v))
		if m["act"] != nil {
			m = maps.Clone(m)
			m["act"] = actor(m["act"])
		}
		return m
	}
	// A client that acts for itself is the subject of its tokens.
	if id, _ := claims["sub"].(string); id != "" && id != c.ClientID {
		claims["sub"], failed = p.subject(id, c)
	}
	if claims["act"] != nil {
		claims["act"] = actor(claims["act"])
	}
	if m := asObject(claims["may_act"]); m != nil {
		claims["may_act"] = convert(m)
	}
	return claims, failed
}

// subjectClaims are those about persons.
var subjectClaims = []string{"sub", "act", "may_act"}

// hideUsers puts the subjects that the client knows into the claims of a JWT access
// token, and the user ids encrypted next to them. The server needs those again, and
// does not store the token.
func (p *Plugin) hideUsers(claims map[string]any, c *Client) (map[string]any, error) {
	if !p.config.PairwiseAccessTokens || !p.pairwise(c) {
		return claims, nil
	}
	hidden := struct {
		Subject any `json:"sub"`
		Actor   any `json:"act,omitzero"`
		MayAct  any `json:"may_act,omitzero"`
	}{claims["sub"], claims["act"], claims["may_act"]}
	b, err := jsonx.Marshal(hidden)
	if err != nil {
		return nil, err
	}
	if claims, err = p.present(claims, c); err != nil {
		return nil, err
	}
	claims[claimSubjects] = p.subjectKeys().Encrypt(string(b))
	return claims, nil
}

// restoreUsers undoes hideUsers for claims that have been verified. It reports false
// for a value that this server cannot have made.
func (p *Plugin) restoreUsers(claims map[string]any) bool {
	sealed, ok := claims[claimSubjects]
	if !ok {
		return true
	}
	delete(claims, claimSubjects)
	encrypted, _ := sealed.(string)
	plain, err := p.subjectKeys().Decrypt(encrypted)
	if err != nil {
		return false
	}
	tree, err := jsonx.Decode([]byte(plain))
	hidden, _ := tree.(map[string]any)
	if _, ok := hidden["sub"].(string); err != nil || !ok {
		return false
	}
	for _, name := range subjectClaims {
		if v := hidden[name]; v != nil {
			claims[name] = v
		}
	}
	return true
}

func (p *Plugin) subjectKeys() *secret.Keyring {
	return p.Auth().Keys().Derive(secret.PurposeOAuthAccessTokenSubject)
}
