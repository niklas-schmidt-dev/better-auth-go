package oauthprovider

import (
	"context"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/bind"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// For tests of helpers whose edge cases are awkward to reach over HTTP.
var (
	CleanIssuer     = cleanIssuer
	ErrorURL        = errorURL
	WithoutPrompt   = withoutPrompt
	WithoutMaxAge   = withoutMaxAge
	CanonicalQuery  = canonicalQuery
	QueryInput      = input
	ParseClaims     = parseClaims
	RegisteredURI   = registered
	SplitName       = splitName
	Millis          = millis
	StandardClaims  = isStandardClaim
	ReservedInToken = reservedAccessTokenClaims
	DecodeGrant     = decodeGrant
	ParseFlow       = parseFlow
)

func (p *Plugin) SignQuery(query string, postLogin string) string {
	return p.signQuery(netx.ParseQuery(query), postLogin)
}

func (g *CodeGrant) Encode() (string, error) { return g.encode() }

func (c *Confirmation) TokenType() string { return c.tokenType() }

type UsedAssertion = usedAssertion

func (f *flow) Query() string { return f.query.String() }

func (f *flow) IssuedAt() time.Time { return f.issuedAt }

func (f *flow) PostLogin() string { return f.postLogin }

func (f *flow) SignedInSince(s *betterauth.Session) bool { return f.signedInSince(s) }

// FieldCodes has the codes for a missing, an unsupported and any value.
func FieldCodes(other string, fields map[string][3]string, invalid *bind.Error) (code, description string) {
	c := fieldCodes{other: other, fields: map[string]fieldCode{}}
	for name, f := range fields {
		c.fields[name] = fieldCode{f[0], f[1], f[2]}
	}
	return c.translate(invalid)
}

func (p *Plugin) CheckConsent(ctx context.Context, c *Client, userID, reference string, scopes ...string) error {
	return p.checkConsent(ctx, c, approved{userID: userID, reference: reference, scopes: scopes})
}

func (p *Plugin) RevokeUser(ctx context.Context, userID string) error {
	return p.revokeUser(ctx, userID)
}

func (p *Plugin) RevokeConsent(ctx context.Context, c *Consent) error {
	return p.endConsent(ctx, c, func(context.Context) error { return nil })
}
