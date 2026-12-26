package oauthprovider

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
)

func (c *AuthContextConfig) check() error {
	switch {
	case (c.Resolve == nil) != (len(c.Supported) == 0):
		return errors.New("AuthContext needs both Resolve and Supported")
	case slices.Contains(c.Supported, ""):
		return errors.New("AuthContext.Supported must not list an empty acr")
	}
	return nil
}

// acrValues are the values that ID tokens may have.
func (p *Plugin) acrValues() []string {
	if s := p.config.AuthContext.Supported; len(s) > 0 {
		return s
	}
	return []string{acr}
}

// authContext judges the session of an approval. It is the zero value if nobody will
// see it, since only ID tokens have it.
func (p *Plugin) authContext(ctx context.Context, in AuthContextInput, c *checkedRequest) (AuthContext, error) {
	if !slices.Contains(in.Scopes, scopeOpenID) {
		return AuthContext{}, nil
	}
	resolve := p.config.AuthContext.Resolve
	if resolve == nil {
		return AuthContext{AMR: slices.Clip(in.AMR)}, nil
	}
	in.Requested = c.claims.acrValues()
	for s := range strings.SplitSeq(text(c.req.ACRValues), " ") {
		if s != "" {
			in.Requested = append(in.Requested, s)
		}
	}
	in.Requested = unique(in.Requested)
	in.Scopes, in.AMR = slices.Clone(in.Scopes), slices.Clone(in.AMR)
	found, err := resolve(ctx, in)
	if err != nil {
		return AuthContext{}, err
	}
	found.ACR = cmp.Or(found.ACR, acr)
	if !slices.Contains(p.acrValues(), found.ACR) {
		return AuthContext{}, Error(http.StatusInternalServerError, codeServerError,
			`authenticationContext.resolve returned acr "`+found.ACR+`", which is not in acrValuesSupported`)
	}
	return found, nil
}

// acr is the claim of an ID token.
func (c AuthContext) acr() string { return cmp.Or(c.ACR, acr) }
