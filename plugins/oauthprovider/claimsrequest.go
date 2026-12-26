package oauthprovider

import (
	"slices"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// claimsRequest is the claims parameter of OpenID Connect Core §5.5. Only the
// names of UserInfo claims and the acr claim of the ID token have an effect.
type claimsRequest struct {
	members  *jsonx.Object
	userInfo []string
	acr      *acrRequest
}

type acrRequest struct {
	essential bool
	value     *string
	values    []string // nil if not given
}

// parseClaims reads JSON text or a decoded object. It returns nil if that is no
// valid request.
func parseClaims(v any) *claimsRequest {
	raw, isText := v.(string)
	if !isText {
		if o, ok := v.(Object); ok {
			v = map[string]any(o)
		}
		if _, ok := v.(map[string]any); !ok {
			return nil
		}
		b, err := jsonx.Marshal(v)
		if err != nil {
			return nil
		}
		raw = string(b)
	}
	tree, err := jsonx.Parse([]byte(raw))
	if err != nil {
		return nil
	}
	c := &claimsRequest{}
	var ok bool
	if c.members, ok = tree.(*jsonx.Object); !ok {
		return nil
	}
	if v, given := c.members.Get("userinfo"); given {
		if c.userInfo, ok = claimNames(v); !ok {
			return nil
		}
	}
	if v, given := c.members.Get("id_token"); given {
		if _, ok = claimNames(v); !ok {
			return nil
		}
		if acr, given := v.(*jsonx.Object).Get("acr"); given && acr != nil {
			if c.acr = parseACR(acr.(*jsonx.Object)); c.acr == nil {
				return nil
			}
		}
	}
	return c
}

// claimNames returns the members of an object whose values are objects or null.
func claimNames(v any) ([]string, bool) {
	o, ok := v.(*jsonx.Object)
	if !ok {
		return nil, false
	}
	names := []string{}
	for name, value := range o.All() {
		if _, isObject := value.(*jsonx.Object); value != nil && !isObject {
			return nil, false
		}
		names = append(names, name)
	}
	return names, true
}

func parseACR(o *jsonx.Object) *acrRequest {
	r := &acrRequest{}
	if v, given := o.Get("essential"); given {
		b, ok := v.(bool)
		if !ok {
			return nil
		}
		r.essential = b
	}
	if v, given := o.Get("value"); given {
		s, ok := v.(string)
		if !ok {
			return nil
		}
		r.value = &s
	}
	if v, given := o.Get("values"); given {
		list, ok := v.([]any)
		if !ok {
			return nil
		}
		r.values = []string{}
		for _, v := range list {
			s, ok := v.(string)
			if !ok {
				return nil
			}
			r.values = append(r.values, s)
		}
	}
	return r
}

// satisfiable reports whether the ID token can meet an essential acr.
func (c *claimsRequest) satisfiable(acr string) bool {
	if c == nil || c.acr == nil || !c.acr.essential {
		return true
	}
	return (c.acr.value == nil || *c.acr.value == acr) && (c.acr.values == nil || slices.Contains(c.acr.values, acr))
}

// acrValues are those that the client prefers, the best one first.
func (c *claimsRequest) acrValues() []string {
	if c == nil || c.acr == nil {
		return nil
	}
	values := slices.Clone(c.acr.values)
	if c.acr.value != nil {
		values = slices.Insert(values, 0, *c.acr.value)
	}
	return values
}

// userInfoClaims returns the requested names the provider can supply, so that a
// client cannot store arbitrary text with its tokens.
func (c *claimsRequest) userInfoClaims(supported []string) []string {
	if c == nil {
		return nil
	}
	var out []string
	for _, name := range c.userInfo {
		if slices.Contains(supported, name) {
			out = append(out, name)
		}
	}
	return out
}

// restricted returns the request with only the given UserInfo claims, as JSON,
// or "" if nothing is left.
func (c *claimsRequest) restricted(names []string) (string, error) {
	if c == nil {
		return "", nil
	}
	members := c.members.Clone()
	kept := &jsonx.Object{}
	if v, ok := members.Get("userinfo"); ok {
		for name, value := range v.(*jsonx.Object).All() {
			if slices.Contains(names, name) {
				kept.Set(name, value)
			}
		}
	}
	if kept.Len() > 0 {
		members.Set("userinfo", kept)
	} else {
		members.Delete("userinfo")
	}
	if members.Len() == 0 {
		return "", nil
	}
	b, err := jsonx.Stringify(members)
	return string(b), err
}
