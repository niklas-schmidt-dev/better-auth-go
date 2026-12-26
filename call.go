package betterauth

import (
	"context"
	"fmt"
	"net/http"

	"github.com/niklas-schmidt-dev/better-auth-go/bind"
)

// RawCall is the undecoded input of [Auth.CallByName].
type RawCall struct {
	// Body is a decoded JSON value, or nil without a body.
	Body   any
	Query  map[string]any
	Params map[string]string
	// Header may be nil, see [Request.Header].
	Header http.Header
}

// CallByName is [Endpoint.Call] for callers that learn the operation and its
// input at runtime, such as RPC gateways and test tools. The name is that of
// [Spec.Name]. A refusal by the operation is a Response like any other. The
// error is reserved for failures and for names without an endpoint.
func (a *Auth) CallByName(ctx context.Context, name string, in RawCall) (*Response, error) {
	e, ok := a.endpoints[name]
	if !ok {
		return nil, fmt.Errorf("betterauth: no operation %q", name)
	}
	src := bind.Source{Body: in.Body, HasBody: in.Body != nil, Query: in.Query, Path: in.Params}
	ctx, r, err := a.newCall(ctx, e, src, &callOptions{header: in.Header})
	if err != nil {
		return nil, err
	}
	res, err := a.dispatch(ctx, r)
	if err != nil {
		return nil, err
	}
	if res.Status == 0 {
		res.Status = http.StatusOK
	}
	return res, nil
}
