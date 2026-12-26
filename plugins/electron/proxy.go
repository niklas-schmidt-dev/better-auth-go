package electron

import (
	"bytes"
	"context"
	"io"
	"net/http"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// InitOAuthProxyInput is the input of InitOAuthProxy.
type InitOAuthProxyInput struct {
	Provider      string `query:"provider" check:"nonempty"`
	State         string `query:"state"`
	CodeChallenge string `query:"code_challenge"`
}

// InitOAuthProxyResult is that of a social sign-in which does not redirect.
type InitOAuthProxyResult struct {
	URL      string                 `json:"url,omitzero"`
	Redirect bool                   `json:"redirect"`
	User     *betterauth.PublicUser `json:"user,omitzero"`
	Token    string                 `json:"token,omitzero"`
}

// initOAuthProxy signs in like a page of the website would. A request of its own
// makes all limits and hooks apply, and the hook of this plugin remembers the app
// in a cookie.
func (p *Plugin) initOAuthProxy(ctx context.Context, r *betterauth.Request, in *InitOAuthProxyInput) (*InitOAuthProxyResult, error) {
	body, err := jsonx.Marshal(map[string]string{"provider": in.Provider})
	if err != nil {
		return nil, err
	}
	base, err := netx.ParseURL(r.BaseURL())
	if err != nil {
		return nil, err
	}
	query := netx.Params("client_id", p.config.ClientID, "code_challenge", in.CodeChallenge, "state", in.State)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.BaseURL()+"/sign-in/social?"+query.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if r.Header != nil {
		req.Header = r.Header.Clone()
	}
	req.Header.Del("Content-Length")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", base.Origin())
	// The headers of the navigation do not fit this request.
	for _, name := range []string{"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-User"} {
		req.Header.Del(name)
	}
	if r.HTTP != nil {
		req.RemoteAddr, req.TLS, req.Host = r.HTTP.RemoteAddr, r.HTTP.TLS, r.HTTP.Host
	}
	res := &recorder{header: http.Header{}}
	p.Auth().ServeHTTP(res, req)
	if res.status < 200 || res.status > 299 {
		var failure struct {
			Message string `json:"message"`
		}
		_ = jsonx.Unmarshal(res.body.Bytes(), &failure)
		if failure.Message == "" {
			failure.Message = "An unknown error occurred."
		}
		return nil, betterauth.StatusError(http.StatusInternalServerError, failure.Message)
	}
	for _, cookie := range res.header["Set-Cookie"] {
		r.ResponseHeader().Add("Set-Cookie", cookie)
	}
	out := &InitOAuthProxyResult{}
	if err := jsonx.UnmarshalRead(&res.body, out); err != nil && err != io.EOF {
		return nil, err
	}
	if out.URL != "" && out.Redirect {
		return nil, betterauth.Redirect(out.URL)
	}
	return out, nil
}

// recorder is an http.ResponseWriter that keeps the response.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *recorder) Header() http.Header { return w.header }

func (w *recorder) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *recorder) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.body.Write(b)
}
