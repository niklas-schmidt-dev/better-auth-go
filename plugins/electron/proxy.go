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

// InitOAuthProxyInput has the provider and what the app asks for.
type InitOAuthProxyInput struct {
	Provider      string `query:"provider" check:"nonempty"`
	State         string `query:"state"`
	CodeChallenge string `query:"code_challenge"`
}

// initOAuthProxy signs in like a page of the website would. A request of its own
// makes all limits and hooks apply, and the hook of this plugin remembers the app
// in a cookie.
func (p *Plugin) initOAuthProxy(ctx context.Context, r *betterauth.Request, in *InitOAuthProxyInput) (res betterauth.SignInSocialResult, err error) {
	body, err := jsonx.Marshal(map[string]string{"provider": in.Provider})
	if err != nil {
		return res, err
	}
	base, err := netx.ParseURL(r.BaseURL())
	if err != nil {
		return res, err
	}
	query := netx.Params("client_id", p.config.ClientID, "code_challenge", in.CodeChallenge, "state", in.State)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.BaseURL()+"/sign-in/social?"+query.String(), bytes.NewReader(body))
	if err != nil {
		return res, err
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
	rec := &recorder{header: http.Header{}}
	p.Auth().ServeHTTP(rec, req)
	if rec.status < 200 || rec.status > 299 {
		var failure struct {
			Message string `json:"message"`
		}
		_ = jsonx.Unmarshal(rec.body.Bytes(), &failure)
		if failure.Message == "" {
			failure.Message = "An unknown error occurred."
		}
		return res, betterauth.StatusError(http.StatusInternalServerError, failure.Message)
	}
	for _, cookie := range rec.header["Set-Cookie"] {
		r.ResponseHeader().Add("Set-Cookie", cookie)
	}
	if err := jsonx.UnmarshalRead(&rec.body, &res); err != nil && err != io.EOF {
		return res, err
	}
	if res.URL != "" && res.Redirect {
		return res, betterauth.Redirect(res.URL)
	}
	return res, nil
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
