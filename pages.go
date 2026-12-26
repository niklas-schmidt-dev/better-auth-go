package betterauth

import (
	"context"
	_ "embed"
	"net/http"
	"regexp"
	"strings"
	"text/template"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

type pageAPI struct {
	OK    *Endpoint[None, OKResult]
	Error *Endpoint[None, *Response]
}

// OKResult is the output of the health check.
type OKResult struct {
	OK bool `json:"ok" doc:"Indicates if the API is working"`
}

func newPageAPI(a *Auth) pageAPI {
	return pageAPI{
		OK: NewEndpoint(Spec{
			Name: "ok", Methods: []string{"GET"}, Path: "/ok",
			Doc: Doc{Description: "Check if the API is working", Hidden: true},
		}, func(context.Context, *Request, *None) (OKResult, error) { return OKResult{OK: true}, nil }),
		Error: NewEndpoint(Spec{
			Name: "error", Methods: []string{"GET"}, Path: "/error",
			Doc: Doc{Description: "Displays an error page", Hidden: true},
		}, a.showError),
	}
}

var errorCodePattern = regexp.MustCompile(`^['A-Za-z0-9_-]+$`)

// showError is where redirect flows end that cannot return to the application.
// It shows the page of the application, if there is one. The built-in page is for
// development and for applications that have styled it.
func (a *Auth) showError(_ context.Context, r *Request, _ *None) (*Response, error) {
	first := func(name string) string {
		v := r.Query[name]
		if list, ok := v.([]any); ok && len(list) > 0 {
			v = list[0]
		}
		s, _ := v.(string)
		return s
	}
	code, description := first("error"), first("error_description")
	if !errorCodePattern.MatchString(code) {
		code = "UNKNOWN"
	}
	params := netx.Params("error", code)
	if description != "" {
		params.Add("error_description", description)
	}
	c := &a.config.OnError
	location := "/?" + params.String()
	switch {
	case c.URL != "":
		var err error
		if location, err = netx.AppendQuery(c.URL, params); err != nil {
			return nil, err
		}
	case a.config.Advanced.Development || c.Page != nil:
		return HTML(http.StatusOK, errorPage(c.Page, code, description)), nil
	}
	return &Response{Status: http.StatusFound, Header: http.Header{"Location": {location}}}, nil
}

//go:embed error.html
var errorPageText string

// The template is not html/template because every value is either part of the
// configuration, matched by errorCodePattern or escaped by escapeOnce.
var errorPageTemplate = template.Must(template.New("error").Parse(errorPageText))

func errorPage(style *ErrorPage, code, description string) string {
	if style == nil {
		style = &ErrorPage{}
	}
	var b strings.Builder
	_ = errorPageTemplate.Execute(&b, map[string]any{ // a Builder never fails
		"Page":        style,
		"Code":        escapeOnce(code),
		"CodeURL":     strings.ReplaceAll(code, "'", "%27"),
		"Description": escapeOnce(description),
	})
	return b.String()
}

var htmlEntity = regexp.MustCompile(`^&(?:amp|lt|gt|quot|#39|#x[0-9a-fA-F]+|#[0-9]+);`)

// escapeOnce escapes text for HTML but leaves existing entities as they are.
func escapeOnce(s string) string {
	var b strings.Builder
	for i := range len(s) {
		switch s[i] {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&#39;")
		case '&':
			if !htmlEntity.MatchString(s[i:]) {
				b.WriteString("&amp;")
				continue
			}
			fallthrough
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
