package betterauth

import (
	"context"
	_ "embed"
	"net/http"
	"regexp"
	"strings"

	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// OKResult is the answer of the health check, see [API.OK].
type OKResult struct {
	OK bool `json:"ok" doc:"Indicates if the API is working"`
}

func (a *Auth) pageEndpoints(api *API) {
	api.OK = NewEndpoint(Spec{
		Name: "ok", Methods: []string{"GET"}, Path: "/ok",
		Doc: Doc{Description: "Check if the API is working", Hidden: true},
	}, func(context.Context, *Request, *None) (OKResult, error) { return OKResult{OK: true}, nil })
	api.Error = NewEndpoint(Spec{
		Name: "error", Methods: []string{"GET"}, Path: "/error",
		Doc: Doc{Description: "Displays an error page", Hidden: true},
	}, a.showError)
}

var errorCodePattern = regexp.MustCompile(`^['A-Za-z0-9_-]+$`)

// showError is where redirect flows end that cannot return to the application.
// It shows the page of the application, if there is one. The built-in page is for
// development and for applications that have styled it.
func (a *Auth) showError(_ context.Context, r *Request, _ *None) (*Response, error) {
	code, description := r.Query.Get("error"), r.Query.Get("error_description")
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
	case c.Page != nil:
		return HTML(http.StatusOK, errorPage(c.Page.Style, code, description)), nil
	case a.config.Advanced.Development:
		return HTML(http.StatusOK, errorPage("", code, description)), nil
	}
	return &Response{Status: http.StatusFound, Header: http.Header{"Location": {location}}}, nil
}

//go:embed error.html
var errorPageText string

const unexpectedError = `We encountered an unexpected error. Please try again or return to the home page. If you're a developer, you can find ` +
	`<a href='https://better-auth.com/docs/reference/errors/{{code-url}}' target='_blank' rel="noopener noreferrer" style='color: var(--foreground); text-decoration: underline;'>more information about the error</a>.`

// errorPage fills in error.html. It does not use a template package: that would
// make the linker keep every exported method of the program. The code matches
// errorCodePattern, the description is escaped and the style is part of the
// configuration.
func errorPage(style, code, description string) string {
	if style != "" {
		style += "\n"
	}
	codeURL := strings.ReplaceAll(code, "'", "%27")
	if description == "" {
		description = strings.ReplaceAll(unexpectedError, "{{code-url}}", codeURL)
	} else {
		description = escapeOnce(description)
	}
	return strings.NewReplacer(
		"{{style}}", style, "{{code}}", escapeOnce(code), "{{code-url}}", codeURL, "{{description}}", description,
	).Replace(errorPageText)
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
