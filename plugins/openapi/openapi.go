// Package openapi describes the server as an OpenAPI 3.1 document and shows it
// on a reference page.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{openapi.New(openapi.Config{})},
//		...
//	})
//
// The document is at /open-api/generate-schema and the page at /reference, both
// below the base path. Together with the document of the application, the one of
// the server can be read from Go with [Plugin.Document].
//
// Endpoints of all plugins are included. Their inputs and results are described
// by the Go types; the texts come from betterauth.Doc and the doc tags.
package openapi

import (
	"cmp"
	"context"
	_ "embed"
	"html"
	"net/http"
	"strings"
	"sync"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Config configures the plugin.
type Config struct {
	// Path is where the reference page is, "/reference" by default.
	Path string
	// DisableReference turns the page off. The document stays available.
	DisableReference bool
	// Theme is the look of the page.
	Theme Theme
	// Nonce is added to the scripts of the page, for a content security policy.
	Nonce string
}

// Theme is a theme of Scalar, which renders the reference page.
type Theme string

// Themes for Config.Theme.
const (
	ThemeDefault    Theme = "default"
	ThemeAlternate  Theme = "alternate"
	ThemeMoon       Theme = "moon"
	ThemePurple     Theme = "purple"
	ThemeSolarized  Theme = "solarized"
	ThemeBluePlanet Theme = "bluePlanet"
	ThemeSaturn     Theme = "saturn"
	ThemeKepler     Theme = "kepler"
	ThemeMars       Theme = "mars"
	ThemeDeepSpace  Theme = "deepSpace"
	ThemeLaserwave  Theme = "laserwave"
	ThemeNone       Theme = "none"
)

// API holds the endpoints of the plugin.
type API struct {
	// Document returns the document.
	Document *betterauth.Endpoint[betterauth.None, Document]
	// Reference returns the page.
	Reference *betterauth.Endpoint[betterauth.None, *betterauth.Response]
}

// Plugin is the OpenAPI plugin. Create it with [New].
type Plugin struct {
	betterauth.Base
	// API holds the endpoints, for calls from Go.
	API API

	config   Config
	document func() (*Document, error) // without servers
}

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin {
	c.Path = cmp.Or(c.Path, "/reference")
	c.Theme = cmp.Or(c.Theme, ThemeDefault)
	p := &Plugin{config: c}
	p.API.Document = betterauth.NewEndpoint(betterauth.Spec{
		Name: "generateOpenAPISchema", Methods: []string{http.MethodGet}, Path: "/open-api/generate-schema",
	}, func(_ context.Context, r *betterauth.Request, _ *betterauth.None) (Document, error) {
		d, err := p.Document(r.BaseURL())
		if err != nil {
			return Document{}, err
		}
		return *d, nil
	})
	p.API.Reference = betterauth.NewEndpoint(betterauth.Spec{
		Name: "openAPIReference", Methods: []string{http.MethodGet}, Path: p.config.Path,
		Doc: betterauth.Doc{Hidden: true},
	}, p.reference)
	return p
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "open-api" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	// The server does not change after New.
	p.document = sync.OnceValues(p.build)
	reg.Endpoints(&p.API)
	return nil
}

// Document returns the document for a server with the given URL, including the
// base path. It must not be changed.
func (p *Plugin) Document(baseURL string) (*Document, error) {
	d, err := p.document()
	if err != nil {
		return nil, err
	}
	c := *d
	c.Servers = []Server{{URL: baseURL}}
	return &c, nil
}

//go:embed logo.svg
var logo string

func (p *Plugin) reference(_ context.Context, r *betterauth.Request, _ *betterauth.None) (*betterauth.Response, error) {
	if p.config.DisableReference {
		return nil, betterauth.StatusError(http.StatusNotFound, "")
	}
	d, err := p.Document(r.BaseURL())
	if err != nil {
		return nil, err
	}
	data, err := jsonx.Marshal(d)
	if err != nil {
		return nil, err
	}
	nonce := ""
	if p.config.Nonce != "" {
		nonce = `nonce="` + html.EscapeString(p.config.Nonce) + `"`
	}
	theme, err := jsonx.Marshal(p.config.Theme)
	if err != nil {
		return nil, err
	}
	return betterauth.HTML(http.StatusOK, strings.NewReplacer(
		"{{document}}", script(data), "{{nonce}}", nonce, "{{logo}}", netx.EscapeComponent(logo), "{{theme}}", script(theme),
	).Replace(page)), nil
}

// script makes JSON safe inside of a script element, which any "</script" would
// end.
func script(data []byte) string { return strings.ReplaceAll(string(data), "<", `\u003c`) }

const page = `<!doctype html>
<html>
  <head>
    <title>Scalar API Reference</title>
    <meta charset="utf-8" />
    <meta
      name="viewport"
      content="width=device-width, initial-scale=1" />
  </head>
  <body>
    <script
      id="api-reference"
      type="application/json">
    {{document}}
    </script>
	 <script {{nonce}}>
      var configuration = {
	  	favicon: "data:image/svg+xml;utf8,{{logo}}",
	   	theme: {{theme}},
        metaData: {
			title: "Better Auth API",
			description: "API Reference for your Better Auth Instance",
		}
      }

      document.getElementById('api-reference').dataset.configuration =
        JSON.stringify(configuration)
    </script>
	  <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference" {{nonce}}></script>
  </body>
</html>`
