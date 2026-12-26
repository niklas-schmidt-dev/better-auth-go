// Package captcha asks for a solved captcha before sign-ups, sign-ins and
// password resets.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{captcha.New(captcha.Config{
//			Provider: captcha.Turnstile{Secret: os.Getenv("TURNSTILE_SECRET")},
//		})},
//		...
//	})
//
// The client sends the token of the widget in the header x-captcha-response. The
// check comes after the rate limit and before everything else. If the provider
// cannot be asked, the request is refused.
//
// [Turnstile], [ReCaptcha], [HCaptcha] and [CaptchaFox] are built in, [BotID]
// adapts the bot detection of Vercel, and any other service fits into
// [Provider].
package captcha

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

// Config configures the plugin.
type Config struct {
	// Provider checks the tokens. It is required.
	Provider Provider
	// Paths are the endpoints to protect. A path may contain the wildcards of
	// netx.Glob, as in "/sign-in/*". The default is sign-up and sign-in with
	// email, and the request to reset a password.
	Paths []string
}

var defaultPaths = []string{"/sign-up/email", "/sign-in/email", "/request-password-reset"}

// Attempt is a request that has to pass the check.
type Attempt struct {
	// Request is the HTTP request. Its body must not be read.
	Request *http.Request
	// Token is the value of the header x-captcha-response. It may be empty.
	Token string
	// ClientIP is the address of the client, or "" if it is not known.
	ClientIP string
	// Client sends requests to the provider.
	Client *http.Client
}

// Provider decides whether a request may go on.
type Provider interface {
	// Check returns nil to let the request through, and [ErrMissingResponse] or
	// [Rejected] to refuse it. Any other error means that the check did not work
	// and refuses the request as well. The context has a deadline of 10 seconds.
	Check(ctx context.Context, a *Attempt) error
}

// Validator is implemented by providers that can check their settings.
type Validator interface{ Validate() error }

// The error codes of the plugin.
var (
	ErrVerificationFailed = betterauth.NewError("VERIFICATION_FAILED", "Captcha verification failed")
	ErrMissingResponse    = betterauth.NewError("MISSING_RESPONSE", "Missing CAPTCHA response")
	ErrUnknown            = betterauth.NewError("UNKNOWN_ERROR", "Something went wrong")
)

// Rejection is the refusal of a request, with details for the log. The client
// only learns [ErrVerificationFailed].
type Rejection struct {
	Reason  string
	Details []any // pairs as for slog
}

func (r *Rejection) Error() string { return "captcha: " + r.Reason }

// Rejected returns a [*Rejection].
func Rejected(reason string, details ...any) error { return &Rejection{reason, details} }

const (
	header  = "X-Captcha-Response"
	timeout = 10 * time.Second
)

// Plugin is the captcha plugin. Create it with [New].
type Plugin struct {
	config Config
	auth   *betterauth.Auth
	exact  []string
	globs  []*netx.Glob
}

// New returns the plugin. A value belongs to one server.
func New(c Config) *Plugin {
	if len(c.Paths) == 0 {
		c.Paths = defaultPaths
	}
	return &Plugin{config: c}
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "captcha" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	if p.auth != nil {
		return errors.New("the plugin value already belongs to another server")
	}
	p.auth = reg.Auth()
	if p.config.Provider == nil {
		return errors.New("Provider is required")
	}
	if v, ok := p.config.Provider.(Validator); ok {
		if err := v.Validate(); err != nil {
			return err
		}
	}
	for _, path := range p.config.Paths {
		if strings.Contains(path, "*") {
			p.globs = append(p.globs, netx.ParseGlob(path))
		} else {
			p.exact = append(p.exact, path)
		}
	}
	reg.Errors(ErrVerificationFailed, ErrMissingResponse, ErrUnknown)
	reg.OnRequest(p.intercept)
	return nil
}

func (p *Plugin) protects(path string) bool {
	return slices.Contains(p.exact, path) || slices.ContainsFunc(p.globs, func(g *netx.Glob) bool { return g.Match(path) })
}

func (p *Plugin) intercept(ctx context.Context, req *http.Request) (*http.Request, *betterauth.Response, error) {
	r, ok := betterauth.RequestFrom(ctx)
	if !ok || !p.protects(r.Path) {
		return nil, nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := p.config.Provider.Check(ctx, &Attempt{
		Request: req, Token: req.Header.Get(header), ClientIP: r.ClientIP(), Client: p.auth.HTTPClient(),
	})
	if err == nil {
		return nil, nil, nil
	}
	refusal, status := ErrUnknown, http.StatusInternalServerError
	if rejection, ok := errors.AsType[*Rejection](err); ok {
		p.auth.Logger().WarnContext(ctx, "captcha verification failed", append([]any{"path", r.Path, "reason", rejection.Reason}, rejection.Details...)...)
		refusal, status = ErrVerificationFailed, http.StatusForbidden
	} else if errors.Is(err, ErrMissingResponse) {
		refusal, status = ErrMissingResponse, http.StatusBadRequest
	} else {
		p.auth.Logger().ErrorContext(ctx, "the captcha could not be checked", "path", r.Path, "error", err)
	}
	res, err := betterauth.JSON(status, struct {
		Message string `json:"message"`
		Code    string `json:"code"`
	}{refusal.Message, refusal.Code})
	return nil, res, err
}
