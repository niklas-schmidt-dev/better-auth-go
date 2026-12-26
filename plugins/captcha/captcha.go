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
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
)

// Config configures the plugin.
type Config struct {
	// Provider checks the tokens. It is required.
	Provider Provider
	// Paths are the endpoints to protect, with the wildcards of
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
	betterauth.Base

	config   Config
	protects betterauth.Matcher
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
	if p.config.Provider == nil {
		return errors.New("Provider is required")
	}
	if v, ok := p.config.Provider.(Validator); ok {
		if err := v.Validate(); err != nil {
			return err
		}
	}
	p.protects = betterauth.Paths(p.config.Paths...)
	reg.Errors(ErrVerificationFailed, ErrMissingResponse, ErrUnknown)
	reg.Wrap(p.wrap)
	return nil
}

// wrap lets only requests with a solved challenge reach the protected paths.
func (p *Plugin) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r, ok := betterauth.RequestFrom(req.Context())
		if !ok || !p.protects(r) {
			next.ServeHTTP(w, req)
			return
		}
		refusal, status := p.check(req, r)
		if refusal == nil {
			next.ServeHTTP(w, req)
			return
		}
		res, err := betterauth.JSON(status, struct {
			Message string `json:"message"`
			Code    string `json:"code"`
		}{refusal.Message, refusal.Code})
		if err != nil {
			p.Auth().ServeError(w, req, err)
			return
		}
		res.ServeHTTP(w, req)
	})
}

func (p *Plugin) check(req *http.Request, r *betterauth.Request) (refusal *betterauth.Error, status int) {
	ctx, cancel := context.WithTimeout(req.Context(), timeout)
	defer cancel()
	err := p.config.Provider.Check(ctx, &Attempt{
		Request: req, Token: req.Header.Get(header), ClientIP: r.ClientIP(), Client: p.Auth().HTTPClient(),
	})
	if err == nil {
		return nil, 0
	}
	if rejection, ok := errors.AsType[*Rejection](err); ok {
		p.Auth().Logger().WarnContext(ctx, "captcha verification failed", append([]any{"path", r.Path, "reason", rejection.Reason}, rejection.Details...)...)
		return ErrVerificationFailed, http.StatusForbidden
	}
	if errors.Is(err, ErrMissingResponse) {
		return ErrMissingResponse, http.StatusBadRequest
	}
	p.Auth().Logger().ErrorContext(ctx, "the captcha could not be checked", "path", r.Path, "error", err)
	return ErrUnknown, http.StatusInternalServerError
}
