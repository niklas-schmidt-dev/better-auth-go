package captcha

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/netx"
)

var errNoSecret = errors.New("the captcha provider needs a Secret")

func requireSecret(secret string) error {
	if secret == "" {
		return errNoSecret
	}
	return nil
}

// Turnstile checks tokens of Cloudflare Turnstile.
type Turnstile struct {
	Secret string
	// Action is the action the widget has to be configured with. A token for
	// another one is refused, so that it cannot be used here.
	Action string
	// Hostnames are the sites the token may come from.
	Hostnames []string
	// URL replaces the address of the service.
	URL string
}

// Validate reports missing settings, see [Provider].
func (p Turnstile) Validate() error { return requireSecret(p.Secret) }

// Check implements Provider.
func (p Turnstile) Check(ctx context.Context, a Attempt) error {
	body := map[string]string{"secret": p.Secret, "response": a.Token}
	if a.ClientIP != "" {
		body["remoteip"] = a.ClientIP
	}
	raw, err := jsonx.Marshal(body)
	if err != nil {
		return err
	}
	v, err := siteVerify(ctx, a, cmp.Or(p.URL, "https://challenges.cloudflare.com/turnstile/v0/siteverify"), "application/json", raw)
	if err != nil {
		return err
	}
	return v.accept("cloudflare-turnstile", p.Action, p.Hostnames)
}

// ReCaptcha checks tokens of Google reCAPTCHA, version 2 and 3.
type ReCaptcha struct {
	Secret string
	// MinScore is the lowest score of version 3 that passes, 0.5 by default. A
	// negative value accepts any.
	MinScore float64
	// Action and Hostnames are those of [Turnstile]. Version 2 has no actions.
	Action    string
	Hostnames []string
	URL       string
}

// Validate reports missing settings, see [Provider].
func (p ReCaptcha) Validate() error { return requireSecret(p.Secret) }

// Check implements Provider.
func (p ReCaptcha) Check(ctx context.Context, a Attempt) error {
	const name = "google-recaptcha"
	v, err := siteVerifyForm(ctx, a, cmp.Or(p.URL, "https://www.google.com/recaptcha/api/siteverify"), p.Secret, "", "remoteip")
	if err != nil {
		return err
	}
	if least := cmp.Or(p.MinScore, 0.5); v.Success && v.Score != nil && *v.Score < least {
		return Rejected("score_too_low", "provider", name, "score", *v.Score, "minScore", least)
	}
	return v.accept(name, p.Action, p.Hostnames)
}

// HCaptcha checks tokens of hCaptcha.
type HCaptcha struct {
	Secret string
	// SiteKey, if set, has to be that of the widget.
	SiteKey string
	URL     string
}

// Validate reports missing settings, see [Provider].
func (p HCaptcha) Validate() error { return requireSecret(p.Secret) }

// Check implements Provider.
func (p HCaptcha) Check(ctx context.Context, a Attempt) error {
	v, err := siteVerifyForm(ctx, a, cmp.Or(p.URL, "https://api.hcaptcha.com/siteverify"), p.Secret, p.SiteKey, "remoteip")
	if err != nil {
		return err
	}
	return v.accept("hcaptcha", "", nil)
}

// CaptchaFox checks tokens of CaptchaFox.
type CaptchaFox struct {
	Secret string
	// SiteKey, if set, has to be that of the widget.
	SiteKey string
	URL     string
}

// Validate reports missing settings, see [Provider].
func (p CaptchaFox) Validate() error { return requireSecret(p.Secret) }

// Check implements Provider.
func (p CaptchaFox) Check(ctx context.Context, a Attempt) error {
	v, err := siteVerifyForm(ctx, a, cmp.Or(p.URL, "https://api.captchafox.com/siteverify"), p.Secret, p.SiteKey, "remoteIp")
	if err != nil {
		return err
	}
	return v.accept("captchafox", "", nil)
}

// verdict is what the services answer.
type verdict struct {
	Success    bool     `json:"success"`
	ErrorCodes []string `json:"error-codes"`
	Hostname   string   `json:"hostname"`
	Action     string   `json:"action"`
	Score      *float64 `json:"score"`
}

func (v *verdict) accept(provider, action string, hostnames []string) error {
	switch {
	case !v.Success:
		return Rejected("siteverify_rejected", "provider", provider, "errorCodes", v.ErrorCodes, "hostname", v.Hostname, "action", v.Action)
	case action != "" && v.Action != action:
		return Rejected("action_mismatch", "provider", provider, "expectedAction", action, "actualAction", v.Action)
	case len(hostnames) > 0 && (v.Hostname == "" || !slices.Contains(hostnames, v.Hostname)):
		return Rejected("hostname_mismatch", "provider", provider, "allowedHostnames", hostnames, "actualHostname", v.Hostname)
	}
	return nil
}

func siteVerifyForm(ctx context.Context, a Attempt, url, secret, siteKey, addressField string) (*verdict, error) {
	form := netx.Params("secret", secret, "response", a.Token)
	if siteKey != "" {
		form.Add("sitekey", siteKey)
	}
	if a.ClientIP != "" {
		form.Add(addressField, a.ClientIP)
	}
	return siteVerify(ctx, a, url, "application/x-www-form-urlencoded", []byte(form.String()))
}

func siteVerify(ctx context.Context, a Attempt, url, contentType string, body []byte) (*verdict, error) {
	if a.Token == "" {
		return nil, ErrMissingResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	res, err := a.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("captcha service unavailable: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, fmt.Errorf("captcha service unavailable: status %d", res.StatusCode)
	}
	v := &verdict{}
	if err := jsonx.UnmarshalRead(io.LimitReader(res.Body, 1<<20), v); err != nil {
		return nil, fmt.Errorf("captcha service unavailable: %w", err)
	}
	return v, nil
}

// BotID adapts Vercel BotID or a similar detection that works without a token.
// The client has to protect the same paths.
type BotID struct {
	// Detect asks the service about the request that betterauth.RequestFrom returns.
	// It must respect the deadline of its context.
	Detect func(ctx context.Context) (BotVerdict, error)
	// Allow decides about the verdict. By default bots are refused.
	Allow func(ctx context.Context, v BotVerdict) (bool, error)
}

// BotVerdict is what a service knows about the sender of a request.
type BotVerdict struct {
	IsBot bool
	// The rest is set for bots that the service knows and trusts.
	IsVerifiedBot bool
	Name          string
	Category      string
}

// Validate reports missing settings, see [Provider].
func (p BotID) Validate() error {
	if p.Detect == nil {
		return errors.New("BotID needs Detect")
	}
	return nil
}

// Check implements Provider.
func (p BotID) Check(ctx context.Context, _ Attempt) error {
	v, err := p.Detect(ctx)
	if err != nil {
		return err
	}
	ok := !v.IsBot
	if p.Allow != nil {
		if ok, err = p.Allow(ctx, v); err != nil {
			return err
		}
	}
	// One that was given up on may still report a success.
	if err := ctx.Err(); err != nil {
		return err
	}
	if !ok {
		return Rejected("bot", "provider", "bot-id", "verifiedBot", v.IsVerifiedBot, "name", v.Name)
	}
	return nil
}
