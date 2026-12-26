// Package i18n translates error messages to the language of the client.
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		Plugins: []betterauth.Plugin{i18n.New(i18n.Config{
//			Locales: i18n.Builtin(),
//			Translations: map[string]i18n.Messages{
//				"de": {"ORDER_LIMIT_REACHED": "Das Bestelllimit ist erreicht"},
//			},
//		})},
//		...
//	})
//
// An error keeps its code and status. The message from the code is replaced and
// moves to the member originalMessage. Messages without a translation stay as
// they are.
package i18n

import (
	"cmp"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
)

// Messages maps error codes to messages.
type Messages map[string]string

// Config configures the plugin. It needs Locales, Translations or both.
type Config struct {
	// Locales are the languages whose built-in translations are used, such as
	// "de". They cover the errors of the core. See [Builtin] for all.
	Locales []string
	// Translations are messages by locale and error code. They replace built-in
	// ones and add others, for example for plugins.
	Translations map[string]Messages
	// DefaultLocale applies if nothing in Detect finds a locale that has
	// translations. The default is "en".
	DefaultLocale string
	// Detect finds the locale of a request. The first one that returns a locale
	// with translations decides. The default is [FromHeader].
	Detect []Detector
}

// Detector returns the locales a request asks for, the preferred one first. Write
// one to take the locale from elsewhere, such as a header of the application.
// betterauth.RequestFrom returns the request.
type Detector func(ctx context.Context) ([]string, error)

// FromHeader uses the languages of the Accept-Language header, without their
// regions: "fr-CA" is "fr".
func FromHeader(ctx context.Context) ([]string, error) {
	r, ok := betterauth.RequestFrom(ctx)
	if !ok {
		return nil, nil
	}
	return parseAcceptLanguage(r.Header.Get("Accept-Language")), nil
}

// FromCookie uses the value of a cookie.
func FromCookie(name string) Detector {
	return func(ctx context.Context) ([]string, error) {
		r, ok := betterauth.RequestFrom(ctx)
		if !ok {
			return nil, nil
		}
		return []string{r.Cookie(name)}, nil
	}
}

// FromUser uses a column of the signed-in user, which the configuration has to
// add, see betterauth.UserConfig. It only works for endpoints that need a
// session.
func FromUser(column string) Detector {
	return func(ctx context.Context) ([]string, error) {
		r, ok := betterauth.RequestFrom(ctx)
		if !ok || r.Session() == nil {
			return nil, nil
		}
		locale, _ := r.Session().User.Extra[column].(string)
		return []string{locale}, nil
	}
}

// Plugin is the i18n plugin, which has no endpoints. Create it with [New].
type Plugin struct {
	betterauth.Base

	config   Config
	messages map[string]Messages
}

// New returns the plugin.
func New(c Config) *Plugin {
	c.DefaultLocale = cmp.Or(c.DefaultLocale, "en")
	if len(c.Detect) == 0 {
		c.Detect = []Detector{FromHeader}
	}
	return &Plugin{config: c}
}

// ID implements betterauth.Plugin.
func (*Plugin) ID() string { return "i18n" }

// Register implements betterauth.Plugin.
func (p *Plugin) Register(reg *betterauth.Registry) error {
	c := &p.config
	if len(c.Locales) == 0 && len(c.Translations) == 0 {
		return errors.New("set Locales or Translations")
	}
	p.messages = map[string]Messages{}
	if len(c.Locales) > 0 {
		all, err := builtin()
		if err != nil {
			return err
		}
		for _, locale := range c.Locales {
			m, ok := all[locale]
			if !ok {
				return fmt.Errorf("there are no built-in translations for %q", locale)
			}
			p.messages[locale] = maps.Clone(m)
		}
	}
	for locale, m := range c.Translations {
		if p.messages[locale] == nil {
			p.messages[locale] = Messages{}
		}
		maps.Copy(p.messages[locale], m)
	}
	reg.After(betterauth.Always, p.translate)
	return nil
}

// Translate returns the message for an error code, if there is one.
func (p *Plugin) Translate(locale, code string) (string, bool) {
	m, ok := p.messages[locale][code]
	return m, ok && m != ""
}

func (p *Plugin) translate(ctx context.Context, r *betterauth.Request) error {
	e, ok := errors.AsType[*betterauth.Error](r.Err())
	if !ok || e.Code == "" {
		return nil
	}
	locale, err := p.Locale(ctx)
	if err != nil {
		return err
	}
	message, ok := p.Translate(locale, e.Code)
	if !ok {
		return nil
	}
	return &betterauth.Error{
		Status: e.Status, Code: e.Code, Message: message, Extra: map[string]any{"originalMessage": e.Message}, Err: e.Err,
	}
}

// Locale returns the locale for the request in ctx.
func (p *Plugin) Locale(ctx context.Context) (string, error) {
	for _, detect := range p.config.Detect {
		locales, err := detect(ctx)
		if err != nil {
			return "", err
		}
		for _, locale := range locales {
			if _, ok := p.messages[locale]; ok {
				return locale, nil
			}
		}
	}
	return p.config.DefaultLocale, nil
}

// parseAcceptLanguage returns the languages of a header by preference.
func parseAcceptLanguage(header string) []string {
	type choice struct {
		language string
		quality  float64
	}
	var choices []choice
	for part := range strings.SplitSeq(header, ",") {
		tag, params, _ := strings.Cut(part, ";")
		language, _, _ := strings.Cut(strings.TrimSpace(tag), "-")
		if language == "" {
			continue
		}
		quality := 1.0
		if _, q, ok := strings.Cut(params, "q="); ok {
			quality, _ = strconv.ParseFloat(strings.TrimSpace(q), 64)
		}
		choices = append(choices, choice{language, quality})
	}
	slices.SortStableFunc(choices, func(a, b choice) int { return cmp.Compare(b.quality, a.quality) })
	languages := make([]string, len(choices))
	for i, c := range choices {
		languages[i] = c.language
	}
	return languages
}

//go:embed locales.json
var localesJSON []byte

var builtin = sync.OnceValues(func() (map[string]Messages, error) {
	var all map[string]Messages
	return all, jsonx.Unmarshal(localesJSON, &all)
})

// Builtin returns the locales that have built-in translations.
func Builtin() []string {
	all, _ := builtin() // Register reports the error
	return slices.Sorted(maps.Keys(all))
}
