package i18n_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/i18n"
)

const (
	english = "Invalid email or password"
	french  = "Email ou mot de passe invalide"
	german  = "Ungültige E-Mail oder Passwort"
)

func translations(locales ...string) map[string]i18n.Messages {
	all := map[string]i18n.Messages{
		"en": {"INVALID_EMAIL_OR_PASSWORD": english, "USER_NOT_FOUND": "User not found"},
		"fr": {"INVALID_EMAIL_OR_PASSWORD": french, "USER_NOT_FOUND": "Utilisateur non trouvé"},
		"de": {"INVALID_EMAIL_OR_PASSWORD": german},
	}
	some := map[string]i18n.Messages{}
	for _, locale := range locales {
		some[locale] = all[locale]
	}
	return some
}

func serve(t *testing.T, c i18n.Config, configure ...func(*betterauth.Config)) *betterauthtest.Instance {
	t.Helper()
	configure = append([]func(*betterauth.Config){func(cfg *betterauth.Config) { cfg.Plugins = append(cfg.Plugins, i18n.New(c)) }}, configure...)
	return betterauthtest.New(t, configure...)
}

type failure struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Original string `json:"originalMessage"`
}

// fail signs in with a wrong password.
func fail(t *testing.T, srv *betterauthtest.Instance, opts ...betterauthtest.RequestOption) failure {
	t.Helper()
	return srv.Client().Post(t, "/sign-in/email", map[string]any{"email": "nobody@example.com", "password": "wrong password"}, opts...).
		WantError(t, 401, betterauth.ErrInvalidEmailOrPassword).Decode[failure](t)
}

func TestLocale(t *testing.T) {
	t.Parallel()
	custom := func(_ context.Context, r *betterauth.Request) ([]string, error) {
		return r.Header.Values("X-Custom-Locale"), nil
	}
	header := betterauthtest.WithHeader
	for name, tc := range map[string]struct {
		config i18n.Config
		header []betterauthtest.RequestOption
		want   string
	}{
		"header":                      {i18n.Config{}, []betterauthtest.RequestOption{header("Accept-Language", "fr")}, french},
		"another language":            {i18n.Config{}, []betterauthtest.RequestOption{header("Accept-Language", "de")}, german},
		"unknown language":            {i18n.Config{}, []betterauthtest.RequestOption{header("Accept-Language", "es")}, english},
		"next best language":          {i18n.Config{}, []betterauthtest.RequestOption{header("Accept-Language", "es;q=0.9, fr;q=0.8, en;q=0.7")}, french},
		"by quality":                  {i18n.Config{}, []betterauthtest.RequestOption{header("Accept-Language", "en;q=0.5,de; q=0.9 , fr;q=0.6")}, german},
		"region":                      {i18n.Config{}, []betterauthtest.RequestOption{header("Accept-Language", "fr-CA")}, french},
		"nothing":                     {i18n.Config{}, nil, english},
		"other default":               {i18n.Config{DefaultLocale: "de"}, nil, german},
		"default without translation": {i18n.Config{DefaultLocale: "xx"}, nil, english},
		"cookie first": {
			i18n.Config{Detect: []i18n.Detector{i18n.FromCookie("lang"), i18n.FromHeader}},
			[]betterauthtest.RequestOption{header("Cookie", "lang=fr"), header("Accept-Language", "de")}, french,
		},
		"header after an unknown cookie": {
			i18n.Config{Detect: []i18n.Detector{i18n.FromCookie("lang"), i18n.FromHeader}},
			[]betterauthtest.RequestOption{header("Cookie", "lang=xx"), header("Accept-Language", "de")}, german,
		},
		"own detector": {i18n.Config{Detect: []i18n.Detector{custom}}, []betterauthtest.RequestOption{header("X-Custom-Locale", "fr")}, french},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tc.config.Translations = translations("en", "fr", "de")
			got := fail(t, serve(t, tc.config), tc.header...)
			original := english
			if name == "default without translation" {
				original = ""
			}
			if got.Message != tc.want || got.Original != original {
				t.Errorf("%+v", got)
			}
		})
	}
}

func TestWithoutEnglish(t *testing.T) {
	t.Parallel()
	if got := fail(t, serve(t, i18n.Config{Translations: translations("fr", "de")})); got.Message != english || got.Original != "" {
		t.Errorf("%+v", got)
	}
}

func TestMissingTranslation(t *testing.T) {
	t.Parallel()
	srv := serve(t, i18n.Config{Translations: map[string]i18n.Messages{"de": {"OTHER": "Anderes", "INVALID_EMAIL_OR_PASSWORD": ""}}})
	if got := fail(t, srv, betterauthtest.WithHeader("Accept-Language", "de")); got.Message != english || got.Original != "" {
		t.Errorf("%+v", got)
	}
}

func TestFromGo(t *testing.T) {
	t.Parallel()
	srv := serve(t, i18n.Config{Translations: translations("en", "fr"), Detect: []i18n.Detector{
		func(context.Context, *betterauth.Request) ([]string, error) { return []string{"fr"}, nil },
	}})
	_, err := srv.API.SignInEmail.Call(t.Context(), betterauth.SignInEmailInput{Email: "nobody@example.com", Password: "wrong password"})
	if e, ok := errors.AsType[*betterauth.Error](err); !ok || !errors.Is(err, betterauth.ErrInvalidEmailOrPassword) || e.Message != french {
		t.Error(err)
	}
}

func TestFromUser(t *testing.T) {
	t.Parallel()
	srv := serve(t, i18n.Config{Translations: map[string]i18n.Messages{"fr": {"SESSION_NOT_FRESH": "Trop vieux"}}, Detect: []i18n.Detector{i18n.FromUser("language")}}, func(c *betterauth.Config) {
		c.User.Table.Extra = []*db.Column{{Name: "language", Kind: db.KindString, Nullable: true}}
		c.Session.FreshAge = 1
	})
	browser := srv.SignIn(t)
	browser.Post(t, "/update-user", map[string]any{"language": "fr"}).Want(t, 200)
	if got := browser.Get(t, "/list-sessions").WantError(t, 403, betterauth.ErrSessionNotFresh); got.Message() != "Trop vieux" {
		t.Errorf("%s", got.Body)
	}
	fail(t, srv) // no session
}

func TestSuccess(t *testing.T) {
	t.Parallel()
	srv := serve(t, i18n.Config{Translations: translations("fr")})
	got := srv.SignIn(t).Get(t, "/get-session", betterauthtest.WithHeader("Accept-Language", "fr")).Want(t, 200).Decode[map[string]any](t)
	if got["session"] == nil || got["user"] == nil {
		t.Errorf("%v", got)
	}
}

func TestBuiltin(t *testing.T) {
	t.Parallel()
	const want = "ar bn ca de en es fa fr hi id it ja ko nl pl pt ru sv th tr uk vi zh"
	if got := strings.Join(i18n.Builtin(), " "); got != want {
		t.Errorf("locales %s", got)
	}
	p := i18n.New(i18n.Config{Locales: i18n.Builtin(), Translations: map[string]i18n.Messages{"fr": {"USER_NOT_FOUND": "Membre introuvable"}, "xx": {"A": "B"}}})
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Plugins = []betterauth.Plugin{p} })
	for _, locale := range i18n.Builtin() {
		for _, e := range []*betterauth.Error{
			betterauth.ErrUserNotFound, betterauth.ErrInvalidPassword, betterauth.ErrInvalidEmail, betterauth.ErrInvalidEmailOrPassword, betterauth.ErrEmailNotVerified,
			betterauth.ErrPasswordTooShort, betterauth.ErrPasswordTooLong, betterauth.ErrUserAlreadyExistsUseAnotherEmail, betterauth.ErrSessionExpired, betterauth.ErrAccountNotFound,
		} {
			if m, ok := p.Translate(locale, e.Code); !ok || m == e.Message && locale != "en" {
				t.Errorf("%s: %s is %q", locale, e.Code, m)
			}
		}
	}
	if m, _ := p.Translate("fr", "USER_NOT_FOUND"); m != "Membre introuvable" {
		t.Errorf("an own translation does not replace the built-in one: %q", m)
	}
	want2, _ := p.Translate("fr", "INVALID_EMAIL_OR_PASSWORD")
	if got := fail(t, srv, betterauthtest.WithHeader("Accept-Language", "fr")); got.Message != want2 || got.Message == english {
		t.Errorf("%+v", got)
	}
}

func TestConfigErrors(t *testing.T) {
	t.Parallel()
	for want, c := range map[string]i18n.Config{"set Locales or Translations": {}, `no built-in translations for "xx"`: {Locales: []string{"en", "xx"}}} {
		_, err := betterauth.New(t.Context(), betterauth.Config{Secret: betterauthtest.Secret, BaseURL: betterauthtest.BaseURL, Plugins: []betterauth.Plugin{i18n.New(c)}})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %s", err, want)
		}
	}
}

func TestDetectorError(t *testing.T) {
	t.Parallel()
	srv := serve(t, i18n.Config{Translations: translations("en"), Detect: []i18n.Detector{
		func(context.Context, *betterauth.Request) ([]string, error) { return nil, errors.New("lookup failed") },
	}})
	srv.Client().Post(t, "/sign-in/email", map[string]any{"email": "nobody@example.com", "password": "wrong password"}).Want(t, 500)
}
