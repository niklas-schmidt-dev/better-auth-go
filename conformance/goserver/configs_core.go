package main

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/cookie"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// The configurations of ../reference/configs/core.ts.
func init() {
	register("basic", with(emails))
	register("email-verification", with(emailVerification))
	register("email-at-once", with(emailAtOnce))
	register("restricted", with(func(env *Environment, c *betterauth.Config) {
		c.EmailPassword.DisableSignUp = true
		google, github := credentials(env, "google"), credentials(env, "github")
		google.DisableSignUp = true
		github.DisableImplicitSignUp = true
		c.Social = []oauth.Provider{provider("google", google), provider("github", github)}
		c.Account.Linking.Disabled = true
		c.DisabledPaths = []string{"/list-sessions", "/ok"}
		c.TrustedOrigins = nil
		c.OnError.Page = &betterauth.ErrorPageConfig{}
	}))
	register("no-password", with(func(_ *Environment, c *betterauth.Config) { c.EmailPassword.Enabled = false }))
	register("password-rules", with(func(_ *Environment, c *betterauth.Config) {
		c.EmailPassword.DisableAutoSignIn = true
		c.EmailPassword.MinPasswordLength = 10
		c.EmailPassword.MaxPasswordLength = 20
	}))

	register("cookie-cache-compact", cookieCache(betterauth.CacheCompact))
	register("cookie-cache-jwt", cookieCache(betterauth.CacheJWT))
	register("cookie-cache-jwe", cookieCache(betterauth.CacheJWE))
	register("sessions", with(func(_ *Environment, c *betterauth.Config) {
		c.Session.ExpiresIn, c.Session.UpdateAge, c.Session.FreshAge = time.Hour, 10*time.Minute, 5*time.Minute
		c.Session.Table.Extra = []*db.Column{
			{Name: "device", Kind: db.KindString, Nullable: true},
			constant(&db.Column{Name: "risk", Kind: db.KindInt, Nullable: true, ReadOnly: true}, int64(0)),
		}
		c.User.DeleteUser.Enabled = true
	}))
	register("deferred-refresh", with(func(_ *Environment, c *betterauth.Config) {
		c.Session.ExpiresIn, c.Session.UpdateAge, c.Session.DeferRefresh = time.Hour, 10*time.Minute, true
	}))
	register("additional-fields", with(additionalFields))

	register("rate-limit", with(func(_ *Environment, c *betterauth.Config) {
		c.RateLimit = betterauth.RateLimitConfig{
			Enabled: betterauth.On, Window: 10 * time.Second, Max: 5,
			Rules: map[string]betterauth.RateLimitRule{
				"/ok":          {Max: -1},
				"/get-session": {Window: time.Minute, Max: 2},
				"/list-*":      {Window: 30 * time.Second, Max: 1},
			},
		}
		c.Advanced.ClientIP.Headers = []string{"x-client-ip", "x-forwarded-for"}
		c.Advanced.ClientIP.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	}))
	register("rate-limit-database", with(func(_ *Environment, c *betterauth.Config) {
		c.RateLimit = betterauth.RateLimitConfig{Enabled: betterauth.On, Window: 10 * time.Second, Max: 5, Storage: betterauth.RateLimitDatabase}
	}))

	register("secure", with(func(env *Environment, c *betterauth.Config) {
		emails(env, c)
		c.Secret = ""
		c.Secrets = []secret.Version{
			{Number: 2, Value: "second-secret-0123456789-abcdefghijklmnopqrstuvwxyz"},
			{Number: 1, Value: env.Secret},
		}
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: betterauth.CacheJWE}
		c.Account.EncryptTokens = true
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
		c.Advanced.Cookies = betterauth.CookieConfig{
			Prefix: "custom", CrossSubDomain: true, Domain: "example.com",
			Customize: func(key string, k *cookie.Cookie) {
				k.SameSite, k.Partitioned = http.SameSiteNoneMode, true
				if key == "session_token" {
					k.Name, k.SameSite = "sid", http.SameSiteStrictMode
				}
			},
		}
	}))
	register("paths", with(func(_ *Environment, c *betterauth.Config) {
		c.BasePath = "/custom/auth"
		c.Advanced.IgnoreTrailingSlash = true
		c.OnError.URL = "https://app.example.com/auth-error"
		c.DisabledPaths = []string{"/sign-out"}
	}))
	register("dynamic-base-url", with(func(env *Environment, c *betterauth.Config) {
		emails(env, c)
		c.BaseURL = ""
		c.DynamicBaseURL = &betterauth.DynamicBaseURLConfig{AllowedHosts: []string{"localhost:3000", "*.tenants.example.com"}, Fallback: "http://localhost:3000"}
		c.Advanced.TrustProxyHeaders = true
	}))
	register("open-csrf", with(func(env *Environment, c *betterauth.Config) {
		c.Advanced.DisableCSRFCheck = true
		c.Advanced.OriginCheckExempt = []string{"/sign-in/social"}
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
	}))

	register("secondary-storage", with(func(env *Environment, c *betterauth.Config) {
		emails(env, c)
		c.SecondaryStorage = env.KV
		c.RateLimit = betterauth.RateLimitConfig{Enabled: betterauth.On, Window: 10 * time.Second, Max: 20, Storage: betterauth.RateLimitSecondary}
	}))
	register("stateless", with(func(env *Environment, c *betterauth.Config) {
		c.EmailPassword.Enabled = false
		c.Social = []oauth.Provider{provider("google", credentials(env, "google"))}
	}))

	register("uuid-ids", with(func(env *Environment, c *betterauth.Config) { emails(env, c); c.Advanced.IDs = db.UUIDs }))
	register("serial-ids", with(func(env *Environment, c *betterauth.Config) { emails(env, c); c.Advanced.IDs = db.SerialIDs }))
	register("hashed-identifiers", with(func(env *Environment, c *betterauth.Config) {
		emails(env, c)
		c.Verification.Identifiers = map[string]secret.Storage{"": secret.Hashed}
	}))
	register("hooks", with(hooks))
}

func emailVerification(env *Environment, c *betterauth.Config) {
	c.EmailPassword = betterauth.EmailPasswordConfig{
		Enabled: true, RequireEmailVerification: true, RevokeSessionsOnReset: true,
		SendResetPassword: sendResetPassword(env), ResetTokenExpiresIn: 10 * time.Minute,
		OnPasswordReset:      notify(env, "password-was-reset"),
		OnExistingUserSignUp: notify(env, "existing-user-sign-up"),
	}
	c.EmailVerification = betterauth.EmailVerificationConfig{
		Send: sendVerificationEmail(env), SendOnSignUp: betterauth.On, SendOnSignIn: true, AutoSignIn: true, ExpiresIn: 10 * time.Minute,
		BeforeVerify: notify(env, "before-email-verification"),
		AfterVerify:  notify(env, "after-email-verification"),
	}
	c.User.ChangeEmail = betterauth.EmailChangeConfig{
		Enabled: true,
		SendConfirmation: func(_ context.Context, m betterauth.ChangeEmailMail) error {
			env.Send("change-email-confirmation", Message{"to": m.User.Email, "newEmail": m.NewEmail, "url": m.URL, "token": m.Token})
			return nil
		},
	}
	c.User.DeleteUser = betterauth.UserDeletionConfig{
		Enabled: true, TokenExpiresIn: 10 * time.Minute,
		SendVerification: func(_ context.Context, m betterauth.DeleteUserMail) error {
			env.Send("delete-account", Message{"to": m.User.Email, "url": m.URL, "token": m.Token})
			return nil
		},
		BeforeDelete: notify(env, "before-delete"),
		AfterDelete:  notify(env, "after-delete"),
	}
}

func emailAtOnce(env *Environment, c *betterauth.Config) {
	c.EmailPassword.DisableAutoSignIn = true
	c.EmailPassword.SyntheticUser = func(_ context.Context, u betterauth.User) (betterauth.User, error) {
		u.Extra["nickname"] = "set by hook"
		return u, nil
	}
	c.EmailVerification.Send = sendVerificationEmail(env)
	c.Session.CookieCache.Enabled = true
	c.User.Table.Extra = []*db.Column{
		{Name: "nickname", Kind: db.KindString, Nullable: true, ReadOnly: true},
		{Name: "invitedBy", Kind: db.KindString, Nullable: true},
		constant(&db.Column{Name: "score", Kind: db.KindInt, Nullable: true, ReadOnly: true}, int64(0)),
		{Name: "note", Kind: db.KindString, Nullable: true, Hidden: true},
	}
	c.User.ChangeEmail = betterauth.EmailChangeConfig{Enabled: true, UpdateWithoutVerification: true}
	c.DatabaseHooks.User.BeforeCreate = func(_ context.Context, u *betterauth.User) error {
		u.Extra["nickname"] = "set by hook"
		return nil
	}
}

func cookieCache(strategy betterauth.CacheStrategy) Configure {
	return with(func(_ *Environment, c *betterauth.Config) {
		c.Session.CookieCache = betterauth.CookieCacheConfig{Enabled: true, Strategy: strategy, ExpiresIn: time.Minute}
		c.Session.Table.Extra = []*db.Column{
			{Name: "theme", Kind: db.KindString, Nullable: true},
			constant(&db.Column{Name: "internalNote", Kind: db.KindString, Nullable: true, Hidden: true}, "hidden"),
		}
	})
}

func additionalFields(_ *Environment, c *betterauth.Config) {
	c.User.Table = db.TableOptions{
		Name:    "users",
		Columns: map[string]string{"email": "email_address", "name": "full_name"},
		Extra: []*db.Column{
			{Name: "nickname", Kind: db.KindString, Nullable: true},
			{Name: "age", Kind: db.KindInt, Nullable: true},
			constant(&db.Column{Name: "newsletter", Kind: db.KindBool}, true),
			{Name: "birthday", Kind: db.KindTime, Nullable: true},
			{Name: "tags", Kind: db.KindStrings, Nullable: true},
			constant(&db.Column{Name: "role", Kind: db.KindString, ReadOnly: true}, "member"),
			{Name: "plan", Kind: db.KindString, Enum: []string{"free", "pro"}},
			{Name: "apiSecret", Kind: db.KindString, Nullable: true, Hidden: true},
			{Name: "settings", Kind: db.KindJSON, Nullable: true},
		},
	}
	c.Session.Table = db.TableOptions{
		Name:    "user_sessions",
		Columns: map[string]string{"userId": "user_id", "expiresAt": "expires_at"},
		Extra:   []*db.Column{{Name: "deviceName", DBName: "device_name", Kind: db.KindString, Nullable: true}},
	}
	c.Account.Table.Name = "user_accounts"
	c.Verification.Table.Name = "verifications"
}

func hooks(env *Environment, c *betterauth.Config) {
	emails(env, c)
	c.Hooks.Before = func(_ context.Context, r *betterauth.Request) error {
		env.Send("before", Message{"path": routePattern(r)})
		if r.Path != "/sign-up/email" {
			return nil
		}
		body := r.Body()
		if email, _ := body["email"].(string); strings.HasSuffix(email, "@blocked.example.com") {
			return betterauth.NewError("DOMAIN_BLOCKED", "This domain is blocked").WithStatus(http.StatusBadRequest)
		}
		if body["name"] == "rewrite" {
			body["name"] = "Rewritten"
		}
		return nil
	}
	c.Hooks.After = func(_ context.Context, r *betterauth.Request) error {
		env.Send("after", Message{"path": routePattern(r), "newSession": r.NewSession() != nil})
		if r.Path == "/ok" {
			r.ResponseHeader().Set("X-After-Hook", "yes")
		}
		return nil
	}
	type user = betterauth.User
	c.DatabaseHooks = betterauth.DatabaseHooks{
		User: betterauth.Hooks[user]{
			BeforeCreate: func(_ context.Context, u *user) error {
				env.Send("user.create.before", Message{"email": u.Email})
				switch u.Name {
				case "veto":
					return betterauth.ErrCancelWrite
				case "reject":
					return betterauth.NewError("REJECTED", "Rejected by hook").WithStatus(http.StatusForbidden)
				}
				image := "https://app.example.com/default.png"
				u.Image = &image
				return nil
			},
			AfterCreate: func(_ context.Context, u *user) error {
				env.Send("user.create.after", Message{"email": u.Email})
				return nil
			},
			BeforeUpdate: func(_ context.Context, u *betterauth.Update[user]) error {
				set := u.Set
				switch name, _ := set["name"].(string); name {
				case "":
				case "veto":
					return betterauth.ErrCancelWrite
				default:
					set["name"] = name + "!"
				}
				return nil
			},
			AfterUpdate: func(_ context.Context, u *user) error {
				env.Send("user.update.after", Message{"name": u.Name})
				return nil
			},
			BeforeDelete: func(_ context.Context, u *user) error {
				if u.Name == "undeletable" {
					return betterauth.ErrCancelWrite
				}
				return nil
			},
			AfterDelete: func(_ context.Context, u *user) error {
				env.Send("user.delete.after", Message{"email": u.Email})
				return nil
			},
		},
		Session: betterauth.Hooks[betterauth.Session]{
			BeforeCreate: func(_ context.Context, s *betterauth.Session) error {
				agent := "set by hook"
				s.UserAgent = &agent
				return nil
			},
			AfterCreate: func(context.Context, *betterauth.Session) error { env.Send("session.create.after", nil); return nil },
			AfterDelete: func(context.Context, *betterauth.Session) error { env.Send("session.delete.after", nil); return nil },
		},
		Account: betterauth.Hooks[betterauth.Account]{
			AfterCreate: func(_ context.Context, a *betterauth.Account) error {
				env.Send("account.create.after", Message{"providerId": a.ProviderID})
				return nil
			},
		},
	}
}

// constant gives a column a default that also fills existing rows.
func constant(c *db.Column, value any) *db.Column {
	c.Default, c.DefaultConst = func() any { return value }, true
	return c
}

// routePattern returns the route in the notation of the reference server.
func routePattern(r *betterauth.Request) string {
	return strings.NewReplacer("{", ":", "}", "").Replace(r.Endpoint().Path)
}
