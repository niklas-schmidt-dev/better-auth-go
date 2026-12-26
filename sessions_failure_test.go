package betterauth_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Clients add the failed command to their errors, so keys and values must not
// get from there into the log or a reply.
func TestSessionSecretsStayOutOfLogs(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		op, path string
		body     any
		status   int
	}{
		"request":          {"delete", "/revoke-sessions", nil, http.StatusInternalServerError},
		"after the commit": {"set", "/update-user", map[string]any{"name": "Renamed"}, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			logs := &lockedBuffer{}
			srv, kv := sessionStore{kv: true, stored: true}.server(t, func(c *betterauth.Config) {
				c.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			})
			browser := srv.SignIn(t)
			token := currentSession(t, browser, "").token()
			logs.reset()
			kv.mu.Lock()
			kv.failCommand = func(op string, args ...string) error {
				if op != tc.op {
					return nil
				}
				return fmt.Errorf("READONLY You can't write against a read only replica: %s %q", op, args)
			}
			kv.mu.Unlock()
			r := browser.Post(t, tc.path, tc.body).Want(t, tc.status)
			if out := logs.String(); !strings.Contains(out, "READONLY") || strings.Contains(out, token) || strings.Contains(out, betterauthtest.TestUser().Email) {
				t.Errorf("logged %s", out)
			}
			if strings.Contains(string(r.Body), "READONLY") {
				t.Errorf("reply %s", r.Body)
			}
		})
	}
}

func (b *lockedBuffer) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.b.Reset()
}

// Work that ends sessions has to end them, whatever other hooks do.
func TestSessionsEndThoughHooksFail(t *testing.T) {
	t.Parallel()
	fail := errors.New("hook failed")
	forSessionStores(t, withKV, func(t *testing.T, store sessionStore) {
		type server struct {
			*betterauthtest.Instance
			mails *betterauthtest.Recorder[betterauth.ResetPasswordMail]
			armed *bool
		}
		start := func(t *testing.T, configure func(h *betterauth.DatabaseHooks, armed *bool)) server {
			mails, armed := &betterauthtest.Recorder[betterauth.ResetPasswordMail]{}, new(bool)
			srv, _ := store.server(t, func(c *betterauth.Config) {
				c.Verification.StoreInDatabase = true
				c.EmailPassword.RevokeSessionsOnReset = true
				c.EmailPassword.SendResetPassword = mails.Record
				c.User.DeleteUser.Enabled = true
				configure(&c.DatabaseHooks, armed)
			})
			return server{srv, mails, armed}
		}
		signedOut := func(t *testing.T, browsers ...*betterauthtest.Client) {
			t.Helper()
			for i, b := range browsers {
				if currentSession(t, b, "?disableCookieCache=true") != nil {
					t.Errorf("browser %d is still signed in", i)
				}
			}
		}
		t.Run("password reset", func(t *testing.T) {
			srv := start(t, func(h *betterauth.DatabaseHooks, armed *bool) {
				h.Verification.AfterDelete = func(context.Context, *betterauth.Verification) error {
					if *armed {
						return fail
					}
					return nil
				}
			})
			browser := srv.SignIn(t)
			browser.Post(t, "/request-password-reset", map[string]any{"email": betterauthtest.TestUser().Email, "redirectTo": "/reset"}).Want(t, http.StatusOK)
			*srv.armed = true
			srv.Client().Post(t, "/reset-password", map[string]any{"token": srv.mails.Last(t).Token, "newPassword": "new-password-1234"}).Want(t, http.StatusInternalServerError)
			signedOut(t, browser)
		})
		if store.stored {
			t.Run("password change", func(t *testing.T) {
				srv := start(t, func(h *betterauth.DatabaseHooks, _ *bool) {
					h.Session.AfterDelete = func(context.Context, *betterauth.Session) error { return fail }
				})
				other, browser := srv.SignIn(t), srv.SignIn(t)
				browser.Post(t, "/change-password", map[string]any{
					"currentPassword": betterauthtest.TestUser().Password, "newPassword": "new-password-1234", "revokeOtherSessions": true,
				}).Want(t, http.StatusInternalServerError)
				signedOut(t, other)
			})
		}
		for name, configure := range map[string]func(h *betterauth.DatabaseHooks, armed *bool){
			"user deletion, user hook": func(h *betterauth.DatabaseHooks, _ *bool) {
				h.User.AfterDelete = func(context.Context, *betterauth.User) error { return fail }
			},
			"user deletion, session hook": func(h *betterauth.DatabaseHooks, _ *bool) {
				h.Session.AfterDelete = func(context.Context, *betterauth.Session) error { return fail }
			},
		} {
			t.Run(name, func(t *testing.T) {
				srv := start(t, configure)
				other, browser := srv.SignIn(t), srv.SignIn(t)
				want := http.StatusInternalServerError
				if !store.stored && strings.Contains(name, "session") {
					want = http.StatusOK // the hook does not run
				}
				browser.Post(t, "/delete-user", map[string]any{"password": betterauthtest.TestUser().Password}).Want(t, want)
				signedOut(t, browser, other)
			})
		}
		t.Run("session created during a deletion that fails late", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var srv server
				var late *betterauth.Session
				create := func(ctx context.Context, userID string) (err error) {
					if late == nil {
						time.Sleep(time.Second)
						late, err = srv.Sessions.Create(ctx, betterauth.SessionParams{UserID: userID})
					}
					return err
				}
				srv = start(t, func(h *betterauth.DatabaseHooks, _ *bool) {
					h.User.BeforeDelete = func(ctx context.Context, u *betterauth.User) error { return create(ctx, u.ID) }
					h.User.AfterDelete = func(context.Context, *betterauth.User) error { return fail }
				})
				u := sessionUser(t, srv.Instance, "during@test.com")
				newSession(t, srv.Instance, u.ID)
				if err := srv.Users.Delete(t.Context(), u.ID); !errors.Is(err, fail) {
					t.Errorf("error %v", err)
				}
				if !sessionGone(t, srv.Instance, late.Token) {
					t.Error("the late session is valid")
				}
			})
		})
	})
}

// After the cookie domain has changed, browsers send the old cookie first.
func TestStaleCookieOfAnotherDomain(t *testing.T) {
	t.Parallel()
	srv := cacheModes[0].server(t, func(c *betterauth.Config) {
		c.BaseURL = "https://www.app.example.com"
		c.Advanced.Cookies.CrossSubDomain, c.Advanced.Cookies.Domain = true, ".example.com"
	})
	browser := srv.SignIn(t)
	fresh := browser.Header().Get("Cookie")
	expired := base64.RawURLEncoding.EncodeToString([]byte(`{"session":{"session":{"token":"old"},"user":{"id":"old"},"updatedAt":1},"expiresAt":1000,"signature":"stale"}`))
	for name, cookies := range map[string]string{
		"old before new": "__Secure-" + dataCookie + "=" + expired + "; " + fresh,
		"only the old":   "__Secure-" + dataCookie + "=" + expired + "; __Secure-" + tokenCookie + "=" + browser.Cookie("__Secure-"+tokenCookie),
	} {
		r := srv.Client().Get(t, "/get-session", betterauthtest.WithHeader("Cookie", cookies)).Want(t, http.StatusOK)
		if got := r.Decode[*sessionReply](t); got == nil || got.User["email"] != betterauthtest.TestUser().Email {
			t.Errorf("%s: signed out silently: %s", name, r.Body)
		}
	}
}

func TestSessionLifetimeLimit(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const limit = 400 * 24 * time.Hour // of browsers
		srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Session.ExpiresIn, c.Session.UpdateAge = limit, 30*time.Second })
		browser := srv.SignIn(t)
		time.Sleep(31 * time.Second)
		if c, ok := browser.Get(t, "/get-session").Cookie(tokenCookie); !ok || c.MaxAge != limit {
			t.Errorf("cookie %+v", c)
		}
	})
}

// Some servers hand a request without a body to the handler as an empty stream.
func TestSessionRefreshWithEmptyStream(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) { c.Session.DeferRefresh = true })
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, betterauthtest.BaseURL+"/api/auth/get-session", io.NopCloser(strings.NewReader("")))
	req.Header = srv.SignIn(t).Header()
	req.Header.Set("Origin", betterauthtest.BaseURL)
	req.ContentLength = -1
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), betterauthtest.TestUser().Email) {
		t.Errorf("status %d: %s", w.Code, w.Body)
	}
}

func TestVetoedDeletionMail(t *testing.T) {
	t.Parallel()
	var mails betterauthtest.Recorder[betterauth.DeleteUserMail]
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.User.DeleteUser = betterauth.UserDeletionConfig{Enabled: true, SendVerification: mails.Record}
		c.DatabaseHooks.Verification.BeforeCreate = func(context.Context, *betterauth.Verification) error { return betterauth.ErrCancelWrite }
	})
	r := srv.SignIn(t).Post(t, "/delete-user", map[string]any{})
	if mails.Len() != 0 || r.Status == http.StatusOK {
		t.Errorf("%d mails, status %d: %s", mails.Len(), r.Status, r.Body)
	}
	if n, err := srv.DB().Count[betterauth.User](t.Context(), db.Eq("email", betterauthtest.TestUser().Email)); err != nil || n != 1 {
		t.Errorf("%d users, %v", n, err)
	}
}
