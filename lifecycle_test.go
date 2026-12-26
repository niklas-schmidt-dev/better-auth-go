package betterauth_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/betterauthtest"
)

// A Close that gives up must not take the database from running work, and a
// second one must not release anything twice.
func TestCloseReleasesOnce(t *testing.T) {
	t.Parallel()
	database := &closingDatabase{Opener: memory.New()}
	broken := errors.New("broken")
	var calls atomic.Int32
	cfg := betterauth.Config{BaseURL: betterauthtest.BaseURL, Secret: betterauthtest.Secret, Database: database}
	cfg.Advanced.RunInBackground = true
	pipeWith(func(reg *betterauth.Registry) {
		reg.OnClose(func(ctx context.Context) error { calls.Add(1); return errors.Join(broken, ctx.Err()) })
		reg.OnClose(func(context.Context) error { calls.Add(1); panic("boom") })
	})(&cfg)
	srv, err := betterauth.New(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	srv.Background(t.Context(), "work", func(context.Context) error { <-release; return nil })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := srv.Close(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("first Close: %v", err)
	}
	if n, open := calls.Load(), database.open.Load(); n != 0 || open != 1 {
		t.Errorf("during the work: %d functions called, %d open drivers", n, open)
	}
	close(release)
	for range 2 {
		if err := srv.Close(t.Context()); !errors.Is(err, broken) || errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "boom") {
			t.Errorf("later Close: %v", err)
		}
	}
	if n, open := calls.Load(), database.open.Load(); n != 2 || open != 0 {
		t.Errorf("at the end: %d functions called, %d open drivers", n, open)
	}
}

// Work may start while the server closes, since a request can outlive
// http.Server.Shutdown. None of it is lost.
func TestCloseDuringWork(t *testing.T) {
	t.Parallel()
	srv := pipeNoUser.New(t, func(c *betterauth.Config) { c.Advanced.RunInBackground = true })
	var done atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for range 100 {
				srv.Background(t.Context(), "work", func(context.Context) error { done.Add(1); return nil })
			}
		})
	}
	for range 20 {
		if err := srv.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	if n := done.Load(); n != 2000 {
		t.Errorf("%d of 2000 ran", n)
	}
}

// net/http recovers a panic only in the goroutine of the request, so that one in
// another goroutine would end the process, and these tests with it.
func TestPanicInBackground(t *testing.T) {
	t.Parallel()
	var log pipeLog
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.Logger = log.logger()
		c.Advanced.RunInBackground = true
		c.EmailPassword.SendResetPassword = func(context.Context, betterauth.ResetPasswordMail) error { panic("broken template") }
	})
	srv.Client().Post(t, "/request-password-reset", map[string]any{"email": betterauthtest.TestUser().Email}).Want(t, 200)
	if err := srv.Close(t.Context()); err != nil {
		t.Error(err)
	}
	if s := log.String(); !strings.Contains(s, "broken template") || !strings.Contains(s, "lifecycle_test.go") {
		t.Errorf("the panic is not logged with its stack: %s", s)
	}
}

func TestPanicInHook(t *testing.T) {
	t.Parallel()
	srv := betterauthtest.New(t, func(c *betterauth.Config) {
		c.DatabaseHooks.Session.BeforeDelete = func(context.Context, *betterauth.Session) error { panic("broken hook") }
	})
	srv.SignIn(t)
	browser := srv.SignIn(t)
	defer func() {
		if err, _ := recover().(error); err == nil || !strings.Contains(err.Error(), "broken hook") {
			t.Errorf("the request ended with %v", err)
		}
	}()
	browser.Post(t, "/revoke-other-sessions", map[string]any{})
}
