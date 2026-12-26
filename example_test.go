package betterauth_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	betterauth "github.com/niklas-schmidt-dev/better-auth-go"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/memory"
	"github.com/niklas-schmidt-dev/better-auth-go/adapters/postgres"
	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/oauth"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/organization"
	"github.com/niklas-schmidt-dev/better-auth-go/plugins/twofactor"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
	"github.com/niklas-schmidt-dev/better-auth-go/social"
)

// The quick start of README.md.
func Example() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	database, err := postgres.Open(os.Getenv("DATABASE_URL"), postgres.Options{})
	if err != nil {
		return err
	}
	defer database.Close()

	auth, err := betterauth.New(ctx, betterauth.Config{
		BaseURL:       "http://localhost:3000",
		Secret:        os.Getenv("BETTER_AUTH_SECRET"),
		Database:      database,
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
		Social: []oauth.Provider{
			social.GitHub(social.Config{
				ClientID:     os.Getenv("GITHUB_CLIENT_ID"),
				ClientSecret: os.Getenv("GITHUB_CLIENT_SECRET"),
			}),
		},
		Plugins: []betterauth.Plugin{
			organization.New(organization.Config{}),
			twofactor.New(twofactor.Config{}),
		},
	})
	if err != nil {
		return err
	}
	defer auth.Close(context.Background()) // waits for mails that are being sent

	mux := http.NewServeMux()
	mux.Handle("/api/auth/", auth)
	mux.Handle("/api/hello", auth.RequireSession(http.HandlerFunc(hello)))

	server := &http.Server{Addr: ":3000", Handler: mux}
	go func() {
		<-ctx.Done()
		_ = server.Shutdown(context.Background())
	}()
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func hello(w http.ResponseWriter, r *http.Request) {
	s, _ := betterauth.SessionFrom(r.Context())
	fmt.Fprintf(w, "Hello %s", s.User.Name)
}

// newExample returns a server for the examples below.
func newExample(configure ...func(*betterauth.Config)) *betterauth.Auth {
	c := betterauth.Config{
		BaseURL: "https://example.com", Secret: secret.RandomString(32), Database: memory.New(),
		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
	}
	for _, f := range configure {
		f(&c)
	}
	auth, err := betterauth.New(context.Background(), c)
	if err != nil {
		log.Fatal(err)
	}
	return auth
}

// Handlers behind RequireSession know their user. Other requests are answered with
// 401.
func ExampleAuth_RequireSession() {
	auth := newExample()
	handler := auth.RequireSession(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, _ := betterauth.SessionFrom(r.Context())
		fmt.Fprintf(w, "Hello %s", s.User.Name)
	}))

	get := func(cookies []*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://example.com/api/hello", nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	fmt.Println(get(nil).Code)

	// A browser has these cookies after signing up.
	browser := httptest.NewRecorder()
	_, err := auth.API.SignUpEmail.Call(context.Background(), betterauth.SignUpEmailInput{
		Name: "Ada", Email: "ada@example.com", Password: "correct horse",
	}, betterauth.WithResponseWriter(browser))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(get(browser.Result().Cookies()).Body)
	// Output:
	// 401
	// Hello Ada
}

// An endpoint is called with a struct. An answer that refuses is an error with a
// code.
func ExampleEndpoint_Call() {
	auth, ctx := newExample(), context.Background()
	user, err := auth.API.SignUpEmail.Call(ctx, betterauth.SignUpEmailInput{
		Name: "Ada", Email: "ada@example.com", Password: "correct horse",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(user.User.Email)

	_, err = auth.API.SignInEmail.Call(ctx, betterauth.SignInEmailInput{Email: "ada@example.com", Password: "wrong"})
	if errors.Is(err, betterauth.ErrInvalidEmailOrPassword) {
		refused, _ := errors.AsType[*betterauth.Error](err)
		fmt.Println(refused.Status, refused.Code)
	}
	// In a handler, pass the request and the response, so that the session of the
	// user counts and new cookies reach the browser:
	//
	//	auth.API.SignOut.Call(ctx, betterauth.SignOutInput{}, betterauth.WithRequest(r), betterauth.WithResponseWriter(w))

	// Output:
	// ada@example.com
	// 401 INVALID_EMAIL_OR_PASSWORD
}

// Profile is a table of the application.
type Profile struct {
	ID     string `db:"id"`
	UserID string `db:"userId,unique,ref=user.id"`
	Plan   string `db:"plan"`
}

func (Profile) TableKey() string { return "profile" }

// Records of the application and of this package are written in one transaction.
// The mail waits until it has committed, and is not sent if it fails.
func ExampleAuth_AfterCommit() {
	auth, ctx := newExample(func(c *betterauth.Config) {
		c.Plugins = append(c.Plugins, &profiles{})
	}), context.Background()
	signUp := func(email, plan string) error {
		return auth.DB().InTx(ctx, func(ctx context.Context) error {
			u := &betterauth.User{Name: "Ada", Email: email, EmailVerified: true}
			if err := auth.Users.Create(ctx, u, betterauth.ProvisioningSource{Method: betterauth.MethodAdmin}); err != nil {
				return err
			}
			auth.AfterCommit(ctx, "welcome mail", func(context.Context) error {
				fmt.Println("mail to", u.Email)
				return nil
			})
			if plan == "" {
				return errors.New("no plan")
			}
			return auth.DB().Insert(ctx, &Profile{UserID: u.ID, Plan: plan})
		})
	}
	fmt.Println(signUp("ada@example.com", "team"))
	fmt.Println(signUp("eve@example.com", ""))
	n, _ := auth.DB().Count[betterauth.User](ctx)
	fmt.Println(n, "user")
	// Output:
	// mail to ada@example.com
	// <nil>
	// no plan
	// 1 user
}

// profiles adds the table to the schema, so that migrations create it.
type profiles struct{ betterauth.Base }

func (*profiles) ID() string { return "profiles" }

func (*profiles) Register(reg *betterauth.Registry) error {
	reg.Tables(db.TableOf[Profile]())
	return nil
}

// Hooks run around writes to the core tables, whichever endpoint causes them.
func ExampleDatabaseHooks() {
	auth, ctx := newExample(func(c *betterauth.Config) {
		c.DatabaseHooks = betterauth.DatabaseHooks{
			User: betterauth.Hooks[betterauth.User]{
				// In the transaction: an error undoes the write.
				BeforeCreate: func(ctx context.Context, u *betterauth.User) error {
					u.Name = strings.TrimSpace(u.Name)
					return nil
				},
				// Once it has committed.
				AfterCreate: func(ctx context.Context, u *betterauth.User) error {
					src, _ := betterauth.SourceFrom(ctx)
					fmt.Println("new user:", u.Name, src.Method)
					return nil
				},
				BeforeUpdate: func(ctx context.Context, change *betterauth.Update[betterauth.User]) error {
					if name, ok := change.Set["name"]; ok {
						before, err := change.Load(ctx)
						if err != nil {
							return err
						}
						fmt.Println("rename:", before.Name, "to", name)
					}
					return nil
				},
			},
		}
	}), context.Background()
	res, err := auth.API.SignUpEmail.Call(ctx, betterauth.SignUpEmailInput{Name: " Ada ", Email: "ada@example.com", Password: "correct horse"})
	if err == nil {
		_, err = auth.Users.Update(ctx, res.User.ID, db.Patch{"name": "Ada Lovelace"})
	}
	if err != nil {
		log.Fatal(err)
	}
	// Output:
	// new user: Ada email-password
	// rename: Ada to Ada Lovelace
}

// Additional columns of a core table have a type and rules. Clients can set those
// that are not read-only.
func ExampleUserConfig() {
	auth, ctx := newExample(func(c *betterauth.Config) {
		c.User.Table = db.TableOptions{
			Name:    "app_users",
			Columns: map[string]string{"email": "e_mail"},
			Extra: []*db.Column{
				{Name: "locale", Kind: db.KindString, Nullable: true},
				{Name: "role", Kind: db.KindString, ReadOnly: true, Default: func() any { return "member" }, DefaultConst: true},
			},
		}
	}), context.Background()
	res, err := auth.API.SignUpEmail.Call(ctx, betterauth.SignUpEmailInput{
		Name: "Ada", Email: "ada@example.com", Password: "correct horse", Extra: map[string]any{"locale": "en"},
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(res.User.Extra["locale"], res.User.Extra["role"])

	// The application itself writes to all columns.
	u, err := auth.Users.Update(ctx, res.User.ID, db.Patch{"role": "editor"})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(u.Extra["role"])
	// Output:
	// en member
	// editor
}

// A service next to the server reads sessions without asking it.
func ExampleSessionReader() {
	reader, err := betterauth.NewSessionReader(betterauth.SessionReaderConfig{
		Secret: "the secret of the server, which has to be long",
		Secure: true,
	})
	if err != nil {
		log.Fatal(err)
	}
	s, err := reader.Read(httptest.NewRequest(http.MethodGet, "https://example.com/", nil))
	fmt.Println(s == nil, err)
	// Output: true <nil>
}

// Operations of the application can be endpoints, too, with checked input and all
// hooks. See docs/writing-plugins.md.
func ExampleNewEndpoint() {
	type input struct {
		Days int `query:"days" check:"coerce,int,min=1,max=30" default:"7"`
	}
	type output struct {
		Until time.Time `json:"until"`
	}
	extend := betterauth.NewEndpoint(betterauth.Spec{
		Name: "extendTrial", Methods: []string{http.MethodGet}, Path: "/trial/extend",
		Use: []betterauth.Middleware{betterauth.NeedFreshSession},
	}, func(ctx context.Context, r *betterauth.Request, in *input) (output, error) {
		if r.Session().User.Extra["trial"] == nil {
			return output{}, betterauth.StatusError(http.StatusConflict, "There is no trial")
		}
		return output{Until: time.Now().AddDate(0, 0, in.Days)}, nil
	})
	_, err := extend.Call(context.Background(), input{Days: 3})
	fmt.Println(err)
	// Output: betterauth: the endpoint is not part of a server, or its configuration turns it off
}
