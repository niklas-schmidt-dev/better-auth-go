// Package betterauth is an authentication server that is compatible with
// Better Auth: the official JavaScript client, database schema and cookies work
// unchanged.
//
// # Getting started
//
// [New] builds an [Auth] from a [Config]. It is an HTTP handler for the
// paths below "/api/auth":
//
//	auth, err := betterauth.New(ctx, betterauth.Config{
//		BaseURL:       "https://example.com",
//		Database:      postgres.New(pool, postgres.Options{}),
//		EmailPassword: betterauth.EmailPasswordConfig{Enabled: true},
//	})
//	if err != nil { ... }
//	defer auth.Close(ctx)
//
//	mux.Handle("/api/auth/", auth)
//	mux.Handle("/api/", auth.RequireSession(api))
//
// New does not create tables. [Auth.PlanMigration] or the package cli does. The
// adapters for databases are in the packages below adapters, identity providers in
// the package social and further features in the packages below plugins.
//
// # Protecting handlers
//
// [Auth.RequireSession] is middleware that answers 401 without a session. Handlers
// behind it get the session with [SessionFrom]. [Auth.Session] only looks for one.
// [Auth.CORS] is for frontends on another origin.
//
// # Calling endpoints from Go
//
// The fields of [API] are the operations of the JavaScript server API. They run
// the same checks and hooks as over HTTP:
//
//	res, err := auth.API.SignInEmail.Call(ctx, in, betterauth.WithRequest(req), betterauth.WithResponseWriter(w))
//
// See [Endpoint.Call] for the options and errors. The services Users, Accounts,
// Sessions and Verifications of [Auth] are one level lower: they store records and
// run database hooks, but check no permission.
//
// # Your own tables and columns
//
// [Auth.DB] is a typed connection for models of the application, see package db.
// Additional columns of the core tables are declared in the Table of a section,
// such as [UserConfig], and are in the field Extra of a record. Work that must
// wait for the commit of a transaction, such as sending mail, goes to
// [Auth.AfterCommit].
//
// # Hooks
//
// [EndpointHooks] run before and after every endpoint, [DatabaseHooks] around the
// writes to the core tables. Both find the [Request] they belong to with
// [RequestFrom], and [SourceFrom] tells how a new user or session came about.
//
// # Plugins
//
// A [Plugin] adds endpoints, tables, hooks and more through a [Registry].
// [Auth.Plugin] returns the plugin of a server with its typed API.
//
// # Errors
//
// An [*Error] is an answer for the client, with a code and a status. The codes of
// this package are variables such as [ErrInvalidPassword], for errors.Is. Any
// other error is logged and answered with 500 and no details, see [ErrorConfig].
//
// # Servers without a database
//
// Without Config.Database the server is stateless: sessions live in encrypted
// cookies. A service next to a server, such as a gateway, reads the cookies of
// its cookie cache with a [SessionReader].
package betterauth
