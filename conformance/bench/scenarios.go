//go:build linux

package main

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// scenario is a kind of request. next returns the k-th one.
type scenario struct {
	name  string
	conns int // per core, if not the default
	next  func(k int) request
}

type user struct {
	id, email, organization string
	cookies                 string
}

const (
	users    = 500
	password = "correct-horse-battery"
	members  = 10     // of each organization
	filler   = 100000 // further users, with a session each
)

// seed creates the tables and the users with the Go server.
func seed(ctx context.Context) ([]user, error) {
	t, err := start("seed", "127.0.0.1:4099", 1, false, []string{"MIGRATE=1"}, *goServer)
	if err != nil {
		return nil, err
	}
	defer t.stop()
	var (
		all    = make([]user, users)
		wg     sync.WaitGroup
		failed atomic.Pointer[error]
		run    = strconv.FormatInt(time.Now().UnixNano(), 36)
	)
	const parallel = 20
	for i := range parallel {
		wg.Go(func() {
			c, err := dial(t.addr)
			if err != nil {
				failed.Store(&err)
				return
			}
			defer c.Close()
			for k := i; k < users; k += parallel {
				email := fmt.Sprintf("user%d.%s@example.com", k, run)
				status, body, err := c.do(request{raw: post("/api/auth/sign-up/email", "", signUp(email))})
				var in struct{ User struct{ ID string } }
				if err == nil && status != 200 {
					err = fmt.Errorf("sign-up: %d %s", status, body)
				}
				if err == nil {
					err = json.Unmarshal(body, &in, json.MatchCaseInsensitiveNames(true))
				}
				if err != nil {
					failed.Store(&err)
					return
				}
				all[k] = user{id: in.User.ID, email: email, cookies: join(c.cookies)}
			}
		})
	}
	wg.Wait()
	if err := failed.Load(); err != nil {
		return nil, *err
	}
	db, err := openDatabase(ctx)
	if err != nil {
		return nil, err
	}
	defer db.Close(ctx)
	for i := range all {
		id := fmt.Sprintf("org%d%s", i/members, run)
		all[i].organization = id
		if i%members == 0 {
			if _, err := db.Exec(ctx, `insert into organization (id, name, slug, "createdAt") values ($1, $1, $1, now())`, id); err != nil {
				return nil, err
			}
		}
		if _, err := db.Exec(ctx, `insert into member (id, "organizationId", "userId", role, "createdAt") values ($1, $2, $3, 'member', now())`, fmt.Sprintf("member%d%s", i, run), id, all[i].id); err != nil {
			return nil, err
		}
	}
	for _, statement := range []string{
		`insert into "user" (id, name, email, "emailVerified", "createdAt", "updatedAt") select 'filler' || i, 'Filler', 'filler' || i || '@example.com', true, now(), now() from generate_series(1, ` + strconv.Itoa(filler) + `) i on conflict do nothing`,
		`insert into session (id, token, "userId", "expiresAt", "createdAt", "updatedAt") select 'filler' || i, 'filler' || i, 'filler' || i, now() + interval '7 days', now(), now() from generate_series(1, ` + strconv.Itoa(filler) + `) i on conflict do nothing`,
		`vacuum analyze`,
	} {
		if _, err := db.Exec(ctx, statement); err != nil {
			return nil, err
		}
	}
	return all, nil
}

func signUp(email string) string {
	return `{"name":"Ada Lovelace","email":"` + email + `","password":"` + password + `"}`
}

func scenarios(all []user, addr string) ([]scenario, error) {
	// The cookie cache is filled by the first request for a session.
	c, err := dial(addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	cached := make([]string, len(all))
	for i, u := range all {
		status, body, err := c.do(request{raw: get("/cached/auth/get-session", u.cookies)})
		if err != nil || status != 200 || len(c.cookies) == 0 {
			return nil, fmt.Errorf("get-session: %d %s, %w", status, body, err)
		}
		cached[i] = u.cookies + "; " + join(c.cookies)
	}
	// each prepares one request per user.
	each := func(make func(i int, u user) []byte) func(k int) request {
		prepared := []request{}
		for i, u := range all {
			prepared = append(prepared, request{raw: make(i, u), want: u.email})
		}
		return func(k int) request { return prepared[k%len(prepared)] }
	}
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	var signUps atomic.Int64
	signIn := each(func(_ int, u user) []byte {
		return post("/api/auth/sign-in/email", "", `{"email":"`+u.email+`","password":"`+password+`"}`)
	})
	update := each(func(_ int, u user) []byte { return post("/api/auth/update-user", u.cookies, `{"name":"Ada King"}`) })
	return []scenario{
		{name: "ok", next: func(int) request { return request{raw: get("/api/auth/ok", ""), want: "true"} }},
		{name: "app, cookie cache", next: each(func(i int, _ user) []byte { return get("/cached/hello", cached[i]) })},
		{name: "app, database", next: each(func(_ int, u user) []byte { return get("/api/hello", u.cookies) })},
		{name: "get-session", next: each(func(_ int, u user) []byte { return get("/api/auth/get-session", u.cookies) })},
		{name: "full organization", next: each(func(_ int, u user) []byte {
			return get("/api/auth/organization/get-full-organization?organizationId="+u.organization, u.cookies)
		})},
		{name: "update-user", next: func(k int) request { return request{raw: update(k).raw, want: "true"} }},
		{name: "sign-in", conns: 8, next: signIn},
		{name: "sign-up", conns: 8, next: func(int) request {
			email := fmt.Sprintf("new%d.%s@example.com", signUps.Add(1), run)
			return request{raw: post("/api/auth/sign-up/email", "", signUp(email)), want: email}
		}},
	}, nil
}
