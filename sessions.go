package betterauth

import (
	"cmp"
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/group"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/jsonx"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/keylock"
	"github.com/niklas-schmidt-dev/better-auth-go/secret"
)

// Sessions manages sessions, in the database, secondary storage or both,
// depending on the configuration. All methods run database hooks and join the
// transaction of ctx, as far as the database is concerned.
//
// With both stores the database decides which sessions exist, and the copies in
// secondary storage make reading fast. With SessionConfig.PreserveInDatabase it
// is the other way round: ended sessions stay in the database, so only
// secondary storage knows which ones are active.
type Sessions struct {
	a       *Auth
	w       writer[Session]
	columns []*db.Column // without a field in Session

	stored     bool // in the database
	preserve   bool // rows stay when a session ends
	revokedTTL time.Duration
	users      keylock.Lock // guards what secondary storage holds about a user
}

const temporarySession = 24 * time.Hour

func newSessions(a *Auth) *Sessions {
	c := &a.config.Session
	s := &Sessions{
		a: a, w: newWriter(a, func(h *DatabaseHooks) Hooks[Session] { return h.Session }),
		columns: a.sessionColumns,
		stored:  a.kv == nil || c.StoreInDatabase, preserve: a.kv != nil && c.StoreInDatabase && c.PreserveInDatabase,
		revokedTTL: max(c.ExpiresIn, temporarySession, a.longestSession),
	}
	return s
}

// authoritative reports whether the database knows which sessions exist.
func (s *Sessions) authoritative() bool { return s.stored && !s.preserve }

// SessionParams describes a new session.
type SessionParams struct {
	UserID string
	// SignInOptions tell [Request.StartSession], hooks and other plugins how the
	// user has signed in.
	SignInOptions
	// Customize may change the session before it is stored, for example to set
	// Extra columns. The token and expiry it sets are kept.
	Customize func(s *Session)
}

// Create stores a new session. The client address and user agent come from the
// request in ctx. The browser gets it from [Request.StartSession].
func (s *Sessions) Create(ctx context.Context, in SessionParams) (*Session, error) {
	t := now()
	lifetime := s.a.config.Session.ExpiresIn
	if in.Temporary == On {
		lifetime = temporarySession
	}
	address, agent := "", ""
	if r, ok := RequestFrom(ctx); ok {
		address, agent = r.ClientIP(), r.Header.Get("User-Agent")
	}
	v := &Session{
		Token: secret.RandomStringFrom(32, secret.Alphanumeric), UserID: in.UserID,
		CreatedAt: t, UpdatedAt: t, ExpiresAt: t.Add(lifetime),
		IPAddress: &address, UserAgent: &agent,
	}
	if len(s.columns) > 0 {
		v.Extra = db.Defaults(s.columns)
	}
	if in.Customize != nil {
		in.Customize(v)
		v.ID = "" // a session never takes over the id of another
	}
	if r, ok := RequestFrom(ctx); ok {
		r.noteSignIn(v.Token, in.SignInOptions)
	}
	if in.Method != "" {
		ctx = withSource(ctx, in.source())
	}
	err := s.w.create(ctx, v, func(ctx context.Context) error {
		if s.stored {
			if err := s.a.conn.InsertWithID(ctx, v); err != nil {
				return err
			}
		} else if v.ID == "" {
			v.ID = s.a.config.Advanced.IDs.New("session")
		}
		if s.a.kv == nil {
			return nil
		}
		c := *v
		cache := func(ctx context.Context) error { return s.cache(ctx, &c) }
		if s.authoritative() {
			// A missing copy only costs a query.
			return db.AfterCommitAlways(ctx, s.a.logged("copy a session to secondary storage", cache))
		}
		return cache(ctx)
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

// Get returns the session with a token and its user, also if it has expired.
func (s *Sessions) Get(ctx context.Context, token string) (*SessionUser, error) {
	if token == "" {
		return nil, db.ErrNotFound
	}
	if s.a.kv != nil {
		c, err := s.cached(ctx, token)
		if c != nil || err != nil {
			return s.revived(ctx, c, err, nil)
		}
		if !s.authoritative() {
			return nil, db.ErrNotFound
		}
	}
	v, u, err := s.a.conn.FirstJoin[Session, User](ctx, db.On{Left: "userId", Right: "id"}, db.Eq("token", token))
	if err != nil {
		return nil, err
	}
	return &SessionUser{*v, *u}, nil
}

// revived completes a cached session, unless it was revoked.
func (s *Sessions) revived(ctx context.Context, c *cachedSession, err error, cutoffs map[string]time.Time) (*SessionUser, error) {
	if err != nil {
		return nil, err
	}
	if !c.valid {
		return nil, db.ErrNotFound
	}
	revoked, err := s.revoked(ctx, &c.Session, cutoffs)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, db.ErrNotFound
	}
	if c.User == nil {
		if c.User, err = s.a.Users.Get(ctx, c.Session.UserID); err != nil {
			return nil, err
		}
	}
	return &SessionUser{c.Session, *c.User}, nil
}

// GetMany returns those of the sessions that exist and have not expired, in the
// order of the tokens.
func (s *Sessions) GetMany(ctx context.Context, tokens []string) ([]SessionUser, error) {
	found := make(map[string]SessionUser, len(tokens))
	missing := make([]string, 0, len(tokens))
	cutoffs := map[string]time.Time{}
	t := time.Now()
	for _, token := range tokens {
		if token == "" || slices.Contains(missing, token) {
			continue
		}
		if s.a.kv != nil {
			c, err := s.cached(ctx, token)
			if c != nil || err != nil {
				su, err := s.revived(ctx, c, err, cutoffs)
				if errors.Is(err, db.ErrNotFound) {
					continue
				}
				if err != nil {
					return nil, err
				}
				if su.Session.ExpiresAt.After(t) {
					found[token] = *su
				}
				continue
			}
		}
		missing = append(missing, token)
	}
	if len(missing) > 0 && s.authoritative() {
		if err := s.load(ctx, missing, t, found); err != nil {
			return nil, err
		}
	}
	out := make([]SessionUser, 0, len(found))
	for _, token := range tokens {
		if su, ok := found[token]; ok {
			out = append(out, su)
			delete(found, token)
		}
	}
	return out, nil
}

// load adds the sessions in the database that expire after t to found.
func (s *Sessions) load(ctx context.Context, tokens []string, t time.Time, found map[string]SessionUser) error {
	sessions, err := s.a.conn.Find[Session](ctx, db.In("token", tokens), db.Gt("expiresAt", t), db.NoLimit())
	if err != nil || len(sessions) == 0 {
		return err
	}
	ids := make([]string, 0, len(sessions))
	for i := range sessions {
		if !slices.Contains(ids, sessions[i].UserID) {
			ids = append(ids, sessions[i].UserID)
		}
	}
	users, err := s.a.conn.Find[User](ctx, db.In("id", ids), db.NoLimit())
	if err != nil {
		return err
	}
	for i := range sessions {
		if j := slices.IndexFunc(users, func(u User) bool { return u.ID == sessions[i].UserID }); j >= 0 {
			found[sessions[i].Token] = SessionUser{sessions[i], users[j]}
		}
	}
	return nil
}

// ByUser returns the sessions of a user that have not expired.
func (s *Sessions) ByUser(ctx context.Context, userID string) ([]Session, error) {
	return s.byUser(ctx, userID, false)
}

// AllByUser also returns expired sessions that are still in the database.
// Secondary storage keeps none.
func (s *Sessions) AllByUser(ctx context.Context, userID string) ([]Session, error) {
	return s.byUser(ctx, userID, true)
}

func (s *Sessions) byUser(ctx context.Context, userID string, expired bool) ([]Session, error) {
	if s.authoritative() {
		where := []db.Query{db.Eq("userId", userID), db.NoLimit()}
		if !expired || s.a.kv != nil {
			where = append(where, db.Gt("expiresAt", time.Now()))
		}
		return s.a.conn.Find[Session](ctx, where...)
	}
	refs, err := s.references(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]Session, 0, len(refs))
	cutoffs := map[string]time.Time{}
	t := time.Now()
	for _, ref := range refs {
		if ref.ExpiresAt <= t.UnixMilli() || slices.ContainsFunc(out, func(v Session) bool { return v.Token == ref.Token }) {
			continue
		}
		c, err := s.cached(ctx, ref.Token)
		if err != nil {
			return nil, err
		}
		if c == nil || !c.valid {
			continue
		}
		revoked, err := s.revoked(ctx, &c.Session, cutoffs)
		if err != nil {
			return nil, err
		}
		if !revoked {
			out = append(out, c.Session)
		}
	}
	return out, nil
}

// Update changes a session. It returns db.ErrNotFound if the session has been
// revoked.
func (s *Sessions) Update(ctx context.Context, token string, set db.Patch) (*Session, error) {
	load := func(ctx context.Context) (*Session, error) {
		if s.authoritative() {
			return s.a.conn.First[Session](ctx, db.Eq("token", token))
		}
		c, err := s.cached(ctx, token)
		if err == nil && (c == nil || !c.valid) {
			err = db.ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		return &c.Session, nil
	}
	return s.w.update(ctx, set, load, func(ctx context.Context, set db.Patch) (*Session, error) {
		if !s.stored {
			return s.updateCached(ctx, token, func(v *Session) error { return v.apply(set, s.columns) })
		}
		if s.preserve {
			// The row of an ended session is still there.
			if c, err := s.cached(ctx, token); err != nil {
				return nil, err
			} else if c == nil || !c.valid {
				return nil, db.ErrNotFound
			}
		}
		v, err := s.a.conn.Update[Session](ctx, set, db.Eq("token", token))
		if err != nil || s.a.kv == nil {
			return v, err
		}
		c := *v
		return v, db.AfterCommit(ctx, func(ctx context.Context) error {
			_, err := s.updateCached(ctx, token, func(v *Session) error {
				// Databases may round the creation time, which revocation
				// compares.
				created := v.CreatedAt
				*v = c
				v.CreatedAt = created
				return nil
			})
			if errors.Is(err, db.ErrNotFound) {
				return nil
			}
			if err != nil || s.preserve {
				return err
			}
			// Another server may have deleted row and copy before the copy was
			// written back.
			n, err := s.a.conn.Count[Session](ctx, db.Eq("token", token))
			if err == nil && n == 0 {
				err = s.forget(ctx, token)
			}
			return err
		})
	})
}

// Delete ends sessions. Unknown tokens are ignored.
func (s *Sessions) Delete(ctx context.Context, tokens ...string) error {
	tokens = slices.DeleteFunc(slices.Clone(tokens), func(t string) bool { return t == "" })
	if len(tokens) == 0 {
		return nil
	}
	forget := func(ctx context.Context) error {
		for _, token := range tokens {
			if err := s.forget(ctx, token); err != nil {
				return err
			}
		}
		return nil
	}
	if !s.stored {
		return forget(ctx)
	}
	where := db.Eq("token", tokens[0])
	if len(tokens) > 1 {
		where = db.In("token", tokens)
	}
	if s.a.kv == nil {
		return canceled(s.w.deleteRows(ctx, where))
	}
	// The row goes first: a refresh that runs at the same time looks for it
	// after writing the copy, so one of the two removes the copy.
	return canceled(s.end(ctx, []db.Query{where}, func(ctx context.Context) error { return db.AfterCommitAlways(ctx, forget) }))
}

// end deletes rows or, when they are preserved, lets them expire. ended runs
// before the after hooks, which may fail or sign the user in again.
func (s *Sessions) end(ctx context.Context, where []db.Query, ended func(ctx context.Context) error) error {
	if s.preserve {
		// Rows that have ended before must not run the hooks again.
		where = append(slices.Clip(where), db.Gt("expiresAt", time.Now()))
	}
	return s.w.delete(ctx, where, func(ctx context.Context) error {
		var err error
		if s.preserve {
			_, err = s.a.conn.UpdateAll[Session](ctx, db.Patch{"expiresAt": time.Now()}, where...)
		} else {
			_, err = s.a.conn.Delete[Session](ctx, where...)
		}
		if err != nil {
			return err
		}
		return ended(ctx)
	})
}

// DeleteByUser ends all sessions of a user. Those created afterwards stay, also
// when the transaction of ctx commits later.
func (s *Sessions) DeleteByUser(ctx context.Context, userID string) error {
	refs, err := s.references(ctx, userID)
	if err != nil {
		return err
	}
	if !s.stored {
		return s.revokeCached(ctx, userID, refs)
	}
	return canceled(s.deleteRowsOf(ctx, userID, refs))
}

type sessionID struct {
	_  struct{} `db:",partial"`
	ID string   `db:"id"`
}

func (sessionID) TableKey() string { return "session" }

// DeleteExpired removes the rows of sessions that have expired before a time and
// returns how many. The server only removes such a row when the browser comes back
// with it, so an application may call this once a day, for example. With
// SessionConfig.PreserveInDatabase the time says how long to keep ended sessions.
func (s *Sessions) DeleteExpired(ctx context.Context, before time.Time) (int, error) {
	if !s.stored {
		return 0, nil
	}
	if t := time.Now(); before.After(t) {
		before = t
	}
	const batch = 500
	expired, last, n := db.Lt("expiresAt", before), "", 0
	for {
		page := []db.Query{expired, db.OrderBy("id"), db.Limit(batch)}
		if last != "" {
			page = append(page, db.Gt("id", last))
		}
		rows, err := s.a.conn.Find[sessionID](ctx, page...)
		if err != nil || len(rows) == 0 {
			return n, err
		}
		last = rows[len(rows)-1].ID
		ids := make([]string, len(rows))
		for i := range rows {
			ids[i] = rows[i].ID
		}
		if !s.w.hasDeleteHooks() {
			deleted, err := s.a.conn.Delete[Session](ctx, db.In("id", ids), expired)
			if n += deleted; err != nil {
				return n, err
			}
			continue
		}
		for _, id := range ids { // one by one, so that a hook that keeps a session keeps only that
			where := []db.Query{db.Eq("id", id), expired}
			err := s.w.delete(ctx, where, func(ctx context.Context) error {
				deleted, err := s.a.conn.Delete[Session](ctx, where...)
				n += deleted
				return err
			})
			if canceled(err) != nil {
				return n, err
			}
		}
	}
}

func (s *Sessions) deleteRowsOf(ctx context.Context, userID string, refs []reference) error {
	return s.end(ctx, []db.Query{db.Eq("userId", userID)}, func(ctx context.Context) error {
		return s.revokeCached(ctx, userID, refs)
	})
}

// deleteStored removes the rows of a user who is being deleted. They go even if
// ended sessions are preserved, since they refer to the user.
func (s *Sessions) deleteStored(ctx context.Context, userID string, refs []reference) error {
	if !s.stored {
		return nil
	}
	where := []db.Query{db.Eq("userId", userID)}
	return s.w.delete(ctx, where, func(ctx context.Context) error {
		if _, err := s.a.conn.Delete[Session](ctx, where...); err != nil {
			return err
		}
		return s.revokeCached(ctx, userID, refs)
	})
}

// apply sets the columns in set.
func (v *Session) apply(set db.Patch, columns []*db.Column) error {
	fields := map[string]func(any) bool{
		"expiresAt": assignTo(&v.ExpiresAt), "createdAt": assignTo(&v.CreatedAt), "updatedAt": assignTo(&v.UpdatedAt),
		"userId": assignTo(&v.UserID), "token": assignTo(&v.Token),
		"ipAddress": assignOptional(&v.IPAddress), "userAgent": assignOptional(&v.UserAgent),
	}
	if _, ok := set["updatedAt"]; !ok {
		v.UpdatedAt = now()
	}
	return applyPatch("session", set, fields, &v.Extra, columns)
}

// applyPatch does for a record outside the database what an update does for a
// row.
func applyPatch(table string, set db.Patch, fields map[string]func(any) bool, extra *db.Values, columns []*db.Column) error {
	for name, x := range set {
		if assign, ok := fields[name]; ok {
			if !assign(x) {
				return &db.ColumnError{Table: table, Column: name, Err: db.ErrInvalidValue}
			}
			continue
		}
		if !slices.ContainsFunc(columns, func(c *db.Column) bool { return c.Name == name }) {
			return &db.ColumnError{Table: table, Column: name, Err: db.ErrUnknownColumn}
		}
		if *extra == nil {
			*extra = db.Values{}
		}
		(*extra)[name] = x
	}
	return nil
}

func assignTo[T any](p *T) func(any) bool {
	return func(x any) bool {
		v, ok := x.(T)
		if ok {
			*p = v
		}
		return ok
	}
}

func assignOptional[T any](p **T) func(any) bool {
	return func(x any) bool {
		switch v := x.(type) {
		case nil:
			*p = nil
		case T:
			*p = &v
		case *T:
			*p = v
		default:
			return false
		}
		return true
	}
}

// Secondary storage. A server in another language may share it, so keys and
// values are part of the compatibility contract:
//
//	<token>                         {"session": {...}, "user": {...} | null}
//	active-sessions-<user>          [{"token": "...", "expiresAt": <ms>}], by expiry
//	revoked-sessions-before-<user>  <ms>: sessions created before are revoked

type cachedSession struct {
	Session Session `json:"session"`
	User    *User   `json:"user"`
	valid   bool
}

type reference struct {
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expiresAt"`
}

func activeKey(userID string) string  { return "active-sessions-" + userID }
func revokedKey(userID string) string { return "revoked-sessions-before-" + userID }

// cached returns the entry of a token, or nil if there is none. The entry is
// not valid if it holds something else than this session.
func (s *Sessions) cached(ctx context.Context, token string) (*cachedSession, error) {
	raw, ok, err := s.a.kv.Get(ctx, token)
	if !ok || err != nil {
		return nil, err
	}
	c := &cachedSession{}
	if err := jsonx.Unmarshal([]byte(raw), c); err != nil {
		s.a.log.ErrorContext(ctx, "secondary storage holds a malformed session")
		return c, nil
	}
	c.Session.Extra.Restore(s.columns)
	if c.User != nil {
		c.User.Extra.Restore(s.a.Users.columns)
	}
	c.valid = c.Session.Token == token && c.Session.UserID != ""
	return c, nil
}

func (s *Sessions) writeCached(ctx context.Context, c *cachedSession, ttl time.Duration) error {
	raw, err := jsonx.Marshal(c)
	if err != nil {
		return err
	}
	return s.a.kv.Set(ctx, c.Session.Token, string(raw), ttl)
}

func (s *Sessions) references(ctx context.Context, userID string) ([]reference, error) {
	if s.a.kv == nil {
		return nil, nil
	}
	raw, ok, err := s.a.kv.Get(ctx, activeKey(userID))
	if !ok || err != nil {
		return nil, err
	}
	var refs []reference
	if err := jsonx.Unmarshal([]byte(raw), &refs); err != nil {
		s.a.log.ErrorContext(ctx, "secondary storage holds a malformed list of sessions")
		return nil, nil
	}
	return refs, nil
}

// editReferences changes the list of a user, without expired entries. The
// caller holds the lock of the user.
func (s *Sessions) editReferences(ctx context.Context, userID string, drop func(token string) bool, add ...reference) error {
	refs, err := s.references(ctx, userID)
	if err != nil {
		return err
	}
	t := time.Now()
	refs = slices.DeleteFunc(refs, func(r reference) bool { return r.ExpiresAt <= t.UnixMilli() || drop(r.Token) })
	refs = append(refs, add...)
	slices.SortStableFunc(refs, func(a, b reference) int { return cmp.Compare(a.ExpiresAt, b.ExpiresAt) })
	var ttl time.Duration
	if len(refs) > 0 {
		ttl = secondsUntil(time.UnixMilli(refs[len(refs)-1].ExpiresAt), t)
	}
	if ttl <= 0 { // which Set would read as no expiry
		return s.a.kv.Delete(ctx, activeKey(userID))
	}
	raw, err := jsonx.Marshal(refs)
	if err != nil {
		return err
	}
	return s.a.kv.Set(ctx, activeKey(userID), string(raw), ttl)
}

// cache writes a new session to secondary storage.
func (s *Sessions) cache(ctx context.Context, v *Session) error {
	u, err := s.a.Users.Get(ctx, v.UserID)
	if errors.Is(err, db.ErrNotFound) {
		if s.authoritative() {
			return nil // deleted before the transaction committed
		}
		// A replica may lag behind. Readers load the user again.
		u, err = nil, nil
	}
	if err != nil {
		return err
	}
	unlock, err := s.users.Acquire(ctx, v.UserID)
	if err != nil {
		return err
	}
	defer unlock()
	ref := reference{v.Token, v.ExpiresAt.UnixMilli()}
	if err := s.editReferences(ctx, v.UserID, func(token string) bool { return token == v.Token }, ref); err != nil {
		return err
	}
	ttl := secondsUntil(v.ExpiresAt, time.Now())
	if ttl <= 0 {
		return nil
	}
	return s.writeCached(ctx, &cachedSession{Session: *v, User: u}, ttl)
}

// updateCached changes the copy of a session, or returns db.ErrNotFound.
func (s *Sessions) updateCached(ctx context.Context, token string, change func(v *Session) error) (*Session, error) {
	c, err := s.cached(ctx, token)
	if err != nil {
		return nil, err
	}
	if c == nil || !c.valid {
		return nil, db.ErrNotFound
	}
	unlock, err := s.users.Acquire(ctx, c.Session.UserID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// Whoever held the lock before may have changed or revoked it.
	if c, err = s.cached(ctx, token); err != nil {
		return nil, err
	}
	if c == nil || !c.valid {
		return nil, db.ErrNotFound
	}
	if revoked, err := s.revoked(ctx, &c.Session, nil); err != nil {
		return nil, err
	} else if revoked {
		return nil, db.ErrNotFound
	}
	if err := change(&c.Session); err != nil {
		return nil, err
	}
	ttl := secondsUntil(c.Session.ExpiresAt, time.Now())
	if ttl <= 0 {
		return &c.Session, nil
	}
	if err := s.writeCached(ctx, c, ttl); err != nil {
		return nil, err
	}
	ref := reference{token, c.Session.ExpiresAt.UnixMilli()}
	return &c.Session, s.editReferences(ctx, c.Session.UserID, func(t string) bool { return t == token }, ref)
}

// forget removes the copy of a session.
func (s *Sessions) forget(ctx context.Context, token string) error {
	c, err := s.cached(ctx, token)
	if err != nil {
		return err
	}
	if c == nil {
		return nil
	}
	if !c.valid {
		return s.a.kv.Delete(ctx, token)
	}
	unlock, err := s.users.Acquire(ctx, c.Session.UserID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.a.kv.Delete(ctx, token); err != nil {
		return err
	}
	return s.editReferences(ctx, c.Session.UserID, func(t string) bool { return t == token })
}

// revokeCached removes the copies of all sessions of a user once the
// transaction has committed: those in refs, those in the list by now, and,
// through the cutoff, those that a concurrent writer dropped from the list.
func (s *Sessions) revokeCached(ctx context.Context, userID string, refs []reference) error {
	if s.a.kv == nil {
		return nil
	}
	current, err := s.references(ctx, userID)
	if err != nil {
		return err
	}
	tokens := map[string]struct{}{}
	for _, ref := range slices.Concat(refs, current) {
		tokens[ref.Token] = struct{}{}
	}
	cutoff := time.Now().UnixMilli()
	return db.AfterCommitAlways(ctx, func(ctx context.Context) error {
		unlock, err := s.users.Acquire(ctx, userID)
		if err != nil {
			return err
		}
		defer unlock()
		previous, err := s.cutoff(ctx, userID)
		if err != nil {
			return err
		}
		if !previous.IsZero() {
			cutoff = max(cutoff, previous.UnixMilli())
		}
		if err := s.a.kv.Set(ctx, revokedKey(userID), strconv.FormatInt(cutoff, 10), s.revokedTTL); err != nil {
			return err
		}
		for token := range tokens {
			if err := s.a.kv.Delete(ctx, token); err != nil {
				return err
			}
		}
		return s.editReferences(ctx, userID, func(token string) bool { _, ok := tokens[token]; return ok })
	})
}

// cutoff returns the time before which all sessions of a user are revoked, or
// the zero time.
func (s *Sessions) cutoff(ctx context.Context, userID string) (time.Time, error) {
	raw, ok, err := s.a.kv.Get(ctx, revokedKey(userID))
	if !ok || err != nil {
		return time.Time{}, err
	}
	ms, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return time.Time{}, nil
	}
	return time.UnixMilli(ms), nil
}

// revoked checks the cutoff. known remembers cutoffs between calls and may be
// nil.
func (s *Sessions) revoked(ctx context.Context, v *Session, known map[string]time.Time) (bool, error) {
	cutoff, ok := known[v.UserID]
	if !ok {
		var err error
		if cutoff, err = s.cutoff(ctx, v.UserID); err != nil {
			return false, err
		}
		if known != nil {
			known[v.UserID] = cutoff
		}
	}
	return v.CreatedAt.Before(cutoff), nil
}

// refreshUser copies the stored user to all cached sessions.
func (s *Sessions) refreshUser(ctx context.Context, userID string) error {
	refs, err := s.references(ctx, userID)
	if err != nil || len(refs) == 0 {
		return err
	}
	unlock, err := s.users.Acquire(ctx, userID)
	if err != nil {
		return err
	}
	defer unlock()
	// The caller may have been overtaken by another update, so it does not say
	// what to write. Other servers do not know the lock: if one of them has
	// changed the user before the second look, this one may have written last.
	var written *User
	for range 5 {
		u, err := s.a.Users.Get(ctx, userID)
		if errors.Is(err, db.ErrNotFound) || err == nil && written != nil && reflect.DeepEqual(u, written) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := s.replaceUser(ctx, refs, u); err != nil {
			return err
		}
		written = u
	}
	return nil
}

func (s *Sessions) replaceUser(ctx context.Context, refs []reference, u *User) error {
	t := time.Now()
	g, ctx := group.WithContext(ctx)
	g.SetLimit(8)
	for _, ref := range refs {
		if ref.ExpiresAt <= t.UnixMilli() {
			continue
		}
		g.Go(func() error {
			c, err := s.cached(ctx, ref.Token)
			if c == nil || !c.valid || err != nil {
				return err
			}
			ttl := secondsUntil(c.Session.ExpiresAt, t)
			if ttl <= 0 {
				return s.a.kv.Delete(ctx, ref.Token)
			}
			c.User = u
			return s.writeCached(ctx, c, ttl)
		})
	}
	return g.Wait()
}
