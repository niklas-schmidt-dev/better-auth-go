package sqldbtest

import (
	"time"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Column constructors, to keep the tables below readable.

func with(c *db.Column, change ...func(*db.Column)) *db.Column {
	for _, f := range change {
		f(c)
	}
	return c
}

func str(name string, change ...func(*db.Column)) *db.Column {
	return with(&db.Column{Name: name, Kind: db.KindString}, change...)
}

func kind(name string, k db.Kind, change ...func(*db.Column)) *db.Column {
	return with(&db.Column{Name: name, Kind: k}, change...)
}

func at(name string, change ...func(*db.Column)) *db.Column {
	return kind(name, db.KindTime, change...)
}

func null(c *db.Column)     { c.Nullable = true }
func unique(c *db.Column)   { c.Unique = true }
func index(c *db.Column)    { c.Index = true }
func sortable(c *db.Column) { c.Sortable = true }
func bigint(c *db.Column)   { c.BigInt = true }
func now(c *db.Column)      { c.Default = func() any { return time.Now() } }

func enum(values ...string) func(*db.Column) {
	return func(c *db.Column) { c.Enum = values }
}

func named(name string) func(*db.Column) {
	return func(c *db.Column) { c.DBName = name }
}

func def(v any) func(*db.Column) {
	return func(c *db.Column) { c.Default, c.DefaultConst = func() any { return v }, true }
}

func ref(table, column string, action db.OnDelete) func(*db.Column) {
	return func(c *db.Column) { c.Ref = &db.Reference{Table: table, Column: column, OnDelete: action} }
}

func id() *db.Column { return str("id") }

// resolve gives ids and references to them the kind of the id mode.
func resolve(s db.Schema, ids db.IDs) db.Schema {
	if ids.Serial() {
		for _, t := range s {
			for _, c := range t.Columns {
				if c.IsID() {
					c.Kind = db.KindInt
				}
			}
		}
	}
	return s
}

// Schema is the schema of testdata/upstream.mjs. The later stage adds columns
// and an index to the tables of the first.
func Schema(ids db.IDs, later bool) db.Schema {
	user := &db.Table{Key: "user", Name: "user", Order: 1, Columns: []*db.Column{
		id(),
		str("name", sortable),
		str("email", unique, sortable),
		kind("emailVerified", db.KindBool, def(false)),
		str("image", null),
		at("createdAt", now),
		at("updatedAt", now),
		str("role", def("member")),
		str("plan", null, enum("free", "pro")),
	}}
	project := &db.Table{
		Key: "project", Name: "project",
		Columns: []*db.Column{
			id(),
			str("slug", unique, index),
			str("alias", unique, sortable),
			str("label", sortable),
			str("code", index),
			str("issuer", named("issuer_url")),
			str("subject"),
			kind("count", db.KindInt),
			kind("total", db.KindInt, bigint),
			kind("active", db.KindBool, def(true)),
			at("seenAt", null),
			kind("meta", db.KindJSON, null),
			kind("tags", db.KindStrings),
			kind("scores", db.KindInts, null),
			str("status", enum("active", "archived")),
			str("aVeryLongColumnNameThatOverflowsTheLimitOfIdentifiers", index, sortable),
		},
		Indexes: []db.Index{
			{Columns: []string{"issuer", "subject"}, Unique: true},
			{Columns: []string{"subject", "count"}, Name: "project_lookup"},
		},
	}
	audit := &db.Table{
		Key: "audit", Name: "audit_log",
		Columns: []*db.Column{
			id(),
			str("projectId", named("project_id"), ref("project", "id", db.Cascade)),
			str("userEmail", sortable, ref("user", "email", db.NoAction)),
			at("at", now),
		},
		Indexes: []db.Index{{Columns: []string{"projectId", "at"}}},
	}
	if later {
		user.Set(
			str("locale", sortable, def("it's")),
			kind("banned", db.KindBool, def(false)),
			kind("credits", db.KindInt, def(int64(0))),
			at("seenAt", now),
			str("username", null, unique),
			str("phone", null, index, sortable),
		)
		audit.Set(str("actorId", named("actor_id"), null, ref("user", "id", db.SetNull)))
		project.Indexes = append(project.Indexes, db.Index{Columns: []string{"issuer", "total"}})
	}
	return resolve(db.Schema{
		user,
		{Key: "session", Name: "session", Order: 2, Columns: []*db.Column{
			id(),
			at("expiresAt"),
			str("token", unique),
			at("createdAt", now),
			at("updatedAt"),
			str("ipAddress", null),
			str("userAgent", null),
			str("userId", index, ref("user", "id", db.Cascade)),
		}},
		{Key: "account", Name: "accounts", Order: 3, Columns: []*db.Column{
			id(),
			str("accountId"),
			str("providerId"),
			str("userId", named("user_id"), index, ref("user", "id", db.Cascade)),
			str("accessToken", null),
			str("refreshToken", null),
			str("idToken", null),
			at("accessTokenExpiresAt", null),
			at("refreshTokenExpiresAt", null),
			str("scope", null),
			str("password", null),
			at("createdAt", now),
			at("updatedAt"),
		}},
		{Key: "verification", Name: "verification", Order: 4, Columns: []*db.Column{
			id(),
			str("identifier", index),
			str("value"),
			at("expiresAt"),
			at("createdAt", now),
			at("updatedAt", now),
		}},
		project,
		audit,
		{Key: "rateLimit", Name: "rateLimit", Columns: []*db.Column{
			id(),
			str("key", unique),
			kind("count", db.KindInt),
			kind("lastRequest", db.KindInt, bigint, func(c *db.Column) { c.Default = func() any { return time.Now().UnixMilli() } }),
		}},
	}, ids)
}
