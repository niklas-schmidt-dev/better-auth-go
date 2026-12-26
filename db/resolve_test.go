package db_test

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"uuid"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

func text(name string) *db.Column { return &db.Column{Name: name, Kind: db.KindString} }

func physical(t *db.Table) map[string]string {
	out := map[string]string{}
	for _, c := range t.Columns {
		out[c.Name] = c.DBName
	}
	return out
}

func TestResolveSchemaNames(t *testing.T) {
	t.Parallel()
	account := &db.Table{Key: "account", Columns: []*db.Column{text("accountId"), text("accessTokenExpiresAt"), {Name: "ssoOIDCConfig", DBName: "fixed", Kind: db.KindString}}}
	for _, tt := range []struct {
		name  string
		opts  db.SchemaOptions
		table string
		want  map[string]string
	}{
		{"as declared", db.SchemaOptions{}, "account",
			map[string]string{"id": "id", "accountId": "accountId", "accessTokenExpiresAt": "accessTokenExpiresAt", "ssoOIDCConfig": "fixed"}},
		{"custom", db.SchemaOptions{Tables: map[string]db.TableOptions{"account": {Name: "Identities", Columns: map[string]string{"accountId": "subject"}}}}, "Identities",
			map[string]string{"id": "id", "accountId": "subject", "accessTokenExpiresAt": "accessTokenExpiresAt", "ssoOIDCConfig": "fixed"}},
		{"snake case keeps explicit names", db.SchemaOptions{SnakeCase: true, Tables: map[string]db.TableOptions{"account": {Columns: map[string]string{"accountId": "subjectId"}}}}, "account",
			map[string]string{"id": "id", "accountId": "subjectId", "accessTokenExpiresAt": "access_token_expires_at", "ssoOIDCConfig": "fixed"}},
		{"plural", db.SchemaOptions{Plural: true, Tables: map[string]db.TableOptions{"account": {Name: "identity"}}}, "identitys",
			map[string]string{"id": "id", "accountId": "accountId", "accessTokenExpiresAt": "accessTokenExpiresAt", "ssoOIDCConfig": "fixed"}},
	} {
		s := resolve(t, tt.opts, account)
		if got := s.Table("account"); got.Name != tt.table || !reflect.DeepEqual(physical(got), tt.want) {
			t.Errorf("%s: %s %v", tt.name, got.Name, physical(got))
		}
	}
	if len(account.Columns) != 3 || account.Columns[0].DBName != "" || account.Name != "" {
		t.Error("the input was modified")
	}

	for in, want := range map[string]string{
		"userId": "user_id", "ipAddress": "ip_address", "id": "id", "oauthClient": "oauth_client", "ssoOIDCConfig": "sso_oidc_config",
		"requirePKCE": "require_pkce", "oauth2Provider": "oauth2_provider", "scimV2User": "scim_v_2_user", "rate-limit": "rate_limit", "already_snake": "already_snake",
	} {
		s := resolve(t, db.SchemaOptions{SnakeCase: true}, &db.Table{Key: in})
		if s[0].Name != want {
			t.Errorf("snake case of %s = %s, want %s", in, s[0].Name, want)
		}
	}
}

func TestResolveSchemaMerges(t *testing.T) {
	t.Parallel()
	pair := db.Index{Columns: []string{"connectionId", "externalId"}, Unique: true}
	s := resolve(t, db.SchemaOptions{Tables: map[string]db.TableOptions{
		"shared": {Extra: []*db.Column{{Name: "tier", DBName: "tier_name", Kind: db.KindString}, {Name: "status", Kind: db.KindString, Hidden: true}}},
		"absent": {Name: "ignored", Columns: map[string]string{"x": "y"}},
	}},
		&db.Table{Key: "shared", Unmanaged: true, Columns: []*db.Column{text("connectionId"), text("externalId")}, Indexes: []db.Index{pair}},
		&db.Table{Key: "user", Columns: []*db.Column{text("name")}},
		&db.Table{Key: "shared", Name: "directory", Columns: []*db.Column{text("status"), {Name: "externalId", Kind: db.KindString, Unique: true}},
			Indexes: []db.Index{pair, {Columns: []string{"connectionId", "status"}}}},
	)
	got := s.Table("shared")
	var names []string
	for _, c := range got.Columns {
		names = append(names, c.Name)
	}
	if want := []string{"id", "connectionId", "externalId", "status", "tier"}; !slices.Equal(names, want) || len(s) != 2 {
		t.Errorf("columns = %v", names)
	}
	if !got.Unmanaged || got.Name != "directory" || !got.Column("externalId").Unique || !got.Column("status").Hidden || got.Column("tier").Physical() != "tier_name" {
		t.Errorf("table = %+v", got)
	}
	want := []db.Index{
		{Name: "directory_connectionId_externalId_uidx", Columns: pair.Columns, Unique: true},
		{Name: "directory_connectionId_status_idx", Columns: []string{"connectionId", "status"}},
	}
	if !reflect.DeepEqual(got.Indexes, want) {
		t.Errorf("indexes = %+v", got.Indexes)
	}
}

func TestResolveSchemaOrderAndIDs(t *testing.T) {
	t.Parallel()
	ref := func(name, table string) *db.Column {
		return &db.Column{Name: name, Kind: db.KindString, Ref: &db.Reference{Table: table, Column: "id"}}
	}
	tables := []*db.Table{
		{Key: "member", Columns: []*db.Column{ref("teamId", "team"), ref("userId", "user"), ref("appId", "outside")}},
		{Key: "team", Columns: []*db.Column{ref("ownerId", "member"), {Name: "slug", Kind: db.KindString, Ref: &db.Reference{Table: "user", Column: "name"}}}},
		{Key: "session", Order: 2, Columns: []*db.Column{ref("userId", "user")}},
		{Key: "user", Order: 1, Columns: []*db.Column{text("name")}},
	}
	for _, ids := range []db.IDs{db.RandomIDs, db.UUIDs, db.SerialIDs} {
		s := resolve(t, db.SchemaOptions{IDs: ids}, tables...)
		var order []string
		for _, tbl := range s {
			order = append(order, tbl.Key)
			for _, c := range tbl.Columns {
				want := db.KindString
				if ids.Serial() && c.IsID() {
					want = db.KindInt
				}
				if c.Kind != want {
					t.Errorf("serial %t: %s.%s is a %s", ids.Serial(), tbl.Key, c.Name, c.Kind)
				}
			}
		}
		// user and session by Order, team before the member that refers to it.
		if want := []string{"user", "session", "team", "member"}; !slices.Equal(order, want) {
			t.Errorf("order = %v", order)
		}
	}
}

func TestIndexName(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		table   string
		columns []string
		unique  bool
		want    string
	}{
		{"directory_user", []string{"connection_id", "external_id"}, true, "directory_user_connection_id_external_id_uidx"},
		{"session", []string{"userId"}, false, "session_userId_idx"},
		// The hashes were computed with the upstream implementation.
		{"enterprise_directory_user_identity", []string{"provisioning_connection_identifier", "external_directory_subject_identifier"}, true,
			"enterprise_directory_user_identity_provisioning_c_e1bb1624_uidx"},
		{"größentabelle_mit_umlauten_und_noch_mehr", []string{"schlüssel_äöü", "wert_😀_ende"}, false,
			"größentabelle_mit_umlauten_und_noch_mehr_schlüs_a717bd4d_idx"},
	} {
		got := db.IndexName(tt.table, tt.columns, tt.unique)
		if got != tt.want || len(got) > 63 {
			t.Errorf("IndexName(%s, %v) = %s (%d bytes), want %s", tt.table, tt.columns, got, len(got), tt.want)
		}
	}
}

func TestResolveSchemaRejects(t *testing.T) {
	t.Parallel()
	optional := &db.Column{Name: "optional", Kind: db.KindString, Nullable: true}
	table := func(key, name string, indexes ...db.Index) *db.Table {
		return &db.Table{Key: key, Name: name, Columns: []*db.Column{
			text("a"), text("b"), text("c"), text("a_b"), text("b_c"), optional, {Name: "tags", Kind: db.KindStrings}, {Name: "looked", Kind: db.KindString, Index: true},
		}, Indexes: indexes}
	}
	wide := &db.Table{Key: "wide", Indexes: []db.Index{{}}}
	for i := range 17 {
		name := fmt.Sprint("c", i)
		wide.Columns = append(wide.Columns, text(name))
		wide.Indexes[0].Columns = append(wide.Indexes[0].Columns, name)
	}
	on := func(columns ...string) db.Index { return db.Index{Columns: columns} }
	named := func(name string, columns ...string) db.Index { return db.Index{Name: name, Columns: columns} }
	unique := db.Index{Columns: []string{"a", "optional"}, Unique: true}
	for name, tt := range map[string]struct {
		tables []*db.Table
		opts   db.SchemaOptions
		want   string
	}{
		"no columns":              {[]*db.Table{table("t", "", on())}, db.SchemaOptions{}, "at least one column"},
		"too many columns":        {[]*db.Table{wide}, db.SchemaOptions{}, "at most 16 columns"},
		"repeated column":         {[]*db.Table{table("t", "", on("a", "a"))}, db.SchemaOptions{}, "more than once"},
		"unknown column":          {[]*db.Table{table("t", "", on("x"))}, db.SchemaOptions{}, `unknown column "x"`},
		"list column":             {[]*db.Table{table("t", "", on("tags"))}, db.SchemaOptions{}, "not portably indexable"},
		"unique with null":        {[]*db.Table{table("t", "", unique)}, db.SchemaOptions{}, "can only include required columns"},
		"blank name":              {[]*db.Table{table("t", "", named(" ", "a"))}, db.SchemaOptions{}, "must start with a letter"},
		"quoted name":             {[]*db.Table{table("t", "", named(`directory_"lookup"`, "a"))}, db.SchemaOptions{}, "must start with a letter"},
		"long name":               {[]*db.Table{table("t", "", named(strings.Repeat("a", 64), "a"))}, db.SchemaOptions{}, "at most 63 bytes"},
		"derived names collide":   {[]*db.Table{table("t", "", on("a_b", "c"), on("a", "b_c"))}, db.SchemaOptions{}, `"t_a_b_c_idx" identifies more than one index`},
		"names collide":           {[]*db.Table{table("t", "", named("x", "a"), named("x", "b"))}, db.SchemaOptions{}, `"x" identifies more than one index`},
		"name in two tables":      {[]*db.Table{table("t", "", named("Shared", "a")), table("u", "", named("shared", "a"))}, db.SchemaOptions{}, `used by both table "t" and table "u"`},
		"name of a table":         {[]*db.Table{table("t", "", named("U", "a")), table("u", "")}, db.SchemaOptions{}, "conflicts with a table name"},
		"column index of a table": {[]*db.Table{table("t", ""), {Key: "t_looked_idx"}}, db.SchemaOptions{}, "conflicts with a table name"},
		"duplicate of a column":   {[]*db.Table{table("t", "", on("looked"))}, db.SchemaOptions{}, `"t_looked_idx" is already reserved by a column-level index`},
		"shared storage":          {[]*db.Table{table("t", "same", on("a")), table("u", "same")}, db.SchemaOptions{}, `more than one indexed logical table to "same"`},
		"same physical column":    {[]*db.Table{table("t", "")}, db.SchemaOptions{Tables: map[string]db.TableOptions{"t": {Columns: map[string]string{"a": "B"}}}}, "share the name"},
		"rename of nothing":       {[]*db.Table{table("t", "")}, db.SchemaOptions{Tables: map[string]db.TableOptions{"t": {Columns: map[string]string{"x": "y"}}}}, "t.x: unknown column"},
		"reference to nothing":    {[]*db.Table{{Key: "t", Columns: []*db.Column{{Name: "a", Kind: db.KindString, Ref: &db.Reference{Table: "t", Column: "x"}}}}}, db.SchemaOptions{}, "unknown column t.x"},
		"column without a kind":   {[]*db.Table{{Key: "t", Columns: []*db.Column{{Name: "a"}}}}, db.SchemaOptions{}, "without a name or kind"},
		"no key":                  {[]*db.Table{{}}, db.SchemaOptions{}, "without a key"},
	} {
		if _, err := db.ResolveSchema(tt.opts, tt.tables...); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}

	// Allowed: enum columns, 16 columns, a repeated definition, tables that
	// share storage without indexes, and anything on unmanaged tables.
	wide.Indexes[0].Columns = wide.Indexes[0].Columns[:16]
	ok := table("t", "", on("a", "status"), on("a", "status"), named("my_lookup", "status", "b"))
	ok.Columns = append(ok.Columns, &db.Column{Name: "status", DBName: "provisioning_status", Kind: db.KindString, Enum: []string{"active", "suspended"}})
	free := table("own", "t", named("wide", "a"))
	free.Unmanaged = true
	plain := []*db.Table{{Key: "x", Name: "same", Columns: []*db.Column{text("a")}}, {Key: "y", Name: "same", Columns: []*db.Column{text("b")}}}
	s := resolve(t, db.SchemaOptions{}, append(plain, wide, ok, free)...)
	if got := s.Table("t").Indexes; len(got) != 2 || got[0].Name != "t_a_provisioning_status_idx" || got[1].Name != "my_lookup" {
		t.Errorf("indexes = %+v", got)
	}
}

func TestAdvisoryIndex(t *testing.T) {
	t.Parallel()
	advisory := func(columns ...string) db.Index { return db.Index{Columns: columns, Advisory: true} }
	table := func(name string, indexes ...db.Index) *db.Table {
		indexed := text("c")
		indexed.Index = true
		return &db.Table{Key: name, Name: name, Columns: []*db.Column{text("a"), text("b"), indexed}, Indexes: indexes}
	}
	names := func(s db.Schema, key string) (out []string) {
		for _, ix := range s.Table(key).Indexes {
			out = append(out, ix.Name)
		}
		return out
	}
	for name, tt := range map[string]struct {
		indexes []db.Index
		options []db.Index
		want    []string
	}{
		"alone":                   {[]db.Index{advisory("a")}, nil, []string{"t_a_idx"}},
		"twice":                   {[]db.Index{advisory("a"), advisory("a")}, nil, []string{"t_a_idx"}},
		"indexed column":          {[]db.Index{advisory("c")}, nil, nil},
		"covered by an option":    {[]db.Index{advisory("a")}, []db.Index{{Name: "mine", Columns: []string{"a", "b"}}}, []string{"mine"}},
		"not covered":             {[]db.Index{advisory("a")}, []db.Index{{Name: "mine", Columns: []string{"b", "a"}}}, []string{"t_a_idx", "mine"}},
		"the name is used before": {[]db.Index{{Name: "t_a_idx", Columns: []string{"b"}}, advisory("a")}, nil, []string{"t_a_idx"}},
		"the name is used after":  {[]db.Index{advisory("a")}, []db.Index{{Name: "t_a_idx", Columns: []string{"b"}}}, []string{"t_a_idx"}},
	} {
		s := resolve(t, db.SchemaOptions{Tables: map[string]db.TableOptions{"t": {Indexes: tt.options}}}, table("t", tt.indexes...))
		if got := names(s, "t"); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
		if strings.HasPrefix(name, "the name") && s.Table("t").Indexes[0].Advisory {
			t.Errorf("%s: the other index is lost", name)
		}
	}
	// Tables that share storage may still have one.
	other := table("u")
	other.Name = "t"
	resolve(t, db.SchemaOptions{}, table("t", advisory("a")), other)

	unique := db.Index{Columns: []string{"a"}, Unique: true, Advisory: true}
	if _, err := db.ResolveSchema(db.SchemaOptions{}, table("t", unique)); err == nil || !strings.Contains(err.Error(), "both unique and advisory") {
		t.Errorf("unique: %v", err)
	}
}

func TestIDStrategies(t *testing.T) {
	t.Parallel()
	insert := func(t *testing.T, ids db.IDs) (*env, string) {
		t.Helper()
		e := connect(t, db.SchemaOptions{IDs: ids}, db.ConnOptions{})
		return e, e.addUser(t, "a").ID
	}
	t.Run("random", func(t *testing.T) {
		t.Parallel()
		e, id := insert(t, db.RandomIDs)
		if len(id) != 32 || strings.Trim(id, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
			t.Errorf("id = %q", id)
		}
		if id == e.addUser(t, "b").ID {
			t.Error("ids repeat")
		}
		if q := e.driver.inserts[0]; q.Values[0].Value != id || q.Returning != nil {
			t.Errorf("insert = %+v", q)
		}
	})
	t.Run("custom", func(t *testing.T) {
		t.Parallel()
		_, id := insert(t, db.CustomIDs(func(table string) string { return "id-of-" + table }))
		if id != "id-of-user" {
			t.Errorf("id = %q", id)
		}
	})
	t.Run("serial leaves the id to the database", func(t *testing.T) {
		t.Parallel()
		e, id := insert(t, db.SerialIDs)
		q := e.driver.inserts[0]
		if id != "1" || q.Values[0].Column.Name == "id" || len(q.Returning) != 1 || q.Returning[0].Name != "id" {
			t.Errorf("id %q, insert %+v", id, q)
		}
	})
	t.Run("database leaves the id to the database", func(t *testing.T) {
		t.Parallel()
		e := connect(t, db.SchemaOptions{IDs: db.DatabaseIDs}, db.ConnOptions{})
		// The in-memory driver has no default for it.
		if err := e.Insert(t.Context(), &user{Name: "a", Email: "a"}); err == nil {
			t.Error("insert worked")
		}
		if q := e.driver.inserts[0]; len(q.Returning) != 1 || q.Values[0].Column.Name == "id" {
			t.Errorf("insert = %+v", q)
		}
		u := &user{ID: "mine", Name: "a", Email: "a"}
		if err := e.InsertWithID(t.Context(), u); err != nil || u.ID != "mine" {
			t.Errorf("id = %q, %v", u.ID, err)
		}
	})
	t.Run("driver supplies random ids", func(t *testing.T) {
		t.Parallel()
		for _, tt := range []struct {
			ids  db.IDs
			want string // "" for a UUID
		}{{db.RandomIDs, "driver-user"}, {db.CustomIDs(func(string) string { return "fn" }), "fn"}, {db.UUIDs, ""}} {
			e := connect(t, db.SchemaOptions{IDs: tt.ids}, db.ConnOptions{})
			conn, err := db.NewConn(objectIDs{e.driver.Driver}, e.Schema(), db.ConnOptions{IDs: tt.ids})
			if err != nil {
				t.Fatal(err)
			}
			u := &user{Name: "a", Email: "a"}
			err = conn.Insert(t.Context(), u)
			if _, uuidErr := uuid.Parse(u.ID); err != nil || tt.want != "" && u.ID != tt.want || tt.want == "" && uuidErr != nil {
				t.Errorf("id = %q, %v, want %q", u.ID, err, tt.want)
			}
		}
	})
}

type objectIDs struct{ db.Driver }

func (objectIDs) NewID(t *db.Table) string { return "driver-" + t.Key }
func (objectIDs) DeterministicID(t *db.Table, digest []byte) string {
	return db.ObjectIDFromDigest(digest)
}

func TestDeterministicID(t *testing.T) {
	t.Parallel()
	digest := func(seed int) []byte {
		b := make([]byte, 32)
		for i := range b {
			b[i] = byte(seed*31 + i*7)
		}
		return b
	}
	const full = "HyYtNDtCSVBXXmVsc3qBiI-WnaSrsrnAx87V3OPq8fg"
	for name, tt := range map[string]struct {
		ids  db.IDs
		want string
	}{
		"random":   {db.RandomIDs, full},
		"custom":   {db.CustomIDs(func(string) string { return "custom" }), full},
		"database": {db.DatabaseIDs, full},
		"uuid":     {db.UUIDs, "1f262d34-3b42-5950-975e-656c737a8188"},
	} {
		e := connect(t, db.SchemaOptions{IDs: tt.ids}, db.ConnOptions{})
		id, err := e.DeterministicID[user](digest(1))
		if err != nil || id != tt.want {
			t.Errorf("%s: %q, %v, want %q", name, id, err, tt.want)
		}
		if other, _ := e.DeterministicID[user](digest(2)); other == id {
			t.Errorf("%s: digests share an id", name)
		}
		u := &user{ID: id, Name: "a", Email: "a"}
		if err := e.InsertWithID(t.Context(), u); err != nil || u.ID != id {
			t.Errorf("%s: stored as %q, %v", name, u.ID, err)
		}
	}

	e := connect(t, db.SchemaOptions{}, db.ConnOptions{})
	conn, err := db.NewConn(objectIDs{e.driver.Driver}, e.Schema(), db.ConnOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := conn.DeterministicID[user](digest(1)); id != "1f262d343b424950575e656c" {
		t.Errorf("ObjectId = %q", id)
	}
	s := connect(t, db.SchemaOptions{IDs: db.SerialIDs}, db.ConnOptions{})
	id, _ := s.DeterministicID[user](digest(1))
	s.DeterministicID[user](digest(2))
	if id != full || strings.Count(s.log.String(), "SerialIDs") != 1 {
		t.Errorf("serial: %q, log %s", id, s.log)
	}
}
