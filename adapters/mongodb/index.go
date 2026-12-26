package mongodb

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
	"github.com/niklas-schmidt-dev/better-auth-go/internal/flight"
)

// indexSpec is an index that the schema asks for.
type indexSpec struct {
	name   string
	fields []string
	unique bool
	// filter keeps null and missing values out of a unique index of one
	// column, since SQL allows them more than once.
	filter *valueFilter
}

// valueFilter matches every value a column can hold except null. The condition
// is part of the definition of the index, which must equal that of the
// JavaScript servers. Lookups can use an index with a range, but not one with
// $type.
type valueFilter struct {
	op    string
	value any
	shell string // value in the syntax of mongosh
}

var kindFilters = map[db.Kind]*valueFilter{
	db.KindString: {"$gte", "", `""`},
	db.KindInt:    {"$gte", math.Inf(-1), "-Infinity"},
	db.KindFloat:  {"$gte", math.Inf(-1), "-Infinity"},
	db.KindTime:   {"$gte", bson.DateTime(-8_640_000_000_000_000), "new Date(-8640000000000000)"},
	db.KindBool:   {"$type", "bool", `"bool"`},
}

// An id is an ObjectId, a UUID or a string.
var idFilter = &valueFilter{"$type", bson.A{"string", "objectId", "binData"}, `["string","objectId","binData"]`}

func (s indexSpec) keys() bson.D {
	out := make(bson.D, len(s.fields))
	for i, f := range s.fields {
		out[i] = bson.E{Key: f, Value: int32(1)}
	}
	return out
}

func (s indexSpec) partial() bson.D {
	if s.filter == nil {
		return nil
	}
	return bson.D{{Key: s.fields[0], Value: bson.D{{Key: s.filter.op, Value: s.filter.value}}}}
}

// statement returns the command for mongosh.
func (s indexSpec) statement(collection string) string {
	keys := make([]string, len(s.fields))
	for i, f := range s.fields {
		keys[i] = strconv.Quote(f) + ":1"
	}
	opts := `"name":` + strconv.Quote(s.name)
	if s.unique {
		opts += `,"unique":true`
	}
	if s.filter != nil {
		opts += fmt.Sprintf(`,"partialFilterExpression":{%q:{%q:%s}}`, s.fields[0], s.filter.op, s.filter.shell)
	}
	return fmt.Sprintf("db.getCollection(%q).createIndex({%s},{%s})", collection, strings.Join(keys, ","), opts)
}

// indexSpecs returns the indexes for the unique and indexed columns of a table
// and its table-level ones.
func indexSpecs(t *db.Table) (columns, table []indexSpec) {
	if t.Unmanaged {
		return nil, nil
	}
	for _, ix := range t.Indexes {
		s := indexSpec{unique: ix.Unique}
		var physical []string
		for _, name := range ix.Columns {
			c := t.Column(name)
			s.fields = append(s.fields, field(c))
			physical = append(physical, c.Physical())
		}
		s.name = cmp.Or(ix.Name, db.IndexName(t.Name, physical, ix.Unique))
		if ix.Advisory {
			columns = append(columns, s) // nothing has to wait for it
			continue
		}
		table = append(table, s)
	}
	for _, c := range t.Columns {
		if !c.Unique && !c.Index || c.Name == "id" {
			continue
		}
		s := indexSpec{name: db.IndexName(t.Name, []string{c.Physical()}, c.Unique), fields: []string{field(c)}, unique: c.Unique}
		if kindFilters[c.Kind] == nil || slices.ContainsFunc(table, func(o indexSpec) bool {
			return slices.Equal(o.fields, s.fields) && (o.unique || !s.unique)
		}) {
			continue // not indexable, or covered by an index of the table
		}
		if c.Unique && c.Nullable {
			if s.filter = kindFilters[c.Kind]; c.IsID() {
				s.filter = idFilter
			}
		}
		columns = append(columns, s)
	}
	return columns, table
}

// liveIndex is an index of the database.
type liveIndex struct {
	Name   string   `bson:"name"`
	Key    bson.Raw `bson:"key"`
	Unique bool     `bson:"unique"`
	Filter bson.Raw `bson:"partialFilterExpression"`
}

func (l liveIndex) sameKey(s indexSpec) bool {
	elements, err := l.Key.Elements()
	return err == nil && slices.EqualFunc(elements, s.fields, func(e bson.RawElement, f string) bool {
		direction, ok := e.Value().AsFloat64OK()
		return ok && direction == 1 && e.Key() == f
	})
}

func (l liveIndex) serves(s indexSpec) bool {
	if !l.sameKey(s) || l.Unique != s.unique || (len(l.Filter) == 0) != (s.filter == nil) {
		return false
	}
	if s.filter == nil {
		return true
	}
	want, err := bson.Marshal(s.partial())
	return err == nil && bytes.Equal(want, l.Filter)
}

func serves(live []liveIndex, s indexSpec) bool {
	return slices.ContainsFunc(live, func(l liveIndex) bool { return l.serves(s) })
}

// tableIndexes looks after the indexes of one table.
type tableIndexes struct {
	owner   *indexes
	coll    *mongo.Collection
	log     *slog.Logger
	columns []indexSpec
	table   []indexSpec

	// checked is closed after the first look at the collection.
	checked   chan struct{}
	markCheck func()

	// The table-level indexes. complete is set once all exist.
	complete atomic.Bool
	flight   singleflight.Group
	mu       sync.Mutex
	failure  error // of the last attempt to create them
	wanted   bool  // by a transaction, which cannot create them itself

	// The column indexes that are still to be created. Only used by the
	// goroutine that runs indexes.update.
	pending []indexSpec
	looked  bool
	warned  bool
}

// indexes creates what is missing in the background.
type indexes struct {
	log    *slog.Logger
	tables []*tableIndexes
	due    atomic.Bool // there is something to look at
	update sync.Mutex  // held by the goroutine that does
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	mu     sync.Mutex // orders start and close
	closed bool
}

func newIndexes(log *slog.Logger) *indexes {
	x := &indexes{log: log}
	x.due.Store(true)
	x.ctx, x.cancel = context.WithCancel(context.Background())
	return x
}

func (x *indexes) add(coll *mongo.Collection, t *db.Table) *tableIndexes {
	ti := &tableIndexes{owner: x, coll: coll, log: x.log.With("collection", coll.Name()), checked: make(chan struct{})}
	ti.markCheck = sync.OnceFunc(func() { close(ti.checked) })
	ti.columns, ti.table = indexSpecs(t)
	ti.pending = ti.columns
	ti.complete.Store(len(ti.table) == 0)
	if len(ti.columns)+len(ti.table) == 0 {
		ti.markCheck()
		return ti
	}
	x.tables = append(x.tables, ti)
	return ti
}

// start looks after the indexes in the background if that is due.
func (x *indexes) start() {
	if !x.due.Load() {
		return
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if !x.closed && x.due.CompareAndSwap(true, false) {
		x.wg.Go(func() { x.refresh(x.ctx) })
	}
}

func (x *indexes) close() {
	x.mu.Lock()
	x.closed = true
	x.mu.Unlock()
	x.cancel()
	x.wg.Wait()
	for _, t := range x.tables {
		t.markCheck()
	}
}

// refresh compares all collections with the schema and creates what is
// missing. Building an index of a big collection takes a while, so that comes
// last and one after the other.
func (x *indexes) refresh(ctx context.Context) {
	x.update.Lock()
	defer x.update.Unlock()
	var g errgroup.Group
	g.SetLimit(4)
	for _, t := range x.tables {
		if !t.looked || len(t.pending) > 0 {
			g.Go(func() error {
				defer t.markCheck()
				t.look(ctx)
				return nil
			})
		}
	}
	g.Wait()
	for _, t := range x.tables {
		t.createPending(ctx)
	}
	if ctx.Err() == nil && slices.ContainsFunc(x.tables, func(t *tableIndexes) bool { return !t.looked || len(t.pending) > 0 }) {
		x.due.Store(true)
	}
}

// settle waits until no index creation can be in the way of a transaction,
// except those of collections that are in use already.
func (x *indexes) settle(ctx context.Context) error {
	x.start()
	for _, t := range x.tables {
		select {
		case <-t.checked:
		case <-ctx.Done():
			return ctx.Err()
		}
		t.mu.Lock()
		wanted := t.wanted
		t.wanted = false
		t.mu.Unlock()
		if wanted {
			// A failure is reported to the statement that needs the index.
			t.ensure(ctx)
		}
	}
	return ctx.Err()
}

// look finds out which indexes are missing. An empty collection gets them at
// once, before the first document is written.
func (t *tableIndexes) look(ctx context.Context) {
	live, err := t.list(ctx)
	if err != nil && (isTransient(err) || ctx.Err() != nil) {
		t.retryLater(ctx, err)
		return
	}
	// Without the right to list indexes, creating them shows what is there.
	t.looked = true
	t.pending = slices.DeleteFunc(slices.Clone(t.pending), func(s indexSpec) bool { return serves(live, s) })
	missing := slices.DeleteFunc(slices.Clone(t.table), func(s indexSpec) bool { return serves(live, s) })
	if len(missing) == 0 {
		t.complete.Store(true)
	}
	if len(t.pending)+len(missing) == 0 {
		return
	}
	err = retry(ctx, reading, func() error {
		return t.coll.FindOne(ctx, bson.D{}, options.FindOne().SetProjection(bson.D{{Key: "_id", Value: 1}})).Err()
	})
	if !errors.Is(err, mongo.ErrNoDocuments) {
		return
	}
	if all := slices.Concat(missing, t.pending); len(all) > 1 && t.create(ctx, all...) == nil {
		t.complete.Store(true)
		t.pending = nil
		return
	}
	// One after the other, to find out which one fails.
	if len(missing) > 0 {
		t.ensure(ctx)
	}
	t.createPending(ctx)
}

// retryLater logs a temporary failure once.
func (t *tableIndexes) retryLater(ctx context.Context, err error) {
	if ctx.Err() != nil || errors.Is(err, mongo.ErrClientDisconnected) || t.warned {
		return
	}
	t.warned = true
	t.log.WarnContext(ctx, "could not check or create MongoDB indexes yet, a later statement tries again", "error", err)
}

func (t *tableIndexes) list(ctx context.Context) ([]liveIndex, error) {
	cursor, err := t.coll.Indexes().List(ctx)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(context.WithoutCancel(ctx))
	var out []liveIndex
	for cursor.Next(ctx) {
		var l liveIndex
		if err := bson.Unmarshal(cursor.Current, &l); err != nil {
			return nil, err
		}
		l.Key, l.Filter = slices.Clone(l.Key), slices.Clone(l.Filter)
		out = append(out, l)
	}
	return out, cursor.Err()
}

// create builds indexes with one command, which costs the server little more than
// a single index. If it fails, none of them exists.
func (t *tableIndexes) create(ctx context.Context, specs ...indexSpec) error {
	models := make([]mongo.IndexModel, len(specs))
	for i, s := range specs {
		opts := options.Index().SetName(s.name)
		if s.unique {
			opts.SetUnique(true)
		}
		if s.filter != nil {
			opts.SetPartialFilterExpression(s.partial())
		}
		models[i] = mongo.IndexModel{Keys: s.keys(), Options: opts}
	}
	// Without a deadline the timeout of the client applies, which is meant for
	// queries.
	ctx, cancel := context.WithTimeout(ctx, 24*time.Hour)
	defer cancel()
	_, err := t.coll.Indexes().CreateMany(ctx, models)
	return err
}

// Codes of the server.
const (
	codeUnauthorized          = 13
	codeIndexOptionsConflict  = 85 // an index on the same key with other options
	codeIndexKeySpecsConflict = 86 // another index with the name
	codeQueryPlanKilled       = 175
)

// interruptedCodes are network errors, shutdowns and changes of the primary: the
// codes on which drivers retry a read.
var interruptedCodes = []int{6, 7, 89, 91, 189, 262, 9001, 10107, 11600, 11602, 13435, 13436}

// isInterrupted reports whether the server or the connection to it went down.
func isInterrupted(err error) bool {
	if mongo.IsTimeout(err) {
		return false // more attempts would only add to the wait
	}
	return mongo.IsNetworkError(err) || slices.ContainsFunc(interruptedCodes, func(code int) bool { return hasCode(err, code) })
}

// isTransient reports whether something may work later.
func isTransient(err error) bool {
	if isUnsent(err) || isInterrupted(err) || mongo.IsTimeout(err) || mongo.IsNetworkError(err) {
		return true
	}
	_, answered := errors.AsType[mongo.ServerError](err)
	return !answered && strings.Contains(err.Error(), "server selection error")
}

func hasCode(err error, code int) bool {
	server, ok := errors.AsType[mongo.ServerError](err)
	return ok && server.HasErrorCode(code)
}

// reason explains why an index could not be created. It never quotes the
// server about duplicates, which would show a stored value.
func (t *tableIndexes) reason(ctx context.Context, s indexSpec, err error) string {
	switch {
	case mongo.IsDuplicateKeyError(err):
		return "the collection already contains duplicate values"
	case hasCode(err, codeUnauthorized):
		return "the database user may not create indexes: grant it the createIndex action or create the index yourself"
	case hasCode(err, codeIndexKeySpecsConflict):
		return "an existing index has the same name and another definition: drop or rename it"
	case hasCode(err, codeIndexOptionsConflict):
		live, _ := t.list(ctx)
		var names []string
		for _, l := range live {
			if l.sameKey(s) {
				names = append(names, strconv.Quote(l.Name))
			}
		}
		return "the index " + strings.Join(names, ", ") + " has the same key and different options: drop it"
	}
	return err.Error()
}

// createPending creates the column indexes. What fails for good is logged and
// dropped, so that deployments with old duplicates, their own indexes or a
// restricted user keep working.
func (t *tableIndexes) createPending(ctx context.Context) {
	var again []indexSpec
	for _, s := range t.pending {
		err := t.create(ctx, s)
		if err == nil {
			continue
		}
		if ctx.Err() != nil || errors.Is(err, mongo.ErrClientDisconnected) {
			return
		}
		if isTransient(err) {
			again = append(again, s)
			t.retryLater(ctx, err)
			continue
		}
		if live, lerr := t.list(ctx); lerr == nil && serves(live, s) {
			continue // created by someone else meanwhile
		}
		text := "could not create a MongoDB index, which is not tried again until the application restarts"
		if s.unique {
			text = "could not create a unique MongoDB index: uniqueness is not enforced until this is resolved and the application restarts"
		}
		t.log.ErrorContext(ctx, text, "index", s.name, "field", s.fields[0], "reason", t.reason(ctx, s, err))
	}
	t.pending = again
}

// wait returns when documents may be written.
func (t *tableIndexes) wait(ctx context.Context) error {
	select {
	case <-t.checked:
	case <-ctx.Done():
		return ctx.Err()
	}
	if t.complete.Load() {
		return nil
	}
	return t.ensure(ctx)
}

// inTx is wait for a write in a transaction. Creating an index would wait for
// the transaction to end, so the transaction starts over if that is needed.
func (t *tableIndexes) inTx() error {
	if t.complete.Load() {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.wanted = true
	if t.failure != nil {
		return t.failure
	}
	return fmt.Errorf("%w: collection %s waits for an index", db.ErrTxConflict, t.coll.Name())
}

// ensure creates the table-level indexes. Concurrent callers share the work,
// which goes on when they give up and ends with Close.
func (t *tableIndexes) ensure(ctx context.Context) error {
	_, err := flight.Do(ctx, &t.flight, "", func(context.Context) (struct{}, error) {
		err := t.createTable(t.owner.ctx)
		t.mu.Lock()
		t.failure = err
		t.mu.Unlock()
		t.complete.Store(err == nil)
		return struct{}{}, err
	})
	return err
}

func (t *tableIndexes) createTable(ctx context.Context) error {
	live, err := t.list(ctx)
	if err != nil && (isTransient(err) || ctx.Err() != nil) {
		return fmt.Errorf("mongodb: list the indexes of %s: %w", t.coll.Name(), err)
	}
	for _, s := range t.table {
		if serves(live, s) {
			continue
		}
		if err := t.create(ctx, s); err != nil {
			text := fmt.Sprintf("mongodb: create index %q on %s: %s", s.name, t.coll.Name(), t.reason(ctx, s, err))
			if mongo.IsDuplicateKeyError(err) {
				return errors.New(text) // not a duplicate of the caller's document
			}
			return &maskedError{text, []error{err}}
		}
	}
	return nil
}

// PlanMigration implements [db.Migrator]. A migration consists of indexes;
// collections come into being with their first document.
func (d *driver) PlanMigration(ctx context.Context) (*db.Migration, error) {
	type step struct {
		table *tableIndexes
		specs []indexSpec
	}
	var steps []step
	m := &db.Migration{}
	for _, t := range d.indexes.tables {
		live, err := t.list(ctx)
		if err != nil {
			return nil, translate(ctx, err)
		}
		var specs []indexSpec
		for _, s := range slices.Concat(t.columns, t.table) {
			statement := s.statement(t.coll.Name())
			if serves(live, s) || slices.Contains(m.Statements, statement) {
				continue
			}
			if slices.ContainsFunc(live, func(l liveIndex) bool { return l.Name == s.name }) {
				m.Problems = append(m.Problems, fmt.Sprintf(
					"Index %q on collection %q exists with another definition. Drop or rename it, then run the migration again.", s.name, t.coll.Name()))
				continue
			}
			duplicates, err := t.hasDuplicates(ctx, s)
			if err != nil {
				return nil, translate(ctx, err)
			}
			if duplicates {
				m.Unsafe = append(m.Unsafe, fmt.Sprintf(
					"Cannot create the unique index %q: documents of collection %q share a value of %s. Resolve the duplicates first.",
					s.name, t.coll.Name(), strings.Join(s.fields, ", ")))
			}
			m.Statements = append(m.Statements, statement)
			specs = append(specs, s)
		}
		steps = append(steps, step{t, specs})
	}
	m.Apply = func(ctx context.Context) error {
		if len(m.Unsafe) > 0 {
			return fmt.Errorf("%w: %s", db.ErrUnsafeMigration, strings.Join(m.Unsafe, " "))
		}
		for _, s := range steps {
			if len(s.specs) > 1 && s.table.create(ctx, s.specs...) == nil {
				continue
			}
			// One after the other, to find out which one fails.
			for _, spec := range s.specs {
				if err := s.table.create(ctx, spec); err != nil {
					return fmt.Errorf("mongodb: create index %q on %s: %s", spec.name, s.table.coll.Name(), s.table.reason(ctx, spec, err))
				}
			}
		}
		d.indexes.refresh(ctx)
		return ctx.Err()
	}
	return m, nil
}

func (t *tableIndexes) hasDuplicates(ctx context.Context, s indexSpec) (found bool, err error) {
	if !s.unique {
		return false, nil
	}
	values := bson.D{}
	for i, f := range s.fields {
		value := bson.D{{Key: "$ifNull", Value: bson.A{"$" + f, nil}}}
		values = append(values, bson.E{Key: "f" + strconv.Itoa(i), Value: value})
	}
	where := s.partial()
	if where == nil {
		where = bson.D{}
	}
	err = retry(ctx, reading, func() error {
		cursor, err := t.coll.Aggregate(ctx, mongo.Pipeline{
			{{Key: "$match", Value: where}},
			{{Key: "$group", Value: bson.D{{Key: "_id", Value: values}, {Key: "n", Value: bson.D{{Key: "$sum", Value: 1}}}}}},
			{{Key: "$match", Value: bson.D{{Key: "n", Value: bson.D{{Key: "$gt", Value: 1}}}}}},
			{{Key: "$limit", Value: 1}},
		}, options.Aggregate().SetAllowDiskUse(true))
		if err != nil {
			return err
		}
		defer cursor.Close(context.WithoutCancel(ctx))
		found = cursor.Next(ctx)
		return cursor.Err()
	})
	return found, err
}
