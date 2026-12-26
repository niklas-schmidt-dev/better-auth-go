package mongodb

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// config is what the driver shares with its transactions.
type config struct {
	db             *mongo.Database
	ids            db.IDs
	log            *slog.Logger
	tables         map[*db.Table]*collection
	indexes        *indexes
	noTransactions bool
	// transactions is known after the first Begin.
	transactions atomic.Pointer[bool]
}

type collection struct {
	*mongo.Collection
	indexes *tableIndexes
}

type driver struct{ runner }

var (
	_ db.Migrator    = (*driver)(nil)
	_ db.IDGenerator = (*driver)(nil)
)

// Close stops the creation of indexes.
func (d *driver) Close() error {
	d.indexes.close()
	return nil
}

// NewID implements [db.IDGenerator].
func (*driver) NewID(*db.Table) string { return bson.NewObjectID().Hex() }

// DeterministicID implements [db.IDGenerator]. The id must be the one that the
// other servers on the database derive from the digest, or a single-use value
// could be used once per implementation. They store the encoded digest.
func (*driver) DeterministicID(_ *db.Table, digest []byte) string {
	return base64.RawURLEncoding.EncodeToString(digest)
}

// kind says what a statement does.
type kind uint8

const (
	reading kind = iota
	// deleting does not need the indexes: removing duplicates must be possible
	// before a unique one exists.
	deleting
	writing
)

const (
	maxKilledAttempts = 5
	// maxWait bounds how long a statement is repeated while the server is in
	// trouble. If there is none, the client itself waits for one, usually longer.
	maxWait = 5 * time.Second
)

// retry runs a statement outside of a transaction again that has not reached the
// server, and a read also if the server or the connection went down in the middle
// of it. Anything else may have taken effect.
//
// The server gives up reads and deletions while the collection or one of its
// indexes is created, as it happens during the first requests to an empty
// database. They are repeated, too.
//
// The client repeats many statements by itself, but only once, and none after it
// has dropped the connections because of the failure of another one.
func retry(ctx context.Context, k kind, op func() error) error {
	start := time.Now()
	for attempt := 1; ; attempt++ {
		err := op()
		if err == nil || ctx.Err() != nil {
			return err
		}
		switch killed := hasCode(err, codeQueryPlanKilled); {
		case killed && k != writing && attempt < maxKilledAttempts:
			continue
		case killed, time.Since(start) > maxWait, !isUnsent(err) && (k != reading || !isInterrupted(err)):
			return err
		}
		select {
		case <-time.After(time.Millisecond << min(attempt, 6)):
		case <-ctx.Done():
			return err
		}
	}
}

// isUnsent reports whether the client had no connection for a command, because it
// was closing all of them.
func isUnsent(err error) bool {
	e, ok := errors.AsType[interface {
		error
		Retryable() bool
	}](err)
	return ok && e.Retryable()
}

// runner executes statements, in a transaction if tx is set.
type runner struct {
	*config
	tx *txState
}

func (*runner) Name() string { return "mongodb" }

// run executes one statement. A write waits until the indexes it relies on
// exist.
func (r *runner) run(ctx context.Context, t *db.Table, k kind, op func(ctx context.Context, c *mongo.Collection) error) error {
	c := r.tables[t]
	if c == nil {
		return fmt.Errorf("mongodb: table %s is not part of the schema the driver was opened with", t.Key)
	}
	if r.tx == nil {
		r.indexes.start()
		if k == writing {
			if err := c.indexes.wait(ctx); err != nil {
				return err
			}
		}
		return r.wrap(ctx, retry(ctx, k, func() error { return op(ctx, c.Collection) }))
	}
	if err := r.tx.broken.Load(); err != nil {
		return *err
	}
	if k == writing {
		if err := c.indexes.inTx(); err != nil {
			return err
		}
	}
	return r.wrap(ctx, op(mongo.NewSessionContext(ctx, r.tx.session), c.Collection))
}

// maskedError hides a message of the server that quotes stored values.
type maskedError struct {
	text string
	errs []error
}

func (e *maskedError) Error() string   { return e.text }
func (e *maskedError) Unwrap() []error { return e.errs }

func hasLabel(err error, label string) bool {
	labeled, ok := errors.AsType[mongo.LabeledError](err)
	return ok && labeled.HasErrorLabel(label)
}

const (
	transientLabel     = "TransientTransactionError"
	unknownCommitLabel = "UnknownTransactionCommitResult"
)

// wrap maps an error to those of package db. The server ends a transaction
// when a statement fails, so the error is kept for the statements that follow.
func (r *runner) wrap(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	again := hasLabel(err, transientLabel) || hasCode(err, codeQueryPlanKilled)
	err = translate(ctx, err)
	if r.tx != nil {
		if again && ctx.Err() == nil {
			err = conflict(err)
		}
		r.tx.broken.CompareAndSwap(nil, &err)
	}
	return err
}

// conflict marks an error after which the transaction may succeed when it runs
// again from the start.
func conflict(err error) error { return fmt.Errorf("%w: %w", db.ErrTxConflict, err) }

func translate(ctx context.Context, err error) error {
	if cause := ctx.Err(); cause != nil {
		if errors.Is(err, cause) {
			return err
		}
		return fmt.Errorf("%w: %w", cause, err)
	}
	if mongo.IsDuplicateKeyError(err) {
		return &maskedError{db.ErrUnique.Error(), []error{db.ErrUnique, err}}
	}
	if w, ok := errors.AsType[mongo.WriteException](err); ok {
		// The details of a failed validation contain the document.
		var text []string
		for _, e := range w.WriteErrors {
			text = append(text, fmt.Sprintf("%s (%d)", e.Message, e.Code))
		}
		if w.WriteConcernError != nil {
			text = append(text, w.WriteConcernError.Error())
		}
		err = &maskedError{"write failed: " + strings.Join(text, ", "), []error{err}}
	}
	return fmt.Errorf("mongodb: %w", err)
}

func (r *runner) Insert(ctx context.Context, q *db.Insert) (db.Rows, error) {
	doc := make(bson.D, 1, len(q.Values)+1)
	doc[0] = bson.E{Key: "_id"}
	for _, a := range q.Values {
		v, err := r.encode(a.Column, a.Value)
		if err != nil {
			return nil, err
		}
		if a.Column.Name == "id" {
			doc[0].Value = v
		} else {
			doc = append(doc, bson.E{Key: field(a.Column), Value: v})
		}
	}
	if doc[0].Value == nil {
		doc[0].Value = r.newID()
	}
	raw, err := bson.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("mongodb: %w", err)
	}
	if err := r.run(ctx, q.Table, writing, func(ctx context.Context, c *mongo.Collection) error {
		_, err := c.InsertOne(ctx, bson.Raw(raw))
		return err
	}); err != nil {
		return nil, err
	}
	return single(raw, q.Returning), nil
}

// joined is the field that holds the document of the joined table.
const joined = "__joined"

func (r *runner) Select(ctx context.Context, q *db.Select) (db.Rows, error) {
	where, err := r.filter("", q.Where, false)
	if err != nil {
		return nil, err
	}
	sort := make(bson.D, len(q.OrderBy))
	for i, o := range q.OrderBy {
		sort[i] = bson.E{Key: field(o.Column), Value: 1}
		if o.Desc {
			sort[i].Value = -1
		}
	}
	out := &rows{ctx: ctx, columns: q.Columns, wrap: r.wrap}
	if q.Join == nil {
		opts := options.Find().SetProjection(projection(q.Columns)).SetLimit(int64(q.Limit)).SetSkip(int64(q.Offset))
		if len(sort) > 0 {
			opts.SetSort(sort)
		}
		err = r.run(ctx, q.Table, reading, func(ctx context.Context, c *mongo.Collection) (err error) {
			out.cursor, err = c.Find(ctx, where, opts)
			return err
		})
	} else {
		out.joined = q.Join.Columns
		var pipeline mongo.Pipeline
		if pipeline, err = r.join(q, where, sort); err != nil {
			return nil, err
		}
		err = r.run(ctx, q.Table, reading, func(ctx context.Context, c *mongo.Collection) (err error) {
			out.cursor, err = c.Aggregate(ctx, pipeline)
			return err
		})
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}

// join returns the stages of an inner join. The server runs $lookup, $unwind
// and the condition on the joined document as one stage.
func (r *runner) join(q *db.Select, where, sort bson.D) (mongo.Pipeline, error) {
	j := q.Join
	if j.Left.IsID() != j.Right.IsID() {
		return nil, fmt.Errorf("mongodb: cannot join %s.%s with %s.%s, since only one of them is declared as an id or a reference to one",
			q.Table.Key, j.Left.Name, j.Table.Key, j.Right.Name)
	}
	if j.Left.Nullable && j.Right.Nullable {
		// $lookup pairs null with null.
		where = bson.D{{Key: "$and", Value: bson.A{where, bson.D{{Key: field(j.Left), Value: bson.D{{Key: "$ne", Value: nil}}}}}}}
	}
	stages := mongo.Pipeline{{{Key: "$match", Value: where}}}
	if len(sort) > 0 {
		stages = append(stages, bson.D{{Key: "$sort", Value: sort}})
	}
	stages = append(stages,
		bson.D{{Key: "$lookup", Value: bson.D{
			{Key: "from", Value: j.Table.Name},
			{Key: "localField", Value: field(j.Left)},
			{Key: "foreignField", Value: field(j.Right)},
			{Key: "as", Value: joined},
		}}},
		bson.D{{Key: "$unwind", Value: "$" + joined}})
	if len(j.Where) > 0 {
		on, err := r.filter(joined+".", j.Where, false)
		if err != nil {
			return nil, err
		}
		stages = append(stages, bson.D{{Key: "$match", Value: on}})
	}
	if q.Offset > 0 {
		stages = append(stages, bson.D{{Key: "$skip", Value: int64(q.Offset)}})
	}
	if q.Limit > 0 {
		stages = append(stages, bson.D{{Key: "$limit", Value: int64(q.Limit)}})
	}
	fields := projection(q.Columns)
	for _, c := range j.Columns {
		fields = append(fields, bson.E{Key: joined + "." + field(c), Value: 1})
	}
	return append(stages, bson.D{{Key: "$project", Value: fields}}), nil
}

func projection(columns []*db.Column) bson.D {
	out := bson.D{{Key: "_id", Value: 0}}
	for _, c := range columns {
		if c.Name == "id" {
			out[0].Value = 1
		} else {
			out = append(out, bson.E{Key: field(c), Value: 1})
		}
	}
	return out
}

func (r *runner) Count(ctx context.Context, t *db.Table, where []db.Cond) (int64, error) {
	filter, err := r.filter("", where, false)
	if err != nil {
		return 0, err
	}
	var n int64
	err = r.run(ctx, t, reading, func(ctx context.Context, c *mongo.Collection) (err error) {
		n, err = c.CountDocuments(ctx, filter)
		return err
	})
	return n, err
}

func (r *runner) Update(ctx context.Context, q *db.Update) (db.Rows, int64, error) {
	where, err := r.filter("", q.Where, false)
	if err != nil {
		return nil, 0, err
	}
	change, err := r.change(q.Set)
	if err != nil {
		return nil, 0, err
	}
	if !q.One {
		var n int64
		err := r.run(ctx, q.Table, writing, func(ctx context.Context, c *mongo.Collection) error {
			res, err := c.UpdateMany(ctx, where, change)
			if err != nil {
				return err
			}
			n = res.MatchedCount
			if r.tx == nil || res.ModifiedCount == n {
				return nil
			}
			return lock(ctx, c, where)
		})
		return nil, n, err
	}
	opts := options.FindOneAndUpdate().SetReturnDocument(options.After).SetProjection(projection(q.Returning))
	return r.one(ctx, q.Table, q.Returning, writing, func(ctx context.Context, c *mongo.Collection) (bson.Raw, error) {
		return c.FindOneAndUpdate(ctx, where, change, opts).Raw()
	})
}

// lock writes to documents without leaving a trace. MongoDB ignores an update
// that changes nothing, so it would not conflict with other transactions.
func lock(ctx context.Context, c *mongo.Collection, where any) error {
	const field = "_lock"
	for _, change := range []bson.D{
		{{Key: "$set", Value: bson.D{{Key: field, Value: true}}}},
		{{Key: "$unset", Value: bson.D{{Key: field, Value: ""}}}},
	} {
		if _, err := c.UpdateMany(ctx, where, change); err != nil {
			return err
		}
	}
	return nil
}

// change returns the update of a statement: operators, or a pipeline when a
// value is added to a column that may be null, which $inc rejects.
func (r *runner) change(assigns []db.Assign) (any, error) {
	var set, inc, computed bson.D
	pipeline := false
	for _, a := range assigns {
		name := field(a.Column)
		v, err := r.encode(a.Column, a.Value)
		if err != nil {
			return nil, err
		}
		if !a.Add {
			set = append(set, bson.E{Key: name, Value: v})
			// Without $literal a pipeline would take text for an expression.
			computed = append(computed, bson.E{Key: name, Value: bson.D{{Key: "$literal", Value: v}}})
			continue
		}
		pipeline = pipeline || a.Column.Nullable
		inc = append(inc, bson.E{Key: name, Value: v})
		current := bson.D{{Key: "$ifNull", Value: bson.A{"$" + name, int32(0)}}}
		computed = append(computed, bson.E{Key: name, Value: bson.D{{Key: "$add", Value: bson.A{current, v}}}})
	}
	if pipeline {
		return mongo.Pipeline{{{Key: "$set", Value: computed}}}, nil
	}
	var out bson.D
	if len(set) > 0 {
		out = append(out, bson.E{Key: "$set", Value: set})
	}
	if len(inc) > 0 {
		out = append(out, bson.E{Key: "$inc", Value: inc})
	}
	return out, nil
}

func (r *runner) Delete(ctx context.Context, q *db.Delete) (db.Rows, int64, error) {
	where, err := r.filter("", q.Where, false)
	if err != nil {
		return nil, 0, err
	}
	if !q.One {
		var n int64
		err := r.run(ctx, q.Table, deleting, func(ctx context.Context, c *mongo.Collection) error {
			res, err := c.DeleteMany(ctx, where)
			if err == nil {
				n = res.DeletedCount
			}
			return err
		})
		return nil, n, err
	}
	opts := options.FindOneAndDelete().SetProjection(projection(q.Returning))
	return r.one(ctx, q.Table, q.Returning, deleting, func(ctx context.Context, c *mongo.Collection) (bson.Raw, error) {
		return c.FindOneAndDelete(ctx, where, opts).Raw()
	})
}

// one runs a statement that affects at most one document and returns it.
func (r *runner) one(ctx context.Context, t *db.Table, columns []*db.Column, k kind, op func(context.Context, *mongo.Collection) (bson.Raw, error)) (db.Rows, int64, error) {
	var doc bson.Raw
	err := r.run(ctx, t, k, func(ctx context.Context, c *mongo.Collection) (err error) {
		if doc, err = op(ctx, c); errors.Is(err, mongo.ErrNoDocuments) {
			doc, err = nil, nil
		}
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	if doc == nil {
		return &rows{}, 0, nil
	}
	return single(doc, columns), 1, nil
}

// rows reads documents from a cursor, or the one in next.
type rows struct {
	ctx     context.Context
	cursor  *mongo.Cursor
	wrap    func(context.Context, error) error
	columns []*db.Column
	joined  []*db.Column
	next    bson.Raw
	doc     bson.Raw
	err     error
}

func single(doc bson.Raw, columns []*db.Column) *rows { return &rows{next: doc, columns: columns} }

func (r *rows) Next() bool {
	if r.cursor == nil {
		r.doc, r.next = r.next, nil
		return r.doc != nil
	}
	if r.cursor.Next(r.ctx) {
		r.doc = r.cursor.Current
		return true
	}
	if r.err == nil {
		r.err = r.wrap(r.ctx, r.cursor.Err())
	}
	return false
}

func (r *rows) Scan(dest ...any) error {
	if len(dest) != len(r.columns)+len(r.joined) {
		return fmt.Errorf("mongodb: %d destinations for %d columns", len(dest), len(r.columns)+len(r.joined))
	}
	for i, c := range r.columns {
		if err := decode(c, r.doc.Lookup(field(c)), dest[i]); err != nil {
			return err
		}
	}
	if len(r.joined) == 0 {
		return nil
	}
	other, _ := r.doc.Lookup(joined).DocumentOK()
	for i, c := range r.joined {
		if err := decode(c, other.Lookup(field(c)), dest[len(r.columns)+i]); err != nil {
			return err
		}
	}
	return nil
}

func (r *rows) Err() error { return r.err }

func (r *rows) Close() error {
	if r.cursor == nil {
		return nil
	}
	// Closing also has to work when the context was canceled in between.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 10*time.Second)
	defer cancel()
	c := r.cursor
	r.cursor, r.doc = nil, nil
	return c.Close(ctx)
}
