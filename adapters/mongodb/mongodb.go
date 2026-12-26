// Package mongodb stores Better Auth data in MongoDB.
//
//	client, err := mongo.Connect(options.Client().ApplyURI(uri))
//	auth, err := betterauth.New(ctx, betterauth.Config{Database: mongodb.New(client.Database("app"))})
//
// Documents are those of the npm package @better-auth/mongo-adapter, so both
// can work on one database: ids and references to ids are ObjectIds, or BSON
// UUIDs with [db.UUIDs]; ids that are neither stay strings; JSON columns hold
// their encoded text. As there, auto-incrementing ids are not supported, and
// nothing deletes the documents that refer to a deleted one.
//
// # Transactions
//
// Operations with several steps run in a transaction when the deployment is a
// replica set or a sharded cluster. A standalone server has none, and the steps
// run one after another.
//
// # Indexes
//
// The first statement starts the creation of missing indexes. Until a
// collection holds documents, writes wait for them. Afterwards only a missing
// table-level index holds up writes, and fails them when it cannot be created.
// Indexes of single columns are then built in the background, and a failure is
// logged.
//
// The driver implements [db.Migrator] as well. Run the migration as a
// deployment step to learn about duplicates and conflicts before they matter.
package mongodb

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/niklas-schmidt-dev/better-auth-go/db"
)

// Option configures the adapter.
type Option func(*opener)

// WithoutTransactions runs the steps of an operation one after another also
// where the deployment has transactions. A failure then leaves the completed
// steps in place.
func WithoutTransactions() Option { return func(o *opener) { o.noTransactions = true } }

type opener struct {
	db             *mongo.Database
	noTransactions bool
}

// New returns an adapter that uses the database. The caller disconnects the
// client.
func New(database *mongo.Database, opts ...Option) db.Opener {
	o := &opener{db: database}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

// Open implements [db.Opener]. It does not connect.
func (o *opener) Open(_ context.Context, opts db.OpenOptions) (db.Driver, error) {
	if o.db == nil {
		return nil, errors.New("mongodb: nil database")
	}
	if opts.IDs.Serial() {
		return nil, errors.New("mongodb: auto-incrementing ids are not supported, use random ids or UUIDs")
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	c := &config{
		db: o.db, ids: opts.IDs, log: log, noTransactions: o.noTransactions,
		tables: make(map[*db.Table]*collection, len(opts.Schema)), indexes: newIndexes(log),
	}
	for _, t := range opts.Schema {
		if t.Name == "" || strings.ContainsAny(t.Name, "$\x00") {
			return nil, fmt.Errorf("mongodb: %q is not a valid collection name", t.Name)
		}
		for _, column := range t.Columns {
			// The server takes such names for paths and operators.
			if name := field(column); name == "" || name[0] == '$' || strings.ContainsAny(name, ".\x00") || name == joined {
				return nil, fmt.Errorf("mongodb: %s.%s: %q is not a valid field name", t.Name, column.Name, name)
			}
		}
		coll := o.db.Collection(t.Name)
		c.tables[t] = &collection{Collection: coll, indexes: c.indexes.add(coll, t)}
	}
	return &driver{runner{config: c}}, nil
}

// field returns the name of a column in documents.
func field(c *db.Column) string {
	if c.Name == "id" {
		return "_id"
	}
	return c.Physical()
}
